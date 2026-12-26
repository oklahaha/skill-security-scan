"""Static part of the pre-install audit. Reads a folder or a Git URL and never runs, installs or changes anything in it.

Exit codes: 0 no finding, 1 caution, 2 reject, 3 not audited. Even 0 is not a verdict: the semantic review comes next.
"""
import argparse
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True  # a __pycache__ folder here would look like tampering to the inventory audit
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scanner  # noqa: E402
import review  # noqa: E402
from scanner import Entry, NotAudited  # noqa: E402

PROTOCOLS = "https:ssh"
TIMEOUT = 180
MAX_STORE = 512_000_000
MAX_LISTING = 32_000_000
HOST = r"(?:\w[\w.~%:-]*@)?\w[\w.-]*(?::\d+)?"
GIT_URL = re.compile(rf"(?:https|ssh)://{HOST}/[^\s?#]+|\w[\w.-]*@\w[\w.-]*:[\w.~/-]+")
SKILL_LINK = re.compile(r"(https://[^/]+/[^/]+/[^/]+?)(?:/-)?/(?:tree|blob)/([^/]+)(?:/(.*))?")
REF = re.compile(r"\w[\w./+@-]*")
GIT_ERRORS = {  # Git may relay messages from the server, so its output is matched, never printed
    b"could not resolve host": "the host name does not resolve",
    b"couldn't find remote ref": "that branch, tag or commit does not exist",
    b"could not read username": "the repository does not exist or is private",
    b"authentication failed": "the repository does not exist or is private",
    b"not found": "the repository does not exist or is private",
    b"permission denied": "the server refused access",
}


def parse_target(target):
    """(url, ref, path) for a Git URL or a link to a folder inside a repository."""
    link = SKILL_LINK.fullmatch(target.split("#", 1)[0].split("?", 1)[0].rstrip("/"))
    url, ref, path = link.groups() if link else (target.rstrip("/"), "HEAD", "")
    path = path or ""
    if posixpath.basename(path).lower() == "skill.md":
        path = posixpath.dirname(path)
    if not GIT_URL.fullmatch(url) or not REF.fullmatch(ref) or re.match(r"https://[^/]*@|ssh://[^/]*:[^/]*@", url):
        raise NotAudited("the target is neither a file or folder nor an https:// or ssh Git URL. For a registry or marketplace page, "
                         "find the source repository first")
    return url, ref, path


def load_git(url, ref, inside="", allow_agent=False):
    """Files (all, or those in one folder) and commit id of a remote repository. They are read straight from Git's object store
    and nothing is checked out, so no file, link, hook or filter of the target ever exists on this machine."""
    settings = ["-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
                "-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=true"]
    settings += ["-c", "credential.helper=", "-c", "http.followRedirects=false", "-c", "fetch.unpackLimit=1"]
    environment = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT") if k in os.environ}
    environment.update(GIT_ALLOW_PROTOCOL=PROTOCOLS, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="", GIT_CONFIG_NOSYSTEM="1",
                       GIT_CONFIG_GLOBAL=os.devnull, GIT_SSH_VARIANT="ssh", LC_ALL="C")
    if allow_agent and not url.startswith("https://") and "SSH_AUTH_SOCK" in os.environ:
        environment["SSH_AUTH_SOCK"] = os.environ["SSH_AUTH_SOCK"]
    environment["GIT_SSH_COMMAND"] = ("ssh -F " + os.devnull + " -oBatchMode=yes -oStrictHostKeyChecking=yes "
                                      "-oUpdateHostKeys=no -oIdentityFile=none -oForwardAgent=no -oPreferredAuthentications=publickey" +
                                      ("" if "SSH_AUTH_SOCK" in environment else " -oIdentityAgent=none"))
    with tempfile.TemporaryDirectory(prefix="skill-audit-") as store:
        environment.update(HOME=store, USERPROFILE=store, TMPDIR=store, TMP=store, TEMP=store)
        deadline = time.monotonic() + TIMEOUT

        def check_store():
            size = 0
            for parent, _, names in os.walk(store):
                for name in names:
                    try:
                        size += os.lstat(os.path.join(parent, name)).st_size
                    except FileNotFoundError:
                        continue
                    if size > MAX_STORE:
                        raise NotAudited("Git download exceeded the audit limit")

        def git(*arguments, data=None):
            command = ["git", *settings, "--git-dir", store, *arguments]
            limit = scanner.MAX_TOTAL + scanner.MAX_FILES * 100 if arguments[0] == "cat-file" else MAX_LISTING
            with tempfile.TemporaryFile(dir=store) as output, tempfile.TemporaryFile(dir=store) as errors, tempfile.TemporaryFile(dir=store) as batch:
                if data:
                    batch.write(data)
                    batch.seek(0)
                with subprocess.Popen(command, stdin=batch, stdout=output, stderr=errors, env=environment, cwd=store) as proc:
                    try:
                        while proc.poll() is None:
                            if time.monotonic() >= deadline:
                                raise subprocess.TimeoutExpired("git", TIMEOUT)
                            if os.fstat(output.fileno()).st_size > limit or os.fstat(errors.fileno()).st_size > 1_000_000:
                                raise NotAudited("Git output exceeded the audit limit")
                            if arguments[0] == "fetch":
                                check_store()
                            try:
                                proc.wait(timeout=0.1)
                            except subprocess.TimeoutExpired:
                                continue
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                if proc.returncode:
                    errors.seek(0)
                    raise subprocess.CalledProcessError(proc.returncode, "git", stderr=errors.read(4096))
                output.seek(0)
                result = output.read(limit + 1)
                if len(result) > limit:
                    raise NotAudited("Git output exceeded the audit limit")
                return result
        try:
            subprocess.run(["git", "init", "--quiet", "--bare", "--template=", store], env=environment, cwd=store,
                           capture_output=True, check=True, timeout=TIMEOUT)
            git("fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "--", url, ref)
            check_store()
            commit = git("rev-parse", "FETCH_HEAD^{commit}").decode().strip()
            listing = git("ls-tree", "-r", "-z", "-l", "--full-tree", commit)
            files, wanted, total = {}, [], 0
            for record in listing.split(b"\0")[:-1]:
                details, _, name = record.partition(b"\t")
                mode, _, blob, size = details.split()
                path = name.decode("utf-8", "surrogateescape")
                if inside and path != inside and not path.startswith(inside + "/"):
                    continue
                if path in files:
                    raise NotAudited("the repository tree contains duplicate file paths")
                if len(files) >= scanner.MAX_FILES:
                    files[scanner.unique_key(files, posixpath.join(inside, "(remaining files)"))] = Entry("too many files", b"")
                    break
                if mode == b"160000":
                    files[path] = Entry("submodule", b"")
                elif int(size) > scanner.MAX_FILE or total + int(size) > scanner.MAX_TOTAL:
                    files[path] = Entry("too large", b"")
                else:
                    total += int(size)
                    files[path] = Entry("link" if mode == b"120000" else "file", b"", mode == b"100755")
                    wanted.append((path, blob))
            content = git("cat-file", "--batch", data=b"".join(blob + b"\n" for _, blob in wanted))
        except FileNotFoundError:
            raise NotAudited("Git is not installed. Download the source as a folder and audit that")
        except subprocess.TimeoutExpired:
            raise NotAudited("the repository took too long to download")
        except subprocess.CalledProcessError as error:
            output = (error.stderr or b"").lower()
            raise NotAudited("could not read the repository: " + next((why for sign, why in GIT_ERRORS.items() if sign in output), "Git failed"))
    position = 0
    for path, _ in wanted:
        end = content.index(b"\n", position)
        size = int(content[position:end].split()[2])
        files[path] = files[path]._replace(data=content[end + 1:end + 1 + size])
        position = end + size + 2
    return files, commit


def load_target(options):
    """The files to audit, where they come from, and the local folders that must not be written to."""
    target, inside = options.target, (options.path or "").replace("\\", "/").strip("/")
    if os.path.exists(target):
        if options.ref:
            raise NotAudited("--ref only works with a Git URL")
        if os.path.basename(target).lower() == "skill.md":
            target = os.path.dirname(target) or "."
        files, source, folders = scanner.load_folder(target, inside), {"local": scanner.safe(os.path.realpath(target))}, [target]
    else:
        url, ref, linked = parse_target(target)
        inside, ref = inside or linked, options.ref or ref
        if not REF.fullmatch(ref):
            raise NotAudited("that is not a valid branch, tag or commit")
        files, commit = load_git(url, ref, inside, options.allow_ssh_agent)
        source, folders = {"url": scanner.safe(re.sub(r"//[^/@]*@", "//", url)), "commit": commit}, []
    if not files:
        raise NotAudited("there are no files to audit there")
    if inside:
        source["path"] = scanner.safe(inside)
    return scanner.unpack(files), source, folders


def run(options):
    files, source, folders = load_target(options)
    with review.Session(options, folders) as session:
        return report(options, session, files, source)


def report(options, session, files, source):
    skills, reports, everything, worst = [], [], [], 0
    for base, group, findings in scanner.audit(files):
        everything += findings
        name, floor = scanner.title(base, group), scanner.floor(findings)
        level = scanner.LEVELS.index(floor)
        worst = max(worst, level)
        entry = {"skill": name, "static_floor": floor, "digest": "sha256:" + scanner.digest(group, base), "files": len(group),
                 "findings": scanner.as_json(findings)}
        session.assess(entry, group, findings, [source, scanner.hashes(group, base)], source_confirmed=options.source_confirmed)
        skills.append(entry)
        reports.append((-level, name, ["[%s] %s" % (floor, name), *scanner.describe(findings),
                                       "  digest    %s, %d files" % (entry["digest"], len(group)),
                                       "  review    %s (%s)" % (entry["verdict"], entry["review_status"]),
                                       "  evidence  " + scanner.safe(entry.get("evidence", "not written"), 4096), ""]))
    verdict, code = session.finish(skills, worst)
    if options.json:
        print(json.dumps({"static_floor": scanner.LEVELS[worst], "verdict": verdict, "source_confirmed": options.source_confirmed,
                          "semantic_review": "required" if any(x["review_status"] != "reviewed" for x in skills) else "evaluated",
                          "source": source, "skills": skills}, indent=2))
        return code
    for _, _, lines in sorted(reports):
        print("\n".join(lines))
    for line in scanner.legend(everything):
        print(line)
    for key, value in source.items():
        print("%-9s %s" % (key.capitalize(), value))
    print("STATIC FLOOR: " + scanner.LEVELS[worst])
    print("NOT A VERDICT YET: INCOMPLETE" if verdict == "INCOMPLETE" else "VERDICT: " + verdict)
    return code


def main(arguments=None):
    parser = argparse.ArgumentParser(description="Static part of a pre-install skill audit. Never runs anything from the target.")
    parser.add_argument("target", help="a folder, a packaged .skill or .zip file, an https:// or ssh Git URL, or a GitHub/GitLab link to one skill folder")
    parser.add_argument("--ref", help="branch, tag or commit to audit (default: the default branch)")
    parser.add_argument("--path", help="audit only this folder inside the target")
    review.arguments(parser)
    parser.add_argument("--source-confirmed", action="store_true", help="the publisher has been independently verified")
    parser.add_argument("--allow-ssh-agent", action="store_true", help="allow SSH agent authentication for a requested SSH remote")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")

    def wrong_arguments(_):
        raise NotAudited("wrong arguments, see --help")
    parser.error = wrong_arguments
    return scanner.guard(lambda: run(parser.parse_args(arguments)))


if __name__ == "__main__":
    sys.exit(main())
