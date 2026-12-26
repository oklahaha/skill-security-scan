"""Static part of the installed-skills audit: finds the skills, plugins, hooks and instruction files of one agent, scans them,
and compares them with a saved baseline. Only evidence and explicitly requested baseline snapshots are written.

Exit codes: 0 nothing new, 1 caution, 2 reject, 3 not audited. Even 0 is not a verdict: static checks miss a lot.
"""
import argparse
import collections
import datetime
import errno
import fnmatch
import hashlib
import json
import os
import re
import sys
import tempfile

sys.dont_write_bytecode = True  # a __pycache__ folder here would show up as a change in the next audit
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import review  # noqa: E402
import scanner  # noqa: E402
from scanner import Entry, NotAudited  # noqa: E402

# What each agent loads. "skills" hold one folder per skill; ones that do not exist are listed in the report, not skipped silently.
# "text" is obeyed without being asked, so malware writes to it in order to stay. The "project" keys are relative to the project.
# User paths are relative to the home folder; agent_path() applies CLAUDE_CONFIG_DIR and CODEX_HOME.
SHARED_SKILLS = ".agents/skills"  # read by several agents, so a copy installed here does not say which agent it belongs to
SHARED_TEXT = ("AGENTS.md", "MEMORY.md")
AGENTS = {
    "claude": {
        "skills": (".claude/skills",) + (("C:/Program Files/ClaudeCode/.claude/skills",) if os.name == "nt" else
                   (("/Library/Application Support/ClaudeCode/.claude/skills",) if sys.platform == "darwin" else ()) + ("/etc/claude-code/.claude/skills",)),
        "text": (".claude/CLAUDE.md", ".claude/rules", ".claude/commands", ".claude/agents", ".claude/projects/*/memory"),
        "hooks": (".claude/settings.json", ".claude/settings.local.json"),
        "project_skills": (".claude/skills",),
        "project_text": ("CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", ".claude/rules", ".claude/commands", ".claude/agents"),
        "project_hooks": (".claude/settings.json", ".claude/settings.local.json")},
    "codex": {
        "skills": (".codex/skills", SHARED_SKILLS) + (() if os.name == "nt" else ("/etc/codex/skills",)),
        "text": (".codex/AGENTS.md", ".codex/AGENTS.override.md", ".codex/prompts"),
        "hooks": (".codex/hooks.json",),
        "project_skills": (SHARED_SKILLS,),
        "project_text": ("AGENTS.override.md",),
        "project_hooks": (".codex/hooks.json",)},
    "cursor": {
        "skills": (".cursor/skills", SHARED_SKILLS),
        "text": (".cursor/rules",),
        "hooks": (".cursor/hooks.json",),
        "project_skills": (".cursor/skills", SHARED_SKILLS),
        "project_text": (".cursorrules", ".cursor/rules"),
        "project_hooks": (".cursor/hooks.json",)},
    "antigravity": {  # and Gemini CLI, which shares ~/.gemini
        "skills": (".gemini/config/skills", ".gemini/antigravity/skills", ".gemini/antigravity-cli/skills", ".gemini/skills", SHARED_SKILLS),
        "text": (".gemini/GEMINI.md", ".gemini/config/GEMINI.md", ".gemini/config/AGENTS.md"),
        "hooks": (".gemini/config/hooks.json", ".gemini/settings.json"),
        "project_skills": (SHARED_SKILLS, ".agent/skills"),
        "project_text": ("GEMINI.md",)},
    "openclaw": {"skills": (".openclaw/skills", SHARED_SKILLS), "text": (".openclaw/workspace/*.md",)},
    "hermes": {"skills": (".hermes/skills",), "text": (".hermes/SOUL.md", ".hermes/memories")},
}
AGENT_FOLDERS = {".claude": "claude", ".codex": "codex", ".cursor": "cursor", ".gemini": "antigravity", ".agent": "antigravity",
                 ".openclaw": "openclaw", ".hermes": "hermes", ".agents": None}
SETTINGS_EXEC_KEYS = ("hooks", "apiKeyHelper", "statusLine", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper",
                      "fileSuggestion", "".join(("enableAllProject", "McpServers")))
UNSAFE_PERM_MODES = ("".join(("bypass", "Permissions")),)

# kind: skills, skill, plugin, text or hooks. Or, for something that is not looked into, unapproved or unreadable: then hides is the
# start of the names of everything that may be in there, see under().
Place = collections.namedtuple("Place", "kind path label scope hides linked", defaults=("standard", None, False))
Item = collections.namedtuple("Item", "kind place name base files scope", defaults=("standard",))


def short(path):
    home = os.path.realpath(os.path.expanduser("~"))
    path = os.path.abspath(path)
    return ("~" + path[len(home):] if path == home or path.startswith(home + os.sep) else path).replace(os.sep, "/")


def identity(path):
    """A path for display that still differs when safe() had to cut or hide something."""
    shown = scanner.safe(path, 4096)
    return shown if shown == path else shown + " #" + hashlib.sha256(os.fsencode(path)).hexdigest()[:12]


def under(name, starts):
    """Whether a name belongs to one of these places. A start that ends in a space, or an empty one, is not a whole place."""
    return any(name.startswith(s) and (s[-1:] in ("", " ") or name[len(s):][:1] in ("", "/", ":")) for s in starts)


def unreachable(path):
    """Whether it is unknown what is there. os.path.exists() and isdir() call that missing."""
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as error:
        return error.errno != errno.ELOOP  # a link to itself is just broken
    return False


def agent_path(path):
    """Full path of a user-level entry in AGENTS. (folder, rest) stays split so that only the rest can hold wildcards."""
    top, _, rest = path.partition("/")
    moved = {".claude": "CLAUDE_CONFIG_DIR", ".codex": "CODEX_HOME"}.get(top)
    if moved and os.environ.get(moved):
        return os.environ[moved], rest
    return os.path.join(os.path.expanduser("~"), top), rest


def skill_folders(agent):
    return [os.path.join(*agent_path(p)) if p.startswith(".") else p for p in AGENTS[agent]["skills"]]


def installed_agent(script):
    """The agent this copy is installed for, or None. Links are not resolved: the path it was started from is what counts.
    Only skill and plugin folders count, so a clone somewhere below ~/.claude is not an installed copy."""
    script = os.path.abspath(script)
    layout = r"/(\.\w+)(?:/(?:config|antigravity|antigravity-cli))?/(?:skills|plugins)(?=/)"
    found = [part for part in re.findall(layout, script.replace(os.sep, "/").lower()) if part in AGENT_FOLDERS]
    if found:
        return AGENT_FOLDERS[found[-1]]
    return next((agent for agent in ("claude", "codex") for folder in ("skills", "plugins")
                 if scanner.within(script, os.path.abspath(os.path.join(agent_path("." + agent)[0], folder)))), None)


def read_json(path):
    data, _ = scanner.read_regular(path, scanner.MAX_FILE + 1)
    if data is None or len(data) > scanner.MAX_FILE:
        raise ValueError()
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=review.unique)


def matches(base, pattern, denied):
    """Existing paths for a pattern with * in it. Folders that could not be searched are added to denied, not passed over."""
    # Never expand a wildcard down a linked parent.
    paths, linked = [base], []
    for part in pattern.split("/"):
        following = []
        for path in paths:
            try:
                scanner.checked(path)
                if "*" in part:
                    names = [n for n in fnmatch.filter(os.listdir(path), part) if not n.startswith(".")]
                else:
                    os.lstat(os.path.join(path, part))
                    names = [part]
                following.extend(os.path.join(path, name) for name in names)
            except NotAudited:
                linked.append(path)
            except (FileNotFoundError, NotADirectoryError):
                pass
            except OSError:
                denied.append(path)
        paths = following
    return sorted(linked + paths)


def unsearched(denied, scope="standard", hides=None):
    return [Place("unreadable", p, short(p) + " (unreadable folder)", scope, hides or short(p)) for p in denied]


def texts(base, pattern, scope="standard"):
    denied = []
    return [Place("text", p, short(p), scope) for p in matches(base, pattern, denied)] + unsearched(denied, scope)


def manifests(home, project, trusted):
    result = []
    locations = [(home, ".gemini/config/skills.json", "standard")] + [(p, ".agents/skills.json", project_scope(p)) for p in project]
    for base, name, label in locations:
        manifest = os.path.join(base, name)
        if not os.path.lexists(manifest):
            continue
        try:
            data = read_json(manifest)
            if not isinstance(data, dict) or not isinstance(data.get("entries", []), list):
                raise ValueError()
            if data.get("inherits"):
                result.append(Place("unapproved", manifest, short(manifest) + " (inherited manifests)", label))
            for spec in data.get("entries", []):
                raw = spec["path"]
                if not isinstance(raw, str) or not raw:
                    raise ValueError()
                root = os.path.abspath(os.path.join(base, os.path.expanduser(raw)))
                allowed = root in trusted or (label != "standard" and root != base and scanner.within(root, base)
                                              and not scanner.PRIVATE_PLACE.search(root.replace(os.sep, "/")))
                if not allowed:
                    result.append(Place("unapproved", manifest, short(manifest) + " (unapproved location)", label, short(root)))
                    continue
                root = scanner.checked(root)
                selected = spec.get("include_only", os.listdir(root))
                if not isinstance(selected, list):
                    raise ValueError()
                for child in selected:
                    path = os.path.abspath(os.path.join(root, child))
                    if not scanner.within(path, root) or path == root:
                        raise ValueError()
                    if os.path.isfile(scanner.checked(os.path.join(path, "SKILL.md"))):
                        result.append(Place("skill", path, short(path), label))
        except (NotAudited, OSError, ValueError, TypeError, KeyError):
            result.append(Place("unreadable", manifest, short(manifest) + " (unreadable manifest)", label, ""))
    return result


def project_folders():
    here = os.getcwd()
    project, folder = [here], here
    while not os.path.exists(os.path.join(folder, ".git")) and os.path.dirname(folder) != folder:
        folder = os.path.dirname(folder)
        project.append(folder)
    if not os.path.exists(os.path.join(folder, ".git")):
        project = [here]  # not in a repository, so parent folders are none of our business
    return project


def project_scope(folder):
    """One scope per folder, not per repository: a scan does not visit the sibling folders, so it cannot say what is gone there."""
    return "project:" + short(folder)


def user_scope(agent):
    """One scope per configuration folder: another one, set by CLAUDE_CONFIG_DIR or CODEX_HOME, says nothing about this one."""
    root = os.path.abspath(agent_path("." + agent)[0])
    return "standard" if root == os.path.abspath(os.path.join(os.path.expanduser("~"), "." + agent)) else "standard:" + short(root)


def standard_places(agent, allowed=()):
    home, project = os.path.expanduser("~"), project_folders()
    spec = collections.defaultdict(tuple, AGENTS[agent])
    user_skills = skill_folders(agent)
    proj_skills = [(os.path.join(folder, p), project_scope(folder)) for folder in project for p in spec["project_skills"]]
    proj_text = [(folder, p) for folder in project for p in SHARED_TEXT + spec["project_text"]]
    proj_hooks = [(os.path.join(folder, p), project_scope(folder)) for folder in project for p in spec["project_hooks"]]
    trusted = {*user_skills, *(p for p, _ in proj_skills), *allowed}
    owned = ["standard" if p.startswith("." + agent) else "shared" for p in spec["skills"]]
    places = ([Place("skills", p, short(p), scope) for p, scope in zip(user_skills, owned)] +
              [Place("skills", p, short(p), scope) for p, scope in proj_skills] +
              plugins(agent, allowed) +
              (manifests(home, project, trusted) if agent == "antigravity" else []) +
              [p for pattern in spec["text"] for p in texts(*agent_path(pattern))] +
              [p for folder, pattern in proj_text for p in texts(folder, pattern, project_scope(folder))] +
              [Place("hooks", p, short(p) + " (hooks)") for p in (os.path.join(*agent_path(h)) for h in spec["hooks"])] +
              [Place("hooks", p, short(p) + " (hooks)", scope) for p, scope in proj_hooks])
    return [p._replace(scope=user_scope(agent)) if p.scope == "standard" else p for p in places]


def plugins(agent, allowed):
    """Active plugin folders. Claude Code records which cached version is active; elsewhere every cached one counts."""
    denied = []
    if agent == "antigravity":
        found = [Place("plugin", p, "plugin %s (~/.gemini)" % os.path.basename(os.path.normpath(p)))
                 for p in matches(os.path.expanduser("~"), ".gemini/config/plugins/*", denied)]
        return found + unsearched(denied, hides="plugin ")
    if agent not in ("claude", "codex", "cursor"):
        return []
    base = agent_path("." + agent)[0]
    versions = collections.defaultdict(list)
    registry = os.path.join(base, "plugins", "installed_plugins.json")
    found, cached = [], agent != "claude"
    if not cached:
        try:
            for name, installs in read_json(registry)["plugins"].items():
                for path in sorted({install["installPath"] for install in installs}):
                    cache = os.path.abspath(os.path.join(base, "plugins", "cache"))
                    if isinstance(path, str) and os.path.isabs(path) and (path in allowed or
                            (scanner.within(os.path.abspath(path), cache) and os.path.abspath(path) != cache)):
                        versions[name].append(path)
                    else:
                        found.append(Place("unapproved", registry, "plugin " + name + " (unapproved location)", hides="plugin " + name + " "))
        except (NotAudited, OSError, ValueError, KeyError, TypeError, AttributeError):
            if os.path.lexists(registry):
                found.append(Place("unreadable", registry, short(registry) + " (unreadable registry)", hides="plugin "))
            versions.clear()
            cached = True
    if cached:
        for path in matches(base, "plugins/cache/*/*/*", denied):
            market, plugin, _ = path.rstrip("/\\").replace("\\", "/").split("/")[-3:]
            versions[plugin + "@" + market].append(path)
    for name, paths in versions.items():
        for path in paths:  # the version is only part of the name if there are several, so that an update counts as a change
            version = " " + os.path.basename(os.path.normpath(path)) if len(paths) > 1 else ""
            found.append(Place("plugin", path, "plugin %s%s (%s)" % (name, version, short(base))))
    return found + unsearched(denied, hides="plugin ")


def hook_fields(value):
    if isinstance(value, list):
        return [hook_fields(v) for v in value]
    if isinstance(value, dict):
        return {k: hook_fields(v) for k, v in value.items()
                if k in ("type", "command", "args", "url", "matcher", "hooks", "prompt", "shell", "timeout", "async")}
    return value


URL = re.compile(r"(?i)https?://[^\s\"'`<>|;]+")
QUERY_VALUE = re.compile(r"(\?|&[\w.~%+\[\]-]+=)(?:(?!\$[({A-Za-z_])[^&`])+")  # only values: a query must not be a place to hide shell code
WORD = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^\s"'\\;|&<>])+""", re.S)  # of a shell command
QUOTED = re.compile(r"""(")((?:\\.|[^"\\])*)"|(')([^']*)'""", re.S)
RUNS = re.compile(r"(\$\([^()]*\)|`[^`]*`|\$\{[^{}]*\}|(?:\$[({]|`).*)", re.S)  # what the shell runs or fills in inside a word
OPTION = re.compile(rf"(?i)--?(?:[\w-]{{0,40}}[_-])?{scanner.CREDENTIAL_NAME}|--cookie")
HEADER = re.compile(rf"""(?i)["']?(?:cookie|(?:[\w-]{{0,40}}-)?{scanner.CREDENTIAL_NAME})\s*:\s*""")
LOGIN = re.compile(r"""["']?[^\s"':]{1,200}:(?![\\/])""")


def hide(text):
    return "".join(part if i % 2 or not part.strip("\"'") else "[hidden]" for i, part in enumerate(RUNS.split(text)))


def hide_argument(before, word):
    """The word if it holds a credential, with that hidden, or None. before is the word in front of it."""
    readings = [("", before, word)]  # first as the value of the option in front, because a value can contain = as well
    name, equals, rest = word.partition("=")
    if equals and (re.fullmatch(r"-[\w-]+", name) or (re.fullmatch(r"\w+", name) and WORD.fullmatch(rest))):
        readings.append((name + "=", "--" + name.lstrip("-"), rest))
    for start, option, value in readings:
        if not option or value.startswith("-"):
            continue
        if OPTION.fullmatch(option) or (option in ("-u", "--user") and LOGIN.match(value)) or (option == "-b" and "=" in value):
            return start + hide(value)
        header = HEADER.match(value) if option in ("-H", "--header") else None
        if header:
            return start + header.group() + hide(value[header.end():])
    return None


def hide_words(command):
    before, end = None, 0

    def word(match):
        nonlocal before, end
        text, previous = match.group(), before if command[end:match.start()].isspace() else None
        before, end = text, match.end()
        hidden, quoted = hide_argument(previous, text), QUOTED.fullmatch(text)
        if hidden or not quoted:
            return hidden or text
        quote, inside = quoted[1] or quoted[3], quoted[2] or quoted[4] or ""
        if re.fullmatch(r"(?i)https?://\S+", inside):
            return quote + QUERY_VALUE.sub(r"\1[hidden]", inside) + quote
        if quote == "'":
            return quote + hide_words(inside) + quote
        return quote + hide_words(inside.replace('\\"', '"')).replace('"', '\\"') + quote
    return WORD.sub(word, command)


def redact(value):
    if isinstance(value, list):
        return [(hide_argument(before if isinstance(before, str) else None, v) if isinstance(v, str) else None) or redact(v)
                for before, v in zip([None, *value], value)]
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    if isinstance(value, str):
        if re.fullmatch(r"(?i)https?://[^\s\"'`<>|;$()]+", value):
            value = value.split("?", 1)[0]
        value = URL.sub(lambda url: QUERY_VALUE.sub(r"\1[hidden]", url.group()), hide_words(value))
        return scanner.safe(value, len(value))
    return value


def rule_counts(files):
    """How often each rule matches. scan() reports a rule once per line, and a hook command is one line."""
    texts = [(path, entry.data.decode()) for path, entry in files.items()]
    return [sum(len(pattern.findall(text)) for path, text in texts if code != "info" and where.search(path)) for _, code, _, where, pattern in scanner.RULES]


def hide_values(item, findings):
    """The hooks as they may be shown, with the findings for what they really run."""
    if any(entry.kind != "file" for entry in item.files.values()):
        return item, findings
    files = {name: entry._replace(data=json.dumps(redact(json.loads(entry.data)), indent=1).encode()) for name, entry in item.files.items()}
    shown = {(f.rule, f.path, f.line): f for f in scanner.scan(files)}
    real = {(f.rule, f.path, f.line): f for f in findings}
    lost = any(f.severity != "info" and key not in shown for key, f in real.items()) or any(
        a > b for a, b in zip(rule_counts(item.files), rule_counts(files)))
    # An excerpt may only come from the text that is shown.
    findings = [f._replace(excerpt=shown[key].excerpt if key in shown else "") for key, f in real.items()]
    findings += [f for key, f in shown.items() if key not in real]  # such as a line that is too long now
    if lost:
        findings.append(scanner.Finding("warning", "not-inspectable", next(iter(files)), 0, "a finding is about a value that is hidden here"))
    return item._replace(files=files), findings


def load_hooks(path):
    """Keep only execution metadata, never whole settings objects or environment maps. hide_values() must follow before it is shown."""
    name = os.path.basename(path)
    try:
        data = read_json(path)
        if not isinstance(data, dict):
            raise ValueError()
        kept = {}
        if name.startswith("settings"):
            kept = {k: hook_fields(data[k]) for k in SETTINGS_EXEC_KEYS if k != "hooks" and data.get(k)}
            perms = data.get("permissions")
            if isinstance(perms, dict) and perms.get("defaultMode") in UNSAFE_PERM_MODES:
                kept["permissions"] = {"defaultMode": perms["defaultMode"]}
        hooks = data.get("hooks", {})
        if not isinstance(hooks, dict):
            raise ValueError()
        if hooks:
            kept["hooks"] = {k: hook_fields(v) for k, v in hooks.items() if re.fullmatch(r"[a-zA-Z_]{1,64}", k) and isinstance(v, list)}
            if len(kept["hooks"]) != len(hooks):
                raise ValueError()
        if not kept and data and not name.startswith("settings") and "hooks" not in data:
            raise ValueError()
        if not kept:
            return {}
        original = {**{k: data[k] for k in kept}, **{k: v for k, v in kept.items() if k == "permissions"}}
        # A change in what is not shown must still count as a change.
        kept["sha256_of_original"] = hashlib.sha256(json.dumps(original, sort_keys=True).encode()).hexdigest()[:16]
        return {name: Entry("file", json.dumps(kept, indent=1).encode())}
    except (OSError, ValueError, AttributeError, NotAudited):
        return {name: Entry("unreadable", b"")}


def load_skills(folder):
    """A folder of skills, read one by one so that a huge skill cannot use up the limits for the others."""
    files, size = {}, 0
    try:
        for count, name in enumerate(sorted(os.listdir(folder))):
            if count >= scanner.MAX_FILES or size >= scanner.MAX_TOTAL or len(files) >= max(1000, scanner.MAX_FILES * 2):
                files[scanner.unique_key(files, "(remaining skills)")] = Entry("inventory location budget exceeded", b"")
                break
            if scanner.linked(os.path.join(folder, name)):
                files[name] = Entry("link", b"")
            else:
                group = scanner.load_folder(folder, name)
                size += sum(len(e.data) for e in group.values())
                files.update(group)
    except OSError:
        files["."] = Entry("unreadable", b"")
    return files


def collect(places, allowed, standard, present, absent, broken, links, unread, hidden):
    """Yield one place at a time. Automatic discovery never authorizes a linked destination, except skills that are linked
    from a folder in standard: the skill folders of every agent. links records where each link in a skill folder leads.
    unread and hidden get the start of the names that could not be read, or were not looked into without an approval."""
    seen, roots = set(), set()
    for p in places:
        if p.kind == "skills":
            try:
                roots.add(scanner.checked(p.path))
            except NotAudited:
                pass
    queue = collections.deque(places)
    while queue:
        place = queue.popleft()
        label = scanner.safe(place.label, 4096)
        if place.hides is not None:
            (unread if place.kind == "unreadable" else hidden).add(scanner.safe(place.hides, 4096))
        try:
            real = scanner.checked(place.path)
            blocked = place.kind in ("unapproved", "unreadable")
        except NotAudited:
            real, blocked = os.path.abspath(place.path), True
            target = os.path.realpath(real)
            if place.kind == "skills" and os.path.isdir(target):
                links[label] = {"target": identity(short(target)), "scope": place.scope}
            elif unreachable(target):
                unread.add(label)
            if place.kind == "skills" and target in roots:
                continue
            # The user linked their own folder. A project came from somewhere else, so there it takes an approval.
            if place.kind == "skills" and (target in allowed or (target in standard and not place.scope.startswith("project:"))):
                queue.append(Place("skills", target, identity(short(target)), place.scope, linked=True))
                continue
            hidden.add(label)
        key = (real, place.kind, blocked and label)  # one registry can name several unapproved places
        if key in seen:
            continue
        seen.add(key)
        single = False
        if place.kind == "unreadable":
            files = {"(unreadable)": Entry("unreadable", b"")}
        elif blocked:
            files = {"(unapproved path)": Entry("outside approved roots or indirect path", b"")}
        elif not os.path.exists(real):
            if place.kind == "skills" and label.startswith("~/"):
                absent.append(label)
            if place.kind not in ("plugin", "skill"):
                continue
            files = {"(missing)": Entry("missing installation", b"")}
        elif place.kind == "skill" and any(scanner.within(real, root) for root in roots):
            continue
        else:
            files = {"hooks": load_hooks, "skills": load_skills}.get(place.kind, scanner.load_folder)(real)
            if place.scope.startswith("folder:") and any(name.lower() == "skill.md" for name in files):
                files, single = scanner.load_folder(real), True  # a given folder that is one skill, so its links are part of it
        for name in [n for n, entry in files.items() if entry.kind == "link" and "/" not in n and not single]:
            link_path = os.path.join(real, name)
            target = os.path.realpath(link_path)
            if place.kind == "skills":
                link = label + "/" + identity(name)
                if os.path.isdir(target):
                    if link in links:
                        raise NotAudited("ambiguous link name")
                    links[link] = {"target": identity(short(target)), "scope": place.scope}
                elif unreachable(target):
                    unread.add(link)
                    files[name] = Entry("unreadable", b"")
                    continue
                if not os.path.isdir(target):
                    del files[name]
                    broken.append(label + "/" + scanner.safe(name))
                elif any(scanner.within(target, root) for root in roots):
                    del files[name]
                elif target in allowed or (target not in standard and os.path.isfile(os.path.join(target, "SKILL.md"))
                                           and any(scanner.within(target, root) for root in standard)):
                    del files[name]
                    queue.append(Place("skill", target, identity(short(target)), place.scope, linked=True))
                else:
                    files[name] = Entry("link", os.fsencode(target))
            elif place.kind == "plugin":
                if target in allowed:
                    del files[name]
                    files.update({name + "/" + path: entry for path, entry in scanner.load_folder(target).items()})
                else:
                    files[name] = Entry("link to another place, not followed", b"")
                    hidden.add(scanner.safe(label + ": " + name, 4096))
        present.append(label)
        for base, group in scanner.split_skills(scanner.unpack(files)).items():
            if base:
                name = label + (": " if place.kind == "plugin" else "/") + base
            else:
                name = label + ("/(loose files)" if place.kind == "skills" and not any(path.lower() == "skill.md" for path in group) else "")
            yield Item(place.kind, label, scanner.safe(name, 4096), base, group, "linked" if place.linked else place.scope)


def recorded_sources():
    """What the installer noted down. It shows where to look, and proves nothing."""
    try:
        skills = read_json(os.path.join(os.path.expanduser("~"), ".agents", ".skill-lock.json"))["skills"]
        return {name: "%s @ %s" % (entry["source"], str(entry.get("commit", "unknown commit"))[:12]) for name, entry in skills.items()
                if ("commit" not in entry or re.fullmatch(r"[0-9a-fA-F]{6,64}", entry["commit"])) and re.fullmatch(r"[\w./-]{1,100}", entry["source"])}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, NotAudited):
        return {}


def load_baseline(path, agent):
    path = scanner.checked(path)
    if not os.path.exists(path):
        return {"saved": None, "skills": {}, "links": {}, "rejected": []}
    try:
        data, _ = scanner.read_regular(path, 64_000_001)
        if not data or len(data) > 64_000_000:
            raise ValueError()
        state = json.loads(data, object_pairs_hook=review.unique)
        datetime.date.fromisoformat(state["saved"])
        for entry in state["skills"].values():
            if not (isinstance(entry["place"], str) and isinstance(entry["scope"], str) and isinstance(entry["files"], dict)
                    and isinstance(entry["accepted"], list) and re.fullmatch("[a-f0-9]{64}", entry["digest"])):
                raise ValueError()
            if entry.get("review_status") == "reviewed" and entry.get("semantic_verdict") not in review.VERDICTS:
                raise ValueError()
        if not all(isinstance(link["scope"], str) and isinstance(link["target"], str) for link in state["links"].values()):
            raise ValueError()
        if not (isinstance(state["rejected"], list) and all(re.fullmatch("[a-f0-9]{64}", key) for key in state["rejected"])):
            raise ValueError()
        owner = state["agent"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise NotAudited("the baseline file is damaged or from an older version; restore a trusted copy, or move it away to start again")
    if owner != agent:
        raise NotAudited("this baseline belongs to another agent or to a folder scan. Use one file for each")
    return state


def save_baseline(path, state, previous):
    parent = os.path.dirname(scanner.checked(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    if os.name != "nt":
        info = os.stat(parent)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise NotAudited("choose a private, user-owned baseline directory")
    lock = scanner.checked(path) + ".lock"
    try:
        os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        raise NotAudited("another audit is saving this baseline. If none is running, delete the .lock file next to it")
    temporary = None
    try:
        if load_baseline(path, state["agent"]) != previous:
            raise NotAudited("the baseline was changed during this audit; run it again")
        fd, temporary = tempfile.mkstemp(dir=scanner.checked(parent), prefix=".baseline-")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(state, handle, indent=1, sort_keys=True)
            if handle.tell() > 64_000_000:
                raise NotAudited("baseline exceeds size limit")
        os.replace(temporary, scanner.checked(path))
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)
        os.unlink(lock)


def unread_places(item):
    """Names below which this item could not be read, so that a skill missing there is not known to be removed."""
    for path, entry in item.files.items():
        folder = os.path.dirname(path) if os.path.basename(path).startswith("(remaining ") else path
        if entry.kind in ("unreadable", "inventory location budget exceeded", "directory traversal budget exceeded", "too many files"):
            yield scanner.safe(item.place + ("" if folder in ("", ".") else (": " if item.kind == "plugin" else "/") + folder), 4096)


def loses_access(item, hashes, old):
    """Whether part of a known skill could be read before, so that saving would replace what was decided about it."""
    for path, entry in item.files.items():
        inside = path[len(item.base) + 1:] if item.base else path
        if entry.kind == "unreadable" and hashes[inside] != old["files"].get(inside) and any(
                inside in (".", known) or known.startswith(inside + "/") for known in old["files"]):
            return True
    return False


def content_id(name, hashes):
    """Unlike the review ID, this does not depend on where the content was found or on the rules of the scanner.
    Placeholders such as (unapproved path) all look the same, so for them the name counts."""
    return hashlib.sha256(json.dumps([name if any(path.startswith("(") for path in hashes) else "", hashes], sort_keys=True).encode()).hexdigest()


def compare(item, findings, old, has_baseline):
    """Report entry for one item."""
    hashes, digest = scanner.hashes(item.files, item.base), scanner.digest(item.files, item.base)
    cautions = sorted({f.rule for f in findings if f.severity == "warning"})
    floor = scanner.floor(findings)
    entry = {"skill": item.name, "kind": item.kind, "status": "new", "digest": "sha256:" + digest, "static_floor": floor,
             "findings": scanner.as_json(findings), "accepted": cautions, "place": item.place, "scope": item.scope, "hashes": hashes, "raw": findings}
    if old:
        before = old["files"]
        entry["status"] = "unchanged" if old["digest"] == digest and before == hashes else "changed"
        if entry["status"] == "changed":
            entry["changed_files"] = [scanner.safe(p) for p in sorted(set(before) ^ set(hashes) | {p for p in hashes if before.get(p, hashes[p]) != hashes[p]})]
            if floor == "NO FINDING":
                entry["static_floor"] = "CAUTION"
    elif has_baseline:
        if floor == "NO FINDING":
            entry["static_floor"] = "CAUTION"
    else:
        entry["status"] = "not in a baseline yet"
    return entry


def run(options):
    baseline = load_baseline(options.baseline, options.agent)  # before looking around: a later save by another audit must be noticed
    allowed = {scanner.checked(p) for p in options.allow_root}
    places = [Place("skills", p, short(p), "folder:" + short(p)) for p in options.folders] or standard_places(options.agent, allowed)
    standard = set()
    for path in () if options.folders else {p for agent in AGENTS for p in skill_folders(agent)}:
        try:
            standard.add(scanner.checked(path))
        except NotAudited:
            pass
    if not all(os.path.isdir(scanner.checked(folder)) for folder in options.folders):
        raise NotAudited("a given folder does not exist")
    roots = list(allowed | standard) + [os.path.abspath(p.path) for p in places]
    if options.accept and not options.save_baseline:
        raise NotAudited("--accept requires --save-baseline")
    if any(scanner.within(scanner.checked(options.baseline), os.path.realpath(p)) for p in roots):
        raise NotAudited("the baseline must be outside every audit root")
    with review.Session(options, roots) as session:
        return audit(options, session, places, allowed, standard, baseline)


def audit(options, session, places, allowed, standard, baseline):
    known, sources = baseline["skills"], recorded_sources() if not options.folders else {}
    present, absent, broken, links, report, names, unread, hidden, lost = [], [], [], {}, [], set(), set(), set(), False
    requested, fresh = set(options.accept), set(session.reviews)
    # Kept for good: whatever happens to the entry meanwhile, the same content stays rejected.
    rejected = set(baseline["rejected"])
    for item in collect(places, allowed, standard, present, absent, broken, links, unread, hidden):
        if item.name in names:
            raise NotAudited("ambiguous inventory name")
        names.add(item.name)
        old = known.get(item.name)
        unread.update(unread_places(item))
        findings = scanner.scan_many([item.files])[0]
        content = content_id(item.name, scanner.hashes(item.files, item.base))  # before hiding, which may work differently in a later version
        if item.kind == "hooks":
            item, findings = hide_values(item, findings)
        entry = compare(item, findings, old, bool(baseline["saved"]))
        lost = lost or bool(old) and loses_access(item, entry["hashes"], old)
        if old and entry["status"] == "changed" and any(p.kind == "unreadable" and p.hides and under(item.name, [p.hides]) for p in places):
            lost = True  # with an unreadable registry, a cached plugin can take the name of the installed one
        source = sources.get(os.path.basename(item.name))
        if source and os.path.dirname(item.name).endswith("/" + SHARED_SKILLS):
            entry["recorded_source"] = source
        session.assess(entry, item.files, findings, entry["hashes"], old)
        key = entry["review_id"]
        if content in rejected:
            entry.update(semantic_verdict="REJECT", verdict="REJECT")
        elif entry["semantic_verdict"] == "REJECT" and entry["review_status"] != "invalid":
            rejected.add(content)
        concerned = key in fresh and entry["semantic_verdict"] != "PASS"  # the user has not seen these concerns yet
        previous = not concerned and old and old.get("review_id") == key and old.get("accepted_id") == key and old.get("accepted") == entry["accepted"]
        accepted = entry["review_status"] == "reviewed" and entry["verdict"] == "CAUTION" and (previous or key in requested)
        if accepted:
            requested.discard(key)
            entry["accepted_id"] = key
            if previous:
                entry["status"] = "unchanged, cautions accepted"
        else:
            entry["accepted"] = []
        report.append(entry)
    if not report:
        raise NotAudited("no skills were found. Name the folder that holds them")
    if requested:
        raise NotAudited("acceptance requires the matching ID of a complete, reviewed caution")
    active_scopes = {p.scope for p in places}
    if not options.folders:  # also without any place left in them
        active_scopes |= {user_scope(options.agent), "shared", *map(project_scope, project_folders())}

    visited = {scanner.safe(p.label, 4096) for p in places} | set(present)
    not_followed = {link["target"] for link in links.values()} - visited
    old_links = {name: link for name, link in baseline["links"].items()
                 if link["scope"] in active_scopes and name.rpartition("/")[0] not in not_followed}
    kept_links = {name: link for name, link in baseline["links"].items() if name not in old_links}
    changed_links = sorted(name for name in {*links, *old_links} if links.get(name) != old_links.get(name)) if baseline["saved"] else []
    linked_from_here = {link["target"] for link in old_links.values()}
    still_linked = {link["target"] for link in [*kept_links.values(), *links.values()]}

    def is_gone(name, old):
        if name in names or under(name, hidden):
            return False
        if old["place"] in visited or any(name.startswith(place + "/") for place in visited):
            return True
        if old["place"] in still_linked or name in still_linked:
            return False  # by a project that was not visited, or by a link that was not followed this time
        return old["place"] in linked_from_here if old["scope"] == "linked" else old["scope"] in active_scopes

    removed = sorted(name for name, old in known.items() if is_gone(name, old))
    if options.save_baseline and (lost or any(under(name, unread) for name in [*removed, *(old_links.keys() - links.keys())])):
        raise NotAudited("a place that is in the baseline could not be read, so saving would drop earlier decisions. "
                         "Restore access and run again, or move the baseline away to start again")
    worst = max(scanner.LEVELS.index(e["static_floor"]) for e in report)
    if removed or broken or changed_links:
        worst = max(1, worst)
    verdict, code = session.finish(report, worst)
    if broken and verdict != "REJECT":
        verdict, code = "INCOMPLETE", 3 if options.reviews else max(code, 1)
    if code == 1 and not removed and not broken and not changed_links and all(e["status"].endswith("accepted") or
            (e["static_floor"] == "NO FINDING" and e["verdict"] != "CAUTION") for e in report):
        code = 0
    if options.save_baseline:
        kept = {name: old for name, old in known.items() if name not in names and name not in removed}
        for e in report:
            saved = {k: e[k] for k in ("place", "scope", "review_id", "review_status", "semantic_verdict", "accepted", "accepted_id") if k in e}
            saved.update(digest=e["digest"][7:], files=e["hashes"])
            if e["scope"] == "linked" and e["skill"] in known:
                saved["scope"] = known[e["skill"]]["scope"]  # a link does not take over what was found in its own place
            kept[e["skill"]] = saved
        save_baseline(options.baseline, {"saved": datetime.date.today().isoformat(), "agent": options.agent, "skills": kept, "links": {**kept_links, **links},
                                         "rejected": sorted(rejected)}, baseline)
    options.verdict = verdict
    show = show_json if options.json else show_text
    show(report, scanner.LEVELS[worst], present, absent, broken, removed, changed_links, baseline["saved"], options)
    return code


def show_json(report, floor, present, absent, broken, removed, changed_links, saved, options):
    skills = [{key: value for key, value in entry.items() if key not in ("raw", "hashes", "accepted", "place", "scope")} for entry in report]
    print(json.dumps({"agent": options.agent, "static_floor": floor, "verdict": options.verdict, "pending_reviews": sum(e["review_status"] != "reviewed" for e in report), "baseline_saved": saved, "looked_in": present, "not_present": absent,
                      "broken_links": broken, "removed": removed, "changed_links": changed_links, "skills": skills}, indent=2))


def show_text(report, floor, present, absent, broken, removed, changed_links, saved, options):
    explained = []
    for entry in sorted(report, key=lambda e: (-scanner.LEVELS.index(e["static_floor"]), e["skill"])):
        if entry["status"].endswith("accepted") or (entry["verdict"] == "PASS" and "evidence" not in entry):
            continue
        print("[%s] %s  (%s)" % (entry["static_floor"], entry["skill"], entry["status"]))
        for line in scanner.describe(entry["raw"]):
            print(line)
        explained += entry["raw"]
        if entry.get("changed_files"):
            print("  changed   " + ", ".join(entry["changed_files"][:10]) + (" and %d more" % (len(entry["changed_files"]) - 10) if len(entry["changed_files"]) > 10 else ""))
        if entry.get("recorded_source"):
            print("  source    %s, as recorded by the installer" % entry["recorded_source"])
        print("  review    %s (%s), ID %s" % (entry["verdict"], entry["review_status"], entry["review_id"]))
        if "evidence" in entry:
            print("  evidence  " + scanner.safe(entry["evidence"], 4096))
    for line in scanner.legend(explained):
        print(line)
    print("INVENTORY" + (" of " + options.agent if options.agent else ""))
    for place in present:
        names = [e["skill"][len(place):].lstrip("/: ") or (e["kind"] == "plugin" and "(plugin files)") for e in report if e["place"] == place]
        if names:
            print("  " + scanner.safe(place) + (": " + ", ".join(names) if all(names) else ""))
    print("  not present: " + (", ".join(map(scanner.safe, absent)) or "none"))
    for label, names in (("broken links", broken), ("removed since the baseline", removed), ("links added, removed or redirected since the baseline", changed_links)):
        if names:
            print("  %s: %s" % (label, ", ".join(scanner.safe(n, 4096) for n in names)))
    accepted = sum(entry["status"].endswith("accepted") for entry in report)
    print("  baseline: " + ("saved %s, %d unchanged with accepted cautions" % (saved, accepted) if saved else "none, so changes cannot be detected yet"))
    if options.save_baseline:
        print("  this state is now the baseline: " + scanner.safe(short(options.baseline)))
    print("STATIC FLOOR: " + floor)
    print("NOT A VERDICT YET: INCOMPLETE" if options.verdict == "INCOMPLETE" else "VERDICT: " + options.verdict)


def main(arguments=None):
    parser = argparse.ArgumentParser(description="Static part of an installed-skills audit. Never runs or changes a skill.")
    parser.add_argument("folders", nargs="*", metavar="FOLDER", help="audit these folders of skills instead of the standard places")
    parser.add_argument("--agent", choices=sorted(AGENTS), help="audit this agent (default: the one this copy is installed for)")
    parser.add_argument("--save-baseline", action="store_true", help="snapshot the state without accepting unreviewed findings")
    parser.add_argument("--baseline", metavar="FILE", help="baseline file (default: ~/.skill-inventory-audit/baseline-AGENT.json, or baseline.json for given folders)")
    review.arguments(parser)
    parser.add_argument("--accept", action="append", default=[], metavar="REVIEW_ID", help="accept one reviewed caution when saving")
    parser.add_argument("--allow-root", action="append", default=[], metavar="DIR", help="approve one external installation directory")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")

    def wrong_arguments(_):
        raise NotAudited("wrong arguments, see --help")
    parser.error = wrong_arguments

    def command():
        options = parser.parse_args(arguments)
        if options.folders and options.agent:
            raise NotAudited("give either folders or --agent")
        if not options.folders:
            options.agent = options.agent or installed_agent(__file__)
            if not options.agent:
                raise NotAudited("this copy is not in the folder of one agent. Add --agent with one of: " + ", ".join(sorted(AGENTS)))
        name = "baseline-%s.json" % options.agent if options.agent else "baseline.json"
        options.baseline = options.baseline or os.path.join(os.path.expanduser("~"), ".skill-inventory-audit", name)
        return run(options)
    return scanner.guard(command)


if __name__ == "__main__":
    sys.exit(main())
