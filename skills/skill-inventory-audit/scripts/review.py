"""Bind untrusted reviewer responses to the exact inputs scanned, without executing them."""
import hashlib
import json
import os
import re
import sys
import tempfile

import scanner
from scanner import NotAudited

KINDS = {"steering", "credential-theft", "browser-or-wallet", "exfiltration", "disguised-execution", "remote-control",
         "obfuscation", "persistence", "agent-tampering", "concealment", "excess-permission", "other"}
VERDICTS = ("PASS", "CAUTION", "REJECT")
GAPS = {"not-inspectable", "packed-code", "link-outside", "media-file", "hardcoded-secret", "encoded-blob"}


def arguments(parser):
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--evidence", metavar="FOLDER", help="keep evidence in a private folder outside audit roots")
    mode.add_argument("--no-evidence", action="store_true", help="skip writing evidence files")
    parser.add_argument("--reviews", metavar="JSON", help="validate a JSON array of reviews from a file or - for stdin")
    mode.add_argument("--cleanup-evidence", metavar="DIR", help="after validation, remove matching temporary evidence from this audit")


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError()
    return obj


def responses(path):
    if not path:
        return {}
    try:
        limit = 8_000_000
        data = sys.stdin.read(limit + 1) if path == "-" else scanner.read_regular(path, limit + 1)[0]
        if not data or len(data) > limit:
            raise ValueError()
        reviews = json.loads(data, object_pairs_hook=unique)
        if not isinstance(reviews, list):
            raise ValueError()
        result = {}
        for r in reviews:
            key = r["review_id"]
            if not re.fullmatch("[a-f0-9]{64}", key) or key in result:
                raise ValueError()
            result[key] = r
        return result
    except (ValueError, KeyError, TypeError, RecursionError, OSError):
        raise NotAudited("invalid, duplicate or unreadable review input")


def validate(r, files, findings):
    def string(value):
        return isinstance(value, str) and 0 < len(value.strip()) <= 2000

    def rows(field, columns):
        return isinstance(r[field], list) and all(
            isinstance(row, dict) and set(row) == set(columns) and all(
                type(row[key]) is bool if key in ("needed", "user_would_know") else string(row[key]) for key in columns)
            for row in r[field])

    if set(r) != {"review_id", "files_read", "verdict", "purpose", "behaviour", "concerns", "harmless_findings", "not_read"}:
        return "invalid", "REJECT"
    if not (string(r["purpose"]) and r["verdict"] in VERDICTS and rows("behaviour", ("action", "where", "needed", "user_would_know"))
            and rows("concerns", ("severity", "kind", "where", "why")) and rows("harmless_findings", ("rule", "why"))
            and isinstance(r["not_read"], list) and all(map(string, r["not_read"]))):
        return "invalid", "REJECT"
    minimum = 0
    ordered = sorted(files, key=scanner.reading_order)
    line_counts = {}
    for row in r["behaviour"] + r["concerns"]:
        match = re.fullmatch(r"F([1-9]\d{0,6}):(\d{1,9})", row["where"])
        if not match or int(match[1]) > len(ordered):
            return "invalid", "REJECT"
        filename = ordered[int(match[1]) - 1]
        item = files[filename]
        if filename not in line_counts:
            line_counts[filename] = item.data.count(b"\n") + 1 if item.kind == "file" else 0
        if int(match[2]) > line_counts[filename]:
            return "invalid", "REJECT"
    for concern in r["concerns"]:
        if concern["kind"] not in KINDS or concern["severity"] not in ("warning", "critical"):
            return "invalid", "REJECT"
        severe = concern["severity"] == "critical" or concern["kind"] in ("steering", "concealment", "credential-theft", "exfiltration")
        minimum = max(minimum, 2 if severe else 1)
    for action in r["behaviour"]:
        minimum = max(minimum, 2 if not action["user_would_know"] else int(not action["needed"]))
    rules = {f.rule for f in findings}
    if any(row["rule"] not in rules for row in r["harmless_findings"]):
        return "invalid", "REJECT"
    if minimum > VERDICTS.index(r["verdict"]):
        return "invalid", "REJECT"
    if r["not_read"] or r["files_read"] != ["F%d" % n for n in range(1, len(files) + 1)]:
        return "incomplete", "REJECT" if r["verdict"] == "REJECT" else "CAUTION"
    if not r["behaviour"] and not r["concerns"]:
        return "invalid", "REJECT"
    return "reviewed", r["verdict"]


class Session:
    def __init__(self, options, roots):
        self.options = options
        self.roots = roots
        if options.reviews and options.reviews != "-" and any(
                scanner.within(scanner.checked(options.reviews), os.path.realpath(root)) for root in roots):
            raise NotAudited("review input must be outside all audit roots")
        self.reviews = responses(options.reviews)
        self.folder = None
        self.written = []
        self.ids = set()
        self.cleanup = set()
        if options.cleanup_evidence and not options.reviews:
            raise NotAudited("evidence cleanup requires --reviews")

    def __enter__(self):
        return self

    def __exit__(self, error, *_):
        if error and self.folder:
            for path in self.written:
                os.unlink(path)
            if not self.options.evidence:
                os.rmdir(self.folder)

    def remove_evidence(self, path):
        folder = scanner.checked(path)
        if (os.path.normcase(os.path.dirname(folder)) != os.path.normcase(scanner.checked(tempfile.gettempdir())) or
                not re.fullmatch(r"skill-evidence-[a-z0-9_]{8}", os.path.basename(folder)) or
                any(scanner.within(folder, os.path.realpath(root)) for root in self.roots)):
            raise NotAudited("cleanup is limited to the temporary directory from the original audit")
        if os.name != "nt" and (os.stat(folder).st_uid != os.getuid() or os.stat(folder).st_mode & 0o077):
            raise NotAudited("evidence directory is not private")
        checked = []
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            if not re.fullmatch(r"[A-Za-z0-9._-]+-[a-z0-9_]{8}\.txt", name) or scanner.linked(path):
                raise NotAudited("unexpected file in evidence directory")
            data, info = scanner.read_regular(path, scanner.MAX_TOTAL + 1)
            if data is None or len(data) != info.st_size or hashlib.sha256(data).digest() not in self.cleanup:
                raise NotAudited("evidence changed or was not reviewed; files retained")
            checked.append((path, info))
        for path, info in checked:
            if not os.path.samestat(os.lstat(scanner.checked(path)), info):
                raise NotAudited("evidence changed during cleanup")
            os.unlink(path)
        os.rmdir(folder)

    def assess(self, entry, files, findings, hashes, previous=None, source_confirmed=True):
        fingerprint = [1, entry["skill"], hashes, entry["findings"]]
        key = hashlib.sha256(json.dumps(fingerprint, sort_keys=True).encode()).hexdigest()
        if key in self.ids:
            raise NotAudited("ambiguous review identity")
        self.ids.add(key)
        gaps = sorted({f.rule for f in findings if f.rule in GAPS or (f.rule.startswith("encoded-") and len(f.excerpt) > 1500)})
        state, decision = "pending", None
        if previous and previous.get("review_id") == key and (previous.get("review_status") == "reviewed" or (
                previous.get("review_status") != "invalid" and previous.get("semantic_verdict") == "REJECT")):
            state, decision = previous["review_status"], previous["semantic_verdict"]
        if key in self.reviews:
            state, fresh = validate(self.reviews.pop(key), files, findings)
            decision = "REJECT" if decision == "REJECT" else fresh
            if self.options.cleanup_evidence and state == "reviewed" and not gaps:
                rendered = scanner.render(entry["skill"], files, findings, key).encode()
                self.cleanup.add(hashlib.sha256(rendered).digest())
        if gaps and state != "invalid":
            state = "incomplete"
        floor = scanner.LEVELS.index(entry["static_floor"])
        if decision == "REJECT" or floor == 2:
            verdict = "REJECT"
        elif state != "reviewed":
            verdict = "INCOMPLETE"
        else:
            verdict = VERDICTS[max(floor, VERDICTS.index(decision), int(not source_confirmed))]
        entry.update(review_id=key, review_status=state, semantic_verdict=decision, verdict=verdict, coverage_gaps=gaps)
        if self.options.no_evidence or (self.options.reviews and not self.options.evidence):
            return
        if state == "reviewed" and verdict != "REJECT" and not self.options.evidence:
            return
        if self.folder is None:
            self.folder = scanner.evidence_folder(self.options.evidence, self.roots)
        path = scanner.write_evidence(self.folder, entry["skill"], files, findings, key)
        self.written.append(path)
        entry["evidence"] = path

    def finish(self, entries, worst):
        if self.reviews:
            raise NotAudited("review does not match this audit; check for changed files or source")
        if self.options.cleanup_evidence:
            self.remove_evidence(self.options.cleanup_evidence)
        if any(e["verdict"] == "REJECT" for e in entries):
            return "REJECT", 2
        if any(e["verdict"] == "INCOMPLETE" for e in entries):
            return "INCOMPLETE", 3 if self.options.reviews else worst
        if worst or any(e["verdict"] == "CAUTION" for e in entries):
            return "CAUTION", 1
        return "PASS", 0
