"""Repeatable, offline static measurements for a labeled directory of benign skill folders."""
import collections
import hashlib
import json
import os
import platform
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills", "skill-preinstall-audit", "scripts"))
import scanner


def main():
    if len(sys.argv) != 2:
        raise scanner.NotAudited("supply one directory containing one benign skill per subfolder")
    root = scanner.checked(sys.argv[1])
    floors, rules, digests = collections.Counter(), collections.Counter(), []
    for name in sorted(os.listdir(root)):
        path = scanner.checked(os.path.join(root, name))
        if not os.path.isdir(path):
            continue
        files = scanner.unpack(scanner.load_folder(path))
        if "SKILL.md" not in files:
            raise scanner.NotAudited("each subfolder needs a SKILL.md")
        hits = [f for _, _, findings in scanner.audit(files) for f in findings]
        floors[scanner.floor(hits)] += 1
        rules.update(sorted({f.rule for f in hits if f.severity != "info"}))
        digests.append(scanner.digest(files))
    if not digests:
        raise scanner.NotAudited("no samples")
    print(json.dumps({"python": platform.python_version(), "platform": sys.platform, "skills": len(digests),
                      "corpus_sha256": hashlib.sha256("".join(sorted(digests)).encode()).hexdigest(),
                      "floors": floors, "skills_per_rule": rules}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(scanner.guard(main))
