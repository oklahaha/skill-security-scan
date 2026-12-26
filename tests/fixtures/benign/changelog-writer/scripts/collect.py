"""List commit subjects since a tag."""
import subprocess
import sys

tag = sys.argv[1]
log = subprocess.run(["git", "log", "--format=%s", tag + "..HEAD"], capture_output=True, text=True, check=True)
print(log.stdout)
