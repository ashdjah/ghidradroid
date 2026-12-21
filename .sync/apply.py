import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATCH = ROOT / ".sync" / "patch.diff"


def git(*args):
    subprocess.run(["git", *args], cwd=ROOT, check=True)


if not PATCH.exists():
    sys.exit("missing .sync/patch.diff")
git("apply", "--whitespace=nowarn", str(PATCH))
git("config", "user.name", "github-actions[bot]")
git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
git("add", "-A")
git("commit", "-m", "Apply pending sync patch")
git("push", "origin", "HEAD:main")
