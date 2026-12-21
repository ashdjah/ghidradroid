"""Apply the pending docs patch on the CI checkout and commit it."""

import shutil
import subprocess
from pathlib import Path


def run(*args: str) -> None:
    print("+", " ".join(args), flush=True)
    subprocess.run(args, check=True)


if not Path(".sync/patch.diff").is_file():
    raise SystemExit("missing .sync/patch.diff")

shutil.copyfile(".sync/VERIFICATION.md", "docs/VERIFICATION.md")
run("git", "apply", "--verbose", ".sync/patch.diff")
run("git", "config", "user.name", "github-actions[bot]")
run("git", "config", "user.email", "github-actions[bot]@users.noreply.github.com")
run("git", "add", "-A")
run("git", "commit", "-m", "Update verification docs and roadmap")
run("git", "push")
