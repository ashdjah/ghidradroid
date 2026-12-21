"""Apply the pending .sync/patch.diff on the CI checkout and commit it."""

import subprocess
from pathlib import Path


def run(*args: str) -> None:
    print("+", " ".join(args), flush=True)
    subprocess.run(args, check=True)


if not Path(".sync/patch.diff").is_file():
    raise SystemExit("missing .sync/patch.diff")

run("git", "apply", "--verbose", ".sync/patch.diff")
run("git", "config", "user.name", "github-actions[bot]")
run("git", "config", "user.email", "github-actions[bot]@users.noreply.github.com")
run("git", "add", "-A")
run("git", "commit", "-m", "Apply component table and xref limit patches")
run("git", "push")
