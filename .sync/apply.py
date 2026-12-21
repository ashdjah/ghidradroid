import subprocess
import sys
from pathlib import Path


def run(*args: str) -> str:
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr)
        sys.exit(result.returncode)
    return result.stdout


def main() -> None:
    patch = Path(".sync/patch.diff")
    if not patch.exists():
        print("No sync patch; nothing to do.")
        return
    run("git", "apply", "--index", str(patch))
    run("git", "config", "user.name", "github-actions[bot]")
    run("git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    run("git", "commit", "-m", "Apply pending sync patch for v0.5.0-wip release docs")
    run("git", "push")


if __name__ == "__main__":
    main()
