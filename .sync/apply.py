import subprocess
from pathlib import Path


def run(*args):
    subprocess.run(args, check=True)


patch = Path(".sync/patch.diff")
patch.write_text(
    patch.read_text(encoding="utf-8").replace("\n diff --git ", "\ndiff --git "),
    encoding="utf-8",
)
run("git", "config", "user.name", "github-actions[bot]")
run("git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
run("git", "apply", "--whitespace=nowarn", ".sync/patch.diff")
run("git", "add", "-A")
run("git", "commit", "-m", "Apply v0.4.2-wip docs: roadmap, security review, release workflow env fix")
run("git", "push")
