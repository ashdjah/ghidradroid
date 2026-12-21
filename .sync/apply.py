import subprocess


def run(*args):
    subprocess.run(args, check=True)


run("git", "config", "user.name", "github-actions[bot]")
run("git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
run("git", "apply", "--whitespace=nowarn", ".sync/patch.diff")
run("git", "add", "-A")
run("git", "commit", "-m", "Apply v0.4.2-wip changes: component table columns, release APK workflow")
run("git", "push")
