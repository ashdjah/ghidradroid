"""Apply packed release patches (run by .github/workflows/sync.yml)."""
import glob
import os
import subprocess
import sys

sync = os.path.dirname(os.path.abspath(__file__))
root = os.environ.get('SYNC_ROOT') or os.path.dirname(sync)
dry = os.environ.get('SYNC_DRY') == '1'
count = 0


def replace(rel, old, new):
    global count
    path = os.path.join(root, rel)
    with open(path, encoding='utf-8') as fh:
        text = fh.read()
    n = text.count(old)
    if n != 1:
        raise SystemExit(f'replace failed for {rel}: {n} matches')
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(text.replace(old, new))
    count += 1


ns = {'replace': replace}
for patch in sorted(glob.glob(os.path.join(sync, 'patch-*.py'))):
    with open(patch, encoding='utf-8') as fh:
        exec(compile(fh.read(), patch, 'exec'), ns)
print('applied', count, 'replacements')
if dry:
    sys.exit(0)

subprocess.run(['git', 'config', 'user.name', 'github-actions[bot]'], check=True)
subprocess.run(['git', 'config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com'], check=True)
subprocess.run(['git', 'add', '-A'], check=True)
if subprocess.run(['git', 'diff', '--cached', '--quiet']).returncode == 0:
    print('no changes')
    sys.exit(0)
subprocess.run(['git', 'commit', '-m', 'Apply heuristic scan integration, UI and docs [sync]'], check=True)
subprocess.run(['git', 'push', 'origin', 'HEAD:main'], check=True)
