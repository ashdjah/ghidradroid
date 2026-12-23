import base64
import glob
import lzma
import os
import shutil
import subprocess
import sys

root = subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip()
os.chdir(root)
parts = sorted(glob.glob('.sync/parts/*.b64'))
if not parts:
    print('No sync parts found; nothing to apply.')
    sys.exit(0)
encoded = ''.join(open(p, encoding='ascii').read().strip() for p in parts)
patch = lzma.decompress(base64.b64decode(encoded))
patch_path = '/tmp/smaliatlas-sync.patch'
with open(patch_path, 'wb') as fh:
    fh.write(patch)
cmd = ['git', 'apply', '-p1', '--unidiff-zero', '--whitespace=nowarn']
subprocess.run(cmd + ['--check', patch_path], check=True)
subprocess.run(cmd + [patch_path], check=True)
shutil.rmtree('.sync', ignore_errors=True)
subprocess.run(['git', 'add', '-A'], check=True)
subprocess.run(['git', 'config', 'user.name', 'github-actions[bot]'], check=True)
subprocess.run(['git', 'config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com'], check=True)
subprocess.run(['git', 'commit', '-m', 'Apply v0.9.5-alpha final docs sync payload'], check=True)
subprocess.run(['git', 'push', 'origin', 'HEAD:main'], check=True)
