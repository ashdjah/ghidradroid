import base64
import glob
import lzma
import os
import shutil
import subprocess

root = subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip()
os.chdir(root)
parts = sorted(glob.glob('.sync/parts/*.b64'))
encoded = ''.join(open(p, encoding='ascii').read().strip() for p in parts)
patch = lzma.decompress(base64.b64decode(encoded))
patch_path = '/tmp/smali-sync.patch'
with open(patch_path, 'wb') as fh:
    fh.write(patch)
subprocess.run(['git', 'apply', '-p1', '--binary', '--unidiff-zero', '--whitespace=nowarn', patch_path], check=True)
subprocess.run(['python3', 'scripts/make-touch-sound.py'], check=True)
shutil.rmtree('.sync', ignore_errors=True)
subprocess.run(['git', 'add', '-A'], check=True)
subprocess.run(['git', 'config', 'user.name', 'github-actions[bot]'], check=True)
subprocess.run(['git', 'config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com'], check=True)
subprocess.run(['git', 'commit', '-m', 'v0.8.1-alpha: motion, sound and release docs'], check=True)
subprocess.run(['git', 'push', 'origin', 'HEAD:main'], check=True)
