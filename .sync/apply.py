import base64, hashlib, io, json, os, shutil, subprocess, tarfile, tempfile

root = os.getcwd()
sync = os.path.join(root, '.sync')
if not os.path.isfile(os.path.join(sync, 'READY')):
    print('no pack ready')
    raise SystemExit(0)
manifest = json.load(open(os.path.join(sync, 'manifest.json'), encoding='utf-8'))
parts = sorted(f for f in os.listdir(sync) if f.startswith('pack.part') and f.endswith('.b64'))
b64 = ''.join(open(os.path.join(sync, p), encoding='ascii').read().strip() for p in parts)
data = base64.b64decode(b64, validate=True)
allowed_roots = {'AGENTS.md', 'package.json', 'index.html'}
with tempfile.TemporaryDirectory() as tmp:
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
        for m in tar.getmembers():
            if not m.isfile() or m.name.startswith('/') or '..' in m.name.split('/'):
                raise SystemExit('bad member: ' + m.name)
        tar.extractall(tmp, filter='data')
    for item in manifest:
        rel = item['path']
        ps = rel.split('/')
        ok = (len(ps) == 1 and rel in allowed_roots) or (len(ps) > 1 and ps[0] in {'src', 'android', 'tests'})
        if not ok or rel.startswith('/') or '..' in ps:
            raise SystemExit('path not allowed: ' + rel)
        b = open(os.path.join(tmp, rel), 'rb').read()
        if len(b) != item['size'] or hashlib.sha256(b).hexdigest() != item['sha256']:
            raise SystemExit('hash mismatch: ' + rel)
        dst = os.path.join(root, rel)
        os.makedirs(os.path.dirname(dst) or root, exist_ok=True)
        open(dst, 'wb').write(b)
shutil.rmtree(sync)
for args in [
    ['git', 'config', 'user.name', 'github-actions[bot]'],
    ['git', 'config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com'],
    ['git', 'add', '-A'],
    ['git', 'commit', '-m', 'chore: sync v0.3.0-wip source, tests and Miuix theme'],
    ['git', 'push', 'origin', 'HEAD:main'],
]:
    subprocess.run(args, check=True)
