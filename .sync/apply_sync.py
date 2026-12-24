from pathlib import Path
import base64
import gzip
import hashlib
import subprocess

root = Path(__file__).resolve().parent
encoded = "".join((root / "docs.patch.gz.b64").read_text().split())
packed = base64.b64decode(encoded, validate=True)
assert hashlib.sha256(packed).hexdigest() == "77c344957db14c0efbd1481df88c4301af5b09ee04be92efebc7e9d5e9b37882"
data = gzip.decompress(packed)
assert hashlib.sha256(data).hexdigest() == "f9fabda09db3d88a5eca097b036aa057377e17d3d0e40792d2f28badf80c697c"
patch = Path("/tmp/docs-sync.patch")
patch.write_bytes(data)
subprocess.run(["git", "apply", "--check", str(patch)], check=True)
subprocess.run(["git", "apply", "--index", "--whitespace=nowarn", str(patch)], check=True)
subprocess.run(["git", "config", "user.name", "github-actions[bot]"], check=True)
subprocess.run(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], check=True)
subprocess.run(["git", "commit", "-m", "Apply v0.15.0-beta final docs sync"], check=True)
subprocess.run(["git", "push", "origin", "HEAD:main"], check=True)
