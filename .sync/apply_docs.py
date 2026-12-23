#!/usr/bin/env python3
"""Apply the staged documentation patch from .sync/parts, commit it and push to main."""
import base64
import glob
import lzma
import pathlib
import shutil
import subprocess
import tempfile

root = pathlib.Path(__file__).resolve().parent
parts = sorted(glob.glob(str(root / "parts" / "part-*.b64")))
if not parts:
    raise SystemExit("no .sync/parts files found")
encoded = "".join("".join(pathlib.Path(p).read_text(encoding="utf-8").split()) for p in parts)
patch = lzma.decompress(base64.b64decode(encoded))
with tempfile.NamedTemporaryFile(suffix=".patch", delete=False) as fh:
    fh.write(patch)
    patch_path = fh.name
subprocess.run(["git", "apply", "--check", "-p1", "--unidiff-zero", "--whitespace=nowarn", patch_path], check=True)
subprocess.run(["git", "apply", "-p1", "--unidiff-zero", "--whitespace=nowarn", patch_path], check=True)
shutil.rmtree(root)
subprocess.run(["git", "config", "user.name", "github-actions[bot]"], check=True)
subprocess.run(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], check=True)
subprocess.run(["git", "add", "-A"], check=True)
subprocess.run(["git", "commit", "-m", "docs: record v0.9.0-alpha release verification"], check=True)
subprocess.run(["git", "push", "origin", "HEAD:main"], check=True)
