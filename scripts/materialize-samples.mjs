// Decodes the bundled demo samples from gzip + base64 chunks into samples/.
// The binaries themselves are ignored by git; the text chunks are the source.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const dir = path.resolve(process.cwd(), 'samples');
const groups = new Map();

for (const name of fs.readdirSync(dir)) {
  const m = /^(.*\.gz\.b64)(?:\.(\d+))?$/.exec(name);
  if (!m) continue;
  const group = groups.get(m[1]) ?? [];
  group.push({ name, part: m[2] ? Number(m[2]) : 0 });
  groups.set(m[1], group);
}

for (const [prefix, parts] of [...groups.entries()].sort(([a], [b]) => a.localeCompare(b))) {
  parts.sort((a, b) => a.part - b.part);
  const encoded = parts.map((p) => fs.readFileSync(path.join(dir, p.name), 'utf8')).join('').replace(/\s+/g, '');
  const bytes = zlib.gunzipSync(Buffer.from(encoded, 'base64'));
  const target = prefix.replace(/\.gz\.b64$/, '');
  fs.writeFileSync(path.join(dir, target), bytes);
  console.log(`[samples] ${target}: ${bytes.length} bytes`);
}
