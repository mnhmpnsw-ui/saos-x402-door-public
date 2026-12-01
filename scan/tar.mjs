// Minimal, bounded .tgz reader (ustar + GNU long names + pax path). Returns text files only.
// Never writes to disk, never follows links, caps total bytes and file count.
import zlib from 'node:zlib';

const TEXT = /\.(m?js|cjs|ts|tsx|jsx|json|py|sh|bash|ps1|bat|cmd|pl|rb|php|yml|yaml|toml|cfg|ini|txt|md|html?)$|(^|\/)(Makefile|setup\.py|setup\.cfg|pyproject\.toml|package\.json)$/i;
const BIN = /\.(exe|dll|so|dylib|node|bin|scr|msi|jar|wasm|apk|dmg)$/i;

function str(buf, off, len) { const b = buf.subarray(off, off + len); const z = b.indexOf(0); return b.subarray(0, z < 0 ? b.length : z).toString('utf8'); }
function oct(buf, off, len) { const s = str(buf, off, len).trim(); return s ? parseInt(s, 8) : 0; }

export function readTgz(gz, { maxUnpacked = 30 * 1024 * 1024, maxFiles = 4000, maxFileBytes = 2 * 1024 * 1024 } = {}) {
  const tar = zlib.gunzipSync(gz, { maxOutputLength: maxUnpacked });
  const files = [], binaries = [];
  let off = 0, longName = null, paxPath = null, count = 0, skipped = 0;
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const size = oct(h, 124, 12), type = String.fromCharCode(h[156] || 48);
    let name = str(h, 0, 100); const prefix = str(h, 345, 155);
    if (prefix) name = prefix + '/' + name;
    const body = off + 512, next = body + Math.ceil(size / 512) * 512;
    if (next > tar.length) break; // truncated archive: stop, keep what was read
    if (type === 'L') { longName = str(tar, body, size); off = next; continue; }
    if (type === 'x') { const m = tar.subarray(body, body + size).toString('utf8').match(/\d+ path=([^\n]+)\n/); paxPath = m ? m[1] : null; off = next; continue; }
    if (longName) { name = longName; longName = null; }
    if (paxPath) { name = paxPath; paxPath = null; }
    if (type === '0' || type === '\0') {
      if (++count > maxFiles) { skipped++; off = next; continue; }
      const path = name.replace(/^package\//, '').replace(/^[^/]+-\d[^/]*\//, '');
      if (BIN.test(path)) binaries.push(path);
      else if (TEXT.test(path) && size <= maxFileBytes) files.push({ path, text: tar.subarray(body, body + size).toString('utf8') });
      else skipped++;
    }
    off = next;
  }
  return { files, binaries, skipped, entries: count };
}
