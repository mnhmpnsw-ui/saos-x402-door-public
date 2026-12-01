// Package safety check: "is this npm / PyPI package safe for an agent to install?"
// lite = registry metadata (install scripts, typosquat, age, licence, repo, deprecation)
// deep = lite + download the published archive and run every shield rule over its source files.
// Read-only. Never installs or executes anything it fetches.
import { scanText, scanPackageJson, scanRequirements, typosquatOf, verdictOf, CODE_RULES, SCAM_RULES } from './shield.mjs';
import { readTgz } from './tar.mjs';

export const NAME = { npm: /^(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]{0,213}$/, pypi: /^[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/ };
const MAX_TGZ = 15 * 1024 * 1024;
const DAY = 86400e3;

async function getJson(fetchFn, url) {
  const r = await fetchFn(url, { headers: { accept: 'application/json' }, redirect: 'follow' });
  if (r.status === 404) return null;
  if (r.status !== 200) throw new Error(`registry http ${r.status}`);
  return r.json();
}

async function getBytes(fetchFn, url) {
  const r = await fetchFn(url, { redirect: 'follow' });
  if (r.status !== 200) throw new Error(`archive http ${r.status}`);
  const len = Number(r.headers?.get?.('content-length') || 0);
  if (len > MAX_TGZ) throw new Error(`archive too large (${len} bytes)`);
  const buf = Buffer.from(await r.arrayBuffer());
  if (buf.length > MAX_TGZ) throw new Error('archive too large');
  return buf;
}

// Resolve metadata for one version. Returns null if the package or version does not exist.
export async function resolve(fetchFn, ecosystem, name, version) {
  if (!NAME[ecosystem]?.test(String(name))) return { error: 'invalid-name' };
  if (ecosystem === 'npm') {
    const m = await getJson(fetchFn, `https://registry.npmjs.org/${String(name).replace('/', '%2F')}`);
    if (!m) return null;
    const v = version || m['dist-tags']?.latest;
    const meta = m.versions?.[v];
    if (!meta) return null;
    return { ecosystem, name, version: v, published: m.time?.[v] || null, created: m.time?.created || null, versions: Object.keys(m.versions || {}).length,
      license: typeof meta.license === 'string' ? meta.license : meta.license?.type || null, repo: meta.repository?.url || (typeof meta.repository === 'string' ? meta.repository : null),
      maintainers: (m.maintainers || []).length, deprecated: meta.deprecated || null, scripts: meta.scripts || {}, manifest: meta, archive: meta.dist?.tarball || null };
  }
  const m = await getJson(fetchFn, `https://pypi.org/pypi/${encodeURIComponent(name)}/${version ? encodeURIComponent(version) + '/' : ''}json`);
  if (!m) return null;
  const files = m.urls || [];
  const sdist = files.find((f) => f.packagetype === 'sdist' && /\.tar\.gz$/.test(f.filename));
  return { ecosystem, name: m.info?.name || name, version: m.info?.version, published: files[0]?.upload_time_iso_8601 || null, created: null, versions: Object.keys(m.releases || {}).length || null,
    license: m.info?.license_expression || m.info?.license || null, repo: m.info?.project_urls?.Source || m.info?.project_urls?.Repository || m.info?.home_page || null,
    maintainers: null, deprecated: m.info?.yanked ? m.info?.yanked_reason || 'yanked' : null, scripts: {}, manifest: null, archive: sdist?.url || null,
    requires: m.info?.requires_dist || [] };
}

export function metaFindings(meta, now = Date.now()) {
  const f = [];
  const near = typosquatOf(meta.name);
  if (near) f.push({ id: 'typosquat', level: 'block', path: '(name)', line: 0, why: `"${meta.name}" is one letter away from the popular "${near}"` });
  if (meta.manifest) f.push(...scanPackageJson('package.json', JSON.stringify(meta.manifest)));
  if (meta.requires?.length) f.push(...scanRequirements('requires_dist', meta.requires.map((r) => r.split(/[;(\s]/)[0]).join('\n')));
  const age = meta.published ? (now - Date.parse(meta.published)) / DAY : null;
  if (age != null && age < 3) f.push({ id: 'fresh-release', level: 'warn', path: '(registry)', line: 0, why: `this version was published ${age.toFixed(1)} days ago; most malicious releases are caught within days` });
  if (meta.versions === 1 && age != null && age < 30) f.push({ id: 'new-package', level: 'warn', path: '(registry)', line: 0, why: 'brand-new package with a single version' });
  if (!meta.repo) f.push({ id: 'no-source-repo', level: 'info', path: '(registry)', line: 0, why: 'no source repository linked: published code cannot be compared with its source' });
  if (!meta.license) f.push({ id: 'no-licence', level: 'info', path: '(registry)', line: 0, why: 'no licence declared' });
  if (meta.deprecated) f.push({ id: 'deprecated', level: 'warn', path: '(registry)', line: 0, why: `deprecated or yanked: ${String(meta.deprecated).slice(0, 120)}` });
  return f;
}

export function archiveFindings(arc) {
  const f = [];
  for (const b of arc.binaries) f.push({ id: 'binary', level: 'block', path: b, line: 0, why: 'compiled binary shipped in the package' });
  for (const { path, text } of arc.files) {
    f.push(...scanText(path, text, CODE_RULES));
    if (/\.(md|txt|html?)$/i.test(path)) f.push(...scanText(path, text, SCAM_RULES));
    if (/(^|\/)setup\.py$/.test(path) && /\b(urlopen|requests\.(get|post)|subprocess|os\.system)\b/.test(text)) f.push({ id: 'setup-network-or-shell', level: 'warn', path, line: 0, why: 'setup.py reaches the network or a shell at install time' });
  }
  return f;
}

export async function scanPackage(fetchFn, { ecosystem, name, version, deep = false, now = Date.now() }) {
  const meta = await resolve(fetchFn, ecosystem, name, version);
  if (!meta) return { ok: false, error: 'not-found' };
  if (meta.error) return { ok: false, error: meta.error };
  const findings = metaFindings(meta, now);
  let archive = null;
  if (deep) {
    if (!meta.archive) archive = { scanned: false, why: 'no source archive published (wheel-only packages are scanned from metadata)' };
    else {
      try {
        const arc = readTgz(await getBytes(fetchFn, meta.archive));
        findings.push(...archiveFindings(arc));
        archive = { scanned: true, files: arc.files.length, binaries: arc.binaries.length, skipped: arc.skipped };
      } catch (e) { archive = { scanned: false, why: String(e.message).slice(0, 160) }; findings.push({ id: 'archive-unreadable', level: 'warn', path: '(archive)', line: 0, why: 'archive could not be read; treat as unverified' }); }
    }
  }
  const verdict = verdictOf(findings.filter((x) => x.level !== 'info')); // info notes never change the verdict
  return { ok: true, verdict, package: { ecosystem, name: meta.name, version: meta.version, published: meta.published, license: meta.license, repo: meta.repo, versions: meta.versions, maintainers: meta.maintainers },
    findings: findings.slice(0, 200), counts: findings.reduce((m, x) => ((m[x.level] = (m[x.level] || 0) + 1), m), {}), archive,
    advice: verdict === 'reject' ? 'Do not install.' : verdict === 'review' ? 'Install only after a human reads the listed findings.' : 'No known-bad patterns found. This is not a guarantee.' };
}
