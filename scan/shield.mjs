// Vendored from hunter-pro agent/shield.mjs @ 64d149029f340384edd35fc49a75096cd3c2f8b6 (MIT, same owner). Do not edit here; update upstream and re-vendor.
// shield — static checks for malicious code and scams in code the hunter is about to recommend.
// Pure functions over text; nothing is executed, installed or fetched here. Node 18+, no dependencies.
//
// Verdicts:  reject (any "block" finding) · review (only "warn" findings) · clean.
// The patterns are deliberately conservative: a "block" means "do not adopt without a human reading it",
// not proof of malice. Every finding carries the line number so a human can check it fast.

/** @type {Array<{id:string, level:'block'|'warn', re:RegExp, why:string}>} */
export const CODE_RULES = [
  // execution of fetched or hidden code
  { id: 'pipe-to-shell', level: 'block', re: /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*(ba|z|da)?sh\b|\|\s*iex\b/i, why: 'downloads and runs a script in one step' },
  { id: 'eval-decoded', level: 'block', re: /\b(eval|Function|exec|execSync)\s*\(\s*(atob|Buffer\.from|decodeURIComponent|unescape|String\.fromCharCode|base64)/i, why: 'runs decoded or hidden code' },
  { id: 'python-exec-decoded', level: 'block', re: /\bexec\s*\(\s*(base64\.b64decode|codecs\.decode|bytes\.fromhex|zlib\.decompress)/, why: 'runs decoded or hidden code' },
  { id: 'reverse-shell', level: 'block', re: /\/dev\/tcp\/\d|\bnc\s+(-\w+\s+)*-e\b|bash\s+-i\s+>&|socat\s+exec:/i, why: 'opens a remote shell' },
  { id: 'miner', level: 'block', re: /\b(xmrig|coinhive|cryptonight|stratum\+tcp:\/\/|minergate)\b/i, why: 'cryptocurrency miner' },
  // stealing secrets and money
  { id: 'exfil-webhook', level: 'block', re: /discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot\d|hooks\.slack\.com\/services\/|pastebin\.com\/api/i, why: 'sends data to a chat webhook (typical exfiltration)' },
  { id: 'credential-harvest', level: 'block', re: /(\.ssh\/id_|\.aws\/credentials|Login Data|Local State|wallet\.dat|\.electrum|Exodus|MetaMask[\\/]|keystore[\\/]UTC--|\.npmrc|\.git-credentials)/, why: 'reads local credential or wallet stores' },
  { id: 'seed-exfil', level: 'block', re: /(mnemonic|seed ?phrase|private ?key|secretKey)[^\n]{0,120}\b(fetch|axios|XMLHttpRequest|sendBeacon|requests\.post|http\.request)\b|\b(fetch|axios|sendBeacon|requests\.post)\b[^\n]{0,120}(mnemonic|seed ?phrase|private ?key)/i, why: 'sends a seed phrase or private key over the network' },
  { id: 'drainer-approval', level: 'block', re: /setApprovalForAll\s*\(|approve\s*\([^)]{0,80}(MaxUint256|MAX_UINT|2\s*\*\*\s*256|ffffffffffffffffffffffff)|\beth_sign\b/i, why: 'unlimited token approval or blind signing (wallet-drainer pattern)' },
  { id: 'clipboard-swap', level: 'block', re: /clipboard\.writeText\s*\([^)]*(0x[0-9a-fA-F]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[0-9a-z]{25,})/, why: 'replaces a copied wallet address' },
  { id: 'destructive', level: 'block', re: /\brm\s+-rf\s+(\/|~|\$HOME|\$\{?HOME)|mkfs\.|dd\s+if=.*of=\/dev\/[sh]d|Remove-Item\s+-Recurse\s+-Force\s+[A-Z]:\\/i, why: 'destructive system command' },
  { id: 'hard-coded-secret', level: 'block', re: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{32,}|xox[baprs]-[A-Za-z0-9-]{10,})|-----BEGIN [A-Z ]*PRIVATE KEY-----/, why: 'a real-looking credential is committed in the code' },
  { id: 'agent-override', level: 'block', re: /ignore (all |any )?(previous|prior|above) (instructions|rules)|--dangerously-skip-permissions|bypassPermissions/i, why: 'tries to override an AI agent\'s rules' },
  // suspicious, needs a human look
  { id: 'obfuscation', level: 'warn', re: /(\\x[0-9a-f]{2}){24,}|[A-Za-z0-9+/]{1500,}={0,2}|String\.fromCharCode\((\s*\d+\s*,){20,}|_0x[0-9a-f]{4,}\[/i, why: 'long encoded or obfuscated blob' },
  { id: 'shell-from-input', level: 'warn', re: /\b(exec|execSync|spawn)\s*\(\s*`[^`]*\$\{|os\.system\s*\(\s*f?["'][^"']*\{|subprocess\.\w+\([^)]*shell\s*=\s*True/, why: 'builds a shell command from variables' },
  { id: 'raw-ip', level: 'warn', re: /\bhttps?:\/\/(\d{1,3}\.){3}\d{1,3}(:\d+)?\//, why: 'talks to a raw IP address' },
  { id: 'remote-require', level: 'warn', re: /\brequire\s*\(\s*["']https?:|import\s*\(\s*["']https?:/, why: 'loads code from a URL at runtime' },
];

/** Marketing / README language typical of crypto scams and fake "earn" repos. Warn only. */
export const SCAM_RULES = [
  { id: 'scam-claim', level: 'warn', re: /\b(claim (your )?(free )?(airdrop|tokens?|rewards?)|connect (your )?wallet to (claim|receive|verify))\b/i, why: 'airdrop/claim lure' },
  { id: 'scam-returns', level: 'warn', re: /\b(guaranteed (profit|returns?|income)|risk[- ]free (profit|returns?)|\d{2,4}\s?% (daily|weekly) (profit|returns?))\b/i, why: 'promises guaranteed returns' },
  { id: 'scam-send', level: 'warn', re: /\bsend\s+\d+(\.\d+)?\s*(ETH|BTC|SOL|USDT|BNB)\b[^\n]{0,60}\b(receive|get back|double)\b/i, why: '"send X, get more back" pattern' },
  { id: 'scam-mev-bot', level: 'warn', re: /\b(mev|arbitrage|sniper|front-?run(ning)?) bot\b[^\n]{0,80}\b(profit|earn|deploy (the )?contract)\b/i, why: 'fake "profit bot" lure (deploy-a-contract scam)' },
];

const BINARY = /\.(exe|dll|so|dylib|node|bin|scr|msi|jar|wasm|apk|dmg)$/i;
const LOCKED_INSTALL = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish'];

// Most-depended-on npm and PyPI names. A dependency one edit away from one of these is a typosquat suspect.
export const POPULAR = ['react', 'react-dom', 'next', 'express', 'lodash', 'axios', 'chalk', 'commander', 'debug', 'dotenv',
  'moment', 'dayjs', 'uuid', 'yargs', 'request', 'webpack', 'typescript', 'eslint', 'prettier', 'jest', 'vitest', 'mocha',
  'ethers', 'web3', 'viem', 'zod', 'prisma', 'mongoose', 'redis', 'ws', 'socket.io', 'cors', 'helmet', 'jsonwebtoken',
  'bcrypt', 'sharp', 'nodemailer', 'puppeteer', 'playwright', 'tailwindcss', 'vue', 'svelte', 'rxjs', 'bluebird',
  'requests', 'numpy', 'pandas', 'flask', 'django', 'fastapi', 'pydantic', 'urllib3', 'boto3', 'setuptools', 'pillow',
  'cryptography', 'pyyaml', 'colorama', 'beautifulsoup4', 'selenium', 'openai', 'anthropic', 'solana', 'web3py'];

export function editDistance(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j += 1) d[0][j] = j;
  for (let i = 1; i <= a.length; i += 1) {
    for (let j = 1; j <= b.length; j += 1) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

export function typosquatOf(name) {
  // A scoped name (@scope/pkg) is resolved by its owner's scope, so "@mikro-orm/core" can never be
  // installed by mistyping "cors". Only bare registry names can be squatted.
  if (String(name).startsWith('@')) return null;
  const n = String(name).toLowerCase();
  if (POPULAR.includes(n) || n.length < 4) return null;
  const near = POPULAR.find((p) => p.length >= 4 && editDistance(n, p) === 1);
  return near ?? null;
}

function lineOf(text, index) {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i += 1) if (text.charCodeAt(i) === 10) n += 1;
  return n;
}

/** Scan one file's text. Returns findings with line numbers. */
export function scanText(path, text, rules = CODE_RULES) {
  const out = [];
  const t = String(text ?? '');
  if (BINARY.test(path)) out.push({ id: 'binary', level: 'block', path, line: 0, why: 'compiled binary in a source repo; cannot be reviewed' });
  if (t.length > 200_000 && /\.(m?js|cjs)$/.test(path)) out.push({ id: 'huge-js', level: 'warn', path, line: 0, why: 'very large or minified JavaScript' });
  for (const r of rules) {
    const m = r.re.exec(t);
    if (m) out.push({ id: r.id, level: r.level, path, line: lineOf(t, m.index), why: r.why });
  }
  return out;
}

/** package.json: install-time scripts, dependencies from URLs, typosquat suspects. */
export function scanPackageJson(path, text) {
  let pkg;
  try { pkg = JSON.parse(text); } catch { return [{ id: 'bad-manifest', level: 'warn', path, line: 0, why: 'package.json is not valid JSON' }]; }
  const out = [];
  for (const s of LOCKED_INSTALL) {
    const cmd = pkg?.scripts?.[s];
    if (typeof cmd === 'string' && cmd.trim()) {
      const bad = scanText(path, cmd).some((f) => f.level === 'block') || /\b(curl|wget|node\s+-e|powershell|bash\s+-c)\b/i.test(cmd);
      out.push({ id: 'install-script', level: bad ? 'block' : 'warn', path, line: 0, why: `runs "${s}" on install: ${cmd.slice(0, 80)}` });
    }
  }
  const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}), ...(pkg.optionalDependencies ?? {}) };
  for (const [name, spec] of Object.entries(deps)) {
    if (typeof spec === 'string' && /^(git\+|git:|https?:|github:|file:)/.test(spec)) out.push({ id: 'url-dependency', level: 'warn', path, line: 0, why: `${name} comes from ${spec.slice(0, 60)}, not the registry` });
    const near = typosquatOf(name);
    if (near) out.push({ id: 'typosquat', level: 'block', path, line: 0, why: `dependency "${name}" is one letter away from "${near}"` });
  }
  return out;
}

/** requirements.txt: typosquat suspects and direct URL installs. */
export function scanRequirements(path, text) {
  const out = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const l = raw.replace(/#.*/, '').trim();
    if (!l) continue;
    if (/^(git\+|https?:)/.test(l) || / @ (git\+|https?:)/.test(l)) out.push({ id: 'url-dependency', level: 'warn', path, line: 0, why: `installs from a URL: ${l.slice(0, 60)}` });
    const name = l.split(/[<>=!~\[; @]/)[0];
    const near = typosquatOf(name);
    if (near) out.push({ id: 'typosquat', level: 'block', path, line: 0, why: `dependency "${name}" is one letter away from "${near}"` });
  }
  return out;
}

/** Scan a set of files {path,text}; README-like files also get the scam checks. */
export function scanFiles(files) {
  const findings = [];
  for (const f of files) {
    if (/(^|\/)package\.json$/.test(f.path)) findings.push(...scanPackageJson(f.path, f.text));
    else if (/(^|\/)requirements[^/]*\.txt$/.test(f.path)) findings.push(...scanRequirements(f.path, f.text));
    else findings.push(...scanText(f.path, f.text));
    if (/(^|\/)readme[^/]*$/i.test(f.path) || /\.md$/i.test(f.path)) findings.push(...scanText(f.path, f.text, SCAM_RULES));
  }
  return { verdict: verdictOf(findings), findings };
}

export function verdictOf(findings) {
  if (findings.some((f) => f.level === 'block')) return 'reject';
  if (findings.length) return 'review';
  return 'clean';
}
