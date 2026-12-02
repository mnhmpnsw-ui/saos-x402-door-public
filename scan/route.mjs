// HTTP route for the package-safety product. Mounted by server.js for paths under /scan.
//   GET  /scan          -> 402 challenge (lite) + how to call
//   POST /scan          -> {ecosystem:"npm"|"pypi", name, version?, tier:"lite"|"deep"}
//   POST /scan/redeem   -> {txid, ecosystem, name, version?, tier} : re-verify a settled payment on chain, deliver
// Law: a request that cannot be served is rejected BEFORE settlement (payer not charged);
// work is delivered only after the USDC transfer is read back from Base by this server itself.
// Probe rule (same law as the main product): an unauthenticated POST gets the 402 challenge
// BEFORE body validation — crawlers/price indexes must see a valid quote, never a 400. Body
// validation still runs BEFORE settlement, so a payer is never charged for garbage input.
import crypto from 'node:crypto';
import { surveyFacilitators, verifyAndSettle, readBack, USDC_BASE, DEFAULT_FACILITATORS } from '../pay/x402.mjs';
import { scanPackage, resolve, NAME } from './scan.mjs';

export const TIERS = {
  lite: { usd: 0.01, label: 'registry check: install scripts, typosquat, release age, deprecation, dependency URLs' },
  deep: { usd: 0.05, label: 'lite + downloads the published archive and scans every source file for malware, drainers, exfiltration and obfuscation' },
};
const atomic = (usd) => String(Math.round(usd * 1e6));

export function makeScanRoute({ fetchFn = globalThis.fetch, payTo, host, rpc = 'https://mainnet.base.org',
  facilitators = (process.env.X402_FACILITATORS || '').split(',').map((s) => s.trim()).filter(Boolean), readBackOpts = {} } = {}) {
  const list = facilitators.length ? facilitators : DEFAULT_FACILITATORS;
  const resource = `https://${host}/scan`;
  let survey = { tried: [], at: 0 };
  const redeemed = new Map(); // txid -> request hash (per process; a restart allows one more redeem of the same txid)

  const requirements = (tier) => ({
    x402Version: 1, scheme: 'exact', network: 'base', maxAmountRequired: atomic(TIERS[tier].usd), resource,
    description: `Package safety check (${tier}): ${TIERS[tier].label}`, mimeType: 'application/json', payTo,
    maxTimeoutSeconds: 120, asset: USDC_BASE, extra: { name: 'USD Coin', version: '2' },
    outputSchema: { input: { type: 'http', method: 'POST', bodyType: 'json', bodyFields: {
      ecosystem: { type: 'string', enum: ['npm', 'pypi'], required: true }, name: { type: 'string', required: true },
      version: { type: 'string', required: false }, tier: { type: 'string', enum: ['lite', 'deep'], required: false } } },
      output: { type: 'json', example: { ok: true, verdict: 'clean|review|reject', findings: [{ id: 'install-script', level: 'warn', path: 'package.json', why: '…' }] } } },
  });
  const send = (res, code, obj, headers = {}) => { res.writeHead(code, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(obj, null, 1)); };
  const challenge = (res, tier, extra = {}) => {
    const r = requirements(tier);
    const v2 = { x402Version: 2, accepts: [requirementsV2(tier)],
      resource: { url: resource, description: r.description, mimeType: 'application/json' } };
    send(res, 402, { x402Version: 1, error: 'payment_required', accepts: [r], tiers: TIERS, ...extra },
      { 'X-PAYMENT-REQUIRED': Buffer.from(JSON.stringify({ x402Version: 1, accepts: [r] })).toString('base64url'), 'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(v2)).toString('base64') });
  };
  // Facilitators are surveyed at most every 10 minutes; the one used must accept the payment's x402 version.
  const facilitator = async (version = null) => {
    if (!survey.tried.some((t) => t.ok) || Date.now() - survey.at > 600e3) survey = { tried: await surveyFacilitators(fetchFn, 'base', list), at: Date.now() };
    const hit = survey.tried.find((t) => t.ok && (version == null || t.versions.includes(version)));
    return { url: hit ? hit.url : null, versions: hit ? hit.versions : [], tried: survey.tried };
  };
  // v2 requirement as the payer echoes it back in `accepted` (CAIP-2 network, `amount`).
  const requirementsV2 = (tier) => { const r = requirements(tier); return { scheme: 'exact', network: 'eip155:8453', amount: r.maxAmountRequired, asset: USDC_BASE, payTo, maxTimeoutSeconds: 120, extra: r.extra }; };
  const reqHash = (b) => crypto.createHash('sha256').update(JSON.stringify([b.ecosystem, String(b.name).toLowerCase(), b.version || '', b.tier])).digest('hex').slice(0, 16);

  function parse(body) {
    const ecosystem = String(body?.ecosystem || '').toLowerCase();
    const name = String(body?.name || '').trim();
    const version = body?.version ? String(body.version).trim().slice(0, 64) : undefined;
    const tier = TIERS[body?.tier] ? body.tier : 'lite';
    if (!NAME[ecosystem]) return { error: 'ecosystem must be "npm" or "pypi"' };
    if (!NAME[ecosystem].test(name)) return { error: 'invalid package name' };
    return { ecosystem, name, version, tier };
  }

  async function deliver(res, b, receipt) {
    const report = await scanPackage(fetchFn, { ecosystem: b.ecosystem, name: b.name, version: b.version, deep: b.tier === 'deep' });
    return send(res, 200, { ...report, tier: b.tier, receipt });
  }

  return async function handle(req, res, url, body) {
    const path = url.pathname.replace(/\/+$/, '');
    if (req.method === 'GET' && path === '/scan') return challenge(res, url.searchParams.get('tier') === 'deep' ? 'deep' : 'lite', {
      howTo: 'POST /scan {"ecosystem":"npm","name":"left-pad","tier":"lite"} with an X-PAYMENT header (x402 exact, USDC on Base).' });
    if (req.method === 'GET' && path === '/scan/status') {
      const f = await facilitator();
      return send(res, 200, { product: 'package-safety', tiers: TIERS, payTo, network: 'base', facilitator: f.url, versions: f.versions, tried: f.tried, accepting: !!f.url });
    }
    if (req.method === 'POST' && path === '/scan') {
      // Probe rule: challenge precedes body validation — an unauthenticated POST (crawler,
      // price index, Lumière intake) must receive the 402 quote, never a 400. With a payment
      // attached, body validation still runs BEFORE settlement (fail-closed, payer never charged).
      const header = req.headers['x-payment'] || req.headers['payment-signature'];
      if (!header) return challenge(res, TIERS[body?.tier] ? body.tier : 'lite');
      const b = parse(body);
      if (b.error) return send(res, 400, { error: b.error, charged: false });
      const meta = await resolve(fetchFn, b.ecosystem, b.name, b.version).catch((e) => ({ error: e.message }));
      if (!meta) return send(res, 404, { error: 'package or version not found', charged: false });
      if (meta.error) return send(res, 502, { error: `registry unavailable: ${meta.error}`, charged: false });
      let payload; try { payload = JSON.parse(Buffer.from(String(header), 'base64url').toString('utf8')); } catch { payload = null; }
      if (!payload || typeof payload !== 'object') return send(res, 400, { error: 'invalid payment header', charged: false });
      const version = Number(payload.x402Version) === 2 ? 2 : 1;
      const f = await facilitator(version);
      if (!f.url) return send(res, 503, { error: `no mainnet facilitator accepts x402 v${version}; refusing payment rather than risk charging without settling`, tried: f.tried, charged: false });
      const r = requirements(b.tier);
      const st = await verifyAndSettle(fetchFn, f.url, payload, version === 2 ? requirementsV2(b.tier) : r, version);
      if (!st.ok) return send(res, 402, { error: `payment ${st.stage} failed`, reason: st.reason, charged: st.stage === 'settle' ? 'unknown — check the chain' : false });
      const proof = await readBack(fetchFn, rpc, st.txid, payTo, r.maxAmountRequired, readBackOpts);
      const receipt = { txid: st.txid, network: 'base', usd: TIERS[b.tier].usd, payer: st.payer, facilitator: f.url, verifiedOnChain: proof.ok, request: reqHash(b) };
      if (!proof.ok) return send(res, 202, { ok: false, status: 'settled-awaiting-chain', why: proof.why, receipt, redeem: { method: 'POST', path: '/scan/redeem', body: { txid: st.txid, ...b } } });
      redeemed.set(st.txid, receipt.request);
      return deliver(res, b, receipt);
    }
    if (req.method === 'POST' && path === '/scan/redeem') {
      const b = parse(body);
      if (b.error) return send(res, 400, { error: b.error });
      const txid = String(body?.txid || '');
      const h = reqHash(b);
      if (redeemed.has(txid) && redeemed.get(txid) !== h) return send(res, 409, { error: 'this payment already paid for a different request' });
      const proof = await readBack(fetchFn, rpc, txid, payTo, atomic(TIERS[b.tier].usd), readBackOpts);
      if (!proof.ok) return send(res, 402, { error: 'payment not found on chain', why: proof.why });
      redeemed.set(txid, h);
      return deliver(res, b, { txid, network: 'base', usd: TIERS[b.tier].usd, payer: proof.from, verifiedOnChain: true, block: proof.block, request: h });
    }
    return send(res, 404, { error: 'not found', routes: ['GET /scan', 'GET /scan/status', 'POST /scan', 'POST /scan/redeem'] });
  };
}
