// x402 payments without trusting anyone in the middle.
// 1. Pick a facilitator that ACTUALLY supports the mainnet network (GET /supported) — never a testnet-only one.
// 2. verify + settle through it.
// 3. Deliver work only after reading the USDC Transfer to payTo back from the chain ourselves (public RPC, keyless).
// fetch is injected so every path is testable offline.

export const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
export const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
// Public, keyless facilitators documented as supporting Base mainnet. Override with X402_FACILITATORS.
export const DEFAULT_FACILITATORS = ['https://facilitator.radiustech.xyz', 'https://facilitator.payai.network'];
// Known testnet-only facilitators: refused for real money even if configured.
export const TESTNET_ONLY = ['https://x402.org/facilitator'];
const MAINNET = { base: ['base', 'eip155:8453'], solana: ['solana', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'] };

async function call(fetchFn, url, opts = {}, ms = 12000) {
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), ms);
  try {
    const r = await fetchFn(url, { ...opts, signal: ctrl.signal, redirect: 'error' });
    let j = null; try { j = await r.json(); } catch { /* non-JSON */ }
    return { http: r.status, j };
  } catch (e) { return { http: 0, j: null, error: String(e?.message || e) }; } finally { clearTimeout(t); }
}

// Which x402 versions does this facilitator accept for `exact` on the network? (v1 names "base", v2 uses CAIP-2.)
export function versionsFor(supported, network) {
  const names = MAINNET[network] || [network];
  const v = new Set();
  for (const k of supported?.kinds || []) if (k.scheme === 'exact' && names.includes(String(k.network))) v.add(Number(k.x402Version || 1));
  return [...v].sort();
}
export const supportsNetwork = (supported, network) => versionsFor(supported, network).length > 0;

// Survey every facilitator once: which x402 versions each accepts on the network. Testnet-only ones are refused.
export async function surveyFacilitators(fetchFn, network = 'base', list = DEFAULT_FACILITATORS) {
  const tried = [];
  for (const raw of list) {
    const base = String(raw).replace(/\/+$/, '');
    if (TESTNET_ONLY.includes(base)) { tried.push({ url: base, ok: false, versions: [], why: 'testnet-only' }); continue; }
    const r = await call(fetchFn, `${base}/supported`, {}, 6000);
    const versions = r.http === 200 ? versionsFor(r.j, network) : [];
    tried.push({ url: base, ok: versions.length > 0, versions, why: versions.length ? null : r.error || `http ${r.http}, network not listed` });
  }
  return tried;
}

// First facilitator that accepts this payment's x402 version on the network, or null (fail-closed).
export async function pickFacilitator(fetchFn, network = 'base', list = DEFAULT_FACILITATORS, version = null) {
  const tried = await surveyFacilitators(fetchFn, network, list);
  const hit = tried.find((t) => t.ok && (version == null || t.versions.includes(version)));
  return { url: hit ? hit.url : null, versions: hit ? hit.versions : [], tried };
}

export async function verifyAndSettle(fetchFn, facilitatorUrl, paymentPayload, paymentRequirements, x402Version = 1) {
  const body = { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ x402Version, paymentPayload, paymentRequirements }) };
  const v = await call(fetchFn, `${facilitatorUrl}/verify`, body, 20000);
  if (v.j?.isValid !== true) return { ok: false, stage: 'verify', reason: v.j?.invalidReason || v.error || `http ${v.http}` };
  const s = await call(fetchFn, `${facilitatorUrl}/settle`, body, 30000);
  // Spec field is `success` + `transaction`; older servers used isValid / transactionHash.
  const settled = s.j?.success === true || s.j?.isValid === true;
  const txid = s.j?.transaction || s.j?.transactionHash || null;
  if (!settled || !txid) return { ok: false, stage: 'settle', reason: s.j?.errorReason || s.j?.invalidReason || s.error || `http ${s.http}` };
  return { ok: true, txid, payer: s.j?.payer || v.j?.payer || null, network: s.j?.network || null };
}

const pad32 = (addr) => '0x' + String(addr).toLowerCase().replace(/^0x/, '').padStart(64, '0');

// Pure: does this receipt contain a successful USDC Transfer of at least `minAtomic` to payTo?
export function usdcPaidIn(receipt, payTo, minAtomic, usdc = USDC_BASE) {
  if (!receipt || receipt.status !== '0x1') return { ok: false, why: receipt ? 'tx reverted' : 'no receipt yet' };
  const log = (receipt.logs || []).find((l) => String(l.address).toLowerCase() === usdc.toLowerCase()
    && String(l.topics?.[0]).toLowerCase() === TRANSFER_TOPIC && String(l.topics?.[2]).toLowerCase() === pad32(payTo));
  if (!log) return { ok: false, why: 'no USDC transfer to payTo' };
  const amount = BigInt(log.data);
  if (amount < BigInt(minAtomic)) return { ok: false, why: `paid ${amount} < ${minAtomic}` };
  return { ok: true, amount: amount.toString(), from: '0x' + String(log.topics[1]).slice(-40), block: parseInt(receipt.blockNumber, 16) };
}

// Polls the public RPC until the receipt exists (Base blocks are ~2 s) or the budget runs out.
export async function readBack(fetchFn, rpc, txid, payTo, minAtomic, { tries = 6, waitMs = 2000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(String(txid))) return { ok: false, why: 'bad txid' };
  let last = { ok: false, why: 'no receipt yet' };
  for (let i = 0; i < tries; i++) {
    const r = await call(fetchFn, rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getTransactionReceipt', params: [txid] }) });
    last = usdcPaidIn(r.j?.result, payTo, minAtomic);
    if (last.ok || (r.j?.result && last.why !== 'no receipt yet')) return last;
    if (i < tries - 1) await sleep(waitMs);
  }
  return last;
}
