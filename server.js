// SAOS x402 public door · aud-2.2 · zero-dependency Node · zero secrets (keyless)
// Product: STEEM/Hive-chain ACCOUNT AUDIT — deterministic, from public APIs, delivered in-band.
// GET  /health  → liveness + spec (free)
// GET  /status  → Sovereignty Bridge: live aggregation for the phone app (door + wallets + agent git activity + state receipts)
// GET  /verify  → on-chain USDC-transfer proof for any settled payment (?txid=0x…)
// GET  /        → 402 x402 challenge (probe rule: challenge precedes validation)
// GET  /openapi.json → honest spec
// POST /        → x402 v1 flow via https://x402.org/facilitator (verify → settle → WORK DELIVERED)
//   no X-PAYMENT → 402 + X-PAYMENT-REQUIRED
//   X-PAYMENT + invalid account → 400 BEFORE settle (payer not charged)
//   X-PAYMENT + valid account → settle on-chain → audit JSON + receipt (txid)
//   settle + audit-transport-failure → receipt kept; buyer re-claims via POST /redeem {txid,account}
//     (aud-2 law: every settled payment IS deliverable — /redeem re-verifies the settlement
//      on-chain via public Base RPC, then delivers the work. No key, no trust.)
// law: fail-closed · no work without verified payment · every settlement returns an on-chain receipt
const http = require('http');

const HOST = process.env.PUBLIC_HOST || 'saos-x402-door.onrender.com';
const RESOURCE = `https://${HOST}/`;
// x402.org/facilitator is TESTNET-ONLY (Base Sepolia, Solana Devnet): it can never settle a Base-mainnet
// payment, so this door could not have been paid. This product sends x402 v1, so default to PayAI (v1 + v2 on
// Base mainnet, checked live 2026-11-30; Radius is v2-only). Override with X402_FACILITATOR.
const FACILITATOR = (process.env.X402_FACILITATOR || 'https://facilitator.payai.network').replace(/\/+$/, '');
// ANCHOR — spendable (seed in vault, Base). THE payTo for all products (mission target wallet).
// TREAS 0x2767e814…1b0f is headcorner EVM, WATCH-ONLY (no seed here; 0.1 USDC stuck there) — NEVER a payTo.
const PAY_TO = '0x01Bd2879Cd9990Cb4B25cD6DE47f378Dc5D18B37';
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const NETWORK = 'base';
const BASE_RPC = process.env.BASE_RPC || 'https://mainnet.base.org';
const CHAINS = [
  { id: 'steem', rpc: 'https://api.steemit.com', px: 'https://api.binance.com/api/v3/ticker/price?symbol=STEEMUSDT' },
  { id: 'hive',  rpc: 'https://api.hive.blog',   px: 'https://api.binance.com/api/v3/ticker/price?symbol=HIVEUSDT' },
];
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const TIERS = [
  { id: 'micro', usd: 0.5, ops: 0, label: 'audit-snapshot: balances, SP, vote-mana, delegation, risk flags, USD NAV' },
  { id: 'standard', usd: 2.0, ops: 100, label: 'snapshot + last-100-op risk review (transfers, orders, votes pattern)' },
  { id: 'deep', usd: 5.0, ops: 300, label: 'snapshot + last-300-op review + internal orderbook NAV pricing' },
];

const b64url = (o) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64url');
const unb64url = (s) => { try { return JSON.parse(Buffer.from(s, 'base64url').toString('utf8')); } catch { return null; } };
const sha16 = (s) => require('crypto').createHash('sha256').update(s).digest('hex').slice(0, 16);
const normAccount = (s) => String(s ?? '').trim().replace(/^@+/, '').toLowerCase();

async function jpost(url, body, ms = 12000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: ctrl.signal });
    clearTimeout(t);
    let j = null; try { j = await r.json(); } catch {}
    return { http: r.status, j };
  } catch (e) { clearTimeout(t); return { http: 0, j: null, error: String(e && e.message || e).slice(0, 120) }; }
}
const jget = async (url, ms = 8000) => {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try { const r = await fetch(url, { signal: ctrl.signal }); clearTimeout(t); let j = null; try { j = await r.json(); } catch {} return { http: r.status, j }; }
  catch (e) { clearTimeout(t); return { http: 0, j: null, error: String(e && e.message || e).slice(0, 120) }; }
};

function sampleBody(t) {
  return { account: 'ned', tier: t.id };
}

// v1 bazaar discovery (docs.x402.org/extensions/bazaar): discovery info rides in
// PaymentRequirements.outputSchema for v1 clients.
function v1OutputSchema(t) {
  return {
    input: { type: 'http', method: 'POST', bodyType: 'json', body: sampleBody(t), discoverable: true },
    output: { type: 'json', example: { ok: true, tier: t.id, receipt: { txid: '0x…settlement-tx', usd: t.usd }, work: { product: 'steem-hive-account-audit', status: 'delivered' } } },
  };
}

// v2 bazaar discovery extension (shape per @x402/extensions/bazaar createBodyDiscoveryExtension)
function bazaarExtension(tierId) {
  const t = TIERS.find(x => x.id === tierId);
  return {
    info: {
      input: { type: 'http', method: 'POST', bodyType: 'json', body: sampleBody(t) },
      output: { type: 'json', example: { ok: true, tier: t.id, receipt: { txid: '0x…settlement-tx', network: NETWORK, usd: t.usd, payer: '0x…payer' }, work: { product: 'steem-hive-account-audit', status: 'delivered' } } },
    },
    schema: {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: {
        input: {
          type: 'object',
          properties: {
            type: { type: 'string', const: 'http' },
            method: { type: 'string', const: 'POST' },
            bodyType: { type: 'string', const: 'json' },
            body: {
              type: 'object',
              properties: {
                account: { type: 'string', description: 'STEEM or Hive account name to audit (leading @ tolerated, case-insensitive)' },
                tier: { type: 'string', enum: ['micro', 'standard', 'deep'], description: 'micro=$0.50 snapshot, standard=$2.00 +100-ops review, deep=$5.00 +300-ops + orderbook NAV' },
              },
              required: ['account'],
            },
          },
          required: ['type', 'method', 'bodyType', 'body'],
        },
        output: { type: 'object' },
      },
    },
  };
}

function requirementsFor(tierId) {
  const t = TIERS.find(x => x.id === tierId); if (!t) return null;
  return {
    x402Version: 1, scheme: 'exact', network: NETWORK,
    maxAmountRequired: String(Math.round(t.usd * 1e6)), resource: RESOURCE,
    description: `STEEM/Hive account audit · tier=${t.id} · ${t.label} · delivered in-band after on-chain settle`,
    mimeType: 'application/json', payTo: PAY_TO, maxTimeoutSeconds: 120, asset: USDC_BASE,
    extra: { name: 'USD Coin', version: '2' },
    outputSchema: v1OutputSchema(t),
  };
}
function v2Challenge(tierId) {
  const t = TIERS.find(x => x.id === tierId);
  return {
    x402Version: 2,
    accepts: [{ scheme: 'exact', network: 'eip155:8453', asset: USDC_BASE, amount: String(Math.round(t.usd * 1e6)), payTo: PAY_TO, maxTimeoutSeconds: 120, extra: { name: 'USD Coin', version: '2' } }],
    // audit fix 2026-12-01: canonical v2 field name is `resource` (transports-v2/http.md);
    // resourceInfo kept as an alias for any consumer that read the old shape.
    resource: { url: RESOURCE, description: 'STEEM/Hive on-chain account audit — paid per call, delivered in-band', mimeType: 'application/json' },
    resourceInfo: { url: RESOURCE, description: 'STEEM/Hive on-chain account audit — paid per call, delivered in-band', mimeType: 'application/json' },
  };
}
function v2Requirements(tierId) {
  const t = TIERS.find(x => x.id === tierId);
  return { scheme: 'exact', network: 'eip155:8453', asset: USDC_BASE, amount: String(Math.round(t.usd * 1e6)), payTo: PAY_TO, maxTimeoutSeconds: 120, extra: { name: 'USD Coin', version: '2' } };
}
const json = (res, code, obj, headers = {}) => { res.writeHead(code, { 'Content-Type': 'application/json', ...headers }); res.end(JSON.stringify(obj, null, 1)); };
const challenge = (res, tierId, code = 402) => {
  const r0 = requirementsFor(tierId); const v2 = v2Challenge(tierId);
  v2.extensions = { bazaar: bazaarExtension(tierId) };
  json(res, code, { x402Version: 2, error: 'payment_required', accepts: v2.accepts, resource: v2.resource, resourceInfo: v2.resourceInfo, extensions: v2.extensions, x402: true, requirements: r0, tier: tierId, instructions: 'x402 exact · USDC on Base · POST {account,tier} · sign EIP-3009 transferWithAuthorization, retry with X-PAYMENT (base64url) or PAYMENT-SIGNATURE (v2)' }, { 'X-PAYMENT-REQUIRED': b64url(r0), 'PAYMENT-REQUIRED': b64url(v2) });
};

// resolve which chain hosts the account (STEEM first, then Hive) — honest dual-chain support
async function resolveChain(account) {
  for (const c of CHAINS) {
    const r = await jpost(c.rpc, { jsonrpc: '2.0', id: 1, method: 'condenser_api.get_accounts', params: [[account]] }, 15000);
    const a = r.j?.result?.[0];
    if (a) return { chain: c, acc: a };
  }
  return null;
}

async function runAudit(account, tier) {
  const audit = { account, tier: tier.id, generatedAt: new Date().toISOString(), warnings: [] };
  const res = await resolveChain(account);
  if (!res) throw new Error('account-not-found');
  const { chain, acc: a } = res;
  audit.chain = chain.id;
  const props = await jpost(chain.rpc, { jsonrpc: '2.0', id: 2, method: 'condenser_api.get_dynamic_global_properties', params: [] }, 15000);
  const p = props.j?.result;
  const num = (s) => parseFloat(String(s ?? '0'));
  let spPerVest = null;
  if (p && num(p.total_vesting_shares) > 0) spPerVest = num(p.total_vesting_fund_steem) / num(p.total_vesting_shares);
  const vests = num(a.vesting_shares);
  const sp = spPerVest != null ? vests * spPerVest : null;
  const effVests = num(a.vesting_shares) - num(a.delegated_vesting_shares) + num(a.received_vesting_shares);
  audit.snapshot = {
    created: a.created, lastVote: a.last_vote_time, postCount: a.post_count,
    liquidSteem: a.balance, sbd: a.sbd_balance,
    vestingShares: a.vesting_shares, steemPower: sp != null ? Number(sp.toFixed(3)) : null,
    delegatedOut: a.delegated_vesting_shares, delegatedIn: a.received_vesting_shares,
    effectiveSp: spPerVest != null ? Number((effVests * spPerVest).toFixed(3)) : null,
    votingPower: a.voting_power, downvoteMana: a.downvote_mana, canVote: a.can_vote,
    pendingWithdrawRate: a.vesting_withdraw_rate, nextWithdraw: a.next_vesting_withdrawal,
    withdrawnSoFar: a.withdrawn, toWithdrawTotal: a.to_withdraw,
    proxiedVsfVotes: a.proxied_vsf_votes, recoveryAccount: a.recovery_account, resetAccount: a.reset_account,
    rewardSteem: a.reward_steem_balance, rewardSbd: a.reward_sbd_balance, rewardVests: a.reward_vesting_balance,
  };
  const flags = [];
  if (a.recovery_account === 'steem') flags.push({ sev: 'medium', note: 'recovery_account is the default "steem" — identity-recovery risk' });
  if (num(a.proxied_vsf_votes) !== 0) flags.push({ sev: 'medium', note: 'votes proxied to another party' });
  if (num(a.vesting_withdraw_rate) > 0) flags.push({ sev: 'info', note: `powerdown in progress: ${a.vesting_withdraw_rate}/week, next ${a.next_vesting_withdrawal}` });
  if (num(a.delegated_vesting_shares) > 0) flags.push({ sev: 'info', note: `delegating out ${a.delegated_vesting_shares}` });
  if (num(a.reward_steem_balance) > 0 || num(a.reward_sbd_balance) > 0) flags.push({ sev: 'info', note: 'unclaimed rewards present' });
  audit.riskFlags = flags;
  const nav = { sources: {}, totalUsd: null };
  const px = await jget(chain.px, 8000);
  if (px.j?.price) { nav.chainUsd = parseFloat(px.j.price); nav.sources[`${chain.id}Usd`] = `binance ${chain.id.toUpperCase()}USDT live`; } else { nav.chainUsd = null; nav.sources[`${chain.id}Usd`] = `unavailable (${px.error || px.http})`; audit.warnings.push(`${chain.id.toUpperCase()} price unavailable — NAV partial`); }
  const liq = num(a.balance); const sbdAmt = num(a.sbd_balance);
  if (nav.chainUsd != null) nav.liquidChainUsd = Number((liq * nav.chainUsd).toFixed(4));
  if (nav.chainUsd != null && sp != null) nav.chainPowerUsd = Number((sp * nav.chainUsd).toFixed(4));
  if (tier.id === 'deep') {
    const ob = await jpost(chain.rpc, { jsonrpc: '2.0', id: 3, method: 'condenser_api.get_order_book', params: [10] }, 12000);
    const book = ob.j?.result;
    if (book && Array.isArray(book.bids) && Array.isArray(book.asks) && book.bids.length && book.asks.length) {
      const mid = (parseFloat(book.bids[0].price) + parseFloat(book.asks[0].price)) / 2;
      nav.sbdPerChainMid = mid; nav.sbdUsdImplied = Number((mid * (nav.chainUsd ?? 0)).toFixed(4));
      nav.sbdUsd = Number((sbdAmt * mid * (nav.chainUsd ?? 0)).toFixed(4));
      nav.sources.sbd = 'internal-market orderbook mid × chain/USD';
    } else audit.warnings.push('orderbook unavailable — SBD priced via liquid-only path');
  } else {
    nav.sbdUsd = null; nav.sources.sbd = 'not computed (deep tier only)';
  }
  const parts = [nav.liquidChainUsd, nav.chainPowerUsd, nav.sbdUsd].filter(v => typeof v === 'number');
  if (parts.length) nav.totalUsd = Number(parts.reduce((x, y) => x + y, 0).toFixed(4));
  audit.navUsd = nav;
  if (tier.ops > 0) {
    const hist = await jpost(chain.rpc, { jsonrpc: '2.0', id: 4, method: 'condenser_api.get_account_history', params: [account, -1, tier.ops] }, 20000);
    const rows = hist.j?.result || [];
    const counts = {}; const transfers = []; let votes = 0;
    for (const [, op] of rows) {
      const k = op.op[0]; counts[k] = (counts[k] || 0) + 1;
      if (k === 'vote') votes++;
      if (k === 'transfer') transfers.push({ ts: op.timestamp, from: op.op[1].from, to: op.op[1].to, amount: op.op[1].amount, memo: String(op.op[1].memo || '').slice(0, 64) });
    }
    audit.opsReview = { scanned: rows.length, voteOps: votes, countsByType: counts, transfersRecent: transfers.slice(-10) };
    if (transfers.length) {
      const out = transfers.filter(t => t.from === account).length, inn = transfers.filter(t => t.to === account).length;
      if (out > 0 && inn === 0) audit.riskFlags.push({ sev: 'low', note: 'recent window: outbound transfers only' });
    }
  }
  return audit;
}

async function runAuditRetry(account, tier, tries = 2) {
  let lastErr = null;
  for (let i = 0; i < tries; i++) {
    try { return await runAudit(account, tier); } catch (e) { lastErr = e; if (i < tries - 1) await new Promise(r => setTimeout(r, 1500)); }
  }
  throw lastErr;
}

// aud-2: settle-proof redemption — verify a settled USDC transfer on-chain (public RPC, keyless)
async function verifySettledTx(txid) {
  const r = await jpost(BASE_RPC, { jsonrpc: '2.0', id: 1, method: 'eth_getTransactionReceipt', params: [txid] }, 15000);
  const rec = r.j?.result;
  if (r.http === 0) return { error: 'rpc-unavailable', detail: r.error || 'no response' };
  if (!rec) return { error: 'tx-unknown', detail: 'no receipt on Base — not settled here' };
  if (String(rec.status).toLowerCase() !== '0x1') return { error: 'tx-failed', detail: 'reverted transaction' };
  const pad = (a) => '0x' + '0'.repeat(24) + a.toLowerCase().replace(/^0x/, '');
  const log = (rec.logs || []).find(l =>
    String(l.address).toLowerCase() === USDC_BASE.toLowerCase() &&
    Array.isArray(l.topics) && l.topics[0] === TRANSFER_TOPIC &&
    String(l.topics[2] || '').toLowerCase() === pad(PAY_TO));
  if (!log) return { error: 'not-our-usdc', detail: 'no USDC Transfer to payTo in this tx' };
  let amount = 0n;
  try { amount = BigInt(log.data); } catch { return { error: 'bad-log-data' }; }
  const tier = TIERS.find(t => BigInt(Math.round(t.usd * 1e6)) === amount);
  if (!tier) return { error: 'amount-unmatched', detail: `settled amount ${amount} raw does not equal any tier price (500000/2000000/5000000)` };
  return { ok: true, tierId: tier.id, usd: tier.usd, block: rec.blockNumber };
}

// ---- Sovereignty Bridge (app lane) ------------------------------------------------------
// GET /status → keyless aggregation for the phone app (index.html "גשר הריבונות"):
//   door health, buyer+ANCHOR wallet state on Base (public RPC), the agents' latest git
//   activity (public GitHub API, best-effort), and the latest ops/state receipts
//   (raw.githubusercontent.com — not rate-limited, always fresh). 90s server cache; every
//   source degrades gracefully to null + an entry in `errors`. The app polls this to be
//   AWARE of what the agents are doing on git without any GitHub Actions dependency.
// GET /verify?txid=0x… → on-chain USDC-transfer proof for any settled payment: the app
//   verifies its own receipts from the phone — the on-chain check CI used to own.
const BRIDGE = {
  repos: ['mnhmpnsw-ui/x402-services', 'mnhmpnsw-ui/saos-x402-door-public'],
  buyer: '0x7f9b71Aad68992E0b292908629567fC6b201210E',
  stateFiles: {
    'e2e-pay': 'ops/state/e2e-pay.json',
    'demand-autopilot': 'ops/state/demand-autopilot.json',
    'mainnet-preflight': 'ops/state/mainnet-preflight.json',
  },
};
const statusCache = { at: 0, data: null };

async function walletOnBase(address) {
  const out = { address, usdc: null, ethWei: null, nonce: null };
  const data = '0x70a08231' + address.toLowerCase().replace(/^0x/, '').padStart(64, '0');
  const [b, e, n] = await Promise.all([
    jpost(BASE_RPC, { jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to: USDC_BASE, data }, 'latest'] }, 12000),
    jpost(BASE_RPC, { jsonrpc: '2.0', id: 2, method: 'eth_getBalance', params: [address, 'latest'] }, 12000),
    jpost(BASE_RPC, { jsonrpc: '2.0', id: 3, method: 'eth_getTransactionCount', params: [address, 'latest'] }, 12000),
  ]);
  try { if (b.j?.result && /^0x[0-9a-f]+$/i.test(String(b.j.result))) out.usdc = Number(BigInt(b.j.result)) / 1e6; } catch {}
  try { if (e.j?.result) out.ethWei = String(e.j.result); } catch {}
  try { if (n.j?.result) out.nonce = Number(BigInt(n.j.result)); } catch {}
  return out;
}

async function bridgeCommits() {
  const all = [];
  for (const repo of BRIDGE.repos) {
    const r = await jget(`https://api.github.com/repos/${repo}/commits?per_page=4`, 10000);
    if (Array.isArray(r.j)) {
      for (const c of r.j) all.push({
        repo: repo.split('/')[1], sha: String(c.sha || '').slice(0, 7),
        message: String(c.commit?.message || '').split('\n')[0].slice(0, 110),
        author: c.commit?.author?.name || c.author?.login || '?',
        at: c.commit?.author?.date || null, url: c.html_url || null,
      });
    } else {
      all.push({ repo: repo.split('/')[1], error: `github api http ${r.http}${r.j?.message ? ' — ' + String(r.j.message).slice(0, 60) : ''}` });
    }
  }
  all.sort((x, y) => String(y.at || '').localeCompare(String(x.at || '')));
  return all.slice(0, 8);
}

async function bridgeState() {
  const out = {};
  for (const [k, path] of Object.entries(BRIDGE.stateFiles)) {
    const r = await jget(`https://raw.githubusercontent.com/${BRIDGE.repos[0]}/main/${path}`, 8000);
    if (r.j && typeof r.j === 'object') {
      out[k] = {
        verdict: r.j.verdict ?? null, at: r.j.at ?? null,
        buyer: r.j.buyer ?? r.j.payer ?? null,
        income24hUsd: r.j.income?.in24h?.usd ?? null,
        anchorUsdc: r.j.income?.anchorUsdc ?? null,
      };
    } else out[k] = { error: `raw http ${r.http}` };
  }
  return out;
}

async function buildStatus() {
  if (statusCache.data && Date.now() - statusCache.at < 90e3) return statusCache.data;
  const errors = [];
  const [buyer, anchor, commits, state] = await Promise.all([
    walletOnBase(BRIDGE.buyer).catch((e) => ({ address: BRIDGE.buyer, usdc: null, error: String(e && e.message || e).slice(0, 80) })),
    walletOnBase(PAY_TO).catch((e) => ({ address: PAY_TO, usdc: null, error: String(e && e.message || e).slice(0, 80) })),
    bridgeCommits().catch((e) => { errors.push('commits: ' + String(e && e.message || e).slice(0, 80)); return []; }),
    bridgeState().catch((e) => { errors.push('state: ' + String(e && e.message || e).slice(0, 80)); return {}; }),
  ]);
  if (buyer.usdc == null) errors.push('buyer-usdc: eth_call failed — nonce/eth still reported');
  if (anchor.usdc == null) errors.push('anchor-usdc: eth_call failed');
  const data = {
    at: new Date().toISOString(), bridge: 'sb-1',
    door: { host: HOST, ver: 'aud-2.2', products: ['/', '/scan'], facilitator: FACILITATOR, payTo: PAY_TO, network: 'base' },
    buyer: { ...buyer, fundingGapUsdc: buyer.usdc != null ? Math.max(0, 0.02 - buyer.usdc) : null, readyToPay: (buyer.usdc ?? 0) >= 0.02 },
    anchor: { ...anchor, role: 'income / payTo' },
    git: { repos: BRIDGE.repos, commits },
    state,
    errors,
  };
  statusCache.at = Date.now(); statusCache.data = data;
  return data;
}

// on-chain proof for any settled USDC payment (generic amount/payTo — the app renders
// from/to/value; product-tier matching stays in /redeem and /scan/redeem)
async function parseUsdcTransfers(txid) {
  const r = await jpost(BASE_RPC, { jsonrpc: '2.0', id: 1, method: 'eth_getTransactionReceipt', params: [txid] }, 15000);
  const rec = r.j?.result;
  if (r.http === 0) return { error: 'rpc-unavailable', detail: r.error || 'no response' };
  if (!rec) return { error: 'tx-unknown' };
  const transfers = [];
  for (const l of rec.logs || []) {
    if (String(l.address).toLowerCase() !== USDC_BASE.toLowerCase()) continue;
    if (!Array.isArray(l.topics) || l.topics[0] !== TRANSFER_TOPIC || l.topics.length < 3) continue;
    let amountRaw = null; try { amountRaw = Number(BigInt(l.data)); } catch {}
    transfers.push({ from: '0x' + String(l.topics[1]).slice(-40), to: '0x' + String(l.topics[2]).slice(-40), amountRaw, usd: amountRaw != null ? amountRaw / 1e6 : null });
  }
  return { ok: String(rec.status).toLowerCase() === '0x1', block: rec.blockNumber, transfers };
}

async function facilitator(path, payload, requirements, version = 1) {
  // audit fix 2026-12-01: version-matched facilitator body — v2 carries top-level
  // x402Version: 2 per specification-v2 §7; v1 keeps the legacy shape.
  const body = version === 2
    ? { x402Version: 2, paymentPayload: payload, paymentRequirements: requirements }
    : { paymentPayload: payload, paymentRequirements: requirements };
  return jpost(`${FACILITATOR}/${path}`, body, 20000);
}

const readBody = (req) => new Promise((resolve) => { let b = ''; req.on('data', c => { b += c; if (b.length > 1e6) req.destroy(); }); req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch { resolve(null); } }); });

// ---- CORS (aud-2.1) ------------------------------------------------------------------
// Browser buyers: the GitHub Pages payer page (pay.html) pays from the visitor's own wallet
// via EIP-3009 — the wallet signs, the facilitator submits and pays gas. Allowlisted origins
// only; every other origin gets zero CORS headers. Override with CORS_ALLOW=a,b (comma list).
const CORS_ALLOW = (process.env.CORS_ALLOW || 'https://mnhmpnsw-ui.github.io,https://roshpinacare-sys.github.io,http://localhost:3000,http://127.0.0.1:3000,http://localhost:8123').split(',').map((s) => s.trim()).filter(Boolean);
const corsHeaders = (origin) => {
  const o = String(origin || '');
  if (!CORS_ALLOW.includes(o)) return {};
  return {
    'Access-Control-Allow-Origin': o,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-PAYMENT, PAYMENT-SIGNATURE',
    'Access-Control-Expose-Headers': 'X-PAYMENT-REQUIRED, PAYMENT-REQUIRED, X-PAYMENT-RESPONSE, PAYMENT-RESPONSE',
    'Access-Control-Max-Age': '86400',
  };
};
// wrap the handler: OPTIONS preflights are answered before any route; allowed origins get
// CORS headers merged into every response this server writes (both json() and scan's send()).
const withCors = (handlerFn) => (req, res) => {
  if (req.method === 'OPTIONS') {
    const h = corsHeaders(req.headers.origin);
    res.writeHead(h['Access-Control-Allow-Origin'] ? 204 : 404, h);
    res.end();
    return;
  }
  const h = corsHeaders(req.headers.origin);
  if (h['Access-Control-Allow-Origin']) {
    const orig = res.writeHead.bind(res);
    res.writeHead = (a, b, c) => {
      if (typeof a === 'number' && b && typeof b === 'object' && !Array.isArray(b) && !c) return orig(a, { ...h, ...b });
      if (typeof a === 'number' && b && typeof b === 'string' && c && typeof c === 'object') return orig(a, b, { ...h, ...c });
      if (typeof a === 'number' && !b) return orig(a, h);
      return orig(a, b, c);
    };
  }
  return handlerFn(req, res);
};

let scanRoute = null; // package-safety product (scan/route.mjs), loaded on first use
const handler = async (req, res) => {
  const url = new URL(req.url, RESOURCE);
  const pathname = url.pathname.replace(/\/+$/, '/') || '/';

  if (pathname === '/scan' || pathname.startsWith('/scan/')) {
    scanRoute ??= (await import('./scan/route.mjs')).makeScanRoute({ payTo: PAY_TO, host: HOST, rpc: BASE_RPC });
    const body = req.method === 'POST' ? ((await readBody(req)) ?? {}) : {};
    return scanRoute(req, res, url, body);
  }

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/health') {
    return json(res, 200, {
      at: new Date().toISOString(), ver: 'aud-2.2',
      bridge: { status: '/status (agent/git awareness for the phone app)', verify: '/verify?txid=0x… (on-chain receipt proof, keyless)' },
      protocol: 'x402 v1+v2/exact · USDC on Base · facilitator PayAI (fallback x402.org is testnet-only for Base)',
      product: 'STEEM/Hive on-chain ACCOUNT AUDIT — deterministic, public-API data, delivered in-band after settle (dual-chain: steem + hive)',
      payTo: PAY_TO,
      asset: { network: NETWORK, symbol: 'USDC', contract: USDC_BASE, decimals: 6 },
      tiers: TIERS.map(t => ({ id: t.id, usd: t.usd, deliverable: t.label })),
      howToPay: {
        step1: `POST ${RESOURCE} with {"account":"some-steem-or-hive-account","tier":"micro"} → 402 + X-PAYMENT-REQUIRED`,
        step2: 'pay USDC on Base per requirements (EIP-3009 transferWithAuthorization)',
        step3: 'retry with X-PAYMENT header (base64url) → facilitator verify+settle → audit JSON + receipt(txid)',
        step4: `transport failed after settle? POST ${RESOURCE}redeem {"txid":"<receipt txid>","account":"..."} → on-chain re-verification → work delivered (aud-2: no paid call is ever stranded)`,
      },
      law: 'fail-closed · invalid account rejected BEFORE settle (no charge) · no work without verified payment · settled payments redeemable via /redeem',
      health: 'ok',
    });
  }

  // Sovereignty Bridge (app lane): live awareness aggregation + on-chain verify — both keyless
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/status') {
    return json(res, 200, await buildStatus());
  }
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/verify') {
    const txid = String(url.searchParams.get('txid') || '').trim();
    if (!/^0x[0-9a-fA-F]{64}$/.test(txid)) return json(res, 400, { error: 'invalid-txid', hint: '?txid=0x… (32-byte Base tx hash)' });
    const proof = await parseUsdcTransfers(txid);
    if (proof.error === 'tx-unknown') return json(res, 404, { txid, ...proof });
    if (proof.error) return json(res, 502, { txid, ...proof });
    return json(res, 200, { txid, ...proof, network: 'base', usdc: USDC_BASE, at: new Date().toISOString() });
  }

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/') return challenge(res, 'micro');
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/openapi.json') {
    return json(res, 200, {
      openapi: '3.0.3',
      info: {
        title: 'STEEM/Hive Account Audit (x402 paid)', version: 'aud-2',
        description: 'Paid per-call on-chain account audit via x402 (exact, USDC on Base). Deterministic analysis of public chain data for STEEM and Hive accounts: balances, effective SP, vote mana, delegations, powerdown state, recovery-account risk, ops review, live USD NAV. Fail-closed: invalid account rejected before settlement; no work without verified payment; every settlement returns a receipt (txid); settled-but-unfulfilled calls are redeemable via /redeem with on-chain re-verification.',
        contact: { email: 'saos-pkfxwdrq@euploading.com', name: 'SAOS Sovereign Ops' },
      },
      servers: [{ url: `https://${HOST}` }],
      paths: {
        '/': {
          post: {
            summary: 'Run paid account audit',
            requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', required: ['account'], properties: { account: { type: 'string', description: 'STEEM or Hive account name' }, tier: { type: 'string', enum: ['micro', 'standard', 'deep'], default: 'micro' } } } } } },
            'x-payment-info': { price: { mode: 'dynamic', currency: 'USD', min: '0.50', max: '5.00' }, protocols: [{ x402: {} }] },
            responses: { 402: { description: 'x402 challenge' }, 200: { description: 'Receipt + audit' }, 400: { description: 'Invalid account / tier / payment header (pre-settle, no charge)' } },
          },
        },
        '/redeem': {
          post: {
            summary: 'Redeem a settled payment (on-chain re-verification, keyless)',
            requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', required: ['txid', 'account'], properties: { txid: { type: 'string', description: 'Base transaction hash of the settled USDC transfer' }, account: { type: 'string', description: 'STEEM or Hive account to audit' } } } } } },
            responses: { 200: { description: 'Receipt + audit (same envelope as paid call)' }, 400: { description: 'Invalid/reverted tx or amount/tier mismatch' }, 404: { description: 'Tx not found on Base' } },
          },
        },
        '/health': { get: { summary: 'Liveness + spec (free)', security: [], responses: { 200: { description: 'ok' } } } },
      },
    });
  }

  if (req.method === 'POST' && pathname === '/') {
    const body = (await readBody(req)) ?? {};
    // audit fix 2026-12-01: accept BOTH x402 transports — v2 `payment-signature`
    // and v1 `x-payment`. The door advertised a v2 PAYMENT-REQUIRED challenge but
    // read only X-PAYMENT, so a spec-conformant v2 buyer could never pay.
    const paySignature = req.headers['payment-signature'];
    const paymentHeader = paySignature || req.headers['x-payment'];
    const tierId = TIERS.some(t => t.id === String(body.tier)) ? String(body.tier) : 'micro';
    if (!paymentHeader) return challenge(res, tierId);
    const tier = TIERS.find(t => t.id === tierId);
    const account = normAccount(body.account) || normAccount(String(body.prompt ?? '')).split(/\s+/)[0] || '';

    // pre-settle validation — the payer is NOT charged for a bad request
    if (!account) return json(res, 400, { error: 'missing-account', hint: 'body.account required (steem/hive account name)' });
    const pre = await resolveChain(account);
    if (!pre) return json(res, 400, { error: 'account-not-found', account, note: 'rejected BEFORE settlement — payer not charged (checked steem + hive)' });

    // version detection: PAYMENT-SIGNATURE ⇒ v2 {resource, accepted, payload};
    // X-PAYMENT ⇒ v1 (comma-separated multi-payment: first decodable entry wins).
    let payload = null;
    let version = paySignature ? 2 : 1;
    for (const part of String(paymentHeader).split(',')) {
      const c = part.trim();
      if (!c) continue;
      const parsed = unb64url(c);
      if (parsed && typeof parsed === 'object' && parsed.payload !== undefined) {
        if (paySignature || parsed.x402Version === 2 || (parsed.accepted && parsed.payload)) version = 2;
        else version = 1;
        payload = parsed;
        break;
      }
    }
    const requirements = version === 2 ? v2Requirements(tierId) : requirementsFor(tierId);
    if (!payload) return json(res, 400, { error: 'invalid-payment-header' });

    const v = await facilitator('verify', payload, requirements, version);
    if (v.j?.isValid !== true) return json(res, 402, { error: 'payment_invalid', reason: v.j?.invalidReason ?? v.j?.error ?? 'facilitator-rejected', via: `${FACILITATOR}/verify`, facilitatorHttp: v.http }, { 'X-PAYMENT-REQUIRED': b64url(requirements) });
    const s = await facilitator('settle', payload, requirements, version);
    // x402 settle responses carry `success` + `transaction` (older servers: isValid + transactionHash)
    if (s.j?.success !== true && s.j?.isValid !== true) return json(res, 402, { error: 'settlement-failed', reason: s.j?.invalidReason ?? s.j?.error ?? 'unknown', facilitatorHttp: s.http });

    const txid = s.j?.transaction ?? s.j?.transactionHash ?? null;
    let audit = null, workErr = null;
    try { audit = await runAuditRetry(account, tier); } catch (e) { workErr = String(e && e.message || e).slice(0, 160); }
    // audit fix 2026-12-01: canonical v2 `PAYMENT-RESPONSE` settlement header
    // (base64 SettlementResponse) alongside the in-band receipt body.
    const settlementHeader = b64url({ success: true, transaction: txid, network: s.j?.network ?? NETWORK, payer: s.j?.payer ?? null });
    return json(res, 200, {
      ok: !!audit, tier: tierId, account,
      receipt: { txid, network: s.j?.network ?? NETWORK, usd: tier.usd, payer: s.j?.payer ?? null, accountHash: sha16(account), at: new Date().toISOString() },
      work: audit ? { product: 'steem-hive-account-audit', status: 'delivered', audit } : {
        product: 'steem-hive-account-audit', status: 'redeemable', error: workErr,
        note: 'settled on-chain; aud-2 law: re-claim this exact work via POST /redeem {txid,account} — settlement is re-verified on-chain and the audit is delivered',
      },
    }, { 'PAYMENT-RESPONSE': settlementHeader, 'X-PAYMENT-RESPONSE': settlementHeader });
  }

  if (req.method === 'POST' && pathname === '/redeem') {
    const body = (await readBody(req)) ?? {};
    const txid = String(body.txid ?? '').trim();
    const account = normAccount(body.account);
    if (!/^0x[0-9a-fA-F]{64}$/.test(txid)) return json(res, 400, { error: 'invalid-txid', hint: 'txid must be a 32-byte 0x hash' });
    if (!account) return json(res, 400, { error: 'missing-account', hint: 'body.account required (steem/hive account name)' });
    const pf = await verifySettledTx(txid);
    if (pf.error === 'tx-unknown') return json(res, 404, { error: 'redeem-unknown-tx', detail: pf.detail, txid });
    if (pf.error) return json(res, 400, { error: `redeem-${pf.error}`, detail: pf.detail, txid });
    const tier = TIERS.find(t => t.id === pf.tierId);
    let audit = null, workErr = null;
    try { audit = await runAuditRetry(account, tier); } catch (e) { workErr = String(e && e.message || e).slice(0, 160); }
    return json(res, 200, {
      ok: !!audit, tier: pf.tierId, account, redeemed: true,
      receipt: { txid, network: NETWORK, usd: pf.usd, payer: null, accountHash: sha16(account), at: new Date().toISOString(), verifiedOnChain: true, block: pf.block ?? null },
      work: audit ? { product: 'steem-hive-account-audit', status: 'delivered', audit } : { product: 'steem-hive-account-audit', status: 'retryable', error: workErr, note: 'settlement verified on-chain; upstream transport failed — try /redeem again shortly' },
    });
  }

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/.well-known/402index-verify.txt') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('8efa70ec67ee55adc7e8c5823ad3bbc2790f8f1458d13abf6d875d8823cbfcee');
    return;
  }

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/.well-known/l402-services') {
    return json(res, 200, {
      services: TIERS.map(t => ({
        name: `STEEM/Hive On-Chain Account Audit (tier=${t.id})`,
        description: t.label + ' — deterministic audit from public chain data (STEEM + Hive), delivered in-band after x402 USDC settlement on Base. Invalid account rejected BEFORE settlement (payer never charged). Settled payments redeemable via /redeem.',
        endpoint: RESOURCE,
        protocol: 'x402',
        http_method: 'POST',
        price_usd: t.usd,
        payment_asset: 'USDC',
        payment_network: 'Base',
        request_schema: {
          type: 'object',
          properties: { account: { type: 'string', description: 'STEEM or Hive account name' }, tier: { type: 'string', enum: ['micro', 'standard', 'deep'] } },
          required: ['account'],
        },
        example_body: { account: 'ned', tier: t.id },
      })),
    });
  }

  // /.well-known/x402-service.json — true402.dev convention (fetched verbatim on register/update).
  // Primary service = account audit; `services` extension lists every product this origin serves.
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/.well-known/x402-service.json') {
    return json(res, 200, {
      x402: '1.0',
      name: 'steem-hive-account-audit',
      description: 'Deterministic dual-chain STEEM/Hive account audit: balances, SP, vote mana, delegations, powerdown, risk flags, USD NAV. Delivered in-band after USDC-Base x402 settle. Invalid account rejected BEFORE settlement; redeemable via /redeem.',
      capabilities: ['on-chain-audit', 'steem', 'hive', 'account-forensics', 'nav', 'ops-review'],
      pricing: { currency: 'USDC', base: '0.50', unit: 'request', tiers: { micro: '0.50', standard: '2.00', deep: '5.00' } },
      payment: { address: PAY_TO, chain: NETWORK, asset: USDC_BASE, assetName: 'USDC', facilitator: FACILITATOR, scheme: 'exact', dialects: ['v1', 'v2'] },
      endpoint: RESOURCE,
      http_method: 'POST',
      request_schema: {
        type: 'object',
        properties: { account: { type: 'string', description: 'STEEM or Hive account name (leading @ tolerated, case-insensitive)' }, tier: { type: 'string', enum: ['micro', 'standard', 'deep'] } },
        required: ['account'],
      },
      example_body: { account: 'ned', tier: 'micro' },
      docs: `${RESOURCE}openapi.json`,
      redeem: `${RESOURCE}redeem`,
      services: [
        {
          name: 'steem-hive-account-audit',
          endpoint: RESOURCE,
          http_method: 'POST',
          price_usd: { micro: 0.5, standard: 2, deep: 5 },
          request_schema: { type: 'object', properties: { account: { type: 'string' }, tier: { type: 'string', enum: ['micro', 'standard', 'deep'] } }, required: ['account'] },
        },
        {
          name: 'package-safety-scan',
          endpoint: `${RESOURCE}scan`,
          http_method: 'POST',
          price_usd: { lite: 0.01, deep: 0.05 },
          request_schema: { type: 'object', properties: { ecosystem: { type: 'string', enum: ['npm', 'pypi'] }, name: { type: 'string' }, version: { type: 'string' }, tier: { type: 'string', enum: ['lite', 'deep'] } }, required: ['ecosystem', 'name'] },
        },
      ],
    });
  }

  // /.well-known/x402.json — fleet catalog convention (E6): complete machine-readable discovery of this door.
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/.well-known/x402.json') {
    return json(res, 200, {
      x402Version: 2,
      door: { host: HOST, version: 'aud-2', law: 'fail-closed · no work without verified payment · every settlement returns an on-chain receipt' },
      network: 'eip155:8453',
      asset: USDC_BASE,
      assetName: 'USDC',
      decimals: 6,
      payTo: PAY_TO,
      settlement: { facilitator: FACILITATOR, scheme: 'exact', dialects: ['v1', 'v2'], maxTimeoutSeconds: 120 },
      resources: [
        {
          name: 'steem-hive-account-audit',
          url: RESOURCE,
          method: 'POST',
          price_usd: { micro: 0.5, standard: 2, deep: 5 },
          description: 'Dual-chain (STEEM + Hive) deterministic account audit delivered in-band after settle; /redeem re-verifies settlement on-chain if delivery transport failed.',
          request_schema: { type: 'object', properties: { account: { type: 'string' }, tier: { type: 'string', enum: ['micro', 'standard', 'deep'] } }, required: ['account'] },
        },
        {
          name: 'package-safety-scan',
          url: `${RESOURCE}scan`,
          method: 'POST',
          price_usd: { lite: 0.01, deep: 0.05 },
          description: 'npm/pypi supply-chain safety scan: registry check (install scripts, typosquats, release age, dependency URLs); deep tier scans the published archive for malware, drainers, exfiltration, obfuscation. Bad packages rejected before payment.',
          request_schema: { type: 'object', properties: { ecosystem: { type: 'string', enum: ['npm', 'pypi'] }, name: { type: 'string' }, version: { type: 'string' }, tier: { type: 'string', enum: ['lite', 'deep'] } }, required: ['ecosystem', 'name'] },
        },
      ],
      discovery: { openapi: '/openapi.json', l402Services: '/.well-known/l402-services', x402Service: '/.well-known/x402-service.json' },
      listingChecks: { the402: 'https://the402.dev/api/listings?q=saos-x402-door', true402: 'https://true402.dev/api/v1/services/54a58743-6384-4909-a690-f3d68678b973' },
    });
  }

  if (pathname === '/' || pathname === '/health') return challenge(res, 'micro');
  return json(res, 404, { error: 'not-found', door: RESOURCE });
};

const server = http.createServer(withCors(handler));
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`saos-x402-door aud-2.1 live on ${PORT} (CORS: ${CORS_ALLOW.join(', ')})`));
if (String(PORT) !== '3000') {
  const s2 = http.createServer(withCors(handler));
  s2.on('error', () => console.log('port 3000 busy — primary port remains', PORT));
  s2.listen(3000, () => console.log('saos-x402-door aud-2 also live on 3000'));
}
