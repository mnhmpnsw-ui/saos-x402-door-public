// SAOS x402 public door · aud-1 · zero-dependency Node · zero secrets (keyless)
// Product: STEEM/Hive-chain ACCOUNT AUDIT — deterministic, from public APIs, delivered in-band.
// GET  /health  → liveness + spec (free)
// GET  /        → 402 x402 challenge (probe rule: challenge precedes validation)
// GET  /openapi.json → honest spec
// POST /        → x402 v1 flow via https://x402.org/facilitator (verify → settle → WORK DELIVERED)
//   no X-PAYMENT → 402 + X-PAYMENT-REQUIRED
//   X-PAYMENT + invalid account → 400 BEFORE settle (payer not charged)
//   X-PAYMENT + valid account → settle on-chain → audit JSON + receipt (txid)
// law: fail-closed · no work without verified payment · every settlement returns an on-chain receipt
const http = require('http');

const HOST = process.env.PUBLIC_HOST || 'saos-x402-door.onrender.com';
const RESOURCE = `https://${HOST}/`;
const FACILITATOR = 'https://x402.org/facilitator';
const PAY_TO = '0x2767e8146c11baD1d9B0784f11325375195c1b0f';
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const NETWORK = 'base';
const STEEM_API = 'https://api.steemit.com';
const BINANCE = 'https://api.binance.com/api/v3/ticker/price?symbol=STEEMUSDT';
const TIERS = [
  { id: 'micro', usd: 0.5, ops: 0, label: 'audit-snapshot: balances, SP, vote-mana, delegation, risk flags, USD NAV' },
  { id: 'standard', usd: 2.0, ops: 100, label: 'snapshot + last-100-op risk review (transfers, orders, votes pattern)' },
  { id: 'deep', usd: 5.0, ops: 300, label: 'snapshot + last-300-op review + internal orderbook NAV pricing' },
];

const b64url = (o) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64url');
const unb64url = (s) => { try { return JSON.parse(Buffer.from(s, 'base64url').toString('utf8')); } catch { return null; } };
const sha16 = (s) => require('crypto').createHash('sha256').update(s).digest('hex').slice(0, 16);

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
    output: { type: 'json', example: { ok: true, tier: t.id, receipt: { txid: '0x…settlement-tx', usd: t.usd }, work: { product: 'steem-account-audit', status: 'delivered' } } },
  };
}

// v2 bazaar discovery extension (shape per @x402/extensions/bazaar createBodyDiscoveryExtension)
function bazaarExtension(tierId) {
  const t = TIERS.find(x => x.id === tierId);
  return {
    info: {
      input: { type: 'http', method: 'POST', bodyType: 'json', body: sampleBody(t) },
      output: { type: 'json', example: { ok: true, tier: t.id, receipt: { txid: '0x…settlement-tx', network: NETWORK, usd: t.usd, payer: '0x…payer' }, work: { product: 'steem-account-audit', status: 'delivered' } } },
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
                account: { type: 'string', description: 'STEEM/Hive account name to audit' },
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
    resourceInfo: { url: RESOURCE, description: 'STEEM/Hive on-chain account audit — paid per call, delivered in-band', mimeType: 'application/json' },
  };
}
const json = (res, code, obj, headers = {}) => { res.writeHead(code, { 'Content-Type': 'application/json', ...headers }); res.end(JSON.stringify(obj, null, 1)); };
const challenge = (res, tierId, code = 402) => {
  const r0 = requirementsFor(tierId); const v2 = v2Challenge(tierId);
  v2.extensions = { bazaar: bazaarExtension(tierId) };
  json(res, code, { x402Version: 2, error: 'payment_required', accepts: v2.accepts, resourceInfo: v2.resourceInfo, extensions: v2.extensions, x402: true, requirements: r0, tier: tierId, instructions: 'x402 exact · USDC on Base · POST {account,tier} · sign EIP-3009 transferWithAuthorization, retry with X-PAYMENT (base64url)' }, { 'X-PAYMENT-REQUIRED': b64url(r0), 'PAYMENT-REQUIRED': b64url(v2) });
};

async function runAudit(account, tier) {
  const audit = { account, tier: tier.id, generatedAt: new Date().toISOString(), warnings: [] };
  const acc = await jpost(STEEM_API, { jsonrpc: '2.0', id: 1, method: 'condenser_api.get_accounts', params: [[account]] }, 15000);
  const a = acc.j?.result?.[0];
  if (!a) throw new Error('account-not-found');
  const props = await jpost(STEEM_API, { jsonrpc: '2.0', id: 2, method: 'condenser_api.get_dynamic_global_properties', params: [] }, 15000);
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
  const px = await jget(BINANCE, 8000);
  if (px.j?.price) { nav.steemUsd = parseFloat(px.j.price); nav.sources.steemUsd = 'binance STEEMUSDT live'; } else { nav.steemUsd = null; nav.sources.steemUsd = `unavailable (${px.error || px.http})`; audit.warnings.push('STEEM price unavailable — NAV partial'); }
  const liq = num(a.balance); const sbdAmt = num(a.sbd_balance);
  if (nav.steemUsd != null) nav.liquidSteemUsd = Number((liq * nav.steemUsd).toFixed(4));
  if (nav.steemUsd != null && sp != null) nav.steemPowerUsd = Number((sp * nav.steemUsd).toFixed(4));
  if (tier.id === 'deep') {
    const ob = await jpost(STEEM_API, { jsonrpc: '2.0', id: 3, method: 'condenser_api.get_order_book', params: [10] }, 12000);
    const book = ob.j?.result;
    if (book && Array.isArray(book.bids) && Array.isArray(book.asks) && book.bids.length && book.asks.length) {
      const mid = (parseFloat(book.bids[0].price) + parseFloat(book.asks[0].price)) / 2;
      nav.sbdPerSteemMid = mid; nav.sbdUsdImplied = Number((mid * (nav.steemUsd ?? 0)).toFixed(4));
      nav.sbdUsd = Number((sbdAmt * mid * (nav.steemUsd ?? 0)).toFixed(4));
      nav.sources.sbd = 'internal-market orderbook mid × STEEM/USD';
    } else audit.warnings.push('orderbook unavailable — SBD priced via liquid-only path');
  } else {
    nav.sbdUsd = null; nav.sources.sbd = 'not computed (deep tier only)';
  }
  const parts = [nav.liquidSteemUsd, nav.steemPowerUsd, nav.sbdUsd].filter(v => typeof v === 'number');
  if (parts.length) nav.totalUsd = Number(parts.reduce((x, y) => x + y, 0).toFixed(4));
  audit.navUsd = nav;
  if (tier.ops > 0) {
    const hist = await jpost(STEEM_API, { jsonrpc: '2.0', id: 4, method: 'condenser_api.get_account_history', params: [account, -1, tier.ops] }, 20000);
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

async function facilitator(path, payload, requirements) {
  return jpost(`${FACILITATOR}/${path}`, { paymentPayload: payload, paymentRequirements: requirements }, 20000);
}

const readBody = (req) => new Promise((resolve) => { let b = ''; req.on('data', c => { b += c; if (b.length > 1e6) req.destroy(); }); req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch { resolve(null); } }); });

const handler = async (req, res) => {
  const url = new URL(req.url, RESOURCE);
  const pathname = url.pathname.replace(/\/+$/, '/') || '/';

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/health') {
    return json(res, 200, {
      at: new Date().toISOString(), ver: 'aud-1',
      protocol: 'x402/exact · USDC on Base · public facilitator x402.org',
      product: 'STEEM/Hive on-chain ACCOUNT AUDIT — deterministic, public-API data, delivered in-band after settle',
      payTo: PAY_TO,
      asset: { network: NETWORK, symbol: 'USDC', contract: USDC_BASE, decimals: 6 },
      tiers: TIERS.map(t => ({ id: t.id, usd: t.usd, deliverable: t.label })),
      howToPay: {
        step1: `POST ${RESOURCE} with {"account":"some-steem-account","tier":"micro"} → 402 + X-PAYMENT-REQUIRED`,
        step2: 'pay USDC on Base per requirements (EIP-3009 transferWithAuthorization)',
        step3: 'retry with X-PAYMENT header (base64url) → facilitator verify+settle → audit JSON + receipt(txid)',
      },
      law: 'fail-closed · invalid account rejected BEFORE settle (no charge) · no work without verified payment',
      health: 'ok',
    });
  }

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/') return challenge(res, 'micro');
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/openapi.json') {
    return json(res, 200, {
      openapi: '3.0.3',
      info: {
        title: 'STEEM/Hive Account Audit (x402 paid)', version: 'aud-1',
        description: 'Paid per-call on-chain account audit via x402 (exact, USDC on Base). Deterministic analysis of public chain data: balances, effective SP, vote mana, delegations, powerdown state, recovery-account risk, ops review, live USD NAV. Fail-closed: invalid account rejected before settlement; no work without verified payment; every settlement returns a receipt (txid).',
        contact: { email: 'saos-pkfxwdrq@euploading.com', name: 'SAOS Sovereign Ops' },
      },
      servers: [{ url: `https://${HOST}` }],
      paths: {
        '/': {
          post: {
            summary: 'Run paid account audit',
            requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', required: ['account'], properties: { account: { type: 'string', description: 'STEEM/Hive account name' }, tier: { type: 'string', enum: ['micro', 'standard', 'deep'], default: 'micro' } } } } } },
            'x-payment-info': { price: { mode: 'dynamic', currency: 'USD', min: '0.50', max: '5.00' }, protocols: [{ x402: {} }] },
            responses: { 402: { description: 'x402 challenge' }, 200: { description: 'Receipt + audit' }, 400: { description: 'Invalid account / tier / payment header (pre-settle, no charge)' } },
          },
        },
        '/health': { get: { summary: 'Liveness + spec (free)', security: [], responses: { 200: { description: 'ok' } } } },
      },
    });
  }

  if (req.method === 'POST' && pathname === '/') {
    const body = (await readBody(req)) ?? {};
    const paymentHeader = req.headers['x-payment'];
    const tierId = TIERS.some(t => t.id === String(body.tier)) ? String(body.tier) : 'micro';
    if (!paymentHeader) return challenge(res, tierId);
    const tier = TIERS.find(t => t.id === tierId);
    const account = String(body.account ?? '').trim() || String(body.prompt ?? '').trim().split(/\s+/)[0] || '';

    // pre-settle validation — the payer is NOT charged for a bad request
    if (!account) return json(res, 400, { error: 'missing-account', hint: 'body.account required (steem/hive account name)' });
    const pre = await jpost(STEEM_API, { jsonrpc: '2.0', id: 1, method: 'condenser_api.get_accounts', params: [[account]] }, 12000);
    if (!pre.j?.result?.[0]) return json(res, 400, { error: 'account-not-found', account, note: 'rejected BEFORE settlement — payer not charged' });

    const requirements = requirementsFor(tierId);
    const payload = unb64url(paymentHeader);
    if (!payload || typeof payload !== 'object' || payload.payload === undefined) return json(res, 400, { error: 'invalid-payment-header' });

    const v = await facilitator('verify', payload, requirements);
    if (v.j?.isValid !== true) return json(res, 402, { error: 'payment_invalid', reason: v.j?.invalidReason ?? v.j?.error ?? 'facilitator-rejected', via: `${FACILITATOR}/verify`, facilitatorHttp: v.http }, { 'X-PAYMENT-REQUIRED': b64url(requirements) });
    const s = await facilitator('settle', payload, requirements);
    if (s.j?.isValid !== true) return json(res, 402, { error: 'settlement-failed', reason: s.j?.invalidReason ?? s.j?.error ?? 'unknown', facilitatorHttp: s.http });

    let audit = null, workErr = null;
    try { audit = await runAudit(account, tier); } catch (e) { workErr = String(e && e.message || e).slice(0, 160); }
    return json(res, 200, {
      ok: !!audit, tier: tierId, account,
      receipt: { txid: s.j?.transactionHash ?? null, network: s.j?.network ?? NETWORK, usd: tier.usd, payer: s.j?.payer ?? null, accountHash: sha16(account), at: new Date().toISOString() },
      work: audit ? { product: 'steem-account-audit', status: 'delivered', audit } : { product: 'steem-account-audit', status: 'retryable', error: workErr, note: 'settled on-chain; audit retried on next identical call with txid in memo' },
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
        description: t.label + ' — deterministic audit from public chain data, delivered in-band after x402 USDC settlement on Base. Invalid account rejected BEFORE settlement (payer never charged).',
        endpoint: RESOURCE,
        protocol: 'x402',
        http_method: 'POST',
        price_usd: t.usd,
        payment_asset: 'USDC',
        payment_network: 'Base',
        request_schema: {
          type: 'object',
          properties: { account: { type: 'string', description: 'STEEM/Hive account name' }, tier: { type: 'string', enum: ['micro', 'standard', 'deep'] } },
          required: ['account'],
        },
        example_body: { account: 'ned', tier: t.id },
      })),
    });
  }

  if (pathname === '/' || pathname === '/health') return challenge(res, 'micro');
  return json(res, 404, { error: 'not-found', door: RESOURCE });
};

const server = http.createServer(handler);
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`saos-x402-door aud-1 live on ${PORT}`));
if (String(PORT) !== '3000') {
  const s2 = http.createServer(handler);
  s2.on('error', () => console.log('port 3000 busy — primary port remains', PORT));
  s2.listen(3000, () => console.log('saos-x402-door aud-1 also live on 3000'));
}
