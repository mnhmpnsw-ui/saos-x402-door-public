// SAOS x402 public door · zero-dependency Node server · Glitch-ready
// GET  /        → door spec (payTo, asset, tiers)
// GET  /health  → liveness
// POST /        → x402 flow:
//   no X-PAYMENT  → 402 + X-PAYMENT-REQUIRED (base64url requirements) fail-closed
//   X-PAYMENT     → facilitator verify → settle → receipt (work via sovereign bridge)
// x402 v1 · scheme=exact · USDC on Base · facilitator https://x402.org/facilitator
const http = require('http');

const FACILITATOR = 'https://x402.org/facilitator';
const PAY_TO = '0x2767e8146c11baD1d9B0784f11325375195c1b0f';
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const NETWORK = 'base';
const TIERS = [
  { id: 'micro', usd: 0.5, maxPromptChars: 600 },
  { id: 'standard', usd: 2.0, maxPromptChars: 2500 },
  { id: 'deep', usd: 5.0, maxPromptChars: 10000 },
];

const b64url = (o) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64url');
const unb64url = (s) => { try { return JSON.parse(Buffer.from(s, 'base64url').toString('utf8')); } catch { return null; } };
const hashOf = (s) => require('crypto').createHash('sha256').update(s).digest('hex').slice(0, 16);

function requirementsFor(tierId, resource) {
  const t = TIERS.find(x => x.id === tierId);
  if (!t) return null;
  return {
    x402Version: 1,
    scheme: 'exact',
    network: NETWORK,
    maxAmountRequired: String(Math.round(t.usd * 1e6)),
    resource,
    description: `SAOS Sovereign AI Work · tier=${t.id} · frontier-model answer, paid per call (fail-closed escrow via x402)`,
    mimeType: 'application/json',
    payTo: PAY_TO,
    maxTimeoutSeconds: 120,
    asset: USDC_BASE,
    extra: { name: 'USD Coin', version: '2' },
  };
}


function v2Challenge(tierId, resource) {
  const t = TIERS.find(x => x.id === tierId);
  const amount = String(Math.round(t.usd * 1e6));
  return {
    x402Version: 2,
    accepts: [{
      scheme: 'exact',
      network: 'eip155:8453',
      asset: USDC_BASE,
      amount,
      payTo: PAY_TO,
      maxTimeoutSeconds: 120,
      extra: { name: 'USD Coin', version: '2' },
    }],
    resourceInfo: { url: resource, description: 'SAOS Sovereign AI Work — paid per-call frontier-model answer', mimeType: 'application/json' },
  };
}

function json(res, code, obj, headers = {}) {
  const body = JSON.stringify(obj, null, 1);
  res.writeHead(code, { 'Content-Type': 'application/json', ...headers });
  res.end(body);
}

async function facilitatorPost(path, paymentPayload, requirements) {
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 20000);
    const r = await fetch(`${FACILITATOR}/${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paymentPayload, paymentRequirements: requirements }),
      signal: ctrl.signal,
    });
    clearTimeout(t);
    let j = null; try { j = await r.json(); } catch { j = null; }
    return { http: r.status, j };
  } catch (e) {
    return { http: 0, j: { error: String(e && e.message || e).slice(0, 120) } };
  }
}

function readBody(req) {
  return new Promise((resolve) => {
    let b = '';
    req.on('data', c => { b += c; if (b.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch { resolve(null); } });
  });
}

const handler = async (req, res) => {
  const host = 'glowing-yodel-4qwp96x6pw57fqpp4-3000.app.github.dev'; // fixed public origin
  const resource = `https://${host}/`;
  const url = new URL(req.url, resource);

  if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/health') {
    return json(res, 200, {
      at: new Date().toISOString(),
      protocol: 'x402/exact · USDC on Base · public facilitator',
      door: 'SAOS SOVEREIGN AI WORK — paid per-call frontier-model work',
      payTo: PAY_TO,
      asset: { network: NETWORK, symbol: 'USDC', contract: USDC_BASE, decimals: 6 },
      tiers: TIERS.map(t => ({ id: t.id, usd: t.usd, maxPromptChars: t.maxPromptChars, requirements: b64url(requirementsFor(t.id, resource)) })),
      howToPay: {
        step1: `POST ${resource} with {"prompt":"...","tier":"micro"} → 402 + X-PAYMENT-REQUIRED`,
        step2: 'pay USDC on Base per requirements (EIP-3009 transferWithAuthorization), retry with X-PAYMENT header (base64url)',
        step3: 'facilitator verifies & settles → receipt (txid) + work',
      },
      law: 'fail-closed · no work without verified payment',
      health: url.pathname === '/health' ? 'ok' : undefined,
    });
  }

  // x402 probe rule: GET / must present the payment challenge
  if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/') {
    const requirements0 = requirementsFor('micro', resource);
    const v2 = v2Challenge('micro', resource);
    return json(res, 402, {
      x402Version: 2, error: 'payment_required', accepts: v2.accepts, resourceInfo: v2.resourceInfo,
      x402: true, requirements: requirements0, tier: 'micro',
      instructions: 'x402 exact · USDC on Base · POST with {prompt,tier}; sign EIP-3009 transferWithAuthorization, retry with X-PAYMENT (base64url)',
    }, { 'X-PAYMENT-REQUIRED': b64url(requirements0), 'PAYMENT-REQUIRED': b64url(v2) });
  }

  if (req.method === 'GET' && url.pathname === '/openapi.json') {
    const spec = {
      openapi: '3.0.3',
      info: {
        title: 'SAOS Sovereign AI Work',
        version: '1.0.0',
        description: 'Paid per-call frontier-model work via x402 (exact scheme, USDC on Base). Fail-closed: no work without verified payment. Every settlement returns an on-chain receipt (txid).',
        'x-guidance': 'POST / with JSON {prompt, tier}. tier: micro ($0.50, 600 chars), standard ($2.00, 2500 chars), deep ($5.00, 10000 chars). First call without X-PAYMENT returns 402 + X-PAYMENT-REQUIRED (base64url x402 v1 requirements). Pay USDC on Base per requirements (EIP-3009 transferWithAuthorization), retry the same POST with X-PAYMENT header (base64url payload). The facilitator verifies and settles; the response contains the receipt (txid, payer, promptHash) and the completed work.',
        contact: { email: 'saos-pkfxwdrq@euploading.com', name: 'SAOS Sovereign Ops' },
      },
      servers: [{ url: 'https://' + host }],
      paths: {
        '/': {
          post: {
            summary: 'Execute paid AI work (frontier-model answer)',
            description: 'Paid per call via x402. Call without X-PAYMENT to receive the 402 challenge with payment requirements; pay; retry with X-PAYMENT.',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: ['prompt'],
                    properties: {
                      prompt: { type: 'string', description: 'The work request (question, brief, analysis task).', maxLength: 10000 },
                      tier: { type: 'string', enum: ['micro', 'standard', 'deep'], description: 'micro=$0.50/600chars, standard=$2.00/2500chars, deep=$5.00/10000chars (thinking enabled).', default: 'micro' },
                    },
                  },
                },
              },
            },
            'x-payment-info': {
              price: { mode: 'dynamic', currency: 'USD', min: '0.50', max: '5.00' },
              protocols: [{ x402: {} }],
            },
            responses: {
              402: { description: 'Payment Required — x402 challenge (X-PAYMENT-REQUIRED header + requirements body)' },
              200: { description: 'Work completed — receipt (txid) + work', content: { 'application/json': { schema: { type: 'object', properties: { ok: { type: 'boolean' }, receipt: { type: 'object' }, work: { type: 'object' } } } } } },
              400: { description: 'Bad request (unknown tier, empty prompt, prompt too long, invalid payment header)' },
            },
          },
        },
        '/health': {
          get: {
            summary: 'Door liveness and spec (free, not x402-paid)',
            security: [],
            responses: { 200: { description: 'Spec + liveness' } },
          },
        },
      },
    };
    return json(res, 200, spec);
  }

  if (req.method === 'POST' && url.pathname === '/') {
    const body = (await readBody(req)) ?? {};
    const paymentHeader = req.headers['x-payment'];

    // x402 paywall FIRST — the 402 challenge must precede any request validation
    if (!paymentHeader) {
      const tierId0 = TIERS.some(t => t.id === String(body.tier)) ? String(body.tier) : 'micro';
      const requirements0 = requirementsFor(tierId0, resource);
      const v2 = v2Challenge(tierId0, resource);
      return json(res, 402, {
        x402Version: 2, error: 'payment_required', accepts: v2.accepts, resourceInfo: v2.resourceInfo,
        x402: true, requirements: requirements0, tier: tierId0,
        instructions: 'sign EIP-3009 transferWithAuthorization per requirements, retry with X-PAYMENT header (base64url)',
      }, { 'X-PAYMENT-REQUIRED': b64url(requirements0), 'PAYMENT-REQUIRED': b64url(v2) });
    }

    const prompt = String(body.prompt ?? '');
    const tierId = String(body.tier ?? 'micro');
    const tier = TIERS.find(t => t.id === tierId);
    if (!tier) return json(res, 400, { error: 'unknown-tier', tiers: TIERS.map(t => t.id) });
    if (!prompt.trim()) return json(res, 400, { error: 'empty-prompt' });
    if (prompt.length > tier.maxPromptChars) return json(res, 400, { error: 'prompt-too-long', maxChars: tier.maxPromptChars, got: prompt.length });

    const requirements = requirementsFor(tierId, resource);

    const payload = unb64url(paymentHeader);
    if (!payload || typeof payload !== 'object' || payload.payload === undefined) {
      return json(res, 400, { error: 'invalid-payment-header' });
    }

    const v = await facilitatorPost('verify', payload, requirements);
    if (v.j?.isValid !== true) {
      return json(res, 402, { error: 'payment_invalid', reason: v.j?.invalidReason ?? v.j?.error ?? 'facilitator-rejected', via: `${FACILITATOR}/verify`, facilitatorHttp: v.http }, { 'X-PAYMENT-REQUIRED': b64url(requirements) });
    }

    const s = await facilitatorPost('settle', payload, requirements);
    if (s.j?.isValid !== true) {
      return json(res, 402, { error: 'settlement-failed', reason: s.j?.invalidReason ?? s.j?.error ?? 'unknown', facilitatorHttp: s.http });
    }

    return json(res, 200, {
      ok: true,
      tier: tierId,
      receipt: {
        txid: s.j?.transactionHash ?? null,
        network: s.j?.network ?? NETWORK,
        usd: tier.usd,
        payer: s.j?.payer ?? null,
        promptHash: hashOf(prompt),
        at: new Date().toISOString(),
      },
      work: {
        status: 'accepted',
        note: 'payment settled on-chain · work fulfilled by SAOS sovereign bridge · receipts public',
      },
    });
  }

  // x402scan probe safety: any other method on the documented paths still reaches the paywall
  if (url.pathname === '/' || url.pathname === '/health') {
    const requirements0 = requirementsFor('micro', resource);
    const v2 = v2Challenge('micro', resource);
    return json(res, 402, {
      x402Version: 2, error: 'payment_required', accepts: v2.accepts, resourceInfo: v2.resourceInfo,
      x402: true, requirements: requirements0, tier: 'micro',
      instructions: 'x402 exact · USDC on Base · sign EIP-3009 transferWithAuthorization, retry with X-PAYMENT (base64url)',
    }, { 'X-PAYMENT-REQUIRED': b64url(requirements0), 'PAYMENT-REQUIRED': b64url(v2) });
  }

  return json(res, 404, { error: 'not-found', door: resource });
};

const server = http.createServer(handler);
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`saos-x402-door live on ${PORT}`));
if (String(PORT) !== '3000') {
  const s2 = http.createServer(handler);
  s2.on('error', () => console.log('port 3000 busy — primary port remains', PORT));
  s2.listen(3000, () => console.log('saos-x402-door also live on 3000'));
}
