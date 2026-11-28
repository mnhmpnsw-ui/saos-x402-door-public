# saos-x402-door (public mirror, keyless)

x402 paid API door — **STEEM/Hive on-chain account audit** (aud-1).

- `GET /health` — free liveness + spec
- `GET /` — 402 x402 challenge (probe rule)
- `POST /` `{ "account": "<steem-or-hive-account>", "tier": "micro|standard|deep" }`
  - no `X-PAYMENT` → 402 + `X-PAYMENT-REQUIRED` (x402 v1) + `PAYMENT-REQUIRED` (v2)
  - invalid account → **400 BEFORE settle — payer never charged**
  - valid payment → facilitator verify + settle on-chain (USDC on Base, `payTo=0x2767e8146c11baD1d9B0784f11325375195c1b0f`) → **audit delivered in-band** + receipt (txid)

Tiers: micro $0.50 (snapshot + risk flags + USD NAV) · standard $2.00 (+100-op review) · deep $5.00 (+300-op review + orderbook NAV).

Deterministic keyless product: public-API data only (api.steemit.com, binance ticker, internal orderbook). Zero secrets in this repo. Deployed on Render free tier: https://saos-x402-door.onrender.com
