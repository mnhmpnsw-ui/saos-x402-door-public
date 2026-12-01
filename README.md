# SAOS x402 Door · aud-2

x402 (HTTP 402) paid-API endpoint. `exact` scheme, USDC on Base, verified and
settled by the public facilitator at `https://facilitator.payai.network` (Base mainnet-capable,
live-verified 2026-12-01: E4 garbage-signature probe answered `via: .../verify` with signature-level rejection).

Product: **STEEM/Hive on-chain account audit** (dual-chain, deterministic, public
data, delivered in-band after settlement).

## Try it

```bash
curl -i -X POST https://saos-x402-door.onrender.com/ -H "Content-Type: application/json" \
  -d '{"account":"ned","tier":"micro"}'
```

→ `402 Payment Required` + `X-PAYMENT-REQUIRED` (v1) + `PAYMENT-REQUIRED` (v2)
headers. Pay per requirements (EIP-3009 `transferWithAuthorization`), retry with
`X-PAYMENT` (base64url).

## Tiers

| tier     | USD  | deliverable |
|----------|------|-------------|
| micro    | 0.50 | snapshot: balances, SP, vote-mana, delegation, risk flags, USD NAV |
| standard | 2.00 | + last-100-op risk review (transfers, orders, votes pattern) |
| deep     | 5.00 | + last-300-op review + internal orderbook NAV pricing |

## Law (aud-2)

- fail-closed · no work without verified payment · every settlement returns an
  on-chain receipt (txid)
- invalid account rejected **before** settlement (payer never charged; both
  steem + hive checked)
- **no paid call is ever stranded**: if the audit transport fails after a verified
  settlement, the buyer re-claims via `POST /redeem {"txid","account"}` — the
  settlement is re-verified on-chain (public Base RPC, keyless) and the work is
  delivered.

## Package safety (/scan)
Second product: "is this npm / PyPI package safe to install?" for agents, $0.01 lite / $0.05 deep. See [scan/README.md](scan/README.md).
