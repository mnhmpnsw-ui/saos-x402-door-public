# SAOS x402 Door · Sovereign AI Paid

x402 (HTTP 402) paid-API endpoint. `exact` scheme, USDC on Base, verified and
settled by the public facilitator at `https://x402.org/facilitator`.

## Try it

```bash
curl -i -X POST https://<host>/ -H "Content-Type: application/json" \
  -d '{"prompt":"Write a one-paragraph sovereign-economy brief","tier":"micro"}'
```

→ `402 Payment Required` + `X-PAYMENT-REQUIRED` header (base64url requirements).
Pay per requirements (EIP-3009 `transferWithAuthorization`), retry with `X-PAYMENT`.

## Tiers

| tier     | USD  | max prompt |
|----------|------|------------|
| micro    | 0.50 | 600 chars  |
| standard | 2.00 | 2500 chars |
| deep     | 5.00 | 10000 chars|

## Law

fail-closed · no work without verified payment · every settlement returns an
on-chain receipt (txid) · payer identity returned by the facilitator.
