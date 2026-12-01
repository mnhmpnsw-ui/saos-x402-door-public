# /scan — package safety for agents (x402, USDC on Base)

"Is this package safe to install?" answered before an agent runs `npm install` or `pip install`.

| Tier | Price | What it checks |
|---|---|---|
| lite | $0.01 | Registry metadata: install scripts (and what they run), typosquatted names and dependencies, release age, single-version new packages, deprecation, URL dependencies |
| deep | $0.05 | lite + downloads the published archive (npm tarball / PyPI sdist) and runs every shield rule over the source: drainers, seed/key exfiltration, webhook exfiltration, reverse shells, miners, obfuscation, shipped binaries |

```
GET  /scan            402 challenge (x402 v1 + v2 headers)
GET  /scan/status     which facilitator is in use and whether payments are accepted
POST /scan            {"ecosystem":"npm"|"pypi","name":"…","version":"…","tier":"lite"|"deep"} + X-PAYMENT
POST /scan/redeem     {"txid":"0x…", …same request} re-verifies a settled payment on chain and delivers
```

Verdicts: `reject` (do not install), `review` (a human should read the findings), `clean` (no known-bad
pattern; not a guarantee).

## Payment law
- Unknown packages and bad requests are refused before settlement: the payer is never charged for them.
- The facilitator is chosen at runtime from `X402_FACILITATORS` (default: Radius, PayAI) by asking each
  for `/supported`; testnet-only facilitators are refused. No mainnet facilitator -> 503, nothing charged.
- Work is delivered only after this server reads the USDC `Transfer` to `payTo` back from Base itself
  (public RPC, keyless). The facilitator is a courier, never the judge.
- Nothing fetched is ever installed or executed; archives are read in memory with size caps.

The shield rules are vendored from hunter-pro `agent/shield.mjs` (see the header of `shield.mjs`).
