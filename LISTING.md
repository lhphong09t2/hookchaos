# HookChaos — Product Catalog & OSS Listing (`v1.0.1`)

## Product Identity
- **Package:** `hookchaos` (`github:lhphong09t2/hookchaos`, `v1.0.1`, Node.js ESM `>=20`, zero heavy runtime dependencies)
- **Publisher:** FlowBench Lab (`https://lhphong09t2.github.io/hookchaos/`)
- **Tagline (`<= 130` chars):** `Loopback webhook chaos harness for concurrency bursts, out-of-order billing matrices, SARIF CI gates, and MCP repair loops` (`121` chars)
- **Summary (`<= 250` chars):** `Test Stripe, Polar, GitHub, Paddle, Lemon Squeezy, and Shopify webhook handlers strictly on localhost/127.0.0.1/::1. Catch TOCTOU race conditions, stale replay bugs, and state regressions with JUnit, SARIF 2.1.0, and stdio MCP repair tools.` (`243` chars)

## Differentiator vs Status Quo (`ngrok + manual curl replay`)
- **Manual/incumbent gap:** `ngrok + manual curl replay` has no offline loopback N-way `concurrency-burst`, `out-of-order` billing matrix, `SARIF 2.1.0` CI gate, or `MCP` repair loop.
- **First-60s instant proof:** Zero-signup `npx github:lhphong09t2/hookchaos demo` spins up ephemeral loopback buggy vs hardened handlers over `fixtures/stripe-sample-events.json` and demonstrates live detection + repair in under 1 second.

## Licensing & Included Scope (`MIT Open Source · $0`)
- **MIT Open Source (`$0`, Unlimited local & CI usage, Zero External Egress):**
  - Strict loopback SSRF guard (`127.0.0.1`, `::1`, `localhost`, DNS rebinding & redirect protection)
  - All 7 providers: `stripe`, `polar`, `github`, `paddle`, `lemonsqueezy`, `shopify`, `custom-hmac`
  - All 8 chaos probes: `valid-baseline`, `bad-signature`, `timestamp-replay`, `duplicate-replay`, `malformed-payload`, `concurrency-burst` (up to `50` simultaneous hits), `out-of-order-matrix`, and `partial-retry-storm`
  - Fail-closed `HC-OBS-001` observability (`--state-url` schema or JSON hints, `--allow-blind-2xx` explicit opt-out)
  - Instant offline demo (`hookchaos demo`), JUnit XML, `SARIF 2.1.0`, GitHub Action (`lhphong09t2/hookchaos@v1`), and `stdio` JSON-RPC 2.0 `MCP` server (`hookchaos mcp`)

## Verification & Trust Links
- **Trust Center:** `https://lhphong09t2.github.io/hookchaos/` ([`site/index.html`](./site/index.html))
- **Security Architecture:** [SECURITY.md](./SECURITY.md) / `https://lhphong09t2.github.io/hookchaos/security`
- **Privacy Policy:** [PRIVACY.md](./PRIVACY.md) / `https://lhphong09t2.github.io/hookchaos/privacy`
- **License & Terms:** `https://lhphong09t2.github.io/hookchaos/eula`
- **Support:** `https://lhphong09t2.github.io/hookchaos/support` (`lhphong09t2@gmail.com`)
