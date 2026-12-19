# HookChaos — Product Catalog & Marketplace Listing (`v1.0.0`)

## Product Identity
- **Package:** `@flowbench-lab/hookchaos` (`v1.0.0`, Node.js ESM `>=20`, zero heavy runtime dependencies)
- **Publisher:** FlowBench Lab (`https://lhphong09t2.github.io/hookchaos/`)
- **Tagline (`<= 130` chars):** `Loopback webhook chaos harness for concurrency bursts, out-of-order billing matrices, SARIF CI gates, and MCP repair loops` (`121` chars)
- **Summary (`<= 250` chars):** `Test Stripe, Polar, GitHub, Paddle, Lemon Squeezy, and Shopify webhook handlers strictly on localhost/127.0.0.1/::1. Catch TOCTOU race conditions, stale replay bugs, and state regressions with JUnit, SARIF 2.1.0, and stdio MCP repair tools.` (`243` chars)

## Differentiator vs Status Quo (`ngrok + manual curl replay`)
- **Manual/incumbent gap:** `ngrok + manual curl replay` has no offline loopback N-way `concurrency-burst`, `out-of-order` billing matrix, `SARIF 2.1.0` CI gate, or `MCP` repair loop.
- **First-60s instant proof:** Zero-signup `hookchaos demo` spins up ephemeral loopback buggy vs hardened handlers over `fixtures/stripe-sample-events.json` and demonstrates live detection + repair in under 1 second.

## Free Core vs Pro Editions & Pricing
- **MIT Free Core (`$0`):**
  - Strict loopback SSRF guard (`127.0.0.1`, `::1`, `localhost`, DNS rebinding & redirect protection)
  - Providers: `stripe`, `polar`, `github`
  - Chaos Probes: `valid-baseline`, `bad-signature`, `timestamp-replay`, `duplicate-replay`, `malformed-payload`
  - Instant offline demo (`hookchaos demo` using bundled `fixtures/stripe-sample-events.json`)
  - Reporters & Automation: redacted JSON, XML-escaped JUnit XML, `SARIF 2.1.0`, GitHub Action (`action.yml`), and `stdio` JSON-RPC 2.0 `MCP` server (`hookchaos mcp`)
- **Pro Solo (`$49` one-time license via Polar.sh MoR):**
  - Unlocks Pro providers (`paddle`, `lemonsqueezy`, `shopify`, `custom-hmac`)
  - Unlocks `concurrency-burst` (`Promise.all` N-way burst up to `50` simultaneous requests), `out-of-order-matrix` (reversed billing lifecycle + stale state regression checks), and `partial-retry-storm` (bounded multi-wave retry storm)
  - 2 developer/CI activations with `12h` cache TTL and `7d` offline CI grace
- **Pro Team (`$149/yr` annual subscription via Polar.sh MoR):**
  - All Pro Solo features across up to 10 team developer/CI seats
- **Pro Org (`$299/yr` annual subscription via Polar.sh MoR):**
  - All Pro Solo features across up to 30 organization CI runners and engineering seats

## Verification & Trust Links
- **Trust Center:** `https://lhphong09t2.github.io/hookchaos/` ([`site/index.html`](./site/index.html))
- **Security Architecture:** [SECURITY.md](./SECURITY.md) / `https://lhphong09t2.github.io/hookchaos/security`
- **Privacy Policy:** [PRIVACY.md](./PRIVACY.md) / `https://lhphong09t2.github.io/hookchaos/privacy`
- **Licensing & EULA:** `https://lhphong09t2.github.io/hookchaos/eula`
- **Support:** `https://lhphong09t2.github.io/hookchaos/support` (`lhphong09t2@gmail.com`)
