# HookChaos (`@flowbench-lab/hookchaos`)

**Offline loopback N-way concurrency bursts, out-of-order billing matrices, SARIF CI gates, and stdio MCP repairs.**

Built by **FlowBench Lab** in zero-dependency Node.js ESM (`>=20`, verified on Node 24). Unlike **ngrok + manual curl replay** or happy-path local proxy forwarders that deliver one event sequentially, HookChaos runs deterministic adversarial chaos strictly against `127.0.0.1`, `::1`, and `localhost` so you catch HMAC verification bypasses, `Promise.all` TOCTOU double-credits, and out-of-order subscription resurrections before shipping.

## Instant First-60s Offline Proof (Zero Signup)

Run the bundled offline demo immediately with `$0` account setup and zero network egress:

```bash
node bin/hookchaos.mjs demo
# Before (unhardened handler): FAIL (5 findings: HC-SEC-001, HC-SEC-002, HC-IDEM-001, HC-PARSE-500)
# After  (hardened handler):   PASS (0 findings, 100% idempotent)
```

## Why HookChaos Beats Manual Replay

- **ngrok + manual curl replay** tests one happy-path request at a time and leaves multi-worker race conditions untested.
- **HookChaos** attacks your local handler with real tampered HMAC tags (preserving valid fresh timestamps so timestamp-only checks fail cleanly), N-way `Promise.all` concurrency bursts (`concurrency-burst` up to `50` requests), reversed billing lifecycles (`out-of-order-matrix`), `SARIF 2.1.0` CI output, and a 4-tool `stdio` JSON-RPC 2.0 `MCP` repair loop.

## MIT Free Core vs Pro Editions

| Capability | MIT Free Core (`$0`) | Pro Solo (`$49` one-time) | Team (`$149/yr`) | Org (`$299/yr`) |
|---|---|---|---|---|
| **Loopback SSRF Guard (`127.0.0.1` / `::1` / `localhost`)** | Included | Included | Included | Included |
| **Providers: `stripe`, `polar`, `github`** | Included | Included | Included | Included |
| **Probes: `valid-baseline`, `bad-signature`, `timestamp-replay`, `duplicate-replay`, `malformed-payload`** | Included | Included | Included | Included |
| **Reporters: JSON, JUnit XML, SARIF 2.1.0 + GitHub Action** | Included | Included | Included | Included |
| **Stdio JSON-RPC 2.0 MCP Server (4 repair-loop tools)** | Included | Included | Included | Included |
| **Pro Providers: `paddle`, `lemonsqueezy`, `shopify`, `custom-hmac`** | — | Included | Included | Included |
| **`concurrency-burst` (`Promise.all` up to 50 concurrent hits)** | — | Included | Included | Included |
| **`out-of-order-matrix` (reversed causal lifecycle + regression check)** | — | Included | Included | Included |
| **`partial-retry-storm` (multi-wave timestamp-bumped retry storm)** | — | Included | Included | Included |
| **Included Activations (License Terms)** | Unlimited | 2 local/CI seats | 10 team seats | 30 org seats |

## Quick Start

```bash
# 1. Zero-signup offline proof using bundled fixture (fixtures/stripe-sample-events.json)
npx @flowbench-lab/hookchaos demo

# 2. List supported webhook providers
npx @flowbench-lab/hookchaos providers

# 3. Run MIT Free Core chaos suite against a local webhook handler
npx @flowbench-lab/hookchaos run \
  --url http://127.0.0.1:4010/webhooks/stripe \
  --provider stripe \
  --secret whsec_local_test_secret \
  --format sarif \
  --out hookchaos.sarif

# 4. Run Pro concurrency burst & out-of-order matrix (with Polar.sh HOOK- license key)
npx @flowbench-lab/hookchaos run \
  --url http://127.0.0.1:4010/webhooks/polar \
  --provider polar \
  --scenarios bad-signature,duplicate-replay,concurrency-burst,out-of-order-matrix \
  --burst 25 \
  --license-key "$HOOKCHAOS_LICENSE_KEY" \
  --format junit \
  --out hookchaos-junit.xml
```

## GitHub Action

```yaml
- name: Webhook Chaos Gate
  uses: flowbench-lab/hookchaos@v1
  with:
    target-url: http://127.0.0.1:4010/webhooks/stripe
    provider: stripe
    webhook-secret: whsec_ci_test_only
    format: sarif
    output-file: hookchaos.sarif
```

## Stdio MCP Server (AI Repair Loop)

Run `hookchaos mcp` in your MCP client config:

```json
{
  "mcpServers": {
    "hookchaos": {
      "command": "npx",
      "args": ["-y", "@flowbench-lab/hookchaos", "mcp"]
    }
  }
}
```

Exposed MCP tools:
- `hookchaos_list_providers`: Inspect supported providers and tiers.
- `hookchaos_run_chaos`: Attack a loopback webhook endpoint and return findings + optional SARIF 2.1.0.
- `hookchaos_diagnose_handler`: Map findings (`HC-SEC-001`, `HC-CONC-001`, `HC-OOO-001`, etc.) to root causes.
- `hookchaos_generate_fix_patch`: Generate raw-body HMAC, atomic claim-before-await, and monotonic state guard snippets.

## Security & Privacy

- **Strict Loopback SSRF Guard:** Blocks external domains, RFC 1918 LAN IPs, cloud metadata (`169.254.169.254`), non-HTTP schemes, obfuscated numeric IPs, DNS rebinding, and HTTP 3xx redirects. Dual-stack `localhost` preserves verified `::1` and `127.0.0.1` bindings.
- **Zero Secret Logging:** Signing secrets and `HOOK-` license keys are sanitized across object trees before JSON, JUnit XML, SARIF 2.1.0, MCP tool outputs, and CLI stderr errors.
- **Polar.sh Licensing (`orgId=d6e64041-29e5-41e6-a9f7-bc841952453e`):** Validated via `https://api.polar.sh/v1/customer-portal/license-keys/validate` pinned strictly to FlowBench Lab with `HOOK-` key prefix enforcement and a SHA-256 hashed local cache (`12h` revalidation, `7d` offline grace).

## Links & Support

- **Trust & Documentation Site:** `https://lhphong09t2.github.io/hookchaos/`
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Privacy Policy:** [PRIVACY.md](./PRIVACY.md)
- **Support Contact:** `lhphong09t2@gmail.com`
