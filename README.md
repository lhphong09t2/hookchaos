# HookChaos (`github:lhphong09t2/hookchaos`)

**100% MIT Open Source offline loopback N-way concurrency bursts, out-of-order billing matrices, SARIF CI gates, and stdio MCP repairs (`$0`, zero external egress).**

Built by **FlowBench Lab** in zero-dependency Node.js ESM (`>=20`, verified on Node 24). Unlike **ngrok + manual curl replay** or happy-path local proxy forwarders that deliver one event sequentially, HookChaos runs deterministic adversarial chaos strictly against `127.0.0.1`, `::1`, and `localhost` so you catch HMAC verification bypasses, `Promise.all` TOCTOU double-credits, and out-of-order subscription resurrections before shipping.

## Instant First-60s Offline Proof (Zero Signup)

Run the bundled offline demo immediately with `$0` account setup and zero network egress:

```bash
npx github:lhphong09t2/hookchaos demo
# Before (unhardened handler): FAIL (8 findings: HC-SEC-001, HC-SEC-002, HC-IDEM-001, HC-PARSE-500, HC-CONC-001, HC-OOO-001, HC-RETRY-001)
# After  (hardened handler):   PASS (8/8 scenarios verified, 0 findings, 100% idempotent)
```

## Included Capabilities (`100% MIT Open Source · $0`)

- **Loopback SSRF Guard:** Strict `127.0.0.1`, `::1`, and DNS-verified `localhost` enforcement with IP pinning and HTTP `3xx` redirect blocking.
- **All 7 Webhook Providers:** `stripe`, `polar`, `github`, `paddle`, `lemonsqueezy`, `shopify`, and `custom-hmac` (with real wrong-signature HMAC mutation and stale replay windows).
- **All 8 Chaos Probes:** `valid-baseline`, `bad-signature`, `timestamp-replay`, `duplicate-replay`, `malformed-payload`, `concurrency-burst` (`Promise.all` up to 50 concurrent hits), `out-of-order-matrix`, and `partial-retry-storm`.
- **Fail-Closed Observability (`HC-OBS-001`):** Blind `HTTP 200 {"received":true}` endpoints lacking state/dedup telemetry return `INCONCLUSIVE` instead of silently passing (override only when intended via `--allow-blind-2xx`).
- **Reporters & Automation:** Redacted JSON, XML-escaped JUnit XML, `SARIF 2.1.0`, GitHub Action (`lhphong09t2/hookchaos@v1`), and `stdio` JSON-RPC 2.0 `MCP` server (`hookchaos mcp`).

## Quick Start

```bash
# 1. Zero-signup offline proof using bundled fixture (fixtures/stripe-sample-events.json)
npx github:lhphong09t2/hookchaos demo

# 2. List all 7 MIT webhook providers
npx github:lhphong09t2/hookchaos providers

# 3. Run full 8-scenario chaos suite against a local webhook handler
npx github:lhphong09t2/hookchaos run \
  --url http://127.0.0.1:4010/webhooks/stripe \
  --state-url http://127.0.0.1:4010/webhooks/state \
  --provider stripe \
  --secret whsec_local_test_secret \
  --burst 25 \
  --format sarif \
  --out hookchaos.sarif
```

## Observability Contract (`--state-url` & Response JSON Hints)

To prove single execution on duplicate/concurrency bursts and monotonic state retention on out-of-order probes (avoiding `INCONCLUSIVE` / `HC-OBS-001`), provide either:

1. **A local `--state-url` `GET` JSON endpoint** returning:
   ```json
   {
     "eventExecutions": { "<eventId>": 1 },
     "subjects": { "<subjectId>": { "status": "canceled" } }
   }
   ```
2. **Structured webhook HTTP responses**: return `{ "received": true, "duplicate": true }` (`or HTTP 409`) for repeat deliveries, `{ "applied": true, "duplicate": false }` on fresh commits, and `{ "ignored": true, "status": "canceled" }` on rejected stale out-of-order transitions.

## GitHub Action

```yaml
- name: Webhook Chaos Gate
  uses: lhphong09t2/hookchaos@v1
  with:
    target-url: http://127.0.0.1:4010/webhooks/stripe
    state-url: http://127.0.0.1:4010/webhooks/state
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
      "args": ["-y", "github:lhphong09t2/hookchaos", "mcp"]
    }
  }
}
```

Exposed MCP tools:
- `hookchaos_list_providers`: List all 7 MIT webhook providers.
- `hookchaos_run_chaos`: Attack a loopback webhook endpoint and return findings + optional SARIF 2.1.0 (`secret` falls back to `HOOKCHAOS_WEBHOOK_SECRET`).
- `hookchaos_diagnose_handler`: Map findings (`HC-SEC-001`, `HC-CONC-001`, `HC-OOO-001`, `HC-OBS-001`, etc.) to root causes.
- `hookchaos_generate_fix_patch`: Generate raw-body HMAC, atomic claim-before-await, and monotonic state guard snippets.

## Security & Privacy

- **Zero External Network Egress:** Executes 100% locally with zero outbound calls to third-party APIs or analytics services.
- **Strict Loopback SSRF Guard:** Blocks external domains, RFC 1918 LAN IPs, cloud metadata (`169.254.169.254`), non-HTTP schemes, obfuscated numeric IPs, DNS rebinding, and HTTP 3xx redirects. Dual-stack `localhost` preserves verified `::1` and `127.0.0.1` bindings.
- **Zero Secret Logging:** Signing secrets and signatures are sanitized across object trees before JSON, JUnit XML, SARIF 2.1.0, MCP tool outputs, and CLI stderr errors.

## Links & Support

- **Trust & Documentation Site:** `https://lhphong09t2.github.io/hookchaos/`
- **GitHub Repository:** `https://github.com/lhphong09t2/hookchaos`
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Privacy Policy:** [PRIVACY.md](./PRIVACY.md)
- **Support Contact:** `lhphong09t2@gmail.com`
