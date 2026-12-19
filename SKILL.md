---
name: hookchaos
description: "Offline MIT loopback webhook chaos harness & stdio JSON-RPC 2.0 MCP repair loop for Stripe, Polar, GitHub, Paddle, Lemon Squeezy, Shopify, and custom HMAC webhook handlers."
contract:
  entrypoint: "node bin/hookchaos.mjs"
  modes: ["demo", "run", "providers", "mcp"]
  dependencies: ["node >= 20"]
  exit_codes:
    0: "SUCCESS: All executed webhook chaos scenarios passed with observed invariants (or demo/providers/MCP completed cleanly)"
    1: "ERROR: One or more webhook resilience invariants failed or returned INCONCLUSIVE (HC-OBS-001)"
    2: "ERROR: Invalid CLI flags or missing --url"
---

# HookChaos Skill (`hookchaos`)

> Strict Loopback Contract: HookChaos exclusively targets `127.0.0.1`, `::1`, or `localhost` (verified via DNS resolution with zero HTTP redirect following). External URLs, RFC 1918 LAN targets, and cloud metadata IPs fail closed with `ERR_SSRF_LOOPBACK_ONLY` and zero external egress.

## 1. CLI Contract (`Input -> Command -> Output`)

| Action | Command | Output |
|---|---|---|
| **Offline Instant Demo** | `hookchaos demo [--json \| --format sarif]` | Runs zero-signup buggy vs hardened loopback proof over `fixtures/stripe-sample-events.json`. |
| **List Providers** | `hookchaos providers --json` | JSON array of all 7 MIT providers (`stripe`, `polar`, `github`, `paddle`, `lemonsqueezy`, `shopify`, `custom-hmac`). |
| **Run Loopback Chaos** | `hookchaos run --url http://127.0.0.1:4010/webhooks/stripe [--state-url http://127.0.0.1:4010/state] --provider stripe --secret whsec_local --format sarif --out hookchaos.sarif` | Executes all 8 MIT scenarios (`<= 10s` timeout, burst `<= 50`), writes SARIF 2.1.0 / JUnit XML / redacted JSON, exits `0` on verified pass or `1` on findings / blind-200 `INCONCLUSIVE` (`HC-OBS-001`, override with `--allow-blind-2xx`). |
| **State Endpoint Schema (`--state-url`)** | `GET <state-url>` -> `{"eventExecutions":{"<eventId>":1},"subjects":{"<subjectId>":{"status":"canceled"}}}` | Confirms single execution on duplicate/concurrency/retry bursts and terminal state retention on out-of-order deliveries when handler responses omit telemetry hints (`duplicate`, `applied`, `ignored`, `status`). |
| **Start MCP Server** | `hookchaos mcp` | Runs stdio JSON-RPC 2.0 MCP server (`initialize`, `tools/list`, `tools/call`). Uses `args.secret` or `HOOKCHAOS_WEBHOOK_SECRET`. |

## 2. MCP Agent Repair Loop

1. Configure your coding agent MCP client with command `npx` and args `["-y", "github:lhphong09t2/hookchaos", "mcp"]`.
2. Call `hookchaos_run_chaos` against your running local dev server (`http://127.0.0.1:<port>/webhook`) with `--state-url` or structured JSON hints.
3. Pass any returned `findings` to `hookchaos_diagnose_handler` and `hookchaos_generate_fix_patch`.
4. Apply the atomic idempotency / raw-body HMAC / monotonic state guard fix to your handler, restart, and re-run `hookchaos_run_chaos` until `passed: true` (`0` inconclusive scenarios).
