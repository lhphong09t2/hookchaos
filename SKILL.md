---
name: hookchaos
description: "Offline loopback webhook chaos harness & stdio JSON-RPC 2.0 MCP repair loop for Stripe, Polar, GitHub, Paddle, Lemon Squeezy, Shopify, and custom HMAC webhook handlers."
contract:
  entrypoint: "node bin/hookchaos.mjs"
  modes: ["demo", "run", "providers", "license", "mcp"]
  dependencies: ["node >= 20"]
  exit_codes:
    0: "SUCCESS: All executed webhook chaos scenarios passed (or demo/license/MCP completed cleanly)"
    1: "ERROR: One or more webhook resilience invariants failed, or runtime/license error occurred"
    2: "ERROR: Invalid CLI flags, forbidden --org-id override, or missing --url"
    3: "ERROR: Pro tier provider or scenario requested without a valid Pro license"
---

# HookChaos Skill (`hookchaos`)

> Strict Loopback Contract: HookChaos exclusively targets `127.0.0.1`, `::1`, or `localhost` (verified via DNS resolution with zero HTTP redirect following). External URLs, RFC 1918 LAN targets, and cloud metadata IPs fail closed with `ERR_SSRF_LOOPBACK_ONLY`.

## 1. CLI Contract (`Input -> Command -> Output`)

| Action | Command | Output |
|---|---|---|
| **Offline Instant Demo** | `hookchaos demo [--json \| --format sarif]` | Runs zero-signup buggy vs hardened loopback proof over `fixtures/stripe-sample-events.json`. |
| **List Providers** | `hookchaos providers --json` | JSON array of MIT Free Core (`stripe`, `polar`, `github`) & Pro (`paddle`, `lemonsqueezy`, `shopify`, `custom-hmac`) providers. |
| **Run Loopback Chaos** | `hookchaos run --url http://127.0.0.1:4010/webhooks/stripe --provider stripe --secret whsec_local --format sarif --out hookchaos.sarif` | Executes scenarios (`<= 10s` timeout, burst `<= 50`), writes SARIF 2.1.0 / JUnit XML / redacted JSON, exits `0` on pass or `1` on findings. |
| **Validate Polar License** | `hookchaos license validate --key <HOOK-...> --json` | Validates against pinned FlowBench Lab Polar org (`d6e64041-29e5-41e6-a9f7-bc841952453e`) and stores hashed offline cache (`12h` TTL / `7d` grace). |
| **Start MCP Server** | `hookchaos mcp` | Runs stdio JSON-RPC 2.0 MCP server (`initialize`, `tools/list`, `tools/call`). |

## 2. MCP Agent Repair Loop

1. Configure your coding agent MCP client with command `hookchaos` and args `["mcp"]`.
2. Call `hookchaos_run_chaos` against your running local dev server (`http://127.0.0.1:<port>/webhook`).
3. Pass any returned `findings` to `hookchaos_diagnose_handler` and `hookchaos_generate_fix_patch`.
4. Apply the atomic idempotency / raw-body HMAC / monotonic state guard fix to your handler, restart, and re-run `hookchaos_run_chaos` until `passed: true`.
