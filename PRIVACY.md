# Privacy Policy — HookChaos

- **Effective Date:** 2026-12-19 | **Publisher:** FlowBench Lab | **License:** MIT Open Source (`$0`)
- **Privacy Contact:** `lhphong09t2@gmail.com` | **Trust Center:** `https://lhphong09t2.github.io/hookchaos/privacy`

## 1. Zero Telemetry & 100% Local Execution
`hookchaos` (`github:lhphong09t2/hookchaos`, `v1.0.1`) runs strictly on your development workstation or CI runner. Webhook chaos payloads, HTTP response bodies, JUnit/SARIF reports, and MCP tool diagnostics remain 100% local and are never transmitted to FlowBench Lab or any analytics service.

## 2. Strict Loopback Target Restriction & Zero External Egress
Chaos probes are restricted by `src/ssrf_guard.mjs` exclusively to loopback addresses (`127.0.0.1`, `::1`, and `localhost`). HookChaos makes zero outbound requests to any external host, telemetry collector, or licensing server.

## 3. Data Sale & Tracking Declaration
FlowBench Lab does not collect, sell, rent, or transfer user telemetry, repository source code, or webhook payloads to third parties.
