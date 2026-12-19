# Privacy Policy — HookChaos

- **Effective Date:** 2026-12-19 | **Publisher:** FlowBench Lab
- **Privacy Contact:** `lhphong09t2@gmail.com` | **Trust Center:** `https://lhphong09t2.github.io/hookchaos/privacy`

## 1. Zero Telemetry & 100% Local Chaos Execution
`@flowbench-lab/hookchaos` runs locally on your development workstation or CI runner. Webhook chaos payloads, HTTP response bodies, JUnit/SARIF reports, and MCP tool diagnostics remain 100% local and are never transmitted to FlowBench Lab or any analytics service.

## 2. Strict Loopback Target Restriction
Chaos probes are restricted by `src/ssrf_guard.mjs` exclusively to loopback addresses (`127.0.0.1`, `::1`, and `localhost`). HookChaos does not send webhook payloads to external third-party URLs.

## 3. Optional Polar.sh Pro License Validation
- **MIT Free Core (`$0`):** Triggers zero outbound network requests.
- **Pro Tiers (`$49` Solo / `$149/yr` Team / `$299/yr` Org):** Only when you supply a license key (`--license-key` or `HOOKCHAOS_LICENSE_KEY`) and the local `12h` cache expires or is absent, HookChaos sends `{ key, organization_id }` over HTTPS to Polar.sh (`https://api.polar.sh/v1/customer-portal/license-keys/validate`, organization ID `d6e64041-29e5-41e6-a9f7-bc841952453e`).
- **Local Cache Storage:** Cached validation state is saved locally at `~/.hookchaos/license-cache.json` containing a SHA-256 hash (`keySha256`), masked key preview, tier, and timestamps — raw license keys are not written to the cache file.

## 4. Data Sale & Tracking Declaration
FlowBench Lab does not collect, sell, rent, or transfer user telemetry, repository source code, or webhook payloads to third parties.
