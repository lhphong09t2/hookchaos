# Security Architecture — HookChaos

- **Effective Date:** 2026-12-19 | **Publisher:** FlowBench Lab | **Package:** `@flowbench-lab/hookchaos` (`v1.0.0`)
- **Security Contact:** `lhphong09t2@gmail.com` (`https://lhphong09t2.github.io/hookchaos/security`)

## 1. Strict Loopback-Only SSRF Guard (`src/ssrf_guard.mjs`)
HookChaos never sends chaos webhook traffic to public domains, RFC 1918 private LAN ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), cloud metadata endpoints (`169.254.169.254`), or non-HTTP schemes (`file:`, `ftp:`, `ws:`):
- **Pre-Parser Authority Enforcement:** Rejects embedded credentials (`user:pass@`), whitespace/control characters, and obfuscated numeric/octal/hex IP encodings (`2130706433`, `0177.0.0.1`, `0x7f000001`) before URL normalization.
- **Strict Host Allowlist:** Permits ONLY `127.0.0.1`, `[::1]`, or `localhost`.
- **DNS Rebinding & TOCTOU Mitigation:** Resolves `localhost` with `dns.lookup(host, { all: true })` (bounded `<= 3s`), requires every returned address to equal `127.0.0.1` or `::1`, and pins the validated IP directly into `http.request` / `https.request` `lookup` callbacks.
- **No Redirect Following:** HTTP `3xx` responses are terminated immediately (`HTTP_3XX_REDIRECT_BLOCKED`) so a local test route cannot redirect HookChaos toward an external host.

## 2. Bounded Chaos Execution (`src/chaos_engine.mjs`)
- **Concurrency Ceiling:** `concurrency-burst` enforces an explicit hard cap of `2..50` concurrent requests (`MAX_BURST_SIZE = 50`). `partial-retry-storm` is capped at `50` total requests across 3 bounded waves.
- **Timeout Ceiling:** Every outbound loopback probe and Polar.sh API call enforces `timeoutMs <= 10000` (`10s` max).
- **Response Memory Cap:** Response bodies are capped at `64 KiB` (`MAX_RESPONSE_BODY_BYTES = 65536`) to protect local and CI runners from memory exhaustion.
- **MCP Input Framing Cap:** `src/mcp_server.mjs` enforces a `2 MiB` buffer ceiling on `stdio` JSON-RPC 2.0 input frames.

## 3. Zero Secret Logging & Hashed License Cache (`src/reporters.mjs`, `src/license.mjs`)
- **Redacted Outputs:** Signing secrets (`whsec_*`, `polar_whs_*`), HMAC signatures, and license keys (`HOOK-*`) are masked with `[REDACTED]` across JSON, JUnit XML, SARIF 2.1.0, MCP tool outputs, and CLI stderr errors.
- **XML Safety:** `escapeXml()` strips disallowed XML 1.0 control bytes and escapes `& < > " '`.
- **Polar.sh Egress Isolation:** When no `--license-key` / `HOOKCHAOS_LICENSE_KEY` is provided, HookChaos performs zero external network requests. When validating a Pro license key, outbound HTTPS traffic communicates solely with `https://api.polar.sh/v1/customer-portal/license-keys/validate` (`organization_id: d6e64041-29e5-41e6-a9f7-bc841952453e`) and writes only a `keySha256` digest and masked key preview (`0o600`) to `~/.hookchaos/license-cache.json` (`12h` TTL, `7d` offline grace).
