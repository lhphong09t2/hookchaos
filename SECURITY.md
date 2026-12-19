# Security Architecture — HookChaos

- **Effective Date:** 2026-12-19 | **Publisher:** FlowBench Lab | **Package:** `hookchaos` (`github:lhphong09t2/hookchaos`, `v1.0.1`, MIT)
- **Security Contact:** `lhphong09t2@gmail.com` (`https://lhphong09t2.github.io/hookchaos/security`)

## 1. Strict Loopback-Only SSRF Guard (`src/ssrf_guard.mjs`)
HookChaos never sends chaos webhook traffic to public domains, RFC 1918 private LAN ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), cloud metadata endpoints (`169.254.169.254`), or non-HTTP schemes (`file:`, `ftp:`, `ws:`):
- **Pre-Parser Authority Enforcement:** Rejects embedded credentials (`user:pass@`), whitespace/control characters, and obfuscated numeric/octal/hex IP encodings (`2130706433`, `0177.0.0.1`, `0x7f000001`) before URL normalization.
- **Strict Host Allowlist:** Permits ONLY `127.0.0.1`, `[::1]`, or `localhost`.
- **DNS Rebinding & TOCTOU Mitigation:** Resolves `localhost` with `dns.lookup(host, { all: true })` (bounded `<= 3s`), requires every returned address to equal `127.0.0.1` or `::1`, and pins the validated IP directly into `http.request` / `https.request` `lookup` callbacks.
- **No Redirect Following:** HTTP `3xx` responses are terminated immediately (`HTTP_3XX_REDIRECT_BLOCKED`) so a local test route cannot redirect HookChaos toward an external host.

## 2. Bounded Chaos Execution (`src/chaos_engine.mjs`)
- **Concurrency Ceiling:** `concurrency-burst` enforces an explicit hard cap of `2..50` concurrent requests (`MAX_BURST_SIZE = 50`). `partial-retry-storm` is capped at `50` total requests across 3 bounded waves.
- **Timeout Ceiling:** Every loopback probe enforces `timeoutMs <= 10000` (`10s` max).
- **Response Memory Cap:** Response bodies are capped at `64 KiB` (`MAX_RESPONSE_BODY_BYTES = 65536`) to protect local and CI runners from memory exhaustion.
- **MCP Input Framing Cap:** `src/mcp_server.mjs` enforces a `2 MiB` buffer ceiling on `stdio` JSON-RPC 2.0 input frames.
- **Fail-Closed Observability (`HC-OBS-001`):** Scenarios verifying idempotency or monotonic ordering (`duplicate-replay`, `concurrency-burst`, `out-of-order-matrix`, `partial-retry-storm`) report `INCONCLUSIVE` instead of silently passing when a bare `HTTP 2xx` target omits both `--state-url` and explicit response telemetry hints.

## 3. 100% Zero External Egress & Secret Redaction (`src/reporters.mjs`)
- **Zero External Network Calls:** HookChaos performs zero outbound HTTP/HTTPS requests to any external server (`100%` local execution under MIT Open Source).
- **Redacted Outputs:** Signing secrets (`whsec_*`, `polar_whs_*`) and HMAC signatures are masked with `[REDACTED]` across JSON, JUnit XML, SARIF 2.1.0, MCP tool outputs, and CLI stderr errors.
- **XML Safety:** `escapeXml()` strips disallowed XML 1.0 control bytes and escapes `& < > " '`.
