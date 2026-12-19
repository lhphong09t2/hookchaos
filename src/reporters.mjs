/**
 * HookChaos reporters: Redacted JSON, XML-escaped JUnit XML, SARIF 2.1.0, and text summary.
 * Enforces zero secret logging across every emitted output.
 */

const XML_DISALLOWED_CONTROL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\uFFFE\uFFFF]/g;
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

const REDACTION_PATTERNS = [
  { re: /\b(?:whsec|polar_whs|sk_live|sk_test|rk_live|rk_test)_[A-Za-z0-9+/=_-]{6,}/gi, replacement: '[REDACTED_SECRET]' },
  { re: /\b(?:ghp_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,})\b/g, replacement: '[REDACTED_TOKEN]' },
  { re: /\bHOOK-[A-Za-z0-9-]{4,}\b/gi, replacement: '[REDACTED_LICENSE_KEY]' },
  { re: /(v1=)([a-f0-9]{16,})/gi, replacement: '$1[REDACTED_SIG]' },
  { re: /(h1=)([a-f0-9]{16,})/gi, replacement: '$1[REDACTED_SIG]' },
  { re: /(sha256=)([a-f0-9]{16,})/gi, replacement: '$1[REDACTED_SIG]' },
  { re: /(v1,)([A-Za-z0-9+/=]{16,})/g, replacement: '$1[REDACTED_SIG]' },
];

const RULE_METADATA = Object.freeze({
  'HC-CFG-001': {
    name: 'WebhookBaselineRejected',
    shortDescription: 'Validly signed baseline webhook delivery was rejected — check secret, provider, or route',
    level: 'error',
  },
  'HC-SEC-001': {
    name: 'WebhookBadSignatureAccepted',
    shortDescription: 'Handler accepted tampered or missing webhook HMAC signature',
    level: 'error',
  },
  'HC-SEC-002': {
    name: 'WebhookStaleTimestampAccepted',
    shortDescription: 'Handler accepted stale signed webhook timestamp outside replay window',
    level: 'error',
  },
  'HC-IDEM-001': {
    name: 'WebhookDuplicateNotIdempotent',
    shortDescription: 'Repeated delivery of identical webhook event executed multiple times',
    level: 'error',
  },
  'HC-IDEM-500': {
    name: 'WebhookDuplicateServerError',
    shortDescription: 'Duplicate webhook delivery triggered HTTP 5xx or transport failure',
    level: 'error',
  },
  'HC-CONC-001': {
    name: 'WebhookConcurrencyRaceCondition',
    shortDescription: 'Concurrent identical webhook burst executed duplicate side effects',
    level: 'error',
  },
  'HC-CONC-500': {
    name: 'WebhookConcurrencyServerError',
    shortDescription: 'Concurrent identical webhook burst triggered HTTP 5xx or connection drop',
    level: 'error',
  },
  'HC-OOO-001': {
    name: 'WebhookOutOfOrderStateRegression',
    shortDescription: 'Out-of-order delivery resurrected or regressed terminal billing state',
    level: 'error',
  },
  'HC-OOO-500': {
    name: 'WebhookOutOfOrderServerError',
    shortDescription: 'Out-of-order webhook delivery triggered HTTP 5xx crash',
    level: 'error',
  },
  'HC-RETRY-001': {
    name: 'WebhookRetryStormDoubleExecution',
    shortDescription: 'Retry storm executed shared event ID multiple times',
    level: 'error',
  },
  'HC-RETRY-500': {
    name: 'WebhookRetryStormServerError',
    shortDescription: 'Retry storm caused HTTP 5xx or transport error',
    level: 'error',
  },
  'HC-PARSE-500': {
    name: 'WebhookMalformedPayloadCrash',
    shortDescription: 'Malformed JSON webhook body caused HTTP 5xx or invalid 2xx',
    level: 'error',
  },
  'HC-ERR-500': {
    name: 'WebhookUnhandledServerError',
    shortDescription: 'Webhook handler returned HTTP 5xx on negative security probe',
    level: 'error',
  },
  'HC-NET-001': {
    name: 'WebhookNetworkOrTimeoutError',
    shortDescription: 'Loopback target failed or timed out during chaos probe',
    level: 'error',
  },
  'HC-OBS-001': {
    name: 'WebhookTelemetryUnobservableInconclusive',
    shortDescription: 'Handler returned HTTP 2xx without deduplication/state telemetry (--state-url or JSON hints required to verify idempotency/ordering)',
    level: 'warning',
  },
});

/**
 * Redact known secret patterns and caller-supplied secrets from any log/report string.
 */
export function redactSecrets(input, extraSecrets = []) {
  let out = String(input ?? '');
  for (const sec of extraSecrets) {
    const clean = String(sec ?? '');
    if (clean.length >= 4) {
      out = out.split(clean).join('[REDACTED]');
    }
  }
  for (const { re, replacement } of REDACTION_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, replacement);
  }
  return out;
}

/**
 * Recursively sanitize an arbitrary object tree without corrupting JSON syntax or keys.
 */
export function sanitizeValue(val, extraSecrets = []) {
  if (typeof val === 'string') return redactSecrets(val, extraSecrets);
  if (Array.isArray(val)) return val.map((item) => sanitizeValue(item, extraSecrets));
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (/secret|password|token|licensekey|apikey/i.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeValue(v, extraSecrets);
      }
    }
    return out;
  }
  return val;
}

/**
 * Strip disallowed XML 1.0 control characters, non-characters, and lone surrogates, then escape XML entities.
 */
export function escapeXml(value) {
  return String(value ?? '')
    .replace(XML_DISALLOWED_CONTROL_RE, '')
    .replace(LONE_SURROGATE_RE, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Format run result as redacted pretty JSON.
 */
export function formatJsonReport(runResult, { extraSecrets = [] } = {}) {
  const sanitized = sanitizeValue(runResult, extraSecrets);
  return `${JSON.stringify(sanitized, null, 2)}\n`;
}

/**
 * Format run result as XML-escaped JUnit XML test report.
 */
export function formatJunitXml(runResult, { extraSecrets = [] } = {}) {
  const clean = sanitizeValue(runResult, extraSecrets);
  const scenarios = Array.isArray(clean.scenarios) ? clean.scenarios : [];
  const totalTests = scenarios.length;
  const failures = scenarios.filter((s) => !s.passed).length;
  const skipped = scenarios.filter((s) => s.skipped || (s.passed && s.status === 'INCONCLUSIVE')).length;
  const totalSec = (
    scenarios.reduce((acc, s) => acc + (Number(s.latency?.maxMs || 0) * Math.max(1, s.requestsSent || 1)), 0) / 1000
  ).toFixed(3);

  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="${escapeXml(`HookChaos (${clean.provider || 'unknown'})`)}" tests="${totalTests}" failures="${failures}" errors="0" skipped="${skipped}" time="${totalSec}">`,
    `  <testsuite name="${escapeXml(`hookchaos.${clean.provider || 'webhook'}`)}" tests="${totalTests}" failures="${failures}" errors="0" skipped="${skipped}" timestamp="${escapeXml(clean.startedAtUtc || '')}">`,
  ];

  for (const sc of scenarios) {
    const scTime = (Number(sc.latency?.maxMs || 0) / 1000).toFixed(3);
    const classname = `hookchaos.${clean.provider || 'webhook'}`;
    lines.push(`    <testcase classname="${escapeXml(classname)}" name="${escapeXml(sc.scenario)}" time="${scTime}">`);
    if (sc.skipped) {
      lines.push(`      <skipped message="${escapeXml(sc.skipReason || 'Not applicable')}" />`);
    } else if (!sc.passed) {
      const fList = Array.isArray(sc.findings) ? sc.findings : [];
      const first = fList[0] || { ruleId: 'HC-FAIL', message: 'Scenario failed' };
      const body = fList.map((f) => `[${f.ruleId}] ${f.message} (HTTP ${f.httpStatus ?? 0})`).join('\n');
      lines.push(
        `      <failure message="${escapeXml(first.message)}" type="${escapeXml(first.ruleId)}">${escapeXml(body)}</failure>`,
      );
    } else if (sc.status === 'INCONCLUSIVE') {
      const fList = Array.isArray(sc.findings) ? sc.findings : [];
      const msg = fList.map((f) => f.message).join(' | ') || 'Blind 2xx allowed via --allow-blind-2xx (telemetry unverified)';
      lines.push(`      <skipped message="${escapeXml(`INCONCLUSIVE: ${msg}`)}" />`);
    }
    lines.push('    </testcase>');
  }

  lines.push('  </testsuite>');
  lines.push('</testsuites>');
  return `${lines.join('\n')}\n`;
}

/**
 * Format run result as SARIF 2.1.0 JSON suitable for GitHub Code Scanning upload.
 */
export function formatSarifReport(runResult, { extraSecrets = [], artifactUri = 'webhook-handler' } = {}) {
  const clean = sanitizeValue(runResult, extraSecrets);
  const safeArtifactUri = redactSecrets(String(artifactUri || 'webhook-handler'), extraSecrets);
  const findings = Array.isArray(clean.findings) ? clean.findings : [];
  const usedRules = [...new Set(findings.map((f) => f.ruleId))];

  const rules = usedRules.map((id) => {
    const meta = RULE_METADATA[id] || {
      name: id,
      shortDescription: 'HookChaos webhook resilience finding',
      level: 'error',
    };
    return {
      id,
      name: meta.name,
      shortDescription: { text: meta.shortDescription },
      defaultConfiguration: { level: meta.level },
      helpUri: 'https://lhphong09t2.github.io/hookchaos/security',
    };
  });

  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    level: f.severity === 'warning' ? 'warning' : 'error',
    message: {
      text: `[${clean.provider}/${f.scenario}] ${f.message}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: safeArtifactUri,
          },
          region: {
            startLine: 1,
          },
        },
      },
    ],
    properties: {
      provider: clean.provider,
      scenario: f.scenario,
      httpStatus: f.httpStatus ?? 0,
      targetUrl: clean.targetUrl,
    },
  }));

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'HookChaos',
            version: clean.version || '1.0.1',
            informationUri: 'https://lhphong09t2.github.io/hookchaos/',
            rules,
          },
        },
        results,
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}

/**
 * Condense runs of identical HTTP status codes when >3 probes ran so CLI and screenshots match verbatim.
 */
function formatStatusRuns(statuses = []) {
  if (!Array.isArray(statuses) || statuses.length <= 3) {
    return (statuses || []).join(',');
  }
  const groups = [];
  for (const s of statuses) {
    const code = String(s);
    const last = groups[groups.length - 1];
    if (last && last.code === code) {
      last.count += 1;
    } else {
      groups.push({ code, count: 1 });
    }
  }
  return groups.map((g) => (g.count > 1 ? `${g.code}x${g.count}` : g.code)).join(',');
}

/**
 * Format concise human-readable text output for terminal runs.
 */
export function formatTextSummary(runResult, { extraSecrets = [] } = {}) {
  const clean = sanitizeValue(runResult, extraSecrets);
  const incCount = Number(clean.summary?.inconclusiveScenarios ?? 0);
  const errCount = Number(clean.summary?.errorScenarios ?? 0);
  const resultLabel = errCount > 0
    ? 'FAIL'
    : incCount > 0
      ? (clean.allowBlind2xx ? 'INCONCLUSIVE (blind 2xx allowed; unverified)' : 'INCONCLUSIVE')
      : (clean.passed ? 'PASS' : 'FAIL');
  const lines = [
    `HookChaos v${clean.version || '1.0.1'} | provider=${clean.provider} | tier=${clean.tier || 'mit'} | target=${clean.targetUrl} (${clean.resolvedIp})`,
    `Result: ${resultLabel} (${clean.summary?.passedScenarios ?? 0}/${clean.summary?.totalScenarios ?? 0} verified pass, ${incCount} inconclusive, ${clean.summary?.totalRequests ?? 0} requests, ${clean.summary?.totalFindings ?? 0} findings)`,
  ];
  for (const sc of clean.scenarios || []) {
    const tag = sc.skipped
      ? 'SKIP'
      : sc.status === 'INCONCLUSIVE'
        ? 'INCONCLUSIVE'
        : sc.passed
          ? 'PASS'
          : 'FAIL';
    lines.push(`  [${tag}] ${sc.scenario} (${sc.requestsSent} reqs, statuses=[${formatStatusRuns(sc.statuses)}], p95=${sc.latency?.p95Ms ?? 0}ms)`);
    for (const f of sc.findings || []) {
      lines.push(`         -> ${f.ruleId}: ${f.message}`);
    }
  }
  return `${lines.join('\n')}\n`;
}
