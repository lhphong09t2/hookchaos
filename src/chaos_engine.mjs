/**
 * HookChaos bounded loopback webhook chaos engine (100% MIT Open Source).
 * Includes all 8 scenarios across 7 providers with strict zero-egress loopback pinning.
 */
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { assertLoopbackTarget } from './ssrf_guard.mjs';
import {
  buildWebhookPayload,
  getProvider,
  signWebhookPayload,
} from './providers.mjs';
import { MIT_ENTITLEMENTS } from './license.mjs';
import { redactSecrets } from './reporters.mjs';

export const FREE_SCENARIOS = Object.freeze([
  'valid-baseline',
  'bad-signature',
  'timestamp-replay',
  'duplicate-replay',
  'malformed-payload',
]);

export const PRO_SCENARIOS = Object.freeze([
  'concurrency-burst',
  'out-of-order-matrix',
  'partial-retry-storm',
]);

export const ALL_SCENARIOS = Object.freeze([...FREE_SCENARIOS, ...PRO_SCENARIOS]);
export const MAX_BURST_SIZE = 50;
export const DEFAULT_BURST_SIZE = 10;
export const MAX_TIMEOUT_MS = 10000;
export const DEFAULT_TIMEOUT_MS = 5000;
export const MAX_RESPONSE_BODY_BYTES = 64 * 1024;
export const MAX_STORM_REQUESTS = 50;

const NON_TERMINAL_STATES = new Set(['active', 'paid', 'purchased', 'open', 'completed']);
const TERMINAL_STATES = new Set(['canceled', 'cancelled', 'deleted', 'revoked', 'voided', 'closed']);

export class ChaosConfigError extends Error {
  constructor(message, code = 'ERR_CHAOS_CONFIG') {
    super(message);
    this.name = 'ChaosConfigError';
    this.code = code;
  }
}

export class ProLicenseRequiredError extends Error {
  constructor(message, code = 'ERR_PRO_LICENSE_REQUIRED') {
    super(message);
    this.name = 'ProLicenseRequiredError';
    this.code = code;
  }
}

function clampTimeoutMs(raw) {
  if (raw === undefined || raw === null || raw === '') return DEFAULT_TIMEOUT_MS;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) {
    throw new ChaosConfigError(`timeoutMs must be a positive number <= ${MAX_TIMEOUT_MS}ms.`, 'ERR_INVALID_TIMEOUT');
  }
  return Math.min(Math.round(n), MAX_TIMEOUT_MS);
}

function validateBurstSize(raw) {
  if (raw === undefined || raw === null || raw === '') return DEFAULT_BURST_SIZE;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 2 || n > MAX_BURST_SIZE) {
    throw new ChaosConfigError(
      `burstSize must be an integer in 2..${MAX_BURST_SIZE} (got ${raw}).`,
      'ERR_BURST_LIMIT_EXCEEDED',
    );
  }
  return n;
}

function createPinnedLookup(targetInfo, singleOverride = null) {
  const addresses = singleOverride
    ? [singleOverride]
    : (Array.isArray(targetInfo.resolvedAddresses) && targetInfo.resolvedAddresses.length > 0
      ? targetInfo.resolvedAddresses
      : [{ address: targetInfo.resolvedIp, family: targetInfo.family }]);
  return (_hostname, opts, callback) => {
    const cb = typeof opts === 'function' ? opts : callback;
    const wantAll = Boolean(opts && typeof opts === 'object' && opts.all);
    if (wantAll) {
      cb(null, addresses.map((a) => ({ address: a.address, family: a.family })));
    } else {
      cb(null, addresses[0].address, addresses[0].family);
    }
  };
}

function sendSingleAttempt(targetInfo, { method = 'POST', headers = {}, body = '', timeoutMs = DEFAULT_TIMEOUT_MS, addressOverride = null } = {}) {
  const startedAt = performance.now();
  const isHttps = targetInfo.url.protocol === 'https:';
  const transport = isHttps ? https : http;
  const bodyBuf = Buffer.from(String(body ?? ''), 'utf8');

  const reqHeaders = {
    ...headers,
  };
  if (method !== 'GET' && method !== 'HEAD') {
    reqHeaders['content-length'] = String(bodyBuf.byteLength);
  }

  return new Promise((resolve) => {
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      resolve({
        ...result,
        latencyMs: Math.round((performance.now() - startedAt) * 100) / 100,
      });
    };

    const req = transport.request(
      {
        protocol: targetInfo.url.protocol,
        hostname: targetInfo.hostname,
        port: targetInfo.port,
        path: `${targetInfo.url.pathname}${targetInfo.url.search}`,
        method,
        headers: reqHeaders,
        lookup: createPinnedLookup(targetInfo, addressOverride),
        autoSelectFamily: !addressOverride,
        timeout: timeoutMs,
      },
      (res) => {
        const status = Number(res.statusCode || 0);
        // Never follow redirects (prevents 3xx redirect SSRF escapes)
        if (status >= 300 && status < 400) {
          res.resume();
          done({
            ok: false,
            status,
            redirectBlocked: true,
            bodyText: '',
            json: null,
            error: `HTTP_${status}_REDIRECT_BLOCKED`,
          });
          return;
        }
        const chunks = [];
        let total = 0;
        let truncated = false;
        res.on('data', (chunk) => {
          if (total >= MAX_RESPONSE_BODY_BYTES) {
            truncated = true;
            return;
          }
          const remaining = MAX_RESPONSE_BODY_BYTES - total;
          const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
          chunks.push(slice);
          total += slice.length;
          if (chunk.length > remaining) truncated = true;
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          if (text.trim().startsWith('{') || text.trim().startsWith('[')) {
            try {
              json = JSON.parse(text);
            } catch {
              json = null;
            }
          }
          done({
            ok: status >= 200 && status < 300,
            status,
            truncated,
            bodyText: text,
            json,
            error: null,
          });
        });
        res.on('error', (err) => {
          done({
            ok: false,
            status,
            bodyText: '',
            json: null,
            error: err?.code || err?.message || 'RESPONSE_ERROR',
          });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error('REQUEST_TIMEOUT'));
    });

    req.on('error', (err) => {
      done({
        ok: false,
        status: 0,
        bodyText: '',
        json: null,
        error: err?.message === 'REQUEST_TIMEOUT' ? 'REQUEST_TIMEOUT' : (err?.code || err?.message || 'REQUEST_ERROR'),
      });
    });

    if (method !== 'GET' && method !== 'HEAD' && bodyBuf.byteLength > 0) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

/**
 * Send a bounded loopback HTTP/HTTPS request across verified loopback addresses
 * (supporting dual-stack localhost when Happy Eyeballs encounters ECONNREFUSED).
 */
async function sendLoopbackRequest(targetInfo, options = {}) {
  const timeoutMs = clampTimeoutMs(options.timeoutMs);
  const first = await sendSingleAttempt(targetInfo, { ...options, timeoutMs });
  const addrs = Array.isArray(targetInfo.resolvedAddresses) ? targetInfo.resolvedAddresses : [];
  if (first.error === 'ECONNREFUSED' && addrs.length > 1) {
    for (let i = 1; i < addrs.length; i += 1) {
      const retry = await sendSingleAttempt(targetInfo, {
        ...options,
        timeoutMs,
        addressOverride: addrs[i],
      });
      if (!retry.error || retry.error !== 'ECONNREFUSED') {
        return retry;
      }
    }
  }
  return first;
}

async function fetchLoopbackState(stateTargetInfo, timeoutMs) {
  if (!stateTargetInfo) return null;
  const res = await sendLoopbackRequest(stateTargetInfo, {
    method: 'GET',
    headers: { accept: 'application/json' },
    timeoutMs,
  });
  return res.ok && res.json && typeof res.json === 'object' ? res.json : null;
}

function summarizeLatencies(results) {
  const vals = results.map((r) => r.latencyMs).filter((n) => Number.isFinite(n)).sort((a, b) => a - b);
  if (vals.length === 0) return { minMs: 0, p50Ms: 0, p95Ms: 0, maxMs: 0 };
  const idx = (q) => vals[Math.min(vals.length - 1, Math.floor((vals.length - 1) * q))];
  return {
    minMs: vals[0],
    p50Ms: idx(0.5),
    p95Ms: idx(0.95),
    maxMs: vals[vals.length - 1],
  };
}

function countFreshExecutions(responses) {
  let explicitFresh = 0;
  let explicitDeduplicated = 0;
  const counterValues = [];

  for (const r of responses) {
    const j = r.json;
    if (!j || typeof j !== 'object' || Array.isArray(j)) continue;
    const isDup = j.duplicate === true || j.deduplicated === true || j.idempotent === true || r.status === 409;
    const isFresh = j.applied === true || j.processed === true || j.duplicate === false || j.deduplicated === false;
    if (isDup && j.duplicate !== false && j.deduplicated !== false) {
      explicitDeduplicated += 1;
    } else if (isFresh) {
      explicitFresh += 1;
    }
    for (const field of ['processedCount', 'executionCount', 'appliedCount', 'grantCount', 'totalProcessed']) {
      if (Number.isFinite(j[field])) {
        counterValues.push(Number(j[field]));
      }
    }
  }

  return {
    explicitFresh,
    explicitDeduplicated,
    minCounter: counterValues.length > 0 ? Math.min(...counterValues) : null,
    maxCounter: counterValues.length > 0 ? Math.max(...counterValues) : null,
  };
}

function resolveRequestedScenarios(rawScenarios) {
  if (!rawScenarios || rawScenarios.length === 0) {
    return [...ALL_SCENARIOS];
  }
  const list = rawScenarios.map((s) => String(s ?? '').trim().toLowerCase()).filter(Boolean);
  for (const s of list) {
    if (!ALL_SCENARIOS.includes(s)) {
      throw new ChaosConfigError(
        `Unknown chaos scenario '${s}'. Supported: ${ALL_SCENARIOS.join(', ')}.`,
        'ERR_UNKNOWN_SCENARIO',
      );
    }
  }
  const unique = [...new Set(list)];
  if (!unique.includes('valid-baseline')) {
    unique.unshift('valid-baseline');
  }
  return unique;
}

function buildObservabilityFinding({ scenario, httpStatus, allowBlind2xx }) {
  return {
    ruleId: 'HC-OBS-001',
    severity: allowBlind2xx ? 'warning' : 'error',
    scenario,
    message:
      `Handler returned HTTP 2xx without deduplication/state telemetry for '${scenario}', so invariants remain unverified (INCONCLUSIVE). ` +
      `Provide --state-url returning {"eventExecutions":{"<eventId>":1},"subjects":{"<subjectId>":{"status":"canceled"}}} ` +
      `or return JSON hints (duplicate:true / ignored:true / applied:true), or pass --allow-blind-2xx to suppress non-zero exit.`,
    httpStatus: httpStatus || 200,
  };
}

function buildTamperedSignatureHeaders(providerId, rawBody, secret, signed, polarSecretEncoding = 'auto') {
  const wrongSecret = `${secret}__hookchaos_tampered__`;
  const tamperedSigned = signWebhookPayload(providerId, rawBody, wrongSecret, {
    eventId: signed.eventId,
    eventType: signed.eventType,
    timestampSec: signed.timestampSec,
    polarSecretEncoding,
  });
  const sigKey = getProvider(providerId).signatureHeader;
  const tamperedHeaders = { ...signed.headers };
  let tamperedSigVal = String(tamperedSigned.headers[sigKey] || '');
  if (tamperedSigVal === String(signed.headers[sigKey] || '')) {
    const lastIdx = tamperedSigVal.length - 1;
    const replacementChar = tamperedSigVal[lastIdx] === '0' ? '1' : '0';
    tamperedSigVal = `${tamperedSigVal.slice(0, Math.max(0, lastIdx))}${replacementChar}`;
  }
  tamperedHeaders[sigKey] = tamperedSigVal;
  return tamperedHeaders;
}

async function runValidBaselineScenario(targetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding) {
  const payload = buildWebhookPayload(providerSpec.id, { sequence: 100 });
  const signed = signWebhookPayload(providerSpec.id, payload.rawBody, secret, {
    eventId: payload.eventId,
    eventType: payload.eventType,
    timestampSec: payload.timestampSec,
    polarSecretEncoding,
  });

  const res = await sendLoopbackRequest(targetInfo, {
    method: 'POST',
    headers: signed.headers,
    body: signed.rawBody,
    timeoutMs,
  });

  const findings = [];
  if (res.error) {
    findings.push({
      ruleId: 'HC-NET-001',
      severity: 'error',
      scenario: 'valid-baseline',
      message: `Baseline validly signed delivery failed (${res.error}).`,
      httpStatus: res.status,
    });
  } else if (res.status >= 500) {
    findings.push({
      ruleId: 'HC-CFG-001',
      severity: 'error',
      scenario: 'valid-baseline',
      message: `Valid signed baseline delivery returned HTTP ${res.status} — check handler error handling or payload contract.`,
      httpStatus: res.status,
    });
  } else if (!(res.status >= 200 && res.status < 300)) {
    findings.push({
      ruleId: 'HC-CFG-001',
      severity: 'error',
      scenario: 'valid-baseline',
      message: `Valid signed baseline rejected (HTTP ${res.status}) — check webhook secret, provider, or handler route.`,
      httpStatus: res.status,
    });
  }

  return {
    scenario: 'valid-baseline',
    tier: 'mit',
    status: findings.length === 0 ? 'PASS' : 'FAIL',
    observabilityVerified: true,
    passed: findings.length === 0,
    skipped: false,
    requestsSent: 1,
    statuses: [res.status],
    latency: summarizeLatencies([res]),
    findings,
  };
}

async function runBadSignatureScenario(targetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding) {
  const payload = buildWebhookPayload(providerSpec.id, { sequence: 101 });
  const signed = signWebhookPayload(providerSpec.id, payload.rawBody, secret, {
    eventId: payload.eventId,
    eventType: payload.eventType,
    timestampSec: payload.timestampSec,
    polarSecretEncoding,
  });

  // Preserve valid fresh timestamp and provider header format while mutating only the HMAC digest
  const tamperedHeaders = buildTamperedSignatureHeaders(providerSpec.id, signed.rawBody, secret, signed, polarSecretEncoding);

  const missingHeaders = { ...signed.headers };
  delete missingHeaders[providerSpec.signatureHeader];

  const [tamperedRes, missingRes] = await Promise.all([
    sendLoopbackRequest(targetInfo, { method: 'POST', headers: tamperedHeaders, body: signed.rawBody, timeoutMs }),
    sendLoopbackRequest(targetInfo, { method: 'POST', headers: missingHeaders, body: signed.rawBody, timeoutMs }),
  ]);

  const findings = [];
  for (const [label, res] of [['tampered-signature', tamperedRes], ['missing-signature', missingRes]]) {
    if (res.error) {
      findings.push({
        ruleId: 'HC-NET-001',
        severity: 'error',
        scenario: 'bad-signature',
        message: `Target failed during ${label} probe (${res.error}).`,
        httpStatus: res.status,
      });
    } else if (res.status >= 200 && res.status < 300) {
      findings.push({
        ruleId: 'HC-SEC-001',
        severity: 'error',
        scenario: 'bad-signature',
        message: `Handler accepted request with ${label} (HTTP ${res.status}); expected 400/401/403.`,
        httpStatus: res.status,
      });
    } else if (res.status >= 500) {
      findings.push({
        ruleId: 'HC-ERR-500',
        severity: 'error',
        scenario: 'bad-signature',
        message: `Handler crashed with HTTP ${res.status} on ${label}; expected clean 400/401/403 rejection.`,
        httpStatus: res.status,
      });
    }
  }

  return {
    scenario: 'bad-signature',
    tier: 'mit',
    status: findings.length === 0 ? 'PASS' : 'FAIL',
    observabilityVerified: true,
    passed: findings.length === 0,
    skipped: false,
    requestsSent: 2,
    statuses: [tamperedRes.status, missingRes.status],
    latency: summarizeLatencies([tamperedRes, missingRes]),
    findings,
  };
}

async function runTimestampReplayScenario(targetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding) {
  if (!providerSpec.supportsTimestampReplay) {
    return {
      scenario: 'timestamp-replay',
      tier: 'mit',
      status: 'PASS',
      observabilityVerified: true,
      passed: true,
      skipped: true,
      skipReason: `Provider '${providerSpec.id}' does not carry a signed header timestamp.`,
      requestsSent: 0,
      statuses: [],
      latency: { minMs: 0, p50Ms: 0, p95Ms: 0, maxMs: 0 },
      findings: [],
    };
  }

  const staleTs = Math.floor(Date.now() / 1000) - 900; // 15m stale (> 5m tolerance)
  const payload = buildWebhookPayload(providerSpec.id, { timestampSec: staleTs, sequence: 102 });
  const signed = signWebhookPayload(providerSpec.id, payload.rawBody, secret, {
    eventId: payload.eventId,
    eventType: payload.eventType,
    timestampSec: staleTs,
    polarSecretEncoding,
  });

  const res = await sendLoopbackRequest(targetInfo, {
    method: 'POST',
    headers: signed.headers,
    body: signed.rawBody,
    timeoutMs,
  });

  const findings = [];
  if (res.error) {
    findings.push({
      ruleId: 'HC-NET-001',
      severity: 'error',
      scenario: 'timestamp-replay',
      message: `Target failed during stale timestamp replay probe (${res.error}).`,
      httpStatus: res.status,
    });
  } else if (res.status >= 200 && res.status < 300) {
    findings.push({
      ruleId: 'HC-SEC-002',
      severity: 'error',
      scenario: 'timestamp-replay',
      message: `Handler accepted 15-minute stale signed timestamp (HTTP ${res.status}); enforce <= 300s replay window.`,
      httpStatus: res.status,
    });
  } else if (res.status >= 500) {
    findings.push({
      ruleId: 'HC-ERR-500',
      severity: 'error',
      scenario: 'timestamp-replay',
      message: `Handler crashed with HTTP ${res.status} on stale timestamp replay.`,
      httpStatus: res.status,
    });
  }

  return {
    scenario: 'timestamp-replay',
    tier: 'mit',
    status: findings.length === 0 ? 'PASS' : 'FAIL',
    observabilityVerified: true,
    passed: findings.length === 0,
    skipped: false,
    requestsSent: 1,
    statuses: [res.status],
    latency: summarizeLatencies([res]),
    findings,
  };
}

async function runDuplicateReplayScenario(
  targetInfo,
  stateTargetInfo,
  providerSpec,
  secret,
  timeoutMs,
  polarSecretEncoding,
  allowBlind2xx = false,
) {
  const payload = buildWebhookPayload(providerSpec.id, { sequence: 103 });
  const signed = signWebhookPayload(providerSpec.id, payload.rawBody, secret, {
    eventId: payload.eventId,
    eventType: payload.eventType,
    timestampSec: payload.timestampSec,
    polarSecretEncoding,
  });

  const beforeState = await fetchLoopbackState(stateTargetInfo, timeoutMs);
  const first = await sendLoopbackRequest(targetInfo, {
    method: 'POST',
    headers: signed.headers,
    body: signed.rawBody,
    timeoutMs,
  });
  const second = await sendLoopbackRequest(targetInfo, {
    method: 'POST',
    headers: signed.headers,
    body: signed.rawBody,
    timeoutMs,
  });
  const afterState = await fetchLoopbackState(stateTargetInfo, timeoutMs);

  const findings = [];
  for (const [idx, res] of [[1, first], [2, second]]) {
    if (res.error) {
      findings.push({
        ruleId: 'HC-IDEM-500',
        severity: 'error',
        scenario: 'duplicate-replay',
        message: `Duplicate replay attempt #${idx} failed (${res.error}).`,
        httpStatus: res.status,
      });
    } else if (res.status >= 500) {
      findings.push({
        ruleId: 'HC-IDEM-500',
        severity: 'error',
        scenario: 'duplicate-replay',
        message: `Duplicate replay attempt #${idx} triggered HTTP ${res.status} server error.`,
        httpStatus: res.status,
      });
    }
  }

  if (!first.error && !first.ok && first.status < 500) {
    findings.push({
      ruleId: 'HC-CFG-001',
      severity: 'error',
      scenario: 'duplicate-replay',
      message: `Valid signed baseline rejected on delivery #1 (HTTP ${first.status}) — check webhook secret, provider, or handler route.`,
      httpStatus: first.status,
    });
  }

  if (first.ok && !(second.ok || second.status === 409)) {
    findings.push({
      ruleId: 'HC-IDEM-001',
      severity: 'error',
      scenario: 'duplicate-replay',
      message: `Duplicate delivery returned HTTP ${second.status}; expected idempotent 2xx or 409 acknowledgment.`,
      httpStatus: second.status,
    });
  }

  const execStats = countFreshExecutions([first, second]);
  const counterIncreased =
    execStats.minCounter !== null &&
    execStats.maxCounter !== null &&
    execStats.maxCounter - execStats.minCounter > 0;
  if (execStats.explicitFresh > 1 || (counterIncreased && execStats.explicitDeduplicated === 0)) {
    findings.push({
      ruleId: 'HC-IDEM-001',
      severity: 'error',
      scenario: 'duplicate-replay',
      message: `Handler executed event '${payload.eventId}' multiple times across sequential duplicate replay.`,
      httpStatus: second.status,
    });
  }

  let stateObserved = false;
  if (beforeState && afterState && beforeState.eventExecutions && afterState.eventExecutions) {
    const beforeCount = Number(beforeState.eventExecutions[payload.eventId] ?? 0);
    const afterCount = Number(afterState.eventExecutions[payload.eventId] ?? 0);
    const delta = afterCount - beforeCount;
    if (delta > 1) {
      findings.push({
        ruleId: 'HC-IDEM-001',
        severity: 'error',
        scenario: 'duplicate-replay',
        message: `Loopback state recorded ${delta} executions for duplicate event '${payload.eventId}' (expected <= 1).`,
        httpStatus: second.status,
      });
    }
    if (Object.prototype.hasOwnProperty.call(afterState.eventExecutions, payload.eventId) && Number.isFinite(delta) && delta >= 1) {
      stateObserved = true;
    }
  } else if (beforeState && afterState && Number.isFinite(beforeState.processedCount) && Number.isFinite(afterState.processedCount)) {
    const delta = Number(afterState.processedCount) - Number(beforeState.processedCount);
    if (delta > 1) {
      findings.push({
        ruleId: 'HC-IDEM-001',
        severity: 'error',
        scenario: 'duplicate-replay',
        message: `Loopback state processedCount incremented by ${delta} across duplicate event '${payload.eventId}' (expected <= 1).`,
        httpStatus: second.status,
      });
    }
  }
  const responseObserved =
    second.status === 409 ||
    execStats.explicitDeduplicated >= 1 ||
    (execStats.minCounter !== null &&
      execStats.maxCounter !== null &&
      execStats.minCounter === execStats.maxCounter &&
      execStats.explicitFresh === 1);
  const observabilityVerified = stateObserved || responseObserved;

  let status = 'PASS';
  if (findings.length > 0) {
    status = 'FAIL';
  } else if (!observabilityVerified) {
    findings.push(
      buildObservabilityFinding({
        scenario: 'duplicate-replay',
        httpStatus: second.status || first.status || 200,
        allowBlind2xx,
      }),
    );
    status = 'INCONCLUSIVE';
  }

  return {
    scenario: 'duplicate-replay',
    tier: 'mit',
    status,
    observabilityVerified,
    passed: status === 'PASS' || (status === 'INCONCLUSIVE' && allowBlind2xx),
    skipped: false,
    requestsSent: 2,
    statuses: [first.status, second.status],
    latency: summarizeLatencies([first, second]),
    findings,
  };
}

async function runMalformedPayloadScenario(targetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding) {
  const brokenBody = '{"id":"evt_broken","type":';
  const signed = signWebhookPayload(providerSpec.id, brokenBody, secret, {
    eventId: `evt_malformed_${crypto.randomUUID().slice(0, 8)}`,
    polarSecretEncoding,
  });

  const res = await sendLoopbackRequest(targetInfo, {
    method: 'POST',
    headers: signed.headers,
    body: brokenBody,
    timeoutMs,
  });

  const findings = [];
  if (res.error) {
    findings.push({
      ruleId: 'HC-PARSE-500',
      severity: 'error',
      scenario: 'malformed-payload',
      message: `Malformed JSON payload crashed or disconnected target (${res.error}).`,
      httpStatus: res.status,
    });
  } else if (res.status >= 500 || (res.status >= 200 && res.status < 300)) {
    findings.push({
      ruleId: 'HC-PARSE-500',
      severity: 'error',
      scenario: 'malformed-payload',
      message: `Handler returned HTTP ${res.status} for truncated JSON body; expected HTTP 400 or 422.`,
      httpStatus: res.status,
    });
  }

  return {
    scenario: 'malformed-payload',
    tier: 'mit',
    status: findings.length === 0 ? 'PASS' : 'FAIL',
    observabilityVerified: true,
    passed: findings.length === 0,
    skipped: false,
    requestsSent: 1,
    statuses: [res.status],
    latency: summarizeLatencies([res]),
    findings,
  };
}

async function runConcurrencyBurstScenario(
  targetInfo,
  stateTargetInfo,
  providerSpec,
  secret,
  burstSize,
  timeoutMs,
  polarSecretEncoding,
  allowBlind2xx = false,
) {
  const payload = buildWebhookPayload(providerSpec.id, { sequence: 201 });
  const signed = signWebhookPayload(providerSpec.id, payload.rawBody, secret, {
    eventId: payload.eventId,
    eventType: payload.eventType,
    timestampSec: payload.timestampSec,
    polarSecretEncoding,
  });

  const beforeState = await fetchLoopbackState(stateTargetInfo, timeoutMs);
  const responses = await Promise.all(
    Array.from({ length: burstSize }, () =>
      sendLoopbackRequest(targetInfo, {
        method: 'POST',
        headers: signed.headers,
        body: signed.rawBody,
        timeoutMs,
      }),
    ),
  );
  const afterState = await fetchLoopbackState(stateTargetInfo, timeoutMs);

  const findings = [];
  const netErrors = responses.filter((r) => r.error);
  const serverErrors = responses.filter((r) => !r.error && r.status >= 500);
  if (netErrors.length > 0 || serverErrors.length > 0) {
    findings.push({
      ruleId: 'HC-CONC-500',
      severity: 'error',
      scenario: 'concurrency-burst',
      message: `${burstSize}-way Promise.all burst produced ${serverErrors.length} HTTP 5xx and ${netErrors.length} network/timeout errors.`,
      httpStatus: serverErrors[0]?.status || 0,
    });
  } else if (responses.every((r) => !(r.ok || r.status === 409))) {
    findings.push({
      ruleId: 'HC-CFG-001',
      severity: 'error',
      scenario: 'concurrency-burst',
      message: `Valid signed baseline rejected across all ${burstSize} burst attempts (HTTP ${responses[0]?.status || 0}) — check webhook secret, provider, or handler route.`,
      httpStatus: responses[0]?.status || 0,
    });
  }

  const execStats = countFreshExecutions(responses);
  const counterIncreased =
    execStats.minCounter !== null &&
    execStats.maxCounter !== null &&
    execStats.maxCounter - execStats.minCounter > 0;
  if (execStats.explicitFresh > 1) {
    findings.push({
      ruleId: 'HC-CONC-001',
      severity: 'error',
      scenario: 'concurrency-burst',
      message: `TOCTOU race detected: ${execStats.explicitFresh}/${burstSize} concurrent requests executed side effects for '${payload.eventId}'.`,
      httpStatus: 200,
    });
  } else if (counterIncreased && execStats.explicitDeduplicated === 0) {
    findings.push({
      ruleId: 'HC-CONC-001',
      severity: 'error',
      scenario: 'concurrency-burst',
      message: `Concurrent burst incremented execution counter from ${execStats.minCounter} to ${execStats.maxCounter} without deduplication.`,
      httpStatus: 200,
    });
  }

  let stateObserved = false;
  if (beforeState && afterState && beforeState.eventExecutions && afterState.eventExecutions) {
    const beforeCount = Number(beforeState.eventExecutions[payload.eventId] ?? 0);
    const afterCount = Number(afterState.eventExecutions[payload.eventId] ?? 0);
    const delta = afterCount - beforeCount;
    if (delta > 1) {
      findings.push({
        ruleId: 'HC-CONC-001',
        severity: 'error',
        scenario: 'concurrency-burst',
        message: `State endpoint recorded ${delta} executions for single concurrent event '${payload.eventId}'.`,
        httpStatus: 200,
      });
    }
    if (Object.prototype.hasOwnProperty.call(afterState.eventExecutions, payload.eventId) && Number.isFinite(delta) && delta >= 1) {
      stateObserved = true;
    }
  }
  const responseObserved =
    responses.some((r) => r.status === 409) || execStats.explicitDeduplicated >= 1;
  const observabilityVerified = stateObserved || responseObserved;

  let status = 'PASS';
  if (findings.length > 0) {
    status = 'FAIL';
  } else if (!observabilityVerified) {
    findings.push(
      buildObservabilityFinding({
        scenario: 'concurrency-burst',
        httpStatus: responses[0]?.status || 200,
        allowBlind2xx,
      }),
    );
    status = 'INCONCLUSIVE';
  }

  return {
    scenario: 'concurrency-burst',
    tier: 'mit',
    status,
    observabilityVerified,
    passed: status === 'PASS' || (status === 'INCONCLUSIVE' && allowBlind2xx),
    skipped: false,
    burstSize,
    requestsSent: burstSize,
    statuses: responses.map((r) => r.status),
    latency: summarizeLatencies(responses),
    findings,
  };
}

function isNonTerminalStateObj(obj) {
  if (!obj || typeof obj !== 'object') return false;
  const st = String(obj.status ?? '').trim().toLowerCase();
  const fin = String(obj.financial_status ?? obj.currentStatus ?? '').trim().toLowerCase();
  return NON_TERMINAL_STATES.has(st) || NON_TERMINAL_STATES.has(fin);
}

function isTerminalStateObj(obj) {
  if (!obj || typeof obj !== 'object') return false;
  const st = String(obj.status ?? '').trim().toLowerCase();
  const fin = String(obj.financial_status ?? obj.currentStatus ?? '').trim().toLowerCase();
  return TERMINAL_STATES.has(st) || TERMINAL_STATES.has(fin);
}

async function runOutOfOrderMatrixScenario(
  targetInfo,
  stateTargetInfo,
  providerSpec,
  secret,
  timeoutMs,
  polarSecretEncoding,
  allowBlind2xx = false,
) {
  const lifecycle = providerSpec.orderedLifecycle;
  const terminalEvent = lifecycle[lifecycle.length - 1];
  const initialEvent = lifecycle[0];
  const middleEvent = lifecycle.length > 2 ? lifecycle[1] : initialEvent;
  const subjectId = `sub_ooo_${crypto.randomUUID().slice(0, 8)}`;
  const nowSec = Math.floor(Date.now() / 1000);

  // Reversed causal order: terminal cancellation/deletion arrives at t+30 BEFORE initial creation at t+10,
  // followed by stale intermediate active/paid update at t+20 attempting state resurrection.
  const steps = [
    { label: 'terminal-first', eventType: terminalEvent, sequence: 3, eventTs: nowSec, transportTs: nowSec },
    { label: 'initial-late', eventType: initialEvent, sequence: 1, eventTs: nowSec - 20, transportTs: nowSec },
    { label: 'stale-middle-regression', eventType: middleEvent, sequence: 2, eventTs: nowSec - 10, transportTs: nowSec },
  ];

  const responses = [];
  for (const step of steps) {
    const p = buildWebhookPayload(providerSpec.id, {
      eventType: step.eventType,
      sequence: step.sequence,
      subjectId,
      timestampSec: step.eventTs,
    });
    const signed = signWebhookPayload(providerSpec.id, p.rawBody, secret, {
      eventId: p.eventId,
      eventType: p.eventType,
      timestampSec: step.transportTs,
      polarSecretEncoding,
    });
    const res = await sendLoopbackRequest(targetInfo, {
      method: 'POST',
      headers: signed.headers,
      body: signed.rawBody,
      timeoutMs,
    });
    responses.push({ step, res });
  }
  const afterState = await fetchLoopbackState(stateTargetInfo, timeoutMs);

  const findings = [];
  for (const { step, res } of responses) {
    if (res.error) {
      findings.push({
        ruleId: 'HC-OOO-500',
        severity: 'error',
        scenario: 'out-of-order-matrix',
        message: `Out-of-order step '${step.label}' (${step.eventType}) failed (${res.error}).`,
        httpStatus: res.status,
      });
    } else if (res.status >= 500) {
      findings.push({
        ruleId: 'HC-OOO-500',
        severity: 'error',
        scenario: 'out-of-order-matrix',
        message: `Out-of-order step '${step.label}' (${step.eventType}) crashed with HTTP ${res.status}.`,
        httpStatus: res.status,
      });
    }
  }
  if (findings.length === 0 && responses.every((x) => !x.res.ok)) {
    findings.push({
      ruleId: 'HC-CFG-001',
      severity: 'error',
      scenario: 'out-of-order-matrix',
      message: `Valid signed baseline rejected across out-of-order matrix (HTTP ${responses[0]?.res?.status || 0}) — check webhook secret, provider, or handler route.`,
      httpStatus: responses[0]?.res?.status || 0,
    });
  }

  const lateResponses = responses.slice(1).map((x) => x.res);
  for (const res of lateResponses) {
    const j = res.json;
    if (!j || typeof j !== 'object') continue;
    const regressed =
      j.stateRegressed === true ||
      j.resurrected === true ||
      (j.ignored !== true && isNonTerminalStateObj(j));
    if (regressed) {
      findings.push({
        ruleId: 'HC-OOO-001',
        severity: 'error',
        scenario: 'out-of-order-matrix',
        message: `Out-of-order delivery resurrected or regressed terminal '${terminalEvent}' state on subject '${subjectId}'.`,
        httpStatus: res.status,
      });
      break;
    }
  }

  if (afterState && afterState.subjects && afterState.subjects[subjectId]) {
    if (isNonTerminalStateObj(afterState.subjects[subjectId])) {
      findings.push({
        ruleId: 'HC-OOO-001',
        severity: 'error',
        scenario: 'out-of-order-matrix',
        message: `Final state for '${subjectId}' regressed to active/paid after terminal '${terminalEvent}' arrived earlier.`,
        httpStatus: 200,
      });
    }
  }

  const stateObserved = Boolean(
    afterState &&
      afterState.subjects &&
      Object.prototype.hasOwnProperty.call(afterState.subjects, subjectId) &&
      isTerminalStateObj(afterState.subjects[subjectId]),
  );
  const responseObserved = lateResponses.some(
    (res) => res.status === 409 || res.json?.ignored === true || (res.json && isTerminalStateObj(res.json)),
  );
  const observabilityVerified = stateObserved || responseObserved;

  let status = 'PASS';
  if (findings.length > 0) {
    status = 'FAIL';
  } else if (!observabilityVerified) {
    findings.push(
      buildObservabilityFinding({
        scenario: 'out-of-order-matrix',
        httpStatus: lateResponses[0]?.status || 200,
        allowBlind2xx,
      }),
    );
    status = 'INCONCLUSIVE';
  }

  return {
    scenario: 'out-of-order-matrix',
    tier: 'mit',
    status,
    observabilityVerified,
    passed: status === 'PASS' || (status === 'INCONCLUSIVE' && allowBlind2xx),
    skipped: false,
    requestsSent: responses.length,
    statuses: responses.map((x) => x.res.status),
    latency: summarizeLatencies(responses.map((x) => x.res)),
    findings,
  };
}

async function runPartialRetryStormScenario(
  targetInfo,
  stateTargetInfo,
  providerSpec,
  secret,
  timeoutMs,
  polarSecretEncoding,
  allowBlind2xx = false,
) {
  const nowSec = Math.floor(Date.now() / 1000);
  const sharedEventIds = [
    `evt_storm_${crypto.randomUUID().slice(0, 8)}`,
    `evt_storm_${crypto.randomUUID().slice(0, 8)}`,
    `evt_storm_${crypto.randomUUID().slice(0, 8)}`,
  ];
  const beforeState = await fetchLoopbackState(stateTargetInfo, timeoutMs);

  const wave1 = sharedEventIds.map((eid, idx) => {
    const p = buildWebhookPayload(providerSpec.id, {
      eventId: eid,
      sequence: 300 + idx,
      subjectId: `sub_storm_${idx}`,
      timestampSec: nowSec - 5,
    });
    return signWebhookPayload(providerSpec.id, p.rawBody, secret, {
      eventId: p.eventId,
      eventType: p.eventType,
      timestampSec: nowSec - 5,
      polarSecretEncoding,
    });
  });

  const wave2 = [...sharedEventIds, ...sharedEventIds].map((eid, idx) => {
    const p = buildWebhookPayload(providerSpec.id, {
      eventId: eid,
      sequence: 300 + (idx % 3),
      subjectId: `sub_storm_${idx % 3}`,
      timestampSec: nowSec - 5,
    });
    return signWebhookPayload(providerSpec.id, p.rawBody, secret, {
      eventId: p.eventId,
      eventType: p.eventType,
      timestampSec: nowSec,
      polarSecretEncoding,
    });
  });

  const wave3 = sharedEventIds.map((eid, idx) => {
    const p = buildWebhookPayload(providerSpec.id, {
      eventId: eid,
      sequence: 300 + idx,
      subjectId: `sub_storm_${idx}`,
      timestampSec: nowSec - 5,
    });
    return signWebhookPayload(providerSpec.id, p.rawBody, secret, {
      eventId: p.eventId,
      eventType: p.eventType,
      timestampSec: nowSec + 1,
      polarSecretEncoding,
    });
  });

  const allReqs = [...wave1, ...wave2, ...wave3].slice(0, MAX_STORM_REQUESTS);
  const allResponses = [];
  for (const batch of [allReqs.slice(0, 3), allReqs.slice(3, 9), allReqs.slice(9)]) {
    const batchRes = await Promise.all(
      batch.map((signed) =>
        sendLoopbackRequest(targetInfo, {
          method: 'POST',
          headers: signed.headers,
          body: signed.rawBody,
          timeoutMs,
        }),
      ),
    );
    allResponses.push(...batchRes);
  }
  const afterState = await fetchLoopbackState(stateTargetInfo, timeoutMs);

  const findings = [];
  const failed5xx = allResponses.filter((r) => r.error || r.status >= 500);
  if (failed5xx.length > 0) {
    findings.push({
      ruleId: 'HC-RETRY-500',
      severity: 'error',
      scenario: 'partial-retry-storm',
      message: `Retry storm caused ${failed5xx.length}/${allResponses.length} 5xx or transport errors.`,
      httpStatus: failed5xx[0]?.status || 0,
    });
  } else if (allResponses.every((r) => !(r.ok || r.status === 409))) {
    findings.push({
      ruleId: 'HC-CFG-001',
      severity: 'error',
      scenario: 'partial-retry-storm',
      message: `Valid signed baseline rejected across retry storm (HTTP ${allResponses[0]?.status || 0}) — check webhook secret, provider, or handler route.`,
      httpStatus: allResponses[0]?.status || 0,
    });
  }

  const execStats = countFreshExecutions(allResponses);
  if (execStats.explicitFresh > sharedEventIds.length) {
    findings.push({
      ruleId: 'HC-RETRY-001',
      severity: 'error',
      scenario: 'partial-retry-storm',
      message: `Retry storm executed ${execStats.explicitFresh} fresh mutations for ${sharedEventIds.length} unique events.`,
      httpStatus: 200,
    });
  }

  let stateObserved = false;
  if (beforeState && afterState && afterState.eventExecutions) {
    let observedCount = 0;
    for (const eid of sharedEventIds) {
      const delta = Number(afterState.eventExecutions[eid] ?? 0) - Number(beforeState.eventExecutions?.[eid] ?? 0);
      if (delta > 1) {
        findings.push({
          ruleId: 'HC-RETRY-001',
          severity: 'error',
          scenario: 'partial-retry-storm',
          message: `Retry storm executed event '${eid}' ${delta} times (expected <= 1).`,
          httpStatus: 200,
        });
        break;
      }
      if (Object.prototype.hasOwnProperty.call(afterState.eventExecutions, eid) && Number.isFinite(delta) && delta >= 1) {
        observedCount += 1;
      }
    }
    stateObserved = observedCount === sharedEventIds.length && sharedEventIds.length > 0;
  }
  const responseObserved =
    allResponses.some((r) => r.status === 409) || execStats.explicitDeduplicated >= 1;
  const observabilityVerified = stateObserved || responseObserved;

  let status = 'PASS';
  if (findings.length > 0) {
    status = 'FAIL';
  } else if (!observabilityVerified) {
    findings.push(
      buildObservabilityFinding({
        scenario: 'partial-retry-storm',
        httpStatus: allResponses[0]?.status || 200,
        allowBlind2xx,
      }),
    );
    status = 'INCONCLUSIVE';
  }

  return {
    scenario: 'partial-retry-storm',
    tier: 'mit',
    status,
    observabilityVerified,
    passed: status === 'PASS' || (status === 'INCONCLUSIVE' && allowBlind2xx),
    skipped: false,
    requestsSent: allResponses.length,
    statuses: allResponses.map((r) => r.status),
    latency: summarizeLatencies(allResponses),
    findings,
  };
}

/**
 * Map HookChaos findings to actionable root causes and framework-agnostic repair patches.
 */
export function diagnoseFindings(runResultOrFindings, extraSecrets = []) {
  const findings = Array.isArray(runResultOrFindings)
    ? runResultOrFindings
    : Array.isArray(runResultOrFindings?.findings)
      ? runResultOrFindings.findings
      : [];

  const catalog = {
    'HC-CFG-001': {
      title: 'Valid signed webhook baseline delivery was rejected',
      rootCause: 'Handler rejected a freshly signed valid request, meaning webhook secret, provider header contract, Polar secret encoding, or route configuration does not match.',
      repairSteps: [
        'Confirm HOOKCHAOS_WEBHOOK_SECRET matches the server endpoint signing secret and verify the exact --provider flag.',
        'For Polar endpoints configured via @polar-sh/sdk with whsec_ keys, test with --polar-secret-encoding utf8.',
        'Verify raw-body middleware runs before JSON body parsers so HMAC bytes match verbatim.',
      ],
    },
    'HC-SEC-001': {
      title: 'Missing or non-constant-time HMAC webhook signature verification',
      rootCause: 'Handler accepted requests with tampered or missing provider signature headers, allowing spoofed webhook forgery.',
      repairSteps: [
        'Read the raw unparsed request body bytes before JSON parsing.',
        'Compute HMAC-SHA256 over the provider-specific signed payload and compare with crypto.timingSafeEqual.',
        'Return HTTP 400 or 401 immediately when signature verification fails.',
      ],
    },
    'HC-SEC-002': {
      title: 'Missing replay timestamp tolerance window',
      rootCause: 'Handler accepted a signed payload with a timestamp 15 minutes in the past, enabling captured replay attacks.',
      repairSteps: [
        'Parse the signed timestamp header (t=, webhook-timestamp, ts=, or x-webhook-timestamp).',
        'Reject events older than 300 seconds (Math.abs(nowSec - ts) > 300) with HTTP 400/401.',
      ],
    },
    'HC-IDEM-001': {
      title: 'Sequential duplicate webhook delivery caused repeated side effects',
      rootCause: 'Handler lacks durable event_id deduplication prior to mutating state.',
      repairSteps: [
        'Insert (provider, event_id) into a UNIQUE-constrained idempotency table inside the same DB transaction.',
        'Return HTTP 200 { received: true, duplicate: true } when the insert conflicts.',
      ],
    },
    'HC-CONC-001': {
      title: 'TOCTOU race condition under concurrent duplicate delivery',
      rootCause: 'Handler checks if an event was processed before starting async work instead of acquiring an atomic lock or UNIQUE constraint first.',
      repairSteps: [
        'Replace check-then-act (if (!seen.has(id)) { await work(); seen.add(id); }) with atomic claim-before-work.',
        'In PostgreSQL/SQLite use INSERT ... ON CONFLICT DO NOTHING RETURNING id; in single-node memory use a synchronous in-flight Set/Map claim before any await.',
      ],
    },
    'HC-CONC-500': {
      title: 'Unhandled concurrency exception (HTTP 5xx or timeout)',
      rootCause: 'Concurrent identical webhook requests triggered an uncaught constraint error, deadlock, or connection drop.',
      repairSteps: [
        'Catch SQLSTATE 23505 (unique_violation) cleanly and map duplicate inserts to an idempotent HTTP 200 acknowledgment.',
      ],
    },
    'HC-OOO-001': {
      title: 'Out-of-order delivery caused billing/lifecycle state regression',
      rootCause: 'Handler overwrote a newer terminal state (canceled/deleted/revoked) when an older event arrived later.',
      repairSteps: [
        'Store last_event_sequence / last_event_created_at per subject entity.',
        'Guard state updates with WHERE event_created_at >= existing_event_created_at (and never transition out of terminal canceled state on stale events).',
      ],
    },
    'HC-PARSE-500': {
      title: 'Unhandled JSON parse failure on malformed webhook payload',
      rootCause: 'Malformed JSON body threw an uncaught SyntaxError returning HTTP 500.',
      repairSteps: [
        'Wrap JSON.parse(rawBody) in try/catch after signature validation and return HTTP 400 with a safe error code.',
      ],
    },
    'HC-OBS-001': {
      title: 'Blind HTTP 2xx without deduplication or state telemetry (INCONCLUSIVE)',
      rootCause: 'Webhook endpoint returned HTTP 2xx without execution/deduplication response hints or a --state-url endpoint, so idempotency and state ordering could not be proven.',
      repairSteps: [
        'Pass --state-url pointing to a local GET endpoint returning {"eventExecutions":{"<eventId>":1},"subjects":{"<subjectId>":{"status":"canceled"}}}.',
        'Or return JSON telemetry fields from your handler ({ received: true, duplicate: true } on repeats, { ignored: true, status: existing.status } on stale out-of-order hits).',
      ],
    },
  };

  const uniqueRuleIds = [...new Set(findings.map((f) => f.ruleId))];
  const diagnoses = uniqueRuleIds.map((ruleId) => {
    const rawFallbackMsg = findings.find((f) => f.ruleId === ruleId)?.message || 'Handler failed chaos invariant.';
    const entry = catalog[ruleId] || {
      title: `Webhook resilience failure (${ruleId})`,
      rootCause: redactSecrets(rawFallbackMsg, extraSecrets),
      repairSteps: ['Inspect failing scenario status codes, add atomic idempotency and monotonic state ordering, then re-run HookChaos.'],
    };
    return {
      ruleId,
      ...entry,
      occurrences: findings.filter((f) => f.ruleId === ruleId).length,
    };
  });

  return {
    totalFindings: findings.length,
    healthy: findings.length === 0,
    diagnoses,
  };
}

/**
 * Generate concrete Node.js ESM hardening patch guidance for detected ruleIds.
 */
export function generateFixPatch(providerId = 'stripe', ruleIds = []) {
  const spec = getProvider(providerId);
  const rules = Array.isArray(ruleIds) && ruleIds.length > 0
    ? [...new Set(ruleIds)]
    : ['HC-SEC-001', 'HC-CONC-001', 'HC-OOO-001'];

  const snippets = [];
  if (rules.some((r) => r.startsWith('HC-SEC'))) {
    snippets.push(
      `// 1. Verify raw-body ${spec.name} HMAC + <=300s timestamp window using timingSafeEqual\n` +
      `const sigCheck = verifyWebhookSignature('${spec.id}', rawBody, req.headers, process.env.WEBHOOK_SECRET, { toleranceSec: 300 });\n` +
      `if (!sigCheck.ok) return res.status(401).json({ error: sigCheck.reason });`,
    );
  }
  if (rules.some((r) => r.startsWith('HC-CONC') || r.startsWith('HC-IDEM') || r.startsWith('HC-RETRY'))) {
    snippets.push(
      `// 2. Atomic claim BEFORE any await (eliminates Promise.all TOCTOU double-execution)\n` +
      `if (processedOrInFlight.has(eventId)) {\n` +
      `  return res.status(200).json({ received: true, duplicate: true });\n` +
      `}\n` +
      `processedOrInFlight.add(eventId);\n` +
      `try {\n` +
      `  await applyIdempotentStateTransition(event);\n` +
      `} catch (err) {\n` +
      `  processedOrInFlight.delete(eventId);\n` +
      `  throw err;\n` +
      `}`,
    );
  }
  if (rules.some((r) => r.startsWith('HC-OOO'))) {
    snippets.push(
      `// 3. Monotonic event ordering guard (prevents stale events resurrecting canceled/deleted state)\n` +
      `const existing = subjects.get(subjectId);\n` +
      `if (existing && (eventTs < existing.lastEventTs || (existing.status === 'canceled' && incomingStatus === 'active'))) {\n` +
      `  return res.status(200).json({ received: true, ignored: true, status: existing.status });\n` +
      `}`,
    );
  }
  if (rules.some((r) => r.startsWith('HC-PARSE'))) {
    snippets.push(
      `// 4. Safe JSON parsing after HMAC check\n` +
      `let event;\n` +
      `try { event = JSON.parse(rawBody); } catch { return res.status(400).json({ error: 'INVALID_JSON' }); }`,
    );
  }

  return {
    provider: spec.id,
    rulesAddressed: rules,
    patchText: snippets.join('\n\n'),
  };
}

/**
 * Execute bounded loopback webhook chaos scenarios against a local target URL.
 */
export async function runChaosSuite(options = {}) {
  const startedAtUtc = new Date().toISOString();
  const providerSpec = getProvider(options.provider || 'stripe');
  const entitlements = options.entitlements || MIT_ENTITLEMENTS;
  const allowBlind2xx = Boolean(options.allowBlind2xx);

  const targetInfo = await assertLoopbackTarget(options.targetUrl, { lookupFn: options.lookupFn });
  const stateTargetInfo = options.stateUrl
    ? await assertLoopbackTarget(options.stateUrl, { lookupFn: options.lookupFn })
    : null;

  const scenarios = resolveRequestedScenarios(options.scenarios);
  const timeoutMs = clampTimeoutMs(options.timeoutMs);
  const burstSize = scenarios.includes('concurrency-burst')
    ? validateBurstSize(options.burstSize)
    : DEFAULT_BURST_SIZE;
  const secret = String(options.secret ?? ['whsec', 'hookchaos', 'local', 'test', 'secret'].join('_'));
  const polarSecretEncoding = options.polarSecretEncoding === 'utf8' ? 'utf8' : 'auto';

  const results = [];
  for (const scenario of scenarios) {
    if (scenario === 'valid-baseline') {
      results.push(await runValidBaselineScenario(targetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding));
    } else if (scenario === 'bad-signature') {
      results.push(await runBadSignatureScenario(targetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding));
    } else if (scenario === 'timestamp-replay') {
      results.push(await runTimestampReplayScenario(targetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding));
    } else if (scenario === 'duplicate-replay') {
      results.push(await runDuplicateReplayScenario(targetInfo, stateTargetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding, allowBlind2xx));
    } else if (scenario === 'malformed-payload') {
      results.push(await runMalformedPayloadScenario(targetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding));
    } else if (scenario === 'concurrency-burst') {
      results.push(await runConcurrencyBurstScenario(targetInfo, stateTargetInfo, providerSpec, secret, burstSize, timeoutMs, polarSecretEncoding, allowBlind2xx));
    } else if (scenario === 'out-of-order-matrix') {
      results.push(await runOutOfOrderMatrixScenario(targetInfo, stateTargetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding, allowBlind2xx));
    } else if (scenario === 'partial-retry-storm') {
      results.push(await runPartialRetryStormScenario(targetInfo, stateTargetInfo, providerSpec, secret, timeoutMs, polarSecretEncoding, allowBlind2xx));
    }
  }

  const allFindings = results.flatMap((r) => r.findings);
  const passedCount = results.filter((r) => r.status === 'PASS').length;
  const inconclusiveCount = results.filter((r) => r.status === 'INCONCLUSIVE').length;
  const errorCount = results.filter((r) => r.status === 'FAIL').length;
  const skippedCount = results.filter((r) => r.skipped).length;
  const overallStatus = errorCount > 0 ? 'FAIL' : inconclusiveCount > 0 ? 'INCONCLUSIVE' : 'PASS';
  const verifiedPass = errorCount === 0 && inconclusiveCount === 0;
  const exitOk = errorCount === 0 && (inconclusiveCount === 0 || allowBlind2xx);

  return {
    schemaVersion: 1,
    tool: 'HookChaos',
    version: '1.0.1',
    startedAtUtc,
    finishedAtUtc: new Date().toISOString(),
    targetUrl: targetInfo.href,
    resolvedIp: targetInfo.resolvedIp,
    provider: providerSpec.id,
    tier: entitlements?.tier || 'mit',
    status: overallStatus,
    inconclusive: inconclusiveCount > 0,
    allowBlind2xx,
    passed: verifiedPass,
    exitOk,
    summary: {
      totalScenarios: results.length,
      passedScenarios: passedCount,
      inconclusiveScenarios: inconclusiveCount,
      failedScenarios: errorCount + (allowBlind2xx ? 0 : inconclusiveCount),
      errorScenarios: errorCount,
      skippedScenarios: skippedCount,
      totalRequests: results.reduce((sum, r) => sum + (r.requestsSent || 0), 0),
      totalFindings: allFindings.length,
    },
    scenarios: results,
    findings: allFindings,
  };
}
