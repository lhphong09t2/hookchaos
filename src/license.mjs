/**
 * Polar.sh Customer Portal License Key validator & hashed local offline cache.
 * Org: FlowBench Lab (flowbench-lab, orgId=d6e64041-29e5-41e6-a9f7-bc841952453e)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_POLAR_ORG_ID = 'd6e64041-29e5-41e6-a9f7-bc841952453e';
export const DEFAULT_KEY_PREFIX = 'HOOK-';
export const POLAR_VALIDATE_URL = 'https://api.polar.sh/v1/customer-portal/license-keys/validate';
export const DEFAULT_CACHE_TTL_MS = 12 * 60 * 60 * 1000;
export const DEFAULT_OFFLINE_GRACE_MS = 7 * 24 * 60 * 60 * 1000;
export const DEFAULT_FETCH_TIMEOUT_MS = 8000;
export const MAX_FETCH_TIMEOUT_MS = 10000;
export const MAX_RESPONSE_BODY_BYTES = 8192;

const HEX64_RE = /^[0-9a-f]{64}$/;

export const FREE_ENTITLEMENTS = Object.freeze({
  tier: 'free',
  proProviders: false,
  concurrencyBurst: false,
  outOfOrderMatrix: false,
  retryStorm: false,
  sarifReport: true,
  junitReport: true,
  mcpServer: true,
});

export const PRO_ENTITLEMENTS = Object.freeze({
  tier: 'pro',
  proProviders: true,
  concurrencyBurst: true,
  outOfOrderMatrix: true,
  retryStorm: true,
  sarifReport: true,
  junitReport: true,
  mcpServer: true,
});

/**
 * Default hashed license cache location outside product directories.
 * @returns {string}
 */
export function getDefaultCachePath() {
  const overrideDir = String(process.env.HOOKCHAOS_CACHE_DIR ?? '').trim();
  const baseDir = overrideDir || path.join(os.homedir(), '.hookchaos');
  return path.join(baseDir, 'license-cache.json');
}

function normalizeLicenseKey(rawKey) {
  return String(rawKey ?? '').trim();
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

function maskLicenseKey(rawKey) {
  const clean = normalizeLicenseKey(rawKey);
  if (clean.length <= 8) return '****';
  return `${clean.slice(0, 4)}...${clean.slice(-4)}`;
}

function readCacheFile(cachePath) {
  if (!cachePath) return null;
  try {
    if (!fs.existsSync(cachePath)) return null;
    const raw = fs.readFileSync(cachePath, 'utf8');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function writeCacheFileAtomic(cachePath, payload) {
  if (!cachePath) return;
  const dir = path.dirname(cachePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${cachePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(payload, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, cachePath);
}

/**
 * Remove stored local license cache if present.
 * @param {string} [cachePath]
 */
export function clearLicenseCache(cachePath = getDefaultCachePath()) {
  try {
    if (cachePath && fs.existsSync(cachePath)) {
      fs.unlinkSync(cachePath);
    }
  } catch {}
}

function parsePolarStatus(data) {
  return String(data?.license_key?.status ?? data?.status ?? '').trim().toLowerCase();
}

function parsePolarExpiresAtStrict(data) {
  const raw = data?.license_key?.expires_at ?? data?.expires_at;
  if (raw === null || raw === undefined) return { ok: true, value: null };
  const str = String(raw).trim();
  if (!str) return { ok: true, value: null };
  const ms = Date.parse(str);
  if (!Number.isFinite(ms)) return { ok: false, value: null };
  return { ok: true, value: new Date(ms).toISOString() };
}

function inferTierFromPolarData(data) {
  const metaTier = String(
    data?.benefit?.properties?.tier ??
      data?.license_key?.benefit?.properties?.tier ??
      data?.benefit?.description ??
      '',
  )
    .trim()
    .toLowerCase();
  if (metaTier.includes('org') || metaTier.includes('enterprise')) return 'org';
  if (metaTier.includes('team')) return 'team';
  return 'pro';
}

function isCacheFresh(record, keySha, orgId, nowMs, ttlMs) {
  if (!record || record.valid !== true || record.revoked === true) return false;
  if (typeof keySha !== 'string' || !HEX64_RE.test(keySha)) return false;
  if (typeof record.keySha256 !== 'string' || !HEX64_RE.test(record.keySha256)) return false;
  if (orgId !== DEFAULT_POLAR_ORG_ID || record.organizationId !== DEFAULT_POLAR_ORG_ID) return false;
  if (record.keySha256 !== keySha) return false;
  if (!Number.isFinite(record.validatedAtMs) || record.validatedAtMs <= 0) return false;
  if (record.validatedAtMs - nowMs > 5 * 60 * 1000) return false;
  if (record.expiresAt !== null && record.expiresAt !== undefined && record.expiresAt !== '') {
    if (typeof record.expiresAt !== 'string') return false;
    const expMs = Date.parse(record.expiresAt);
    if (!Number.isFinite(expMs) || nowMs > expMs) return false;
  }
  return Math.max(0, nowMs - record.validatedAtMs) <= ttlMs;
}

async function readBoundedResponseText(res) {
  try {
    if (typeof res?.text === 'function') {
      const txt = await res.text();
      return String(txt ?? '').slice(0, MAX_RESPONSE_BODY_BYTES);
    }
  } catch {}
  return '';
}

/**
 * Validate a Polar.sh license key via `/v1/customer-portal/license-keys/validate`
 * pinned strictly to FlowBench Lab orgId (`d6e64041-29e5-41e6-a9f7-bc841952453e`)
 * and `HOOK-` key prefix, with hashed offline cache (`12h` TTL, `7d` offline grace).
 */
export async function validateLicense(options = {}) {
  const cleanKey = normalizeLicenseKey(options.key ?? process.env.HOOKCHAOS_LICENSE_KEY ?? '');
  const requestedOrg = String(options.orgId ?? options.organizationId ?? DEFAULT_POLAR_ORG_ID).trim() || DEFAULT_POLAR_ORG_ID;
  const cachePath = options.cachePath === null ? null : (options.cachePath || getDefaultCachePath());
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const cacheTtlMs = Number.isFinite(options.cacheTtlMs) && options.cacheTtlMs >= 0 ? options.cacheTtlMs : DEFAULT_CACHE_TTL_MS;
  const offlineGraceMs = Number.isFinite(options.offlineGraceMs) && options.offlineGraceMs >= 0
    ? options.offlineGraceMs
    : DEFAULT_OFFLINE_GRACE_MS;
  const rawTimeout = Number(options.timeoutMs);
  const timeoutMs = Number.isFinite(rawTimeout) && rawTimeout > 0
    ? Math.min(rawTimeout, MAX_FETCH_TIMEOUT_MS)
    : DEFAULT_FETCH_TIMEOUT_MS;
  const forceRefresh = Boolean(options.forceRefresh);
  const offlineOnly = Boolean(options.offlineOnly);
  const expectedPrefix = options.expectedPrefix === null || options.expectedPrefix === ''
    ? ''
    : String(options.expectedPrefix ?? DEFAULT_KEY_PREFIX).trim().toUpperCase();

  if (requestedOrg !== DEFAULT_POLAR_ORG_ID) {
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'validation-error',
      errorCode: 'ORG_ID_MISMATCH',
      message: `Organization ID is pinned to FlowBench Lab (${DEFAULT_POLAR_ORG_ID}); foreign org overrides are rejected.`,
      organizationId: DEFAULT_POLAR_ORG_ID,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }
  const orgId = DEFAULT_POLAR_ORG_ID;

  if (!cleanKey) {
    return {
      ok: true,
      licensed: false,
      tier: 'free',
      source: 'free-core',
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  if (cleanKey.length < 8 || /\s/.test(cleanKey)) {
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'validation-error',
      errorCode: 'INVALID_KEY_FORMAT',
      message: 'License key must be at least 8 non-whitespace characters.',
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  if (expectedPrefix && !cleanKey.toUpperCase().startsWith(expectedPrefix)) {
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'validation-error',
      errorCode: 'WRONG_PRODUCT_KEY',
      message: `License key must begin with '${expectedPrefix}'.`,
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  const keySha = sha256Hex(cleanKey);
  const cached = readCacheFile(cachePath);

  if (!forceRefresh && isCacheFresh(cached, keySha, orgId, nowMs, cacheTtlMs)) {
    return {
      ok: true,
      licensed: true,
      tier: cached.tier || 'pro',
      source: 'cache',
      keyPreview: cached.keyPreview || maskLicenseKey(cleanKey),
      organizationId: orgId,
      validatedAtUtc: new Date(cached.validatedAtMs).toISOString(),
      expiresAt: cached.expiresAt || null,
      entitlements: { ...PRO_ENTITLEMENTS, tier: cached.tier || 'pro' },
    };
  }

  if (offlineOnly) {
    if (isCacheFresh(cached, keySha, orgId, nowMs, offlineGraceMs)) {
      return {
        ok: true,
        licensed: true,
        tier: cached.tier || 'pro',
        source: 'offline-grace',
        keyPreview: cached.keyPreview || maskLicenseKey(cleanKey),
        organizationId: orgId,
        validatedAtUtc: new Date(cached.validatedAtMs).toISOString(),
        expiresAt: cached.expiresAt || null,
        entitlements: { ...PRO_ENTITLEMENTS, tier: cached.tier || 'pro' },
      };
    }
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'offline-cache-miss',
      errorCode: 'OFFLINE_NO_VALID_CACHE',
      message: 'No valid offline license cache found; online Polar.sh validation required.',
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'network-error',
      errorCode: 'FETCH_UNAVAILABLE',
      message: 'Fetch implementation is unavailable for license validation.',
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res;
  try {
    res = await fetchImpl(POLAR_VALIDATE_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        key: cleanKey,
        organization_id: orgId,
      }),
      signal: controller.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    if (isCacheFresh(cached, keySha, orgId, nowMs, offlineGraceMs)) {
      return {
        ok: true,
        licensed: true,
        tier: cached.tier || 'pro',
        source: 'offline-grace',
        keyPreview: cached.keyPreview || maskLicenseKey(cleanKey),
        organizationId: orgId,
        validatedAtUtc: new Date(cached.validatedAtMs).toISOString(),
        expiresAt: cached.expiresAt || null,
        entitlements: { ...PRO_ENTITLEMENTS, tier: cached.tier || 'pro' },
      };
    }
    const isAbort = err && err.name === 'AbortError';
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'network-error',
      errorCode: isAbort ? 'NETWORK_TIMEOUT' : 'NETWORK_ERROR',
      message: isAbort ? 'Polar license validation timed out.' : 'Polar license validation network error.',
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  } finally {
    clearTimeout(timer);
  }

  if (!res || !res.ok) {
    const status = Number(res?.status || 0);
    await readBoundedResponseText(res);
    if (status >= 500 && isCacheFresh(cached, keySha, orgId, nowMs, offlineGraceMs)) {
      return {
        ok: true,
        licensed: true,
        tier: cached.tier || 'pro',
        source: 'offline-grace',
        keyPreview: cached.keyPreview || maskLicenseKey(cleanKey),
        organizationId: orgId,
        validatedAtUtc: new Date(cached.validatedAtMs).toISOString(),
        expiresAt: cached.expiresAt || null,
        entitlements: { ...PRO_ENTITLEMENTS, tier: cached.tier || 'pro' },
      };
    }
    if (status === 401 || status === 403 || status === 404 || status === 422) {
      clearLicenseCache(cachePath);
    }
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'polar-rejected',
      status,
      errorCode: status ? `POLAR_HTTP_${status}` : 'POLAR_ERROR',
      message: `Polar license validation failed (HTTP ${status || 'unknown'}).`,
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  let data;
  try {
    data = await res.json();
  } catch {
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'polar-invalid-json',
      errorCode: 'INVALID_POLAR_RESPONSE',
      message: 'Polar license validation returned malformed JSON.',
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    clearLicenseCache(cachePath);
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'polar-invalid-json',
      errorCode: 'INVALID_POLAR_RESPONSE',
      message: 'Polar license validation returned unexpected payload shape.',
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  const polarStatus = parsePolarStatus(data);
  const explicitValidBool = typeof data.valid === 'boolean' ? data.valid : null;
  const statusActive = polarStatus === 'granted' || polarStatus === 'active';
  const isActive =
    explicitValidBool === false
      ? false
      : (explicitValidBool === true || statusActive) && (!polarStatus || statusActive);

  if (!isActive) {
    clearLicenseCache(cachePath);
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'polar-revoked',
      errorCode: 'LICENSE_NOT_ACTIVE',
      message: `License status is '${polarStatus || (explicitValidBool === false ? 'invalid' : 'inactive')}'.`,
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  const expiresParsed = parsePolarExpiresAtStrict(data);
  if (!expiresParsed.ok) {
    clearLicenseCache(cachePath);
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'polar-invalid-json',
      errorCode: 'INVALID_EXPIRES_AT',
      message: 'Polar license validation returned unparseable expires_at timestamp.',
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  const expiresAt = expiresParsed.value;
  if (expiresAt && nowMs > Date.parse(expiresAt)) {
    clearLicenseCache(cachePath);
    return {
      ok: false,
      licensed: false,
      tier: 'free',
      source: 'polar-expired',
      errorCode: 'LICENSE_EXPIRED',
      message: 'License key has expired.',
      organizationId: orgId,
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }

  const tier = inferTierFromPolarData(data);
  const cacheRecord = {
    schemaVersion: 1,
    keySha256: keySha,
    keyPreview: maskLicenseKey(cleanKey),
    organizationId: orgId,
    tier,
    valid: true,
    revoked: false,
    status: polarStatus || 'granted',
    validatedAtMs: nowMs,
    expiresAt,
  };
  writeCacheFileAtomic(cachePath, cacheRecord);

  return {
    ok: true,
    licensed: true,
    tier,
    source: 'polar-live',
    keyPreview: cacheRecord.keyPreview,
    organizationId: orgId,
    validatedAtUtc: new Date(nowMs).toISOString(),
    expiresAt,
    entitlements: { ...PRO_ENTITLEMENTS, tier },
  };
}

/**
 * Inspect cached license status without making outbound network requests.
 */
export function getCachedLicenseStatus({ cachePath = getDefaultCachePath(), nowMs = Date.now(), offlineGraceMs = DEFAULT_OFFLINE_GRACE_MS } = {}) {
  const cached = readCacheFile(cachePath);
  if (!cached || cached.valid !== true || cached.revoked === true) {
    return {
      licensed: false,
      tier: 'free',
      source: 'none',
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }
  const withinGrace = isCacheFresh(cached, cached.keySha256, cached.organizationId, nowMs, offlineGraceMs);
  if (!withinGrace) {
    return {
      licensed: false,
      tier: 'free',
      source: 'expired-cache',
      keyPreview: cached.keyPreview || '',
      entitlements: { ...FREE_ENTITLEMENTS },
    };
  }
  return {
    licensed: true,
    tier: cached.tier || 'pro',
    source: 'cache',
    keyPreview: cached.keyPreview || '',
    organizationId: DEFAULT_POLAR_ORG_ID,
    validatedAtUtc: new Date(cached.validatedAtMs).toISOString(),
    expiresAt: cached.expiresAt || null,
    entitlements: { ...PRO_ENTITLEMENTS, tier: cached.tier || 'pro' },
  };
}
