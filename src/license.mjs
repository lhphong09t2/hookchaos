/**
 * Zero-egress MIT entitlement stub (v1.0.1+).
 * All 8 chaos scenarios and 7 webhook providers are 100% open source under MIT with $0 external network calls.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_KEY_PREFIX = 'HOOK-';

export const MIT_ENTITLEMENTS = Object.freeze({
  tier: 'mit',
  proProviders: true,
  concurrencyBurst: true,
  outOfOrderMatrix: true,
  retryStorm: true,
  sarifReport: true,
  junitReport: true,
  mcpServer: true,
});

export const FREE_ENTITLEMENTS = MIT_ENTITLEMENTS;
export const PRO_ENTITLEMENTS = MIT_ENTITLEMENTS;

/**
 * Default cache location retained only for clearing legacy v1.0.0 cache files if present.
 * @returns {string}
 */
export function getDefaultCachePath() {
  const overrideDir = String(process.env.HOOKCHAOS_CACHE_DIR ?? '').trim();
  const baseDir = overrideDir || path.join(os.homedir(), '.hookchaos');
  return path.join(baseDir, 'license-cache.json');
}

/**
 * Remove legacy local license cache if present on disk.
 * @param {string} [cachePath]
 */
export function clearLicenseCache(cachePath = getDefaultCachePath()) {
  try {
    if (cachePath && fs.existsSync(cachePath)) {
      fs.unlinkSync(cachePath);
    }
  } catch {}
}

/**
 * Local zero-egress MIT compatibility shim for legacy callers; performs zero external HTTP requests.
 */
export async function validateLicense() {
  return {
    ok: true,
    licensed: true,
    tier: 'mit',
    source: 'mit-open-source',
    message: 'HookChaos v1.0.1 is 100% MIT open source; no license key or external validation is required.',
    entitlements: { ...MIT_ENTITLEMENTS },
  };
}

/**
 * Local zero-egress status check; performs zero external HTTP requests.
 */
export function getCachedLicenseStatus() {
  return {
    licensed: true,
    tier: 'mit',
    source: 'mit-open-source',
    message: 'HookChaos v1.0.1 is 100% MIT open source; all 8 scenarios and 7 providers are unlocked.',
    entitlements: { ...MIT_ENTITLEMENTS },
  };
}
