/**
 * Strict loopback-only SSRF guard for HookChaos.
 * Permits ONLY 127.0.0.1, ::1, and localhost (verified to resolve exclusively
 * to 127.0.0.1 or ::1) over http/https with zero redirects.
 */
import dns from 'node:dns/promises';
import net from 'node:net';

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);
const ALLOWED_RAW_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);
const ALLOWED_LOOPBACK_IPS = new Set(['127.0.0.1', '::1']);
const DEFAULT_DNS_TIMEOUT_MS = 3000;

export class SsrfGuardError extends Error {
  /**
   * Create a typed SSRF guard error.
   * @param {string} message
   * @param {string} [code]
   */
  constructor(message, code = 'ERR_SSRF_LOOPBACK_ONLY') {
    super(message);
    this.name = 'SsrfGuardError';
    this.code = code;
  }
}

function canonicalizeLoopbackIp(ip) {
  const clean = String(ip ?? '').trim().toLowerCase();
  if (clean === '0:0:0:0:0:0:0:1') return '::1';
  return clean;
}

/**
 * Extract the raw authority host substring before URL parser normalization so
 * decimal/octal/hex IP obfuscation (e.g. 2130706433, 0177.0.0.1, 0x7f000001) is blocked.
 */
function extractRawAuthorityHost(rawUrl) {
  const trimmed = String(rawUrl ?? '').trim();
  const match = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)/.exec(trimmed);
  if (!match) return '';
  const authority = match[2];
  if (!authority || authority.includes('@')) return '';
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    if (closeIdx < 0) return '';
    const bracketed = authority.slice(0, closeIdx + 1).toLowerCase();
    const tail = authority.slice(closeIdx + 1);
    if (tail && !/^:\d+$/.test(tail)) return '';
    return bracketed;
  }
  const colonIdx = authority.indexOf(':');
  if (colonIdx >= 0) {
    const portPart = authority.slice(colonIdx + 1);
    if (!/^\d+$/.test(portPart)) return '';
    return authority.slice(0, colonIdx).toLowerCase();
  }
  return authority.toLowerCase();
}

/**
 * Normalize an IP address string and verify strict loopback membership (127.0.0.1 or ::1).
 * @param {string} ip
 * @returns {boolean}
 */
export function isStrictLoopbackIp(ip) {
  const canonical = canonicalizeLoopbackIp(ip);
  return ALLOWED_LOOPBACK_IPS.has(canonical);
}

/**
 * Synchronously validate URL syntax, protocol, raw authority host, and port bounds.
 * @param {string} rawUrl
 * @returns {{ url: URL, hostname: string, rawHost: string, port: number }}
 */
export function validateLoopbackUrlSync(rawUrl) {
  const input = String(rawUrl ?? '').trim();
  if (!input || input.length > 2048) {
    throw new SsrfGuardError('Target URL must be a non-empty string (<= 2048 chars).', 'ERR_INVALID_TARGET_URL');
  }
  if (/[\x00-\x1f\x7f\s]/.test(input)) {
    throw new SsrfGuardError('Target URL contains forbidden control characters or whitespace.', 'ERR_INVALID_TARGET_URL');
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new SsrfGuardError('Target URL could not be parsed as a valid URL.', 'ERR_INVALID_TARGET_URL');
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    throw new SsrfGuardError(
      `Unsupported protocol '${parsed.protocol}'; only http: and https: loopback targets are allowed.`,
      'ERR_SSRF_PROTOCOL_BLOCKED',
    );
  }
  if (parsed.username || parsed.password) {
    throw new SsrfGuardError('Target URL must not contain embedded userinfo credentials.', 'ERR_SSRF_USERINFO_BLOCKED');
  }

  const rawHost = extractRawAuthorityHost(input);
  if (!rawHost || !ALLOWED_RAW_HOSTS.has(rawHost)) {
    throw new SsrfGuardError(
      `Host '${rawHost || parsed.hostname || 'unknown'}' blocked by strict loopback guard; only 127.0.0.1, [::1], or localhost are permitted.`,
      'ERR_SSRF_LOOPBACK_ONLY',
    );
  }

  const normalizedHostname = canonicalizeLoopbackIp(parsed.hostname.replace(/^\[|\]$/g, ''));
  if (normalizedHostname !== 'localhost' && !isStrictLoopbackIp(normalizedHostname)) {
    throw new SsrfGuardError(
      `Normalized hostname '${normalizedHostname}' is not strictly 127.0.0.1, ::1, or localhost.`,
      'ERR_SSRF_LOOPBACK_ONLY',
    );
  }

  const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new SsrfGuardError(`Invalid TCP port '${parsed.port || port}'.`, 'ERR_INVALID_TARGET_PORT');
  }

  return {
    url: parsed,
    hostname: normalizedHostname,
    rawHost,
    port,
  };
}

/**
 * Assert that a target URL resolves strictly to loopback IP 127.0.0.1 or ::1.
 * Preserves all verified loopback addresses for dual-stack Happy Eyeballs support.
 * @param {string} rawUrl
 * @param {{ lookupFn?: Function, timeoutMs?: number }} [options]
 * @returns {Promise<{ ok: true, url: URL, href: string, hostname: string, resolvedIp: string, family: 4 | 6, resolvedAddresses: Array<{ address: string, family: 4 | 6 }>, port: number }>}
 */
export async function assertLoopbackTarget(rawUrl, options = {}) {
  const checked = validateLoopbackUrlSync(rawUrl);
  const { url, hostname, port } = checked;

  if (hostname === '127.0.0.1') {
    const resolvedAddresses = [{ address: '127.0.0.1', family: 4 }];
    return {
      ok: true,
      url,
      href: url.toString(),
      hostname,
      resolvedIp: '127.0.0.1',
      family: 4,
      resolvedAddresses,
      port,
    };
  }
  if (hostname === '::1') {
    const resolvedAddresses = [{ address: '::1', family: 6 }];
    return {
      ok: true,
      url,
      href: url.toString(),
      hostname,
      resolvedIp: '::1',
      family: 6,
      resolvedAddresses,
      port,
    };
  }

  const lookupFn = typeof options.lookupFn === 'function'
    ? options.lookupFn
    : (host) => dns.lookup(host, { all: true });
  const timeoutMs = Math.min(Math.max(Number(options.timeoutMs) || DEFAULT_DNS_TIMEOUT_MS, 100), 10000);

  let records;
  let timer = null;
  try {
    const lookupPromise = Promise.resolve(lookupFn(hostname, { all: true }));
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new SsrfGuardError('Loopback DNS lookup timed out.', 'ERR_SSRF_DNS_TIMEOUT')), timeoutMs);
    });
    records = await Promise.race([lookupPromise, timeoutPromise]);
  } catch (err) {
    if (err instanceof SsrfGuardError) throw err;
    throw new SsrfGuardError(
      `Failed to resolve loopback hostname '${hostname}': ${err instanceof Error ? err.message : String(err)}`,
      'ERR_SSRF_DNS_FAILED',
    );
  } finally {
    if (timer !== null) clearTimeout(timer);
  }

  const list = Array.isArray(records) ? records : records ? [records] : [];
  if (list.length === 0) {
    throw new SsrfGuardError(`Loopback hostname '${hostname}' returned zero DNS records.`, 'ERR_SSRF_DNS_EMPTY');
  }

  const seenAddrs = new Set();
  const resolvedAddresses = [];
  for (const rec of list) {
    const rawAddr = typeof rec === 'string' ? rec : rec?.address ?? '';
    const canonicalAddr = canonicalizeLoopbackIp(rawAddr);
    const ipVer = net.isIP(canonicalAddr);
    if (!ipVer || !ALLOWED_LOOPBACK_IPS.has(canonicalAddr)) {
      throw new SsrfGuardError(
        `DNS resolution for '${hostname}' returned non-loopback address '${rawAddr || 'unknown'}'; blocked by SSRF guard.`,
        'ERR_SSRF_DNS_REBINDING_BLOCKED',
      );
    }
    if (!seenAddrs.has(canonicalAddr)) {
      seenAddrs.add(canonicalAddr);
      resolvedAddresses.push({
        address: canonicalAddr,
        family: ipVer === 6 ? 6 : 4,
      });
    }
  }

  return {
    ok: true,
    url,
    href: url.toString(),
    hostname,
    resolvedIp: resolvedAddresses[0].address,
    family: resolvedAddresses[0].family,
    resolvedAddresses,
    port,
  };
}
