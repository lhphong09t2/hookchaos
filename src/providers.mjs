/**
 * Provider registry, canonical event payload builders, and HMAC webhook signing/verification.
 * Free Core (MIT): stripe, polar, github
 * Pro Pack: paddle, lemonsqueezy, shopify, custom-hmac
 */
import crypto from 'node:crypto';

export const FREE_PROVIDERS = Object.freeze(['stripe', 'polar', 'github']);
export const PRO_PROVIDERS = Object.freeze(['paddle', 'lemonsqueezy', 'shopify', 'custom-hmac']);

export const PROVIDERS = Object.freeze({
  stripe: Object.freeze({
    id: 'stripe',
    name: 'Stripe',
    tier: 'free',
    supportsTimestampReplay: true,
    signatureHeader: 'stripe-signature',
    defaultEvent: 'checkout.session.completed',
    orderedLifecycle: Object.freeze([
      'checkout.session.completed',
      'customer.subscription.created',
      'invoice.payment_succeeded',
      'customer.subscription.deleted',
    ]),
    description: 'Stripe HMAC-SHA256 t=...,v1=... signatures & billing lifecycle events',
  }),
  polar: Object.freeze({
    id: 'polar',
    name: 'Polar.sh (Standard Webhooks)',
    tier: 'free',
    supportsTimestampReplay: true,
    signatureHeader: 'webhook-signature',
    defaultEvent: 'order.paid',
    orderedLifecycle: Object.freeze([
      'checkout.created',
      'order.paid',
      'subscription.created',
      'subscription.revoked',
    ]),
    description: 'Polar Standard Webhooks webhook-id / webhook-timestamp / v1,<base64> signing',
  }),
  github: Object.freeze({
    id: 'github',
    name: 'GitHub Webhooks',
    tier: 'free',
    supportsTimestampReplay: false,
    signatureHeader: 'x-hub-signature-256',
    defaultEvent: 'marketplace_purchase.purchased',
    orderedLifecycle: Object.freeze([
      'marketplace_purchase.purchased',
      'marketplace_purchase.changed',
      'marketplace_purchase.cancelled',
    ]),
    description: 'GitHub sha256=<hex> X-Hub-Signature-256 & delivery UUID events',
  }),
  paddle: Object.freeze({
    id: 'paddle',
    name: 'Paddle Billing',
    tier: 'pro',
    supportsTimestampReplay: true,
    signatureHeader: 'paddle-signature',
    defaultEvent: 'transaction.completed',
    orderedLifecycle: Object.freeze([
      'transaction.completed',
      'subscription.created',
      'subscription.activated',
      'subscription.canceled',
    ]),
    description: 'Paddle ts=...;h1=<hex> HMAC-SHA256 billing events',
  }),
  lemonsqueezy: Object.freeze({
    id: 'lemonsqueezy',
    name: 'Lemon Squeezy',
    tier: 'pro',
    supportsTimestampReplay: false,
    signatureHeader: 'x-signature',
    defaultEvent: 'order_created',
    orderedLifecycle: Object.freeze([
      'order_created',
      'subscription_created',
      'subscription_payment_success',
      'subscription_cancelled',
    ]),
    description: 'Lemon Squeezy X-Signature hex HMAC-SHA256 & X-Event-Name webhooks',
  }),
  shopify: Object.freeze({
    id: 'shopify',
    name: 'Shopify',
    tier: 'pro',
    supportsTimestampReplay: false,
    signatureHeader: 'x-shopify-hmac-sha256',
    defaultEvent: 'orders/paid',
    orderedLifecycle: Object.freeze([
      'orders/create',
      'orders/paid',
      'orders/cancelled',
    ]),
    description: 'Shopify base64 X-Shopify-Hmac-Sha256 & X-Shopify-Topic events',
  }),
  'custom-hmac': Object.freeze({
    id: 'custom-hmac',
    name: 'Custom HMAC',
    tier: 'pro',
    supportsTimestampReplay: true,
    signatureHeader: 'x-webhook-signature',
    defaultEvent: 'subscription.created',
    orderedLifecycle: Object.freeze([
      'payment.succeeded',
      'subscription.created',
      'subscription.updated',
      'subscription.canceled',
    ]),
    description: 'Generic timestamped sha256=<hex> webhook contract',
  }),
});

/**
 * List provider definitions.
 * @param {{ includePro?: boolean }} [options]
 */
export function listProviders({ includePro = true } = {}) {
  return Object.values(PROVIDERS).filter((p) => includePro || p.tier === 'free');
}

/**
 * Resolve a provider definition by ID or throw ERR_UNKNOWN_PROVIDER.
 * @param {string} providerId
 */
export function getProvider(providerId) {
  const key = String(providerId ?? '').trim().toLowerCase();
  const spec = PROVIDERS[key];
  if (!spec) {
    const err = new Error(`Unsupported webhook provider '${providerId}'. Supported: ${Object.keys(PROVIDERS).join(', ')}.`);
    err.code = 'ERR_UNKNOWN_PROVIDER';
    throw err;
  }
  return spec;
}

/**
 * Return true if provider belongs to Pro tier.
 * @param {string} providerId
 */
export function isProProvider(providerId) {
  return getProvider(providerId).tier === 'pro';
}

function toBodyBuffer(rawBody) {
  if (Buffer.isBuffer(rawBody)) return rawBody;
  if (rawBody instanceof Uint8Array) return Buffer.from(rawBody);
  return Buffer.from(String(rawBody ?? ''), 'utf8');
}

function hmacSha256PrefixBody(keyInput, prefix, bodyBuf, encoding) {
  const mac = crypto.createHmac('sha256', keyInput);
  if (prefix) mac.update(prefix, 'utf8');
  mac.update(bodyBuf);
  return mac.digest(encoding);
}

/**
 * Resolve Polar HMAC key bytes cleanly for both @polar-sh/sdk (`polar_whs_*` UTF-8)
 * and strict Standard Webhooks (`whsec_<strict-base64>`).
 */
export function decodePolarSecret(secret, encodingMode = 'auto') {
  const s = String(secret ?? '');
  if (encodingMode === 'utf8') return Buffer.from(s, 'utf8');
  if (s.startsWith('polar_whs_')) {
    return Buffer.from(s, 'utf8');
  }
  if (s.startsWith('whsec_')) {
    const raw = s.slice('whsec_'.length);
    if (raw.length >= 16 && raw.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
      const decoded = Buffer.from(raw, 'base64');
      if (decoded.toString('base64') === raw) {
        return decoded;
      }
    }
  }
  return Buffer.from(s, 'utf8');
}

function timingSafeTextEqual(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Construct a deterministic canonical JSON webhook payload for the chosen provider.
 */
export function buildWebhookPayload(providerId, options = {}) {
  const spec = getProvider(providerId);
  const eventType = String(options.eventType || spec.defaultEvent);
  const timestampSec = Number.isInteger(options.timestampSec)
    ? options.timestampSec
    : Math.floor(Date.now() / 1000);
  const sequence = Number.isInteger(options.sequence) ? options.sequence : 1;
  const eventId = String(options.eventId || `evt_${spec.id.replace(/[^a-z0-9]/g, '')}_${crypto.randomUUID().slice(0, 12)}`);
  const subjectId = String(options.subjectId || `sub_test_${sequence}`);

  if (options.overridePayload !== undefined) {
    const rawBody = typeof options.overridePayload === 'string'
      ? options.overridePayload
      : JSON.stringify(options.overridePayload);
    return { provider: spec.id, eventType, eventId, timestampSec, sequence, rawBody };
  }

  let bodyObj;
  if (spec.id === 'stripe') {
    bodyObj = {
      id: eventId,
      object: 'event',
      api_version: '2025-11-17.acacia',
      created: timestampSec,
      type: eventType,
      data: {
        object: {
          id: subjectId,
          object: eventType.startsWith('invoice') ? 'invoice' : eventType.startsWith('checkout') ? 'checkout.session' : 'subscription',
          status: eventType.includes('deleted') ? 'canceled' : eventType.includes('failed') ? 'past_due' : 'active',
          amount_paid: 4900,
          currency: 'usd',
          sequence,
          ...(options.data || {}),
        },
      },
    };
  } else if (spec.id === 'polar') {
    bodyObj = {
      type: eventType,
      timestamp: new Date(timestampSec * 1000).toISOString(),
      data: {
        id: subjectId,
        event_id: eventId,
        status: eventType.includes('revoked') ? 'revoked' : 'active',
        amount: 4900,
        currency: 'usd',
        sequence,
        ...(options.data || {}),
      },
    };
  } else if (spec.id === 'github') {
    const action = eventType.includes('.') ? eventType.split('.').slice(1).join('.') : 'triggered';
    const isCancelled = eventType.includes('cancel') || eventType.includes('closed');
    bodyObj = {
      action,
      delivery_id: eventId,
      subject_id: subjectId,
      created_at: new Date(timestampSec * 1000).toISOString(),
      timestamp: timestampSec,
      sequence,
      status: isCancelled ? 'cancelled' : 'active',
      marketplace_purchase: {
        account: { id: subjectId, type: 'Organization' },
      },
      installation: { id: subjectId },
      sender: { login: 'flowbench-test' },
      ...(options.data || {}),
    };
  } else if (spec.id === 'paddle') {
    bodyObj = {
      event_id: eventId,
      event_type: eventType,
      occurred_at: new Date(timestampSec * 1000).toISOString(),
      data: {
        id: subjectId,
        status: eventType.includes('canceled') ? 'canceled' : 'active',
        sequence,
        ...(options.data || {}),
      },
    };
  } else if (spec.id === 'lemonsqueezy') {
    bodyObj = {
      meta: {
        event_name: eventType,
        custom_data: { event_id: eventId, sequence },
      },
      data: {
        type: 'subscriptions',
        id: subjectId,
        attributes: {
          status: eventType.includes('cancelled') ? 'cancelled' : 'active',
          created_at: new Date(timestampSec * 1000).toISOString(),
          ...(options.data || {}),
        },
      },
    };
  } else if (spec.id === 'shopify') {
    const isCancelled = eventType.includes('cancelled') || eventType.includes('void');
    bodyObj = {
      id: subjectId,
      event_id: eventId,
      topic: eventType,
      status: isCancelled ? 'cancelled' : 'paid',
      financial_status: isCancelled ? 'voided' : 'paid',
      updated_at: new Date(timestampSec * 1000).toISOString(),
      sequence,
      ...(options.data || {}),
    };
  } else {
    bodyObj = {
      id: eventId,
      type: eventType,
      timestamp: timestampSec,
      sequence,
      data: {
        id: subjectId,
        status: eventType.includes('canceled') ? 'canceled' : 'active',
        ...(options.data || {}),
      },
    };
  }

  return {
    provider: spec.id,
    eventType,
    eventId,
    timestampSec,
    sequence,
    rawBody: JSON.stringify(bodyObj),
  };
}

/**
 * Sign a webhook raw body with provider-accurate headers.
 * Never returns or logs the secret material.
 */
export function signWebhookPayload(providerId, rawBody, secret, options = {}) {
  const spec = getProvider(providerId);
  const bodyBuf = toBodyBuffer(rawBody);
  const bodyStr = Buffer.isBuffer(rawBody) ? bodyBuf.toString('utf8') : String(rawBody ?? '');
  const sec = String(secret ?? '');
  const timestampSec = Number.isInteger(options.timestampSec)
    ? options.timestampSec
    : Math.floor(Date.now() / 1000);
  const eventId = String(options.eventId || `evt_${crypto.randomUUID().slice(0, 12)}`);
  const eventType = String(options.eventType || spec.defaultEvent);

  const headers = {
    'content-type': 'application/json',
    'user-agent': 'HookChaos/1.0.0',
    'x-hookchaos-event-id': eventId,
    'x-hookchaos-provider': spec.id,
  };

  if (spec.id === 'stripe') {
    const sig = hmacSha256PrefixBody(sec, `${timestampSec}.`, bodyBuf, 'hex');
    headers['stripe-signature'] = `t=${timestampSec},v1=${sig}`;
  } else if (spec.id === 'polar') {
    const keyBuf = decodePolarSecret(sec, options.polarSecretEncoding);
    const sig = hmacSha256PrefixBody(keyBuf, `${eventId}.${timestampSec}.`, bodyBuf, 'base64');
    headers['webhook-id'] = eventId;
    headers['webhook-timestamp'] = String(timestampSec);
    headers['webhook-signature'] = `v1,${sig}`;
  } else if (spec.id === 'github') {
    const sig = hmacSha256PrefixBody(sec, '', bodyBuf, 'hex');
    headers['x-github-event'] = eventType.split('.')[0] || 'marketplace_purchase';
    headers['x-github-delivery'] = eventId;
    headers['x-hub-signature-256'] = `sha256=${sig}`;
  } else if (spec.id === 'paddle') {
    const sig = hmacSha256PrefixBody(sec, `${timestampSec}:`, bodyBuf, 'hex');
    headers['paddle-signature'] = `ts=${timestampSec};h1=${sig}`;
  } else if (spec.id === 'lemonsqueezy') {
    const sig = hmacSha256PrefixBody(sec, '', bodyBuf, 'hex');
    headers['x-event-name'] = eventType;
    headers['x-signature'] = sig;
  } else if (spec.id === 'shopify') {
    const sig = hmacSha256PrefixBody(sec, '', bodyBuf, 'base64');
    headers['x-shopify-topic'] = eventType;
    headers['x-shopify-webhook-id'] = eventId;
    headers['x-shopify-hmac-sha256'] = sig;
  } else {
    const sig = hmacSha256PrefixBody(sec, `${timestampSec}.`, bodyBuf, 'hex');
    headers['x-webhook-id'] = eventId;
    headers['x-webhook-timestamp'] = String(timestampSec);
    headers['x-webhook-signature'] = `sha256=${sig}`;
  }

  return {
    provider: spec.id,
    eventType,
    eventId,
    timestampSec,
    headers,
    rawBody: bodyStr,
  };
}

function parseStrictTimestamp(raw) {
  const s = String(raw ?? '').trim();
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : null;
}

function parseDelimitedPairs(headerVal, delimiter) {
  const pairs = [];
  for (const seg of String(headerVal ?? '').split(delimiter)) {
    const eq = seg.indexOf('=');
    if (eq <= 0) continue;
    const k = seg.slice(0, eq).trim();
    const v = seg.slice(eq + 1).trim();
    if (k && v) pairs.push([k, v]);
  }
  return pairs;
}

/**
 * Verify incoming webhook signature and replay timestamp window for a provider.
 * Supports Buffer or string raw bodies and multi-signature secret rotation headers.
 */
export function verifyWebhookSignature(providerId, rawBody, headers, secret, options = {}) {
  const spec = getProvider(providerId);
  const bodyBuf = toBodyBuffer(rawBody);
  const sec = String(secret ?? '');
  const toleranceSec = Number.isFinite(options.toleranceSec) ? options.toleranceSec : 300;
  const nowSec = Number.isInteger(options.nowSec) ? options.nowSec : Math.floor(Date.now() / 1000);

  const lowerHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    lowerHeaders[String(k).toLowerCase()] = Array.isArray(v) ? String(v[0] ?? '') : String(v ?? '');
  }

  if (spec.id === 'stripe') {
    const pairs = parseDelimitedPairs(lowerHeaders['stripe-signature'] || '', ',');
    const tsPair = pairs.find(([k]) => k === 't');
    const ts = tsPair ? parseStrictTimestamp(tsPair[1]) : null;
    const v1Sigs = pairs.filter(([k]) => k === 'v1').map(([, v]) => v);
    if (ts === null || v1Sigs.length === 0) return { ok: false, reason: 'MISSING_OR_MALFORMED_SIGNATURE' };
    if (Math.abs(nowSec - ts) > toleranceSec) return { ok: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
    const expected = hmacSha256PrefixBody(sec, `${ts}.`, bodyBuf, 'hex');
    return v1Sigs.some((sig) => timingSafeTextEqual(sig, expected))
      ? { ok: true, timestampSec: ts }
      : { ok: false, reason: 'SIGNATURE_MISMATCH' };
  }

  if (spec.id === 'polar') {
    const wid = lowerHeaders['webhook-id'] || '';
    const ts = parseStrictTimestamp(lowerHeaders['webhook-timestamp']);
    const sigHdr = (lowerHeaders['webhook-signature'] || '').trim();
    const tokens = sigHdr ? sigHdr.split(/\s+/) : [];
    const v1Sigs = tokens.filter((t) => t.startsWith('v1,')).map((t) => t.slice(3).trim()).filter(Boolean);
    if (!wid || ts === null || v1Sigs.length === 0) {
      return { ok: false, reason: 'MISSING_OR_MALFORMED_SIGNATURE' };
    }
    if (Math.abs(nowSec - ts) > toleranceSec) return { ok: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
    const expected = hmacSha256PrefixBody(decodePolarSecret(sec, options.polarSecretEncoding), `${wid}.${ts}.`, bodyBuf, 'base64');
    return v1Sigs.some((sig) => timingSafeTextEqual(sig, expected))
      ? { ok: true, timestampSec: ts, eventId: wid }
      : { ok: false, reason: 'SIGNATURE_MISMATCH' };
  }

  if (spec.id === 'github') {
    const sigHdr = lowerHeaders['x-hub-signature-256'] || '';
    if (!sigHdr.startsWith('sha256=')) return { ok: false, reason: 'MISSING_OR_MALFORMED_SIGNATURE' };
    const expected = `sha256=${hmacSha256PrefixBody(sec, '', bodyBuf, 'hex')}`;
    return timingSafeTextEqual(sigHdr, expected) ? { ok: true } : { ok: false, reason: 'SIGNATURE_MISMATCH' };
  }

  if (spec.id === 'paddle') {
    const pairs = parseDelimitedPairs(lowerHeaders['paddle-signature'] || '', ';');
    const tsPair = pairs.find(([k]) => k === 'ts');
    const ts = tsPair ? parseStrictTimestamp(tsPair[1]) : null;
    const h1Sigs = pairs.filter(([k]) => k === 'h1').map(([, v]) => v);
    if (ts === null || h1Sigs.length === 0) return { ok: false, reason: 'MISSING_OR_MALFORMED_SIGNATURE' };
    if (Math.abs(nowSec - ts) > toleranceSec) return { ok: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
    const expected = hmacSha256PrefixBody(sec, `${ts}:`, bodyBuf, 'hex');
    return h1Sigs.some((sig) => timingSafeTextEqual(sig, expected))
      ? { ok: true, timestampSec: ts }
      : { ok: false, reason: 'SIGNATURE_MISMATCH' };
  }

  if (spec.id === 'lemonsqueezy') {
    const sigHdr = lowerHeaders['x-signature'] || '';
    if (!sigHdr) return { ok: false, reason: 'MISSING_OR_MALFORMED_SIGNATURE' };
    const expected = hmacSha256PrefixBody(sec, '', bodyBuf, 'hex');
    return timingSafeTextEqual(sigHdr, expected) ? { ok: true } : { ok: false, reason: 'SIGNATURE_MISMATCH' };
  }

  if (spec.id === 'shopify') {
    const sigHdr = lowerHeaders['x-shopify-hmac-sha256'] || '';
    if (!sigHdr) return { ok: false, reason: 'MISSING_OR_MALFORMED_SIGNATURE' };
    const expected = hmacSha256PrefixBody(sec, '', bodyBuf, 'base64');
    return timingSafeTextEqual(sigHdr, expected) ? { ok: true } : { ok: false, reason: 'SIGNATURE_MISMATCH' };
  }

  const ts = parseStrictTimestamp(lowerHeaders['x-webhook-timestamp']);
  const sigHdr = (lowerHeaders['x-webhook-signature'] || '').trim();
  const sigTokens = sigHdr ? sigHdr.split(/[\s,]+/).filter((t) => t.startsWith('sha256=')) : [];
  if (ts === null || sigTokens.length === 0) {
    return { ok: false, reason: 'MISSING_OR_MALFORMED_SIGNATURE' };
  }
  if (Math.abs(nowSec - ts) > toleranceSec) return { ok: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
  const expected = `sha256=${hmacSha256PrefixBody(sec, `${ts}.`, bodyBuf, 'hex')}`;
  return sigTokens.some((tok) => timingSafeTextEqual(tok, expected))
    ? { ok: true, timestampSec: ts }
    : { ok: false, reason: 'SIGNATURE_MISMATCH' };
}
