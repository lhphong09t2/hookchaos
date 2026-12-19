import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  SsrfGuardError,
  assertLoopbackTarget,
  buildWebhookPayload,
  clearLicenseCache,
  decodePolarSecret,
  diagnoseFindings,
  escapeXml,
  formatJsonReport,
  formatJunitXml,
  formatSarifReport,
  formatTextSummary,
  generateFixPatch,
  getCachedLicenseStatus,
  handleJsonRpcMessage,
  listProviders,
  PRO_ENTITLEMENTS,
  FREE_ENTITLEMENTS,
  runChaosSuite,
  sanitizeValue,
  signWebhookPayload,
  validateLicense,
  verifyWebhookSignature,
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin/hookchaos.mjs');

function startLoopbackHarnessServer(secret = 'whsec_test_loopback_secret_12345') {
  const state = {
    buggyExecutions: Object.create(null),
    buggySubjects: Object.create(null),
    hardenedSeen: new Set(),
    hardenedExecutions: Object.create(null),
    hardenedSubjects: Object.create(null),
  };

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    if (req.method === 'GET' && reqUrl.pathname === '/buggy/state') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ eventExecutions: state.buggyExecutions, subjects: state.buggySubjects }));
      return;
    }
    if (req.method === 'GET' && reqUrl.pathname === '/hardened/state') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ eventExecutions: state.hardenedExecutions, subjects: state.hardenedSubjects }));
      return;
    }
    if (req.method === 'GET' && reqUrl.pathname === '/cumulative/state') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ processedCount: 42 }));
      return;
    }
    if (req.method === 'POST' && reqUrl.pathname === '/reject-all') {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'UNAUTHORIZED_ALL' }));
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/redirect-ssrf') {
      res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
      return;
    }

    const chunks = [];
    for await (const c of req) chunks.push(c);
    const rawBuf = Buffer.concat(chunks);
    const rawBody = rawBuf.toString('utf8');

    if (req.method === 'POST' && reqUrl.pathname === '/timestamp-only-buggy') {
      // Checks ONLY header prefix & timestamp freshness, NEVER verifies HMAC!
      const provider = String(req.headers['x-hookchaos-provider'] || 'stripe');
      const nowSec = Math.floor(Date.now() / 1000);
      let okSyntaxAndTs = false;
      if (provider === 'stripe') {
        const hdr = String(req.headers['stripe-signature'] || '');
        const m = /t=(\d+),v1=[a-f0-9]+/i.exec(hdr);
        okSyntaxAndTs = Boolean(m && Math.abs(nowSec - Number(m[1])) <= 300);
      } else if (provider === 'paddle') {
        const hdr = String(req.headers['paddle-signature'] || '');
        const m = /ts=(\d+);h1=[a-f0-9]+/i.exec(hdr);
        okSyntaxAndTs = Boolean(m && Math.abs(nowSec - Number(m[1])) <= 300);
      } else if (provider === 'polar') {
        const hdr = String(req.headers['webhook-signature'] || '');
        const ts = Number(req.headers['webhook-timestamp']);
        okSyntaxAndTs = hdr.startsWith('v1,') && Math.abs(nowSec - ts) <= 300;
      } else if (provider === 'github') {
        okSyntaxAndTs = String(req.headers['x-hub-signature-256'] || '').startsWith('sha256=');
      } else if (provider === 'lemonsqueezy') {
        okSyntaxAndTs = /^[a-f0-9]{64}$/i.test(String(req.headers['x-signature'] || ''));
      } else if (provider === 'shopify') {
        okSyntaxAndTs = String(req.headers['x-shopify-hmac-sha256'] || '').length >= 20;
      } else {
        const hdr = String(req.headers['x-webhook-signature'] || '');
        const ts = Number(req.headers['x-webhook-timestamp']);
        okSyntaxAndTs = hdr.startsWith('sha256=') && Math.abs(nowSec - ts) <= 300;
      }
      if (!okSyntaxAndTs) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'SYNTAX_OR_TS_FAIL' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/shopify-ooo-buggy') {
      let evt;
      try {
        evt = JSON.parse(rawBody);
      } catch {
        res.writeHead(400);
        res.end();
        return;
      }
      const sig = verifyWebhookSignature('shopify', rawBuf, req.headers, secret, { toleranceSec: 300 });
      if (!sig.ok) {
        res.writeHead(401);
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, financial_status: evt.financial_status || 'paid' }));
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/buggy/webhook') {
      let evt;
      try {
        evt = JSON.parse(rawBody);
      } catch {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unhandled JSON SyntaxError' }));
        return;
      }

      const eventId = String(evt.id || evt.event_id || evt.delivery_id || evt.data?.event_id || 'unknown');
      const countBefore = state.buggyExecutions[eventId] || 0;
      await new Promise((r) => setTimeout(r, 15));
      state.buggyExecutions[eventId] = (state.buggyExecutions[eventId] || 0) + 1;

      const obj = evt.data?.object || evt.data || evt;
      const subjectId = String(obj.id || evt.subject_id || 'sub_default');
      const status = String(obj.status || evt.status || 'active');
      state.buggySubjects[subjectId] = { status };

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          applied: true,
          duplicate: false,
          processedCount: countBefore + 1,
          status,
        }),
      );
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/hardened/webhook') {
      const provider = String(req.headers['x-hookchaos-provider'] || 'stripe');
      const sig = verifyWebhookSignature(provider, rawBuf, req.headers, secret, { toleranceSec: 300 });
      if (!sig.ok) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: sig.reason }));
        return;
      }

      let evt;
      try {
        evt = JSON.parse(rawBody);
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'INVALID_JSON' }));
        return;
      }

      const eventId = String(
        evt.id || evt.event_id || evt.delivery_id || evt.data?.event_id || evt.meta?.custom_data?.event_id || 'unknown',
      );

      if (state.hardenedSeen.has(eventId)) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            received: true,
            duplicate: true,
            deduplicated: true,
            processedCount: 42,
          }),
        );
        return;
      }
      state.hardenedSeen.add(eventId);
      await new Promise((r) => setTimeout(r, 10));
      state.hardenedExecutions[eventId] = (state.hardenedExecutions[eventId] || 0) + 1;

      const obj = evt.data?.object || evt.data || evt;
      const subjectId = String(obj.id || evt.subject_id || 'sub_default');
      const eventType = String(evt.type || evt.event_type || evt.topic || evt.meta?.event_name || '');
      const isTerminal =
        eventType.includes('deleted') ||
        eventType.includes('canceled') ||
        eventType.includes('cancelled') ||
        eventType.includes('revoked');
      const incomingStatus = isTerminal
        ? 'canceled'
        : String(obj.status || evt.status || evt.data?.attributes?.status || 'active');
      const rawTs = evt.created ?? evt.timestamp ?? Math.floor(Date.parse(evt.occurred_at || evt.updated_at || '') / 1000);
      const eventTs = Number.isFinite(Number(rawTs)) ? Number(rawTs) : Math.floor(Date.now() / 1000);

      const existing = state.hardenedSubjects[subjectId];
      if (existing && (eventTs < existing.lastEventTs || existing.status === 'canceled')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            received: true,
            ignored: true,
            status: existing.status,
            processedCount: 42,
          }),
        );
        return;
      }

      state.hardenedSubjects[subjectId] = { status: incomingStatus, lastEventTs: eventTs };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          received: true,
          applied: true,
          duplicate: false,
          status: incomingStatus,
          processedCount: 42,
        }),
      );
      return;
    }

    res.writeHead(404);
    res.end();
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        port: addr.port,
        state,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

test('SSRF guard permits strict loopback, preserves dual-stack addresses, and blocks external/rebinding', async () => {
  const ok1 = await assertLoopbackTarget('http://127.0.0.1:4010/webhooks/stripe');
  assert.equal(ok1.resolvedIp, '127.0.0.1');

  const ok2 = await assertLoopbackTarget('http://[::1]:4010/webhooks/polar');
  assert.equal(ok2.resolvedIp, '::1');

  // Preserve both ::1 and 127.0.0.1 for dual-stack localhost
  const dualStack = await assertLoopbackTarget('http://localhost:4010/webhooks/github', {
    lookupFn: async () => [
      { address: '::1', family: 6 },
      { address: '127.0.0.1', family: 4 },
    ],
  });
  assert.equal(dualStack.resolvedAddresses.length, 2);
  assert.equal(dualStack.resolvedAddresses[0].address, '::1');
  assert.equal(dualStack.resolvedAddresses[1].address, '127.0.0.1');

  const blockedUrls = [
    'https://api.stripe.com/webhook',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5:8080/hook',
    'http://192.168.1.1/hook',
    'http://0.0.0.0:3000/hook',
    'http://2130706433/hook',
    'http://0x7f000001/hook',
    'http://0177.0.0.1/hook',
    'http://user:pass@127.0.0.1:3000/hook',
    'file:///etc/passwd',
  ];

  for (const url of blockedUrls) {
    await assert.rejects(
      () => assertLoopbackTarget(url),
      (err) => err instanceof SsrfGuardError,
      `Expected SSRF guard to block ${url}`,
    );
  }

  await assert.rejects(
    () =>
      assertLoopbackTarget('http://localhost:4010/hook', {
        lookupFn: async () => [{ address: '169.254.169.254', family: 4 }],
      }),
    (err) => err instanceof SsrfGuardError && err.code === 'ERR_SSRF_DNS_REBINDING_BLOCKED',
  );
});

test('Providers sign/verify across all 7 providers, Polar UTF-8 SDK parity, rotated multi-sigs, and raw Buffer bytes', async () => {
  const providers = listProviders({ includePro: true });
  assert.equal(providers.length, 7);
  const secret = 'whsec_test_signing_key_all_providers';

  for (const spec of providers) {
    const payload = buildWebhookPayload(spec.id, { sequence: 1 });
    const signed = signWebhookPayload(spec.id, payload.rawBody, secret, {
      eventId: payload.eventId,
      eventType: payload.eventType,
      timestampSec: payload.timestampSec,
    });
    const verified = verifyWebhookSignature(spec.id, Buffer.from(signed.rawBody, 'utf8'), signed.headers, secret, {
      nowSec: payload.timestampSec,
    });
    assert.equal(verified.ok, true, `Signature verification failed for provider ${spec.id}`);
  }

  // Polar polar_whs_* must hash using UTF-8 bytes directly (matching @polar-sh/sdk validateEvent)
  const polarSdkSecret = 'polar_whs_testAlphanumericSecret1234';
  assert.deepEqual(decodePolarSecret(polarSdkSecret), Buffer.from(polarSdkSecret, 'utf8'));
  const polarPayload = buildWebhookPayload('polar', { sequence: 9 });
  const polarSigned = signWebhookPayload('polar', polarPayload.rawBody, polarSdkSecret, {
    eventId: polarPayload.eventId,
    timestampSec: polarPayload.timestampSec,
  });
  const expectedSdkSig = crypto
    .createHmac('sha256', Buffer.from(polarSdkSecret, 'utf8'))
    .update(`${polarPayload.eventId}.${polarPayload.timestampSec}.${polarPayload.rawBody}`, 'utf8')
    .digest('base64');
  assert.equal(polarSigned.headers['webhook-signature'], `v1,${expectedSdkSig}`);

  // Multi-signature rotation headers & raw non-UTF8 buffer bytes
  const rawArbitraryBytes = Buffer.from([0x7b, 0xff, 0xfe, 0x7d]);
  const tsNow = Math.floor(Date.now() / 1000);
  const rotatedStripeSig = crypto
    .createHmac('sha256', secret)
    .update(`${tsNow}.`, 'utf8')
    .update(rawArbitraryBytes)
    .digest('hex');
  assert.equal(
    verifyWebhookSignature(
      'stripe',
      rawArbitraryBytes,
      { 'stripe-signature': `t=${tsNow},v1=deadbeef,v1=${rotatedStripeSig}` },
      secret,
      { nowSec: tsNow },
    ).ok,
    true,
  );
  const rotatedPaddleSig = crypto
    .createHmac('sha256', secret)
    .update(`${tsNow}:`, 'utf8')
    .update(rawArbitraryBytes)
    .digest('hex');
  assert.equal(
    verifyWebhookSignature(
      'paddle',
      rawArbitraryBytes,
      { 'paddle-signature': `ts=${tsNow};h1=deadbeef;h1=${rotatedPaddleSig}` },
      secret,
      { nowSec: tsNow },
    ).ok,
    true,
  );
  const rotatedPolarSig = crypto
    .createHmac('sha256', decodePolarSecret(polarSdkSecret))
    .update(`evt_rot.${tsNow}.`, 'utf8')
    .update(rawArbitraryBytes)
    .digest('base64');
  assert.equal(
    verifyWebhookSignature(
      'polar',
      rawArbitraryBytes,
      {
        'webhook-id': 'evt_rot',
        'webhook-timestamp': String(tsNow),
        'webhook-signature': `v1,staleBase64== v1,${rotatedPolarSig}`,
      },
      polarSdkSecret,
      { nowSec: tsNow },
    ).ok,
    true,
  );

  // Free Core blocks Pro provider & Pro scenario
  // Passing empty `{}` or `{ proProviders: true }` without a paid tier MUST NOT unlock Pro tier
  await assert.rejects(
    () =>
      runChaosSuite({
        targetUrl: 'http://127.0.0.1:49999/hook',
        provider: 'stripe',
        scenarios: ['concurrency-burst'],
        entitlements: {},
      }),
    (err) => err.code === 'ERR_PRO_LICENSE_REQUIRED',
  );
  await assert.rejects(
    () =>
      runChaosSuite({
        targetUrl: 'http://127.0.0.1:49999/hook',
        provider: 'paddle',
        scenarios: ['valid-baseline'],
        entitlements: { proProviders: true },
      }),
    (err) => err.code === 'ERR_PRO_LICENSE_REQUIRED',
  );

  // Paid tiers ('pro', 'team', 'org') returned by validateLicense() MUST unlock Pro scenarios & providers
  const tierSrv = await startLoopbackHarnessServer(secret);
  try {
    for (const tier of ['pro', 'team', 'org']) {
      const paidRes = await runChaosSuite({
        targetUrl: `${tierSrv.baseUrl}/hardened/webhook`,
        stateUrl: `${tierSrv.baseUrl}/hardened/state`,
        provider: 'paddle',
        secret,
        scenarios: ['concurrency-burst'],
        burstSize: 4,
        entitlements: { tier, licensed: true, proProviders: true, concurrencyBurst: true, outOfOrderMatrix: true },
      });
      assert.equal(paidRes.passed, true, `Expected tier '${tier}' to run Pro provider & burst cleanly`);
      assert.equal(paidRes.tier, tier);
    }
  } finally {
    await tierSrv.close();
  }

  await assert.rejects(
    () =>
      runChaosSuite({
        targetUrl: 'http://127.0.0.1:49999/hook',
        provider: 'paddle',
        entitlements: FREE_ENTITLEMENTS,
      }),
    (err) => err.code === 'ERR_PRO_LICENSE_REQUIRED',
  );

  await assert.rejects(
    () =>
      runChaosSuite({
        targetUrl: 'http://127.0.0.1:49999/hook',
        provider: 'stripe',
        scenarios: ['concurrency-burst'],
        entitlements: FREE_ENTITLEMENTS,
      }),
    (err) => err.code === 'ERR_PRO_LICENSE_REQUIRED',
  );

  await assert.rejects(
    () =>
      runChaosSuite({
        targetUrl: 'http://127.0.0.1:49999/hook',
        provider: 'stripe',
        scenarios: ['concurrency-burst'],
        burstSize: 51,
        entitlements: PRO_ENTITLEMENTS,
      }),
    (err) => err.code === 'ERR_BURST_LIMIT_EXCEEDED',
  );
});

test('bad-signature mutates real HMAC on all 7 providers, localhost dual-stack works, Shopify OOO & GitHub subjectId verified', async () => {
  const secret = 'whsec_live_e2e_secret_987654';
  const srv = await startLoopbackHarnessServer(secret);
  try {
    // Handler verifying ONLY timestamp & prefix MUST fail bad-signature across ALL 7 providers
    for (const spec of listProviders({ includePro: true })) {
      const tsOnlyRes = await runChaosSuite({
        targetUrl: `${srv.baseUrl}/timestamp-only-buggy`,
        provider: spec.id,
        secret,
        scenarios: ['bad-signature'],
        entitlements: PRO_ENTITLEMENTS,
      });
      assert.equal(tsOnlyRes.passed, false, `Expected bad-signature to catch timestamp-only handler for ${spec.id}`);
      assert.ok(tsOnlyRes.findings.some((f) => f.ruleId === 'HC-SEC-001'));
    }

    // Dual-stack localhost resolving [::1, 127.0.0.1] connects cleanly to IPv4-only 127.0.0.1 server
    const localhostRun = await runChaosSuite({
      targetUrl: `http://localhost:${srv.port}/hardened/webhook`,
      stateUrl: `http://localhost:${srv.port}/cumulative/state`,
      provider: 'stripe',
      secret,
      scenarios: ['bad-signature', 'duplicate-replay'],
      entitlements: FREE_ENTITLEMENTS,
      lookupFn: async () => [
        { address: '::1', family: 6 },
        { address: '127.0.0.1', family: 4 },
      ],
    });
    assert.equal(localhostRun.passed, true, `Expected dual-stack localhost + cumulative state to pass: ${JSON.stringify(localhostRun.findings)}`);

    // GitHub payload contains subjectId & Shopify voided -> paid triggers HC-OOO-001
    const ghPayload = buildWebhookPayload('github', { subjectId: 'sub_gh_123' });
    const ghParsed = JSON.parse(ghPayload.rawBody);
    assert.equal(ghParsed.subject_id, 'sub_gh_123');
    assert.equal(ghParsed.marketplace_purchase.account.id, 'sub_gh_123');

    const shopifyOoo = await runChaosSuite({
      targetUrl: `${srv.baseUrl}/shopify-ooo-buggy`,
      provider: 'shopify',
      secret,
      scenarios: ['out-of-order-matrix'],
      entitlements: PRO_ENTITLEMENTS,
    });
    assert.equal(shopifyOoo.passed, false);
    assert.ok(shopifyOoo.findings.some((f) => f.ruleId === 'HC-OOO-001'));

    // Baseline rejection check: handler returning 401 to EVERY request MUST fail (HC-CFG-001)
    const rejectAllRes = await runChaosSuite({
      targetUrl: `${srv.baseUrl}/reject-all`,
      provider: 'stripe',
      secret,
      scenarios: ['bad-signature'],
      entitlements: FREE_ENTITLEMENTS,
    });
    assert.equal(rejectAllRes.passed, false);
    assert.ok(rejectAllRes.findings.some((f) => f.ruleId === 'HC-CFG-001'));

    // Redirect SSRF fails closed
    const redirectRes = await runChaosSuite({
      targetUrl: `${srv.baseUrl}/redirect-ssrf`,
      provider: 'stripe',
      secret,
      scenarios: ['duplicate-replay'],
      entitlements: FREE_ENTITLEMENTS,
    });
    assert.equal(redirectRes.passed, false);
    assert.ok(redirectRes.findings.some((f) => f.message.includes('REDIRECT_BLOCKED')));

    // Full buggy vs hardened E2E across MIT + Pro
    const buggyRun = await runChaosSuite({
      targetUrl: `${srv.baseUrl}/buggy/webhook`,
      stateUrl: `${srv.baseUrl}/buggy/state`,
      provider: 'stripe',
      secret,
      burstSize: 15,
      timeoutMs: 5000,
      entitlements: PRO_ENTITLEMENTS,
    });
    assert.equal(buggyRun.passed, false);
    const buggyRules = new Set(buggyRun.findings.map((f) => f.ruleId));
    for (const expectedRule of ['HC-SEC-001', 'HC-SEC-002', 'HC-IDEM-001', 'HC-PARSE-500', 'HC-CONC-001', 'HC-OOO-001']) {
      assert.ok(buggyRules.has(expectedRule), `Expected finding ${expectedRule}`);
    }

    for (const provider of ['stripe', 'polar', 'github', 'paddle', 'shopify']) {
      const hardenedRun = await runChaosSuite({
        targetUrl: `${srv.baseUrl}/hardened/webhook`,
        stateUrl: `${srv.baseUrl}/hardened/state`,
        provider,
        secret,
        burstSize: 20,
        timeoutMs: 5000,
        entitlements: PRO_ENTITLEMENTS,
      });
      assert.equal(hardenedRun.passed, true, `Expected hardened handler to pass for ${provider}: ${JSON.stringify(hardenedRun.findings)}`);
      assert.equal(hardenedRun.findings.length, 0);
    }
  } finally {
    await srv.close();
  }
});

test('Polar license pins orgId & HOOK- prefix, fails closed on data.valid=false and corrupt expiresAt', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hookchaos-lic-'));
  const cachePath = path.join(tmpDir, 'license-cache.json');
  const testKey = 'HOOK-TEST-PRO-99887766';
  let fetchCalls = 0;

  try {
    // Reject foreign org override
    const foreignOrgRes = await validateLicense({
      key: testKey,
      orgId: '11111111-1111-1111-1111-111111111111',
      cachePath,
      fetchImpl: async () => {
        throw new Error('Should not contact Polar for mismatched orgId');
      },
    });
    assert.equal(foreignOrgRes.ok, false);
    assert.equal(foreignOrgRes.errorCode, 'ORG_ID_MISMATCH');

    // Reject cross-product key prefix
    const wrongPrefixRes = await validateLicense({
      key: 'CLIP-WRONG-PRODUCT-1234',
      cachePath,
      fetchImpl: async () => {
        throw new Error('Should not contact Polar for wrong prefix');
      },
    });
    assert.equal(wrongPrefixRes.ok, false);
    assert.equal(wrongPrefixRes.errorCode, 'WRONG_PRODUCT_KEY');

    // Fail closed when data.valid === false even if status === 'granted'
    const invalidBoolRes = await validateLicense({
      key: testKey,
      cachePath,
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ valid: false, status: 'granted' }),
      }),
    });
    assert.equal(invalidBoolRes.ok, false);
    assert.equal(invalidBoolRes.errorCode, 'LICENSE_NOT_ACTIVE');

    // Fail closed on unparseable expires_at
    const badExpiresRes = await validateLicense({
      key: testKey,
      cachePath,
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ valid: true, status: 'granted', expires_at: 'not-a-timestamp' }),
      }),
    });
    assert.equal(badExpiresRes.ok, false);
    assert.equal(badExpiresRes.errorCode, 'INVALID_EXPIRES_AT');

    // Live valid Polar validation
    const liveRes = await validateLicense({
      key: testKey,
      cachePath,
      nowMs: 1_700_000_000_000,
      fetchImpl: async (url, init) => {
        fetchCalls += 1;
        assert.equal(url, 'https://api.polar.sh/v1/customer-portal/license-keys/validate');
        const body = JSON.parse(init.body);
        assert.equal(body.key, testKey);
        assert.equal(body.organization_id, 'd6e64041-29e5-41e6-a9f7-bc841952453e');
        return {
          ok: true,
          status: 200,
          json: async () => ({
            valid: true,
            status: 'granted',
            benefit: { properties: { tier: 'pro' } },
          }),
        };
      },
    });
    assert.equal(liveRes.ok, true);
    assert.equal(liveRes.licensed, true);
    assert.equal(liveRes.source, 'polar-live');
    assert.equal(fetchCalls, 1);

    const rawCache = fs.readFileSync(cachePath, 'utf8');
    assert.equal(rawCache.includes(testKey), false);

    // Tampered foreign orgId in cache must fail closed in getCachedLicenseStatus
    const tamperedCache = { ...JSON.parse(rawCache), organizationId: '11111111-1111-1111-1111-111111111111' };
    const tamperedPath = path.join(tmpDir, 'tampered-cache.json');
    fs.writeFileSync(tamperedPath, JSON.stringify(tamperedCache), 'utf8');
    assert.equal(getCachedLicenseStatus({ cachePath: tamperedPath, nowMs: 1_700_000_010_000 }).licensed, false);

    // Fresh cache hit & offline grace & 404 eviction
    const cacheRes = await validateLicense({
      key: testKey,
      cachePath,
      nowMs: 1_700_000_000_000 + 60_000,
      fetchImpl: async () => {
        throw new Error('Should not hit network while cache TTL is fresh');
      },
    });
    assert.equal(cacheRes.ok, true);
    assert.equal(cacheRes.source, 'cache');

    const graceRes = await validateLicense({
      key: testKey,
      cachePath,
      nowMs: 1_700_000_000_000 + 24 * 60 * 60 * 1000,
      fetchImpl: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    assert.equal(graceRes.ok, true);
    assert.equal(graceRes.source, 'offline-grace');

    const revokedRes = await validateLicense({
      key: testKey,
      cachePath,
      forceRefresh: true,
      nowMs: 1_700_000_000_000 + 25 * 60 * 60 * 1000,
      fetchImpl: async () => ({
        ok: false,
        status: 404,
        text: async () => '{"detail":"Not found"}',
      }),
    });
    assert.equal(revokedRes.ok, false);
    assert.equal(revokedRes.errorCode, 'POLAR_HTTP_404');
    assert.equal(fs.existsSync(cachePath), false);
  } finally {
    clearLicenseCache(cachePath);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Reporters sanitize object trees, quotes/backslashes, artifactUri, and XML-1.0 forbidden chars', () => {
  const trickySecret = 'whsec_quote"and\\slash_secret_999';
  const boolNamedSecret = 'true';
  const licKey = 'HOOK-NEVER-LOG-LICENSE-1234';
  const fakeRun = {
    tool: 'HookChaos',
    version: '1.0.0',
    startedAtUtc: '2026-12-19T04:00:00Z',
    targetUrl: 'http://127.0.0.1:4010/webhooks/stripe',
    resolvedIp: '127.0.0.1',
    provider: 'stripe',
    tier: 'pro',
    passed: false,
    summary: { totalScenarios: 1, passedScenarios: 0, failedScenarios: 1, skippedScenarios: 0, totalRequests: 15, totalFindings: 1 },
    scenarios: [
      {
        scenario: 'concurrency-burst',
        passed: false,
        skipped: false,
        requestsSent: 15,
        statuses: [200],
        latency: { maxMs: 22.5 },
        findings: [
          {
            ruleId: 'HC-CUSTOM-999',
            severity: 'error',
            scenario: 'concurrency-burst',
            message: `Bad <script> & ${trickySecret} ${licKey} v1=0123456789abcdef0123456789abcdef`,
            httpStatus: 200,
          },
        ],
      },
    ],
    findings: [
      {
        ruleId: 'HC-CUSTOM-999',
        severity: 'error',
        scenario: 'concurrency-burst',
        message: `Bad <script> & ${trickySecret} ${licKey} v1=0123456789abcdef0123456789abcdef`,
        httpStatus: 200,
      },
    ],
  };

  // sanitizeValue keeps boolean `false`/`true` intact even when a secret equals "true"
  const sanitized = sanitizeValue({ passed: true, note: trickySecret }, [trickySecret, boolNamedSecret]);
  assert.strictEqual(sanitized.passed, true);
  assert.equal(sanitized.note, '[REDACTED]');

  const extraSecrets = [trickySecret, licKey];
  const junit = formatJunitXml(fakeRun, { extraSecrets });
  const sarifRaw = formatSarifReport(fakeRun, { extraSecrets, artifactUri: `src/${trickySecret}/webhooks.mjs` });
  const jsonRaw = formatJsonReport(fakeRun, { extraSecrets });
  const textRaw = formatTextSummary(fakeRun, { extraSecrets });

  for (const out of [junit, sarifRaw, jsonRaw, textRaw]) {
    assert.equal(out.includes(trickySecret), false);
    assert.equal(out.includes(licKey), false);
    assert.equal(out.includes('0123456789abcdef0123456789abcdef'), false);
  }

  assert.equal(escapeXml('ok\x00\uFFFE\uFFFF\uD800bad<tag>'), 'okbad&lt;tag&gt;');

  const sarif = JSON.parse(sarifRaw);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri.includes(trickySecret), false);

  const diag = diagnoseFindings(fakeRun, extraSecrets);
  assert.equal(diag.diagnoses[0].rootCause.includes(trickySecret), false);
});

test('CLI demo & MCP E2E: multi-header framing, >2MiB guard, notifications, --org-id rejection, and hookchaos demo', async () => {
  const secret = 'whsec_mcp_cli_e2e_secret_777';
  const srv = await startLoopbackHarnessServer(secret);

  try {
    // 1. Notification without `id` returns null even for tools/list or unknown methods
    assert.equal(await handleJsonRpcMessage({ jsonrpc: '2.0', method: 'tools/list' }), null);
    assert.equal(await handleJsonRpcMessage({ jsonrpc: '2.0', method: 'unknown/notify' }), null);

    // 2. CLI rejects --org-id override with exit 2
    const orgOverrideCli = await new Promise((resolve) => {
      const child = spawn(process.execPath, [CLI_PATH, 'license', 'validate', '--key', 'HOOK-TEST-1234', '--org-id', '11111111-1111-1111-1111-111111111111']);
      child.on('close', resolve);
    });
    assert.equal(orgOverrideCli, 2);

    // 3. Zero-signup offline `hookchaos demo --json`
    const demoCli = await new Promise((resolve) => {
      const child = spawn(process.execPath, [CLI_PATH, 'demo', '--json']);
      let stdout = '';
      child.stdout.on('data', (d) => (stdout += d.toString()));
      child.on('close', (code) => resolve({ code, stdout }));
    });
    assert.equal(demoCli.code, 0);
    const demoJson = JSON.parse(demoCli.stdout);
    assert.equal(demoJson.ok, true);
    assert.equal(demoJson.beforeBuggy.passed, false);
    assert.equal(demoJson.afterHardened.passed, true);
    assert.equal(demoJson.sampleEventId, 'evt_demo_checkout_001');

    // 4. CLI value flag starting with `--` (--secret --starts-with-dashes) works properly
    const dashSecret = '--dash-prefixed-secret-1234';
    const dashSrv = await startLoopbackHarnessServer(dashSecret);
    try {
      const dashCli = await new Promise((resolve) => {
        const child = spawn(process.execPath, [
          CLI_PATH,
          'run',
          '--url',
          `${dashSrv.baseUrl}/hardened/webhook`,
          '--provider',
          'stripe',
          '--secret',
          dashSecret,
          '--format',
          'json',
        ]);
        child.on('close', resolve);
      });
      assert.equal(dashCli, 0);
    } finally {
      await dashSrv.close();
    }

    // 5. Multi-header Content-Length + \n\n separator + >2MiB discard recovery in stdio MCP
    const clChild = spawn(process.execPath, [CLI_PATH, 'mcp'], { stdio: ['pipe', 'pipe', 'pipe'] });
    let clOut = '';
    clChild.stdout.on('data', (d) => (clOut += d.toString()));

    const msg1 = JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'ping' });
    const frame1 = `Content-Type: application/vscode-jsonrpc; charset=utf-8\nContent-Length: ${Buffer.byteLength(msg1, 'utf8')}\n\n${msg1}`;
    const oversizedMsg = JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'ping', params: { pad: 'x'.repeat(2 * 1024 * 1024 + 128) } });
    const frame2 = `Content-Length: ${Buffer.byteLength(oversizedMsg, 'utf8')}\r\n\r\n${oversizedMsg}`;
    const msg3 = JSON.stringify({ jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'hookchaos_list_providers', arguments: { includePro: false } } });
    const badHeaderNoLen = 'Content-Type: application/vscode-jsonrpc\r\n\r\n';
    const frame3 = `Content-Length: ${Buffer.byteLength(msg3, 'utf8')}\r\n\r\n${msg3}`;

    clChild.stdin.write(frame1 + frame2 + badHeaderNoLen + frame3);
    clChild.stdin.end();
    const clCode = await new Promise((resolve) => clChild.on('close', resolve));
    assert.equal(clCode, 0);

    // Parse framed responses
    const parsedFrames = [];
    let rem = Buffer.from(clOut, 'utf8');
    while (rem.length > 0) {
      const idx = rem.indexOf('\r\n\r\n');
      assert.ok(idx > 0, `Expected Content-Length header in MCP output, got: ${rem.toString('utf8').slice(0, 80)}`);
      const hdr = rem.subarray(0, idx).toString('utf8');
      const len = Number(/Content-Length:\s*(\d+)/i.exec(hdr)[1]);
      const body = rem.subarray(idx + 4, idx + 4 + len).toString('utf8');
      parsedFrames.push(JSON.parse(body));
      rem = rem.subarray(idx + 4 + len);
    }
    assert.equal(parsedFrames.length, 4);
    assert.equal(parsedFrames[0].id, 10);
    assert.equal(parsedFrames[1].error.code, -32600);
    assert.equal(parsedFrames[2].error.code, -32600);
    assert.equal(parsedFrames[3].id, 12);
    assert.equal(JSON.parse(parsedFrames[3].result.content[0].text).providers.length, 3);

    // 6. Standard NDJSON stdio MCP run + HOOKCHAOS_LICENSE_KEY env check
    const mcpChild = spawn(process.execPath, [CLI_PATH, 'mcp'], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, HOOKCHAOS_LICENSE_KEY: '' },
    });
    const responses = [];
    let outBuf = '';
    mcpChild.stdout.on('data', (chunk) => {
      outBuf += chunk.toString();
      const lines = outBuf.split('\n');
      outBuf = lines.pop() || '';
      for (const ln of lines) {
        if (ln.trim()) responses.push(JSON.parse(ln));
      }
    });

    const sendRpc = (obj) => mcpChild.stdin.write(`${JSON.stringify(obj)}\n`);
    sendRpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {} } });
    sendRpc({ jsonrpc: '2.0', method: 'notifications/initialized' });
    sendRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    sendRpc({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'hookchaos_run_chaos',
        arguments: { targetUrl: `${srv.baseUrl}/buggy/webhook`, provider: 'stripe', secret, includeSarif: true },
      },
    });
    sendRpc({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'hookchaos_run_chaos',
        arguments: { targetUrl: `${srv.baseUrl}/hardened/webhook`, provider: 'stripe', secret },
      },
    });
    mcpChild.stdin.end();
    assert.equal(await new Promise((resolve) => mcpChild.on('close', resolve)), 0);
    assert.equal(responses.length, 4);
    assert.equal(JSON.parse(responses.find((r) => r.id === 3).result.content[0].text).run.passed, false);
    assert.equal(JSON.parse(responses.find((r) => r.id === 4).result.content[0].text).run.passed, true);
  } finally {
    await srv.close();
  }
});
