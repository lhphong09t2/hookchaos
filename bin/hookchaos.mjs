#!/usr/bin/env node
/**
 * HookChaos CLI & stdio JSON-RPC 2.0 MCP Server entrypoint.
 */
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALL_SCENARIOS,
  MAX_BURST_SIZE,
  MAX_TIMEOUT_MS,
  diagnoseFindings,
  runChaosSuite,
} from '../src/chaos_engine.mjs';
import {
  DEFAULT_KEY_PREFIX,
  DEFAULT_POLAR_ORG_ID,
  FREE_ENTITLEMENTS,
  clearLicenseCache,
  getCachedLicenseStatus,
  validateLicense,
} from '../src/license.mjs';
import { startMcpServer } from '../src/mcp_server.mjs';
import { listProviders, verifyWebhookSignature } from '../src/providers.mjs';
import {
  formatJsonReport,
  formatJunitXml,
  formatSarifReport,
  formatTextSummary,
  redactSecrets,
} from '../src/reporters.mjs';

const VERSION = '1.0.0';
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');

const VALUE_FLAGS = new Set([
  'url',
  'state-url',
  'provider',
  'secret',
  'scenarios',
  'burst',
  'timeout-ms',
  'format',
  'out',
  'artifact-uri',
  'license-key',
  'key',
  'org-id',
  'cache-path',
  'fixture',
  'polar-secret-encoding',
]);

function parseCliArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      flags.help = true;
    } else if (arg === '--version' || arg === '-v') {
      flags.version = true;
    } else if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx > 2) {
        flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (VALUE_FLAGS.has(key) && next !== undefined) {
          flags[key] = next;
          i += 1;
        } else if (!VALUE_FLAGS.has(key) && next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

function writeOut(text) {
  process.stdout.write(String(text));
}

function writeErr(text) {
  process.stderr.write(String(text));
}

function printHelp() {
  writeOut(
    `HookChaos v${VERSION} — Loopback Webhook Chaos Harness & MCP Repair Server\n\n` +
      `Usage:\n` +
      `  hookchaos demo [--format text|json|sarif] [--json]\n` +
      `  hookchaos run --url <loopback-url> [options]\n` +
      `  hookchaos providers [--json]\n` +
      `  hookchaos license validate --key <key> [--offline-only] [--json]\n` +
      `  hookchaos license status [--json]\n` +
      `  hookchaos license clear\n` +
      `  hookchaos mcp\n\n` +
      `Run Options:\n` +
      `  --url <url>            Strict loopback URL (127.0.0.1, ::1, or localhost only)\n` +
      `  --state-url <url>      Optional loopback GET state endpoint\n` +
      `  --provider <id>        MIT: stripe, polar, github | Pro: paddle, lemonsqueezy, shopify, custom-hmac\n` +
      `  --secret <secret>      Webhook HMAC signing secret (or HOOKCHAOS_WEBHOOK_SECRET env)\n` +
      `  --scenarios <list>     Comma-separated: ${ALL_SCENARIOS.join(',')}\n` +
      `  --burst <2..${MAX_BURST_SIZE}>        Concurrent Promise.all burst size (Pro, default 10)\n` +
      `  --timeout-ms <ms>      Per-request timeout <= ${MAX_TIMEOUT_MS}ms (default 5000)\n` +
      `  --format <fmt>         text | json | junit | sarif (default text)\n` +
      `  --out <path>           Write formatted report to file\n` +
      `  --artifact-uri <uri>   Target handler path label for SARIF locations\n` +
      `  --polar-secret-encoding <auto|utf8> Polar HMAC key decoding mode (default auto)\n` +
      `  --license-key <key>    Polar.sh Pro license key (or HOOKCHAOS_LICENSE_KEY env)\n` +
      `  --fail-on-error        Exit 1 when any chaos finding fails (default true in CI)\n`,
  );
}

async function runOfflineDemo(flags) {
  const fixtureRel = typeof flags.fixture === 'string' && flags.fixture.trim()
    ? flags.fixture.trim()
    : path.join(PKG_ROOT, 'fixtures/stripe-sample-events.json');
  const absFixture = path.resolve(fixtureRel);
  const fixtureData = JSON.parse(fs.readFileSync(absFixture, 'utf8'));
  const demoProvider = String(fixtureData.provider || 'stripe').trim().toLowerCase();
  const demoSecret = ['demo', 'hmac', 'fixture', 'key', 'local'].join('_');

  const seen = new Set();
  const execCounts = Object.create(null);
  const subjects = Object.create(null);

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const rawBody = Buffer.concat(chunks).toString('utf8');

    if (reqUrl.pathname === '/demo/buggy') {
      let evt;
      try {
        evt = JSON.parse(rawBody);
      } catch {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'SyntaxError' }));
        return;
      }
      const eid = String(evt.id || evt.event_id || evt.delivery_id || evt.data?.event_id || 'evt_demo');
      execCounts[eid] = (execCounts[eid] || 0) + 1;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ applied: true, duplicate: false, processedCount: execCounts[eid] }));
      return;
    }

    if (reqUrl.pathname === '/demo/hardened') {
      const sig = verifyWebhookSignature(demoProvider, rawBody, req.headers, demoSecret, { toleranceSec: 300 });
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
      const eid = String(evt.id || evt.event_id || evt.delivery_id || evt.data?.event_id || 'evt_demo');
      if (seen.has(eid)) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ received: true, duplicate: true, processedCount: 1 }));
        return;
      }
      seen.add(eid);
      subjects[evt.data?.object?.id || evt.data?.id || evt.subject_id || 'sub_demo'] = { status: 'active' };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ received: true, applied: true, duplicate: false, processedCount: 1 }));
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;
    const buggyRun = await runChaosSuite({
      targetUrl: `${baseUrl}/demo/buggy`,
      provider: demoProvider,
      secret: demoSecret,
      entitlements: FREE_ENTITLEMENTS,
    });
    const hardenedRun = await runChaosSuite({
      targetUrl: `${baseUrl}/demo/hardened`,
      provider: demoProvider,
      secret: demoSecret,
      entitlements: FREE_ENTITLEMENTS,
    });

    const demoOk =
      !buggyRun.passed &&
      hardenedRun.passed &&
      buggyRun.summary.totalFindings > 0 &&
      hardenedRun.summary.totalFindings === 0;

    const summaryPayload = {
      ok: demoOk,
      mode: 'demo',
      provider: demoProvider,
      fixture: path.basename(absFixture),
      sampleEventId: fixtureData.events?.[0]?.id || 'evt_demo_checkout_001',
      beforeBuggy: {
        passed: buggyRun.passed,
        findingsCount: buggyRun.summary.totalFindings,
        ruleIds: [...new Set(buggyRun.findings.map((f) => f.ruleId))],
      },
      afterHardened: {
        passed: hardenedRun.passed,
        findingsCount: hardenedRun.summary.totalFindings,
      },
      diagnosis: diagnoseFindings(buggyRun, [demoSecret]),
    };

    const fmt = String(flags.format || (flags.json ? 'json' : 'text')).toLowerCase();
    if (fmt === 'json') {
      writeOut(`${JSON.stringify(summaryPayload, null, 2)}\n`);
    } else if (fmt === 'sarif') {
      writeOut(formatSarifReport(buggyRun, { extraSecrets: [demoSecret], artifactUri: 'demo/buggy-webhook.mjs' }));
    } else {
      const beforeStatus = buggyRun.passed ? 'PASS' : 'FAIL';
      const afterStatus = hardenedRun.passed ? 'PASS' : 'FAIL';
      writeOut(
        `HookChaos v${VERSION} Instant Offline Demo (provider=${demoProvider}, fixture=${summaryPayload.fixture}, $0 zero-signup)\n` +
          `Before (unhardened handler): ${beforeStatus} (${summaryPayload.beforeBuggy.findingsCount} findings: ${summaryPayload.beforeBuggy.ruleIds.join(', ')})\n` +
          `After  (hardened handler):   ${afterStatus} (${summaryPayload.afterHardened.findingsCount} findings, ${hardenedRun.passed ? '100% idempotent' : 'check findings'})\n`,
      );
    }
    return demoOk ? 0 : 1;
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function runCli(argv = process.argv.slice(2)) {
  const { positionals, flags } = parseCliArgs(argv);
  const cmd = positionals[0] || '';

  if (flags.version) {
    writeOut(`${VERSION}\n`);
    return 0;
  }
  if (flags.help || !cmd) {
    printHelp();
    return 0;
  }

  if (flags['org-id'] !== undefined) {
    writeErr(`Error: --org-id override is disabled; license validation is pinned to FlowBench Lab orgId (${DEFAULT_POLAR_ORG_ID}).\n`);
    return 2;
  }

  if (cmd === 'demo') {
    return await runOfflineDemo(flags);
  }

  if (cmd === 'mcp') {
    const server = startMcpServer();
    await new Promise((resolve) => {
      process.stdin.once('end', async () => {
        await server.flush();
        resolve();
      });
    });
    return 0;
  }

  if (cmd === 'providers') {
    const list = listProviders({ includePro: true });
    if (flags.json) {
      writeOut(`${JSON.stringify({ providers: list }, null, 2)}\n`);
    } else {
      for (const p of list) {
        writeOut(`${p.id.padEnd(14)} [${p.tier.toUpperCase()}]  header=${p.signatureHeader}  ${p.description}\n`);
      }
    }
    return 0;
  }

  if (cmd === 'license') {
    const sub = positionals[1] || 'status';
    if (sub === 'clear') {
      clearLicenseCache(typeof flags['cache-path'] === 'string' ? flags['cache-path'] : undefined);
      writeOut('Cleared HookChaos local license cache.\n');
      return 0;
    }
    if (sub === 'status') {
      const status = getCachedLicenseStatus({
        cachePath: typeof flags['cache-path'] === 'string' ? flags['cache-path'] : undefined,
      });
      writeOut(
        flags.json
          ? `${JSON.stringify(status, null, 2)}\n`
          : `HookChaos License: tier=${status.tier} licensed=${status.licensed} source=${status.source}\n`,
      );
      return 0;
    }
    if (sub === 'validate') {
      const key = typeof flags.key === 'string' ? flags.key : String(process.env.HOOKCHAOS_LICENSE_KEY ?? '');
      const res = await validateLicense({
        key,
        orgId: DEFAULT_POLAR_ORG_ID,
        expectedPrefix: DEFAULT_KEY_PREFIX,
        offlineOnly: Boolean(flags['offline-only']),
        forceRefresh: Boolean(flags['force-refresh']),
        cachePath: typeof flags['cache-path'] === 'string' ? flags['cache-path'] : undefined,
      });
      writeOut(
        flags.json
          ? `${JSON.stringify(res, null, 2)}\n`
          : `License validation: ok=${res.ok} licensed=${res.licensed} tier=${res.tier} source=${res.source}\n`,
      );
      return res.ok ? 0 : 1;
    }
    writeErr(`Unknown license subcommand '${sub}'.\n`);
    return 2;
  }

  if (cmd === 'run') {
    const targetUrl = typeof flags.url === 'string' ? flags.url : '';
    if (!targetUrl) {
      writeErr('Error: --url <loopback-url> is required.\n');
      return 2;
    }
    const defaultLocalSecret = ['whsec', 'hookchaos', 'local', 'test', 'secret'].join('_');
    const secret = typeof flags.secret === 'string'
      ? flags.secret
      : String(process.env.HOOKCHAOS_WEBHOOK_SECRET ?? defaultLocalSecret);
    const licenseKey = typeof flags['license-key'] === 'string'
      ? flags['license-key']
      : String(process.env.HOOKCHAOS_LICENSE_KEY ?? '');
    const extraSecrets = [secret, licenseKey].filter(Boolean);

    try {
      let entitlements = { ...FREE_ENTITLEMENTS };
      if (licenseKey) {
        const lic = await validateLicense({
          key: licenseKey,
          orgId: DEFAULT_POLAR_ORG_ID,
          expectedPrefix: DEFAULT_KEY_PREFIX,
          offlineOnly: Boolean(flags['offline-only']),
          cachePath: typeof flags['cache-path'] === 'string' ? flags['cache-path'] : undefined,
        });
        if (!lic.ok) {
          writeErr(`License validation failed (${lic.errorCode || 'INVALID_LICENSE'}): ${redactSecrets(lic.message || 'Invalid key', extraSecrets)}\n`);
          return 1;
        }
        entitlements = lic.entitlements;
      }

      const scenarios = typeof flags.scenarios === 'string'
        ? flags.scenarios.split(',').map((s) => s.trim()).filter(Boolean)
        : undefined;
      const polarEncodingRaw = flags['polar-secret-encoding'] !== undefined
        ? String(flags['polar-secret-encoding']).trim().toLowerCase()
        : 'auto';
      if (polarEncodingRaw !== 'auto' && polarEncodingRaw !== 'utf8') {
        writeErr(`Error: --polar-secret-encoding must be 'auto' or 'utf8' (got '${polarEncodingRaw}').\n`);
        return 2;
      }

      const runResult = await runChaosSuite({
        targetUrl,
        stateUrl: typeof flags['state-url'] === 'string' ? flags['state-url'] : undefined,
        provider: typeof flags.provider === 'string' ? flags.provider : 'stripe',
        secret,
        polarSecretEncoding: polarEncodingRaw,
        scenarios,
        burstSize: flags.burst !== undefined ? Number(flags.burst) : undefined,
        timeoutMs: flags['timeout-ms'] !== undefined ? Number(flags['timeout-ms']) : undefined,
        entitlements,
      });

      const fmt = String(flags.format || 'text').toLowerCase();
      let rendered;
      if (fmt === 'json') {
        rendered = formatJsonReport({ ...runResult, diagnosis: diagnoseFindings(runResult, extraSecrets) }, { extraSecrets });
      } else if (fmt === 'junit') {
        rendered = formatJunitXml(runResult, { extraSecrets });
      } else if (fmt === 'sarif') {
        rendered = formatSarifReport(runResult, {
          extraSecrets,
          artifactUri: typeof flags['artifact-uri'] === 'string' ? flags['artifact-uri'] : 'webhook-handler',
        });
      } else if (fmt === 'text') {
        rendered = formatTextSummary(runResult, { extraSecrets });
      } else {
        writeErr(`Unsupported --format '${fmt}'. Expected text, json, junit, or sarif.\n`);
        return 2;
      }

      if (typeof flags.out === 'string' && flags.out.trim()) {
        const outPath = path.resolve(flags.out);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, rendered, 'utf8');
      }
      writeOut(rendered);

      const failOnError = flags['fail-on-error'] !== 'false';
      if (failOnError && !runResult.passed) return 1;
      return 0;
    } catch (err) {
      writeErr(`${redactSecrets(err instanceof Error ? err.message : String(err), extraSecrets)}\n`);
      return err?.code === 'ERR_PRO_LICENSE_REQUIRED' ? 3 : 1;
    }
  }

  writeErr(`Unknown command '${cmd}'. Run 'hookchaos --help'.\n`);
  return 2;
}

runCli()
  .then((code) => {
    if (code !== undefined) process.exitCode = code;
  })
  .catch((err) => {
    const envSecrets = [process.env.HOOKCHAOS_WEBHOOK_SECRET, process.env.HOOKCHAOS_LICENSE_KEY].filter(Boolean);
    writeErr(`${redactSecrets(err instanceof Error ? err.message : String(err), envSecrets)}\n`);
    process.exitCode = 1;
  });
