/**
 * HookChaos stdio JSON-RPC 2.0 MCP Server.
 * Supports both newline-delimited JSON (MCP standard stdio) and multi-header Content-Length framing.
 * Emits zero console.log noise so stdout remains strict JSON-RPC 2.0.
 */
import { listProviders } from './providers.mjs';
import {
  ALL_SCENARIOS,
  MAX_BURST_SIZE,
  MAX_TIMEOUT_MS,
  diagnoseFindings,
  generateFixPatch,
  runChaosSuite,
} from './chaos_engine.mjs';
import {
  DEFAULT_KEY_PREFIX,
  DEFAULT_POLAR_ORG_ID,
  FREE_ENTITLEMENTS,
  validateLicense,
} from './license.mjs';
import { formatSarifReport, redactSecrets, sanitizeValue } from './reporters.mjs';

const MAX_BUFFER_BYTES = 2 * 1024 * 1024;
const PROTOCOL_VERSION = '2024-11-05';

export const MCP_TOOLS = Object.freeze([
  {
    name: 'hookchaos_list_providers',
    description: 'List supported webhook providers across MIT Free Core (stripe, polar, github) and Pro Pack (paddle, lemonsqueezy, shopify, custom-hmac).',
    inputSchema: {
      type: 'object',
      properties: {
        includePro: { type: 'boolean', description: 'Include Pro providers in listing (default true).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'hookchaos_run_chaos',
    description: 'Execute bounded loopback-only webhook chaos scenarios against a local HTTP handler (127.0.0.1, ::1, or localhost only).',
    inputSchema: {
      type: 'object',
      required: ['targetUrl'],
      properties: {
        targetUrl: { type: 'string', description: 'Strict loopback webhook URL (127.0.0.1, ::1, or localhost).' },
        stateUrl: { type: 'string', description: 'Optional loopback GET endpoint exposing processed event counts/state.' },
        provider: {
          type: 'string',
          enum: ['stripe', 'polar', 'github', 'paddle', 'lemonsqueezy', 'shopify', 'custom-hmac'],
          description: 'Webhook provider signature and payload contract.',
        },
        secret: { type: 'string', description: 'Test webhook signing secret used only in memory for HMAC signing.' },
        polarSecretEncoding: {
          type: 'string',
          enum: ['auto', 'utf8'],
          description: 'Polar webhook signing secret mode: auto (Standard Webhooks base64) or utf8 (@polar-sh/sdk raw UTF-8).',
        },
        scenarios: {
          type: 'array',
          items: { type: 'string', enum: ALL_SCENARIOS },
          description: 'Chaos scenarios to execute.',
        },
        burstSize: {
          type: 'integer',
          minimum: 2,
          maximum: MAX_BURST_SIZE,
          description: `Concurrent Promise.all burst size for concurrency-burst (2..${MAX_BURST_SIZE}).`,
        },
        timeoutMs: {
          type: 'integer',
          minimum: 100,
          maximum: MAX_TIMEOUT_MS,
          description: `Per-request timeout in ms (100..${MAX_TIMEOUT_MS}).`,
        },
        licenseKey: { type: 'string', description: 'Optional Polar.sh HookChaos Pro license key (falls back to HOOKCHAOS_LICENSE_KEY).' },
        includeSarif: { type: 'boolean', description: 'Include SARIF 2.1.0 report JSON in tool output.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'hookchaos_diagnose_handler',
    description: 'Classify HookChaos findings into root causes and deterministic repair checklists.',
    inputSchema: {
      type: 'object',
      required: ['findings'],
      properties: {
        findings: {
          type: 'array',
          items: {
            type: 'object',
            required: ['ruleId'],
            properties: {
              ruleId: { type: 'string' },
              scenario: { type: 'string' },
              message: { type: 'string' },
              httpStatus: { type: 'integer' },
            },
          },
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'hookchaos_generate_fix_patch',
    description: 'Generate Node.js ESM webhook hardening snippets (raw-body HMAC timingSafeEqual, atomic concurrency claim, monotonic state ordering).',
    inputSchema: {
      type: 'object',
      properties: {
        provider: {
          type: 'string',
          enum: ['stripe', 'polar', 'github', 'paddle', 'lemonsqueezy', 'shopify', 'custom-hmac'],
        },
        ruleIds: {
          type: 'array',
          items: { type: 'string' },
        },
      },
      additionalProperties: false,
    },
  },
]);

/**
 * Handle a single parsed JSON-RPC 2.0 request object.
 * Returns null for all notifications (requests lacking an `id` property).
 */
export async function handleJsonRpcMessage(msg, deps = {}) {
  const hasId = Boolean(msg && typeof msg === 'object' && !Array.isArray(msg) && Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined);

  if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    if (!hasId && msg && typeof msg === 'object' && !Array.isArray(msg) && msg.method) {
      return null;
    }
    return {
      jsonrpc: '2.0',
      id: hasId ? msg.id : null,
      error: { code: -32600, message: 'Invalid Request' },
    };
  }

  const id = msg.id;
  const method = msg.method;
  const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

  if (!hasId || method === 'notifications/initialized' || method.startsWith('notifications/')) {
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: {
          name: 'hookchaos',
          version: '1.0.0',
        },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === 'tools/call') {
    const toolName = String(params.name ?? '').trim();
    const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
    const resolvedLicenseKey = String(args.licenseKey ?? process.env.HOOKCHAOS_LICENSE_KEY ?? '').trim();
    const extraSecrets = [args.secret, resolvedLicenseKey, process.env.HOOKCHAOS_WEBHOOK_SECRET].filter(Boolean);

    try {
      let payload;
      if (toolName === 'hookchaos_list_providers') {
        payload = {
          providers: listProviders({ includePro: args.includePro !== false }),
        };
      } else if (toolName === 'hookchaos_run_chaos') {
        let entitlements = { ...FREE_ENTITLEMENTS };
        if (resolvedLicenseKey) {
          const lic = await (deps.validateLicenseFn || validateLicense)({
            key: resolvedLicenseKey,
            orgId: DEFAULT_POLAR_ORG_ID,
            expectedPrefix: DEFAULT_KEY_PREFIX,
            fetchImpl: deps.fetchImpl,
            cachePath: deps.cachePath,
          });
          if (!lic.ok) {
            throw new Error(lic.message || lic.errorCode || 'License validation failed');
          }
          entitlements = lic.entitlements;
        }
        const runResult = await (deps.runChaosSuiteFn || runChaosSuite)({
          targetUrl: args.targetUrl,
          stateUrl: args.stateUrl,
          provider: args.provider || 'stripe',
          secret: args.secret,
          polarSecretEncoding: args.polarSecretEncoding,
          scenarios: args.scenarios,
          burstSize: args.burstSize,
          timeoutMs: args.timeoutMs,
          entitlements,
          lookupFn: deps.lookupFn,
        });
        const safeRun = sanitizeValue(runResult, extraSecrets);
        const safeDiagnosis = sanitizeValue(diagnoseFindings(safeRun, extraSecrets), extraSecrets);
        payload = {
          run: safeRun,
          diagnosis: safeDiagnosis,
          ...(args.includeSarif ? { sarif: JSON.parse(formatSarifReport(safeRun, { extraSecrets })) } : {}),
        };
      } else if (toolName === 'hookchaos_diagnose_handler') {
        payload = sanitizeValue(diagnoseFindings(args.findings, extraSecrets), extraSecrets);
      } else if (toolName === 'hookchaos_generate_fix_patch') {
        payload = generateFixPatch(args.provider || 'stripe', args.ruleIds || []);
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown tool '${toolName}'` },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      const safeMessage = redactSecrets(err instanceof Error ? err.message : String(err), extraSecrets);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                error: true,
                code: err?.code || 'ERR_TOOL_EXECUTION',
                message: safeMessage,
              }),
            },
          ],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

function findEarliestHeaderSeparator(buf) {
  const crlfIdx = buf.indexOf('\r\n\r\n');
  const lflfIdx = buf.indexOf('\n\n');
  if (crlfIdx < 0 && lflfIdx < 0) return null;
  if (crlfIdx >= 0 && (lflfIdx < 0 || crlfIdx < lflfIdx)) {
    return { index: crlfIdx, len: 4 };
  }
  return { index: lflfIdx, len: 2 };
}

function isFramedHeaderStart(buf) {
  const sample = buf.toString('utf8', 0, Math.min(buf.length, 128)).trimStart();
  if (!sample || sample.startsWith('{') || sample.startsWith('[')) return false;
  return /^[A-Za-z][A-Za-z0-9-]*\s*:/.test(sample);
}

/**
 * Start HookChaos MCP JSON-RPC 2.0 server over input/output streams (defaults to stdio).
 */
export function startMcpServer({ input = process.stdin, output = process.stdout, deps = {} } = {}) {
  let buffer = Buffer.alloc(0);
  let closed = false;
  let queue = Promise.resolve();
  let lastModeWasFramed = false;
  let discardBytesRemaining = 0;
  let discardUntilNewline = false;

  const writeResponse = (resp, framed) => {
    if (!resp || closed) return;
    const json = JSON.stringify(resp);
    if (framed) {
      const byteLen = Buffer.byteLength(json, 'utf8');
      output.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    } else {
      output.write(`${json}\n`);
    }
  };

  const enqueueError = (errResp, framed) => {
    queue = queue.then(() => {
      writeResponse(errResp, framed);
    });
  };

  const enqueuePayload = (rawText, framed) => {
    queue = queue.then(async () => {
      const trimmed = rawText.trim();
      if (!trimmed) return;
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        writeResponse({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, framed);
        return;
      }
      const resp = await handleJsonRpcMessage(parsed, deps);
      if (resp) writeResponse(resp, framed);
    });
  };

  const drainBuffer = () => {
    while (buffer.length > 0) {
      if (discardBytesRemaining > 0) {
        if (buffer.length < discardBytesRemaining) {
          discardBytesRemaining -= buffer.length;
          buffer = Buffer.alloc(0);
          return;
        }
        buffer = buffer.subarray(discardBytesRemaining);
        discardBytesRemaining = 0;
        continue;
      }
      if (discardUntilNewline) {
        const nl = buffer.indexOf(0x0a);
        if (nl < 0) {
          buffer = Buffer.alloc(0);
          return;
        }
        buffer = buffer.subarray(nl + 1);
        discardUntilNewline = false;
        continue;
      }

      if (isFramedHeaderStart(buffer)) {
        lastModeWasFramed = true;
        const sep = findEarliestHeaderSeparator(buffer);
        if (!sep) return;
        const headerBlock = buffer.subarray(0, sep.index).toString('utf8');
        let contentLen = -1;
        for (const hLine of headerBlock.split(/\r?\n/)) {
          const m = /^content-length\s*:\s*(\d+)\s*$/i.exec(hLine.trim());
          if (m) {
            contentLen = Number(m[1]);
            break;
          }
        }
        if (!Number.isInteger(contentLen) || contentLen < 0 || contentLen > MAX_BUFFER_BYTES) {
          const msgStart = sep.index + sep.len;
          const remaining = buffer.length - msgStart;
          if (Number.isInteger(contentLen) && contentLen > MAX_BUFFER_BYTES) {
            if (remaining >= contentLen) {
              buffer = buffer.subarray(msgStart + contentLen);
            } else {
              discardBytesRemaining = contentLen - remaining;
              buffer = Buffer.alloc(0);
            }
          } else {
            // Invalid/missing Content-Length: drop only this header block so following valid frames recover.
            buffer = buffer.subarray(msgStart);
          }
          enqueueError(
            { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid or oversized Content-Length (> 2 MiB)' } },
            true,
          );
          continue;
        }
        const msgStart = sep.index + sep.len;
        if (buffer.length < msgStart + contentLen) return;
        const body = buffer.subarray(msgStart, msgStart + contentLen).toString('utf8');
        buffer = buffer.subarray(msgStart + contentLen);
        enqueuePayload(body, true);
      } else {
        const trimmedStart = buffer.toString('utf8', 0, Math.min(buffer.length, 32)).trimStart();
        if (trimmedStart.startsWith('{') || trimmedStart.startsWith('[')) {
          lastModeWasFramed = false;
        }
        const nlIdx = buffer.indexOf(0x0a);
        if (nlIdx < 0) return;
        const line = buffer.subarray(0, nlIdx).toString('utf8');
        buffer = buffer.subarray(nlIdx + 1);
        enqueuePayload(line, false);
      }
    }
  };

  const SLICE_SIZE = 256 * 1024;

  const appendAndDrain = (piece) => {
    let offset = 0;
    while (offset < piece.length) {
      if (discardBytesRemaining > 0) {
        const avail = piece.length - offset;
        if (avail <= discardBytesRemaining) {
          discardBytesRemaining -= avail;
          return;
        }
        offset += discardBytesRemaining;
        discardBytesRemaining = 0;
        continue;
      }
      if (discardUntilNewline) {
        const nl = piece.indexOf(0x0a, offset);
        if (nl < 0) return;
        discardUntilNewline = false;
        offset = nl + 1;
        continue;
      }
      const nextEnd = Math.min(piece.length, offset + SLICE_SIZE);
      const sub = piece.subarray(offset, nextEnd);
      offset = nextEnd;
      buffer = buffer.length === 0 ? sub : Buffer.concat([buffer, sub]);
      drainBuffer();
      if (buffer.length > MAX_BUFFER_BYTES) {
        if (isFramedHeaderStart(buffer)) {
          lastModeWasFramed = true;
        } else {
          discardUntilNewline = buffer.indexOf(0x0a) < 0;
        }
        buffer = Buffer.alloc(0);
        enqueueError(
          { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Input frame exceeded 2 MiB safety cap' } },
          lastModeWasFramed,
        );
      }
    }
  };

  const onData = (chunk) => {
    const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
    appendAndDrain(piece);
  };

  const onEnd = () => {
    if (discardBytesRemaining === 0 && !discardUntilNewline && buffer.length > 0) {
      const leftover = buffer.toString('utf8').trim();
      buffer = Buffer.alloc(0);
      if (leftover && !isFramedHeaderStart(Buffer.from(leftover, 'utf8'))) {
        enqueuePayload(leftover, false);
      }
    }
  };

  input.on('data', onData);
  input.on('end', onEnd);

  return {
    stop() {
      closed = true;
      input.off('data', onData);
      input.off('end', onEnd);
    },
    flush() {
      return queue;
    },
  };
}
