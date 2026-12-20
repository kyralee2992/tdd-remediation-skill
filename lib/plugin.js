'use strict';

const crypto  = require('crypto');
const fs      = require('fs');
const path    = require('path');
const Fastify = require('fastify');

const { remediate }   = require('./remediator');
const { quickScan }   = require('./scanner');
const { version }          = require('../package.json');
const {
  jobs, createJob, updateJob, subscribe,
} = require('./jobs');

// Lightweight process metrics for Prometheus scrapes during load tests.
const metricsState = {
  httpRequestsTotal: 0,
  httpErrorsTotal:   0,
  startedAt:         Date.now(),
};

function isPublicPath(urlPath) {
  if (!urlPath) return false;
  const p = urlPath.split('?')[0];
  return p === '/health' || p === '/metrics';
}

// ─── Auth ─────────────────────────────────────────────────────────────────────

// Fixed HMAC key — normalises token lengths for constant-time comparison.
const _authHmacKey = crypto.randomBytes(32);

/**
 * Authenticate a Fastify request.
 * Accepts either a raw Node req or a Fastify request object.
 * Uses HMAC + timingSafeEqual to prevent timing-oracle attacks.
 */
function authenticate(req, cfg) {
  if (!cfg.serverApiKey) return true;
  const headers = req.headers || {};
  const header  = headers['authorization'] || '';
  const token   = header.startsWith('Bearer ') ? header.slice(7) : '';
  const expected = crypto.createHmac('sha256', _authHmacKey).update(cfg.serverApiKey).digest();
  const actual   = crypto.createHmac('sha256', _authHmacKey).update(token).digest();
  return crypto.timingSafeEqual(expected, actual);
}

// ─── Rate limiter ─────────────────────────────────────────────────────────────

const RATE_LIMIT_MAX    = 60;
const RATE_LIMIT_WINDOW = 60 * 1_000;

function createRateLimit() {
  const _counts = new Map();
  return {
    _counts,
    check(ip) {
      const now   = Date.now();
      const entry = _counts.get(ip) || { count: 0, windowStart: now };
      if (now - entry.windowStart >= RATE_LIMIT_WINDOW) {
        entry.count = 0;
        entry.windowStart = now;
      }
      entry.count += 1;
      _counts.set(ip, entry);
      return entry.count <= RATE_LIMIT_MAX;
    },
    reset() { _counts.clear(); },
  };
}

// ─── Webhook URL validation ───────────────────────────────────────────────────

const PRIVATE_IP = /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|::1$|fc00:|fd)/;
const META_HOSTS = ['metadata.google.internal', '169.254.169.254'];

/**
 * Validate a user-supplied webhook URL before calling fetch().
 * Accepts only https:// with a non-private hostname.
 * Rejects IPv6 bracket forms and metadata hosts.
 * Throws an Error describing the violation so callers can return 400.
 */
function assertSafeWebhook(url) {
  let parsed;
  try { parsed = new URL(url); } catch { throw new Error('Invalid webhook URL'); }
  if (parsed.protocol !== 'https:') {
    throw new Error('webhook must use https://');
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (PRIVATE_IP.test(host) || host === 'localhost' || META_HOSTS.includes(host) || host === '0.0.0.0') {
    throw new Error('webhook hostname is not allowed');
  }
}

// ─── Path validation ──────────────────────────────────────────────────────────

function safeScanPath(rawPath) {
  const cwd      = process.cwd();
  const resolved = path.resolve(cwd, rawPath || cwd);
  const cwdNorm  = cwd.endsWith(path.sep) ? cwd : cwd + path.sep;
  if (resolved !== cwd && !resolved.startsWith(cwdNorm)) {
    throw new Error('Path outside working directory');
  }
  // Realpath guard: reject if the resolved path is a symlink pointing outside cwd
  // (prevents attacker-controlled projectDir symlink that leaks the outside tree).
  try {
    const real = fs.realpathSync(resolved);
    const realCwd = fs.realpathSync(cwd);
    const realNorm = realCwd.endsWith(path.sep) ? realCwd : realCwd + path.sep;
    if (real !== realCwd && !real.startsWith(realNorm)) {
      throw new Error('Path outside working directory');
    }
  } catch (e) {
    if (/outside working directory/.test(e.message)) throw e;
    // If the path does not exist yet, realpath throws — fall back to lexical check (already done).
  }
  return resolved;
}

// ─── Security headers ────────────────────────────────────────────────────────

/** Restrictive CSP for JSON/API responses (SEC-20). */
const API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";

const SECURITY_HEADERS = {
  'X-Content-Type-Options':  'nosniff',
  'X-Frame-Options':         'DENY',
  'Content-Security-Policy': API_CSP,
  'Referrer-Policy':         'no-referrer',
};

// ─── Fastify plugin ───────────────────────────────────────────────────────────

/**
 * Fastify plugin that registers all tdd-audit REST API routes.
 *
 * Options:
 *   cfg          - loaded config object
 *   rateLimiter  - rate limiter instance (from createRateLimit())
 */
async function tddAuditPlugin(fastify, opts) {
  const { cfg, rateLimiter } = opts;

  // Security headers are applied by the root-level onSend hook in buildApp()
  // so that they cover ALL responses including Fastify's built-in 404 handler.

  // ── Request metrics (Prometheus) ─────────────────────────────────────────
  fastify.addHook('onResponse', async (_request, reply) => {
    metricsState.httpRequestsTotal += 1;
    if (reply.statusCode >= 400) metricsState.httpErrorsTotal += 1;
  });

  // ── Rate limiting (API only — metrics scrapes excluded) ──────────────────
  fastify.addHook('preHandler', async (request, reply) => {
    const urlPath = (request.url || '').split('?')[0];
    // Metrics scrapes should not exhaust the API budget
    if (urlPath === '/metrics') return;

    const ip = cfg.trustProxy
      ? (request.headers['x-forwarded-for'] || request.ip || '').split(',')[0].trim()
      : (request.ip || 'unknown');
    if (!rateLimiter.check(ip)) {
      reply.code(429).send({ error: 'Too Many Requests' });
    }
  });

  // ── GET /health ──────────────────────────────────────────────────────────
  fastify.get('/health', async () => ({ status: 'ok', version }));

  // ── GET /metrics — Prometheus text exposition ────────────────────────────
  fastify.get('/metrics', async (_request, reply) => {
    const uptime = (Date.now() - metricsState.startedAt) / 1000;
    const body = [
      '# HELP tdd_audit_http_requests_total Total HTTP requests handled',
      '# TYPE tdd_audit_http_requests_total counter',
      `tdd_audit_http_requests_total ${metricsState.httpRequestsTotal}`,
      '# HELP tdd_audit_http_errors_total Total HTTP responses with status >= 400',
      '# TYPE tdd_audit_http_errors_total counter',
      `tdd_audit_http_errors_total ${metricsState.httpErrorsTotal}`,
      '# HELP tdd_audit_uptime_seconds Process uptime in seconds',
      '# TYPE tdd_audit_uptime_seconds gauge',
      `tdd_audit_uptime_seconds ${uptime.toFixed(3)}`,
      '# HELP tdd_audit_jobs_in_memory Current in-memory job count',
      '# TYPE tdd_audit_jobs_in_memory gauge',
      `tdd_audit_jobs_in_memory ${jobs.size}`,
      '',
    ].join('\n');
    reply.type('text/plain; version=0.0.4; charset=utf-8');
    return body;
  });

  // ── Authentication for protected API routes ──────────────────────────────
  fastify.addHook('preHandler', async (request, reply) => {
    const urlPath = (request.url || '').split('?')[0];
    if (isPublicPath(urlPath)) return;
    const routeUrl = request.routeOptions?.url || '';
    if (routeUrl === '/health' || routeUrl === '/metrics') {
      return;
    }
    if (!authenticate(request, cfg)) {
      reply.code(401).send({ error: 'Unauthorized' });
    }
  });

  // ── POST /scan — removed (static scan retired) ────────────────────────────
  fastify.post('/scan', async (_request, reply) => {
    return reply.code(410).send({
      error: 'Static scan removed. Use POST /remediate with findings[], or POST /audit/ai (proof-gated explore-first).',
    });
  });

  // ── POST /remediate ──────────────────────────────────────────────────────
  fastify.post('/remediate', async (request, reply) => {
    const body = request.body || {};
    const { findings, provider, apiKey, model, baseUrl } = body;

    if (!findings || !provider || !apiKey) {
      return reply.code(400).send({ error: 'findings, provider, and apiKey are required' });
    }

    const jobId = createJob();

    setImmediate(async () => {
      try {
        updateJob(jobId, { status: 'running', startedAt: new Date().toISOString() });
        const results = await remediate({
          findings, provider, apiKey,
          model:   model   || cfg.model,
          baseUrl: baseUrl || cfg.baseUrl,
        });
        updateJob(jobId, { status: 'done', completedAt: new Date().toISOString(), results });
      } catch (err) {
        updateJob(jobId, { status: 'error', error: err.message });
      }
    });

    return reply.code(202).send({ jobId });
  });

  // ── POST /audit — scan + optional remediate pipeline ──────────────────────
  // Accepts { path, provider?, apiKey?, webhook? }. Requires at least a path.
  // Phase 1 runs quickScan (static); phase 2 remediates when a provider is set.
  fastify.post('/audit', async (request, reply) => {
    const body = request.body || {};
    const {
      path:    rawPath,
      provider,
      apiKey,
      model,
      baseUrl,
      webhook,
    } = body;

    if (webhook) {
      try { assertSafeWebhook(webhook); }
      catch (e) { return reply.code(400).send({ error: `Invalid webhook: ${e.message}` }); }
    }

    if (!rawPath) {
      return reply.code(400).send({ error: 'path is required' });
    }

    let scanPath;
    try { scanPath = safeScanPath(rawPath); }
    catch (e) { return reply.code(400).send({ error: e.message }); }

    const jobId = createJob();

    setImmediate(async () => {
      try {
        updateJob(jobId, { status: 'scanning', startedAt: new Date().toISOString() });

        // Phase 1 — static scan
        const findings = quickScan(scanPath);
        updateJob(jobId, { status: 'scanned', findings });

        if (provider && apiKey) {
          // Phase 2 — remediate
          const total = findings.filter(f => !f.likelyFalsePositive).length;
          updateJob(jobId, { status: 'remediating', total, completed: 0 });

          const results = await remediate({
            findings, provider, apiKey,
            model:   model   || cfg.model,
            baseUrl: baseUrl || cfg.baseUrl,
            onProgress: (completed, current) => {
              updateJob(jobId, { status: 'remediating', total, completed, current });
            },
          });
          updateJob(jobId, {
            status: 'done',
            completedAt: new Date().toISOString(),
            findings,
            results,
          });
        } else {
          updateJob(jobId, { status: 'done', completedAt: new Date().toISOString(), findings });
        }

        // Optional webhook fire-and-forget
        if (webhook) {
          const job = jobs.get(jobId);
          fetch(webhook, {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify(job),
          }).catch(() => {}); // never throw
        }
      } catch (err) {
        updateJob(jobId, { status: 'error', error: err.message });
      }
    });

    reply.header('Location', `/jobs/${jobId}`);
    reply.header('Retry-After', '2');
    return reply.code(202).send({ jobId });
  });

  // ── POST /audit/ai — LLM-powered agentic audit ────────────────────────────
  // Accepts { path?, provider?, apiKey?, model?, baseUrl?, scanOnly?, allowWrites? }
  // Falls back to cfg values for provider/apiKey/model/baseUrl when not supplied.
  // Returns 202 { jobId }. Poll GET /jobs/:id or stream GET /jobs/:id/stream.
  fastify.post('/audit/ai', async (request, reply) => {
    const body = request.body || {};
    const {
      path:       rawPath,
      provider:   bodyProvider,
      apiKey:     bodyApiKey,
      model:      bodyModel,
      baseUrl:    bodyBaseUrl,
      depth       = 'tier-1',
      // scanOnly / allowWrites may still be overridden explicitly; depth takes precedence otherwise
      scanOnly    = null,
      allowWrites = false,
      // Pre-identified findings from a prior tier-3 report (triggers targeted-apply mode when depth=tier-4)
      findings    = null,
    } = body;

    const provider = bodyProvider || cfg.provider;
    const apiKey   = bodyApiKey   || cfg.apiKey;
    const model    = bodyModel    || cfg.model;
    const baseUrl  = bodyBaseUrl  || cfg.baseUrl;

    if (!provider || !apiKey) {
      return reply.code(400).send({
        error: 'provider and apiKey are required (supply in body or configure in .tdd-audit.json)',
      });
    }

    let scanPath = process.cwd();
    if (rawPath) {
      try { scanPath = safeScanPath(rawPath); }
      catch (e) { return reply.code(400).send({ error: e.message }); }
    }

    const jobId = createJob();
    updateJob(jobId, { depth });  // stamp depth on initial pending state

    setImmediate(async () => {
      try {
        const log = [];

        updateJob(jobId, { status: 'running', depth, startedAt: new Date().toISOString() });

        const { runAudit } = require('./auditor');
        let capturedJson = null;

        await runAudit({
          projectDir:   scanPath,
          packageDir:   path.join(__dirname, '..'),
          provider,
          apiKey,
          model,
          baseUrl,
          outputFormat: 'json',
          depth,
          scanOnly,
          allowWrites,
          findings,
          onText: (text) => {
            log.push(text);
            updateJob(jobId, { status: 'running', log: log.join(''), startedAt: new Date().toISOString() });
          },
          outputWriter: (jsonStr) => { capturedJson = jsonStr; },
        });

        let result;
        try {
          result = capturedJson ? JSON.parse(capturedJson.trim()) : { log: log.join('') };
        } catch {
          result = { raw: capturedJson, log: log.join('') };
        }

        updateJob(jobId, {
          status:      'done',
          completedAt: new Date().toISOString(),
          result,
        });
      } catch (err) {
        updateJob(jobId, { status: 'error', error: err.message });
      }
    });

    reply.header('Location',    `/jobs/${jobId}`);
    reply.header('Retry-After', '5');
    return reply.code(202).send({ jobId });
  });

  // ── GET /jobs/:id ────────────────────────────────────────────────────────
  fastify.get('/jobs/:id', async (request, reply) => {
    const job = jobs.get(request.params.id);
    if (!job) return reply.code(404).send({ error: 'Job not found' });
    return job;
  });

  // ── GET /jobs/:id/stream — SSE real-time job updates ─────────────────────
  fastify.get('/jobs/:id/stream', async (request, reply) => {
    const id  = request.params.id;
    const job = jobs.get(id);
    if (!job) return reply.code(404).send({ error: 'Job not found' });

    reply.hijack();
    const raw = reply.raw;
    raw.writeHead(200, {
      'Content-Type':  'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection':    'keep-alive',
      ...SECURITY_HEADERS,
    });

    const send = (data) => {
      raw.write(`data: ${JSON.stringify(data)}\n\n`);
    };

    // Push current state immediately
    send(jobs.get(id));

    if (job.status === 'done' || job.status === 'error') {
      raw.end();
      return;
    }

    const unsubscribe = subscribe(id, (updated) => {
      send(updated);
      if (updated.status === 'done' || updated.status === 'error') {
        unsubscribe();
        raw.end();
      }
    });

    raw.on('close', unsubscribe);
  });

  // ── mem0 learning memory routes (SEC-34) ───────────────────────────────────
  // POST /memory           — add memory (fact/pattern/remediation)
  // POST /memory/search    — semantic search
  // All require auth when serverApiKey is set; rate-limited like other API routes.
  const mem0Mod = (() => { try { return require('./mem0'); } catch { return null; } })();

  fastify.post('/memory', async (request, reply) => {
    if (!mem0Mod) return reply.code(501).send({ error: 'mem0 not available (npm i mem0ai)' });
    const body = request.body || {};
    const { content, userId, agentId, appId, metadata, categories } = body;
    if (!content || typeof content !== 'string') {
      return reply.code(400).send({ error: 'content (string) is required' });
    }
    const cfgMem = cfg.memory || {};
    const handle = mem0Mod.createClient({
      provider: cfgMem.provider || 'mem0',
      apiKey: cfgMem.apiKey || null,
      apiKeyEnv: cfgMem.apiKeyEnv || 'MEM0_API_KEY',
      host: cfgMem.host || null,
      storePath: cfgMem.storePath || null,
    });
    if (!handle) return reply.code(503).send({ error: 'mem0 not configured (set memory.provider or MEM0_API_KEY)' });
    try {
      const res = await mem0Mod.add(handle, content, {
        userId: userId || cfgMem.userId,
        agentId: agentId || cfgMem.agentId || 'tdd-audit',
        appId: appId || cfgMem.appId,
        metadata: metadata || {},
        categories: categories || undefined,
      });
      return { ok: true, result: res };
    } catch (e) {
      return reply.code(502).send({ error: e.message || 'mem0 add failed' });
    }
  });

  fastify.post('/memory/search', async (request, reply) => {
    if (!mem0Mod) return reply.code(501).send({ error: 'mem0 not available (npm i mem0ai)' });
    const body = request.body || {};
    const { query, userId, agentId, appId, limit, categories } = body;
    if (!query || typeof query !== 'string') {
      return reply.code(400).send({ error: 'query (string) is required' });
    }
    const cfgMem = cfg.memory || {};
    const handle = mem0Mod.createClient({
      provider: cfgMem.provider || 'mem0',
      apiKey: cfgMem.apiKey || null,
      apiKeyEnv: cfgMem.apiKeyEnv || 'MEM0_API_KEY',
      host: cfgMem.host || null,
      storePath: cfgMem.storePath || null,
    });
    if (!handle) return reply.code(503).send({ error: 'mem0 not configured' });
    try {
      const results = await mem0Mod.search(handle, query, {
        userId: userId || cfgMem.userId,
        agentId: agentId || cfgMem.agentId || 'tdd-audit',
        appId: appId || cfgMem.appId,
        limit: limit || 20,
        categories: categories || undefined,
      });
      return { results };
    } catch (e) {
      return reply.code(502).send({ error: e.message || 'mem0 search failed' });
    }
  });
}

// ─── App factory ──────────────────────────────────────────────────────────────

/**
 * Build and return a configured Fastify instance.
 * @param {object} cfg  - loaded config object
 * @param {object} [overrides] - optional overrides (e.g. { logger: true })
 */
function buildApp(cfg, overrides = {}) {
  const fastify = Fastify({
    logger:           false,
    trustProxy:       cfg.trustProxy || false,
    bodyLimit:        512 * 1024, // 512 KB
    ...overrides,
  });

  // Root-level hook: applies to ALL responses including 404s from Fastify's default handler.
  fastify.addHook('onSend', async (_req, reply) => {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
      reply.header(k, v);
    }
  });

  const rateLimiter = createRateLimit();

  fastify.register(tddAuditPlugin, { cfg, rateLimiter });

  // Expose internals for testing
  fastify.decorate('rateLimiter', rateLimiter);
  fastify.decorate('jobs',        jobs);
  fastify.decorate('cfg',         cfg);

  return fastify;
}

module.exports = {
  tddAuditPlugin,
  buildApp,
  authenticate,
  safeScanPath,
  assertSafeWebhook,
  createRateLimit,
  RATE_LIMIT_MAX,
  isPublicPath,
  API_CSP,
  SECURITY_HEADERS,
  metricsState,
};
