'use strict';

const fs = require('fs');
const path = require('path');

const {
  runTests,
  safePath,
  resolveProjectDir,
} = require('./test-runner');

// ─── Provider endpoints ───────────────────────────────────────────────────────

const PROVIDERS = {
  anthropic: {
    url:     'https://api.anthropic.com/v1/messages',
    headers: (apiKey) => ({
      'Content-Type':      'application/json',
      'x-api-key':         apiKey,
      'anthropic-version': '2023-06-01',
    }),
    body: (model, prompt) => ({
      model:      model || 'claude-opus-4-6',
      max_tokens: 8192,
      messages:   [{ role: 'user', content: prompt }],
    }),
    extract: (data) => data?.content?.[0]?.text || '',
  },
  openai: {
    url:          'https://api.openai.com/v1/chat/completions',
    openaiCompat: true,  // supports --base-url override for compatible APIs
    headers: (apiKey) => ({
      'Content-Type':  'application/json',
      'Authorization': `Bearer ${apiKey}`,
    }),
    body: (model, prompt) => ({
      model:    model || 'gpt-4o',
      messages: [{ role: 'user', content: prompt }],
    }),
    extract: (data) => data?.choices?.[0]?.message?.content || '',
  },
  gemini: {
    url:     'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent',
    headers: (apiKey) => ({ 'Content-Type': 'application/json', 'x-goog-api-key': apiKey }),
    body: (model, prompt) => ({
      contents: [{ parts: [{ text: prompt }] }],
    }),
    extract: (data) => data?.candidates?.[0]?.content?.parts?.[0]?.text || '',
  },
  ollama: {
    url:     'http://localhost:11434/api/generate',
    headers: () => ({ 'Content-Type': 'application/json' }),
    body: (model, prompt) => ({
      model:  model || 'llama3',
      prompt,
      stream: false,
    }),
    extract: (data) => data?.response || '',
  },
};

// ─── Prompt builder ───────────────────────────────────────────────────────────

const MAX_SNIPPET_CHARS = 500;

/**
 * Sanitize a raw code snippet before embedding it in an AI prompt.
 * Strips null bytes, limits length, and trims whitespace so that
 * injected newlines cannot introduce new top-level instruction lines.
 */
function sanitizeSnippet(raw) {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/\x00/g, '')          // strip null bytes
    .replace(/[\r\n]+/g, ' ')      // collapse newlines → prevent line injection
    .slice(0, MAX_SNIPPET_CHARS)
    .trim();
}

/**
 * Sanitize a scalar finding field (name, file, line, severity) before
 * embedding it in an AI prompt. Strips null bytes and collapses newlines
 * so that attacker-controlled metadata cannot inject top-level instructions.
 */
function sanitizeField(raw) {
  const s = typeof raw === 'string' ? raw : String(raw ?? '');
  return s
    .replace(/\x00/g, '')
    .replace(/[\r\n]+/g, ' ')
    .trim();
}

function loadMatchingHarnessRules(findingName, packageDir = path.join(__dirname, '..')) {
  if (!findingName) return '';
  const needle = findingName.toLowerCase();
  const matched = [];
  for (const [label, file] of [['Red', 'red-phase.md'], ['Green', 'green-phase.md']]) {
    const p = path.join(packageDir, 'harness', 'prompts', file);
    if (!fs.existsSync(p)) continue;
    for (const line of fs.readFileSync(p, 'utf8').split('\n')) {
      const m = line.match(/^\s*-\s*\[Only when static findings include ([^\]]+)\]\s*:\s*(.+)$/i);
      if (m && m[1].trim().toLowerCase() === needle) {
        matched.push(`- ${label} phase: ${m[2].trim()}`);
      }
    }
  }
  return matched.length ? `\nEVOLVED HARNESS GUIDANCE FOR ${findingName}:\n${matched.join('\n')}\n` : '';
}

function buildRemediationPrompt(finding, packageDir) {
  const snippet  = sanitizeSnippet(finding.snippet);
  const name     = sanitizeField(finding.name);
  const severity = sanitizeField(finding.severity);
  const file     = sanitizeField(finding.file);
  const line     = sanitizeField(finding.line);
  const evolved  = loadMatchingHarnessRules(name, packageDir);
  return `You are a security engineer applying the Red-Green-Refactor TDD remediation protocol.

VULNERABILITY FINDING:
- Type: ${name}
- Severity: ${severity}
- File: ${file}
- Line: ${line}
- Code snippet: <snippet>${snippet}</snippet>
${evolved}
TASK:
1. Write a Jest/supertest exploit test (Red phase) that proves this vulnerability exists.
   The test must be placed in __tests__/security/ and must FAIL before the fix.
2. Write the minimum code patch (Green phase) that closes the vulnerability.
   Show it as a unified diff against the original file.
3. Confirm what regression checks to run (Refactor phase).

Respond with valid JSON in exactly this shape:
{
  "exploitTest": {
    "filename": "__tests__/security/<slug>.test.js",
    "content": "<full test file content>"
  },
  "patch": {
    "filename": "<path to file being patched>",
    "diff": "<unified diff>"
  },
  "refactorChecks": ["<check 1>", "<check 2>"]
}`;
}

// ─── HTTP call ────────────────────────────────────────────────────────────────

/**
 * @param {string}  provider  - 'anthropic' | 'openai' | 'gemini' | 'ollama'
 * @param {string}  apiKey
 * @param {string}  model
 * @param {string}  prompt
 * @param {string}  [baseUrl] - override base URL for OpenAI-compatible providers
 *                              e.g. 'https://api.groq.com/openai/v1'
 *                                   'https://openrouter.ai/api/v1'
 *                                   'https://api.together.xyz/v1'
 */
async function callProvider(provider, apiKey, model, prompt, baseUrl) {
  const p = PROVIDERS[provider];
  if (!p) throw new Error(`Unknown provider "${provider}". Supported: ${Object.keys(PROVIDERS).join(', ')}`);

  let url = typeof p.url === 'function' ? p.url(apiKey) : p.url;
  if (baseUrl && p.openaiCompat) {
    // Validate baseUrl to prevent SSRF: must be HTTPS or a localhost origin.
    // Reject private IPs, metadata hosts, and any non-localhost target even over HTTPS.
    let parsed;
    try { parsed = new URL(baseUrl); } catch {
      throw new Error(`Invalid baseUrl "${baseUrl}" — must be a valid URL`);
    }
    const isLocalhost = ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname);
    const PRIVATE_IP = /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|::1$|fc00:|fd)/;
    const META_HOSTS = ['metadata.google.internal', '169.254.169.254'];
    const host = parsed.hostname.replace(/^\[|\]$/g, ''); // strip IPv6 brackets
    if (!isLocalhost && (PRIVATE_IP.test(host) || META_HOSTS.includes(host))) {
      throw new Error(`baseUrl SSRF blocked: private or metadata host not allowed (${host})`);
    }
    if (parsed.protocol !== 'https:' && !isLocalhost) {
      throw new Error(
        `baseUrl must use HTTPS for non-localhost hosts (got "${parsed.protocol}//${parsed.hostname}"). ` +
        'Plain HTTP is only allowed for localhost.'
      );
    }
    // Any OpenAI-compatible service: strip trailing slash and append path
    url = baseUrl.replace(/\/+$/, '') + '/chat/completions';
  }
  const headers = p.headers(apiKey);
  const body    = JSON.stringify(p.body(model, prompt));

  const res = await fetch(url, { method: 'POST', headers, body });
  if (!res.ok) {
    const raw  = await res.text().catch(() => '');
    // Redact the apiKey from provider error bodies before surfacing the message —
    // some providers echo the submitted key in 401/403 responses.
    const safe = apiKey ? raw.split(apiKey).join('[REDACTED]') : raw;
    throw new Error(`Provider ${provider} returned ${res.status}: ${safe.slice(0, 200)}`);
  }
  const data = await res.json();
  return p.extract(data);
}

// ─── Parse model response ─────────────────────────────────────────────────────

function parseResponse(text) {
  // Extract JSON from response (model may wrap it in markdown)
  const match = text.match(/\{[\s\S]*\}/);
  if (!match) throw new Error('Model response did not contain a JSON object');
  return JSON.parse(match[0]);
}

// ─── Verification helpers (Red → Green → Mutation) ────────────────────────────

/**
 * Compact evidence entry for one test phase (no bulky stdout/stderr).
 *
 * @typedef {{
 *   ok: boolean,
 *   passed: boolean,
 *   exitCode: number|null,
 *   timedOut: boolean,
 *   command: string,
 *   reason?: string,
 * }} PhaseEvidence
 *
 * Evidence object shape attached to remediated results:
 * @typedef {{
 *   red: PhaseEvidence|null,
 *   green: PhaseEvidence|null,
 *   mutation: PhaseEvidence|null,
 * }} RemediationEvidence
 */

/**
 * Strip a runTests() result down to durable phase evidence.
 * @param {object|null|undefined} result
 * @returns {PhaseEvidence}
 */
function toPhaseEvidence(result) {
  const ev = {
    ok: Boolean(result && result.ok),
    passed: Boolean(result && result.passed),
    exitCode: result && Object.prototype.hasOwnProperty.call(result, 'exitCode')
      ? result.exitCode
      : null,
    timedOut: Boolean(result && result.timedOut),
    command: (result && result.command) || '',
  };
  if (result && result.reason) ev.reason = String(result.reason);
  return ev;
}

/** Red must execute and fail (exploit proves the hole). */
function isRedEvidence(ev) {
  return Boolean(ev && ev.ok && !ev.timedOut && ev.passed === false);
}

/** Green must execute and pass (fix closes the hole). */
function isGreenEvidence(ev) {
  return Boolean(ev && ev.ok && !ev.timedOut && ev.passed === true);
}

/** Mutation must execute and fail again (test still detects the hole). */
function isMutationEvidence(ev) {
  return Boolean(ev && ev.ok && !ev.timedOut && ev.passed === false);
}

/**
 * True when evidence has successful Red fail → Green pass → Mutation fail.
 * @param {RemediationEvidence|null|undefined} evidence
 * @returns {boolean}
 */
function hasVerificationEvidence(evidence) {
  if (!evidence || typeof evidence !== 'object') return false;
  return isRedEvidence(evidence.red)
    && isGreenEvidence(evidence.green)
    && isMutationEvidence(evidence.mutation);
}

/**
 * Empty evidence shell.
 * @returns {RemediationEvidence}
 */
function emptyEvidence() {
  return { red: null, green: null, mutation: null };
}

/**
 * Write a UTF-8 file under projectDir with path confinement.
 * Uses O_NOFOLLOW when available (defense-in-depth vs symlink TOCTOU).
 *
 * @param {string} projectDir
 * @param {string} relPath
 * @param {string} content
 * @returns {string} absolute path written
 */
function writeProjectFile(projectDir, relPath, content) {
  if (typeof content !== 'string') {
    throw new Error('content must be a string');
  }
  const abs = safePath(relPath, projectDir);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC
    | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(abs, flags);
  try {
    fs.writeSync(fd, content, 0, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
  return abs;
}

/**
 * Read a UTF-8 file under projectDir (path-confined). Missing → null.
 * @param {string} projectDir
 * @param {string} relPath
 * @returns {string|null}
 */
function readProjectFile(projectDir, relPath) {
  const abs = safePath(relPath, projectDir);
  if (!fs.existsSync(abs)) return null;
  return fs.readFileSync(abs, 'utf8');
}

/**
 * Resolve exploit test relative path from model exploitTest object.
 * @param {object|null|undefined} exploitTest
 * @returns {string|null}
 */
function resolveExploitTestPath(exploitTest) {
  if (!exploitTest || typeof exploitTest !== 'object') return null;
  const raw = exploitTest.filename != null ? exploitTest.filename : exploitTest.path;
  if (typeof raw !== 'string' || !raw.trim()) return null;
  return raw.trim();
}

/**
 * Resolve patch target relative path from model patch object.
 * @param {object|null|undefined} patch
 * @returns {string|null}
 */
function resolvePatchPath(patch) {
  if (!patch || typeof patch !== 'object') return null;
  const raw = patch.filename != null ? patch.filename : patch.path;
  if (typeof raw !== 'string' || !raw.trim()) return null;
  return raw.trim();
}

/**
 * Run Red → Green → Mutation verification via lib/test-runner (no arbitrary shell).
 *
 * Does **not** silently apply unified diffs to production files. When `apply` is
 * true it may write the exploit test and, if `patch.content` (full file body) is
 * provided, write that body. Callers can also supply `originalContent` /
 * `fixedContent` to drive state swaps against files already on disk.
 *
 * Mutation always restores the fixed (or baseline) content in a `finally` so the
 * repo is not left broken.
 *
 * @param {{
 *   projectDir?: string,
 *   exploitTest?: { filename?: string, path?: string, content?: string },
 *   patch?: { filename?: string, path?: string, content?: string, diff?: string },
 *   apply?: boolean,
 *   originalContent?: string,
 *   fixedContent?: string,
 *   timeoutMs?: number,
 *   framework?: string,
 *   runTestsFn?: Function,
 * }} opts
 * @returns {{
 *   status: 'remediated'|'unproven'|'error',
 *   evidence: RemediationEvidence,
 *   error?: string,
 *   wroteTest?: boolean,
 *   appliedPatch?: boolean,
 * }}
 */
function verifyRemediation(opts = {}) {
  const evidence = emptyEvidence();
  const run = typeof opts.runTestsFn === 'function' ? opts.runTestsFn : runTests;

  if (!opts || typeof opts !== 'object') {
    return { status: 'unproven', evidence, error: 'verify options must be an object' };
  }

  if (opts.projectDir == null || opts.projectDir === '') {
    return {
      status: 'unproven',
      evidence,
      error: 'verify requires projectDir to run Red→Green→Mutation',
    };
  }

  let projectDir;
  try {
    projectDir = resolveProjectDir(opts.projectDir);
  } catch (err) {
    return {
      status: 'error',
      evidence,
      error: err && err.message ? err.message : String(err),
    };
  }

  const testRel = resolveExploitTestPath(opts.exploitTest);
  if (!testRel) {
    return {
      status: 'unproven',
      evidence,
      error: 'exploitTest.filename is required for verification',
    };
  }

  let testAbs;
  try {
    testAbs = safePath(testRel, projectDir);
  } catch (err) {
    return {
      status: 'error',
      evidence,
      error: err && err.message ? err.message : String(err),
    };
  }

  const patchRel = resolvePatchPath(opts.patch);
  const apply = Boolean(opts.apply);
  const exploitTest = opts.exploitTest || {};
  const patch = opts.patch || {};

  /** @type {string|null} */
  let patchAbs = null;
  /** Content on disk at start (always restore target if we never reach fixed). */
  let baselineContent = null;
  let baselineExisted = false;
  /** Pre-fix content used for Red + Mutation. */
  let originalContent = typeof opts.originalContent === 'string' ? opts.originalContent : null;
  /** Post-fix content used for Green + final restore. */
  let fixedContent = typeof opts.fixedContent === 'string' ? opts.fixedContent : null;

  let wroteTest = false;
  let appliedPatch = false;
  /** Once Green has passed we prefer restoring fixed content. */
  let greenPassed = false;

  const restorePatch = () => {
    if (!patchAbs) return;
    try {
      if (greenPassed && fixedContent != null) {
        writeProjectFile(projectDir, patchRel, fixedContent);
      } else if (baselineExisted && baselineContent != null) {
        writeProjectFile(projectDir, patchRel, baselineContent);
      } else if (!baselineExisted && fs.existsSync(patchAbs) && appliedPatch) {
        // We created the file during apply and never proved green — remove it.
        try { fs.unlinkSync(patchAbs); } catch { /* ignore */ }
      }
    } catch {
      // best-effort restore; caller still gets status/error
    }
  };

  try {
    if (patchRel) {
      try {
        patchAbs = safePath(patchRel, projectDir);
      } catch (err) {
        return {
          status: 'error',
          evidence,
          error: err && err.message ? err.message : String(err),
        };
      }
      if (fs.existsSync(patchAbs)) {
        baselineExisted = true;
        baselineContent = fs.readFileSync(patchAbs, 'utf8');
      }
    }

    // Optional write of exploit test (apply gate — tests only by default).
    if (apply && typeof exploitTest.content === 'string') {
      writeProjectFile(projectDir, testRel, exploitTest.content);
      wroteTest = true;
    } else if (!fs.existsSync(testAbs)) {
      return {
        status: 'unproven',
        evidence,
        error: `exploit test not found on disk: ${testRel} (set apply:true to write it)`,
        wroteTest,
        appliedPatch,
      };
    }

    // Full-file patch body only (no silent unified-diff apply to prod).
    if (fixedContent == null && typeof patch.content === 'string') {
      fixedContent = patch.content;
    }
    if (originalContent == null && baselineExisted && baselineContent != null) {
      // When we are about to write a different fixed body, baseline is the original.
      if (fixedContent != null && fixedContent !== baselineContent) {
        originalContent = baselineContent;
      }
    }

    // Without a patch target we cannot mutation-revert a fix.
    if (!patchRel || !patchAbs) {
      return {
        status: 'unproven',
        evidence,
        error: 'patch.filename is required for Red→Green→Mutation verification',
        wroteTest,
        appliedPatch,
      };
    }

    if (originalContent == null || fixedContent == null) {
      return {
        status: 'unproven',
        evidence,
        error: 'verification needs originalContent and fixedContent '
          + '(or apply:true with patch.content full file body, and baseline on disk)',
        wroteTest,
        appliedPatch,
      };
    }

    const runOpts = {
      projectDir,
      testPath: testRel,
      timeoutMs: opts.timeoutMs,
      framework: opts.framework,
    };

    // ── RED: pre-fix state must fail ──────────────────────────────────────
    writeProjectFile(projectDir, patchRel, originalContent);
    evidence.red = toPhaseEvidence(run(runOpts));
    if (!isRedEvidence(evidence.red)) {
      restorePatch();
      return {
        status: 'error',
        evidence,
        error: 'Red phase must fail (exploit did not fail before fix)',
        wroteTest,
        appliedPatch,
      };
    }

    // ── GREEN: apply/keep fix; must pass ────────────────────────────────────
    writeProjectFile(projectDir, patchRel, fixedContent);
    appliedPatch = true;
    evidence.green = toPhaseEvidence(run(runOpts));
    if (!isGreenEvidence(evidence.green)) {
      restorePatch();
      return {
        status: 'error',
        evidence,
        error: 'Green phase must pass (exploit still failing after fix)',
        wroteTest,
        appliedPatch,
      };
    }
    greenPassed = true;

    // ── MUTATION: briefly revert fix; must fail; always restore ─────────────
    try {
      writeProjectFile(projectDir, patchRel, originalContent);
      evidence.mutation = toPhaseEvidence(run(runOpts));
    } finally {
      // Always restore fixed content — never leave the repo broken.
      try {
        writeProjectFile(projectDir, patchRel, fixedContent);
      } catch {
        restorePatch();
      }
    }

    if (!isMutationEvidence(evidence.mutation)) {
      return {
        status: 'error',
        evidence,
        error: 'Mutation phase must fail after briefly reverting the fix',
        wroteTest,
        appliedPatch,
      };
    }

    if (!hasVerificationEvidence(evidence)) {
      return {
        status: 'unproven',
        evidence,
        error: 'incomplete verification evidence',
        wroteTest,
        appliedPatch,
      };
    }

    return {
      status: 'remediated',
      evidence,
      wroteTest,
      appliedPatch,
    };
  } catch (err) {
    restorePatch();
    return {
      status: 'error',
      evidence,
      error: err && err.message ? err.message : String(err),
      wroteTest,
      appliedPatch,
    };
  }
}

// ─── Main remediate function ──────────────────────────────────────────────────

/**
 * Run AI-powered remediation for a list of findings.
 *
 * When `verify` is omitted or false, each finding is status `unproven`
 * (unverified — model JSON alone never claims `remediated`).
 *
 * When `verify: true`, status is `remediated` **only** if Red→Green→Mutation
 * evidence is collected via lib/test-runner (`hasVerificationEvidence`).
 * Otherwise status is `unproven` or `error` — never silent `remediated`.
 *
 * @param {object} opts
 * @param {Array}  opts.findings  - finding objects from quickScan
 * @param {string} opts.provider  - 'anthropic' | 'openai' | 'gemini' | 'ollama'
 * @param {string} opts.apiKey
 * @param {string} [opts.model]
 * @param {string} [opts.baseUrl]  - override base URL for OpenAI-compatible providers
 * @param {string}   [opts.severity]    - minimum severity to fix ('CRITICAL','HIGH','MEDIUM','LOW')
 * @param {Function} [opts.onProgress]  - called with (completedCount, currentFindingName) after each finding
 * @param {boolean}  [opts.verify=false] - when true, require Red→Green→Mutation evidence
 * @param {boolean}  [opts.apply=false]  - when true with projectDir, write exploit test (+ patch.content if provided)
 * @param {string}   [opts.projectDir]   - project root for verify/apply (path-confined)
 * @param {number}   [opts.timeoutMs]    - per-phase test timeout
 * @param {string}   [opts.framework]    - optional test framework override
 * @param {Function} [opts.runTestsFn]   - inject runTests for unit tests
 * @returns {Promise<Array>} - results per finding (may include `evidence: { red, green, mutation }`)
 */
async function remediate({
  findings,
  provider,
  apiKey,
  model,
  baseUrl,
  severity = 'LOW',
  onProgress,
  verify = false,
  apply = false,
  projectDir,
  timeoutMs,
  framework,
  runTestsFn,
} = {}) {
  const ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const threshold = ORDER[severity.toUpperCase()] ?? 3;

  const targets = findings
    .filter(f => !f.likelyFalsePositive && (ORDER[f.severity] ?? 99) <= threshold)
    .sort((a, b) => (ORDER[a.severity] ?? 99) - (ORDER[b.severity] ?? 99));

  const results = [];
  for (let i = 0; i < targets.length; i++) {
    const finding = targets[i];
    try {
      const prompt   = buildRemediationPrompt(finding);
      const raw      = await callProvider(provider, apiKey, model, prompt, baseUrl);
      const parsed   = parseResponse(raw);

      if (!verify) {
        // SEC-40: verify omitted/false → unproven (unverified). Never silent remediated.
        results.push({ finding, status: 'unproven', ...parsed });
      } else {
        const verification = verifyRemediation({
          projectDir,
          exploitTest: parsed.exploitTest,
          patch: parsed.patch,
          apply,
          timeoutMs,
          framework,
          runTestsFn,
        });

        if (verification.status === 'remediated' && hasVerificationEvidence(verification.evidence)) {
          results.push({
            finding,
            status: 'remediated',
            ...parsed,
            evidence: verification.evidence,
          });
        } else {
          // Never claim remediated/fixed without verification evidence.
          const status = verification.status === 'error' ? 'error' : 'unproven';
          results.push({
            finding,
            status,
            ...parsed,
            evidence: verification.evidence || emptyEvidence(),
            error: verification.error || 'verification did not prove Red→Green→Mutation',
          });
        }
      }
    } catch (err) {
      results.push({ finding, status: 'error', error: err.message });
    }
    if (typeof onProgress === 'function') {
      onProgress(i + 1, finding.name);
    }
  }
  return results;
}

module.exports = {
  remediate,
  callProvider,
  buildRemediationPrompt,
  PROVIDERS,
  // Verification API (unit-test + plugin passthrough)
  verifyRemediation,
  toPhaseEvidence,
  isRedEvidence,
  isGreenEvidence,
  isMutationEvidence,
  hasVerificationEvidence,
  emptyEvidence,
  writeProjectFile,
  readProjectFile,
  resolveExploitTestPath,
  resolvePatchPath,
  parseResponse,
};
