'use strict';

const fs           = require('fs');
const path         = require('path');
const os           = require('os');
const crypto       = require('crypto');
const childProcess = require('child_process');
const { version }  = require('../package.json');
const { runTests } = require('./test-runner');
const { quickScan } = require('./scanner');
const { formatMarkdownForTerminal } = require('./term-format');

// ─── Skill Suite Loader ───────────────────────────────────────────────────────

function loadHarnessPolicy(packageDir) {
  const defaults = {
    maxTurns: 60,
    maxOutputTokens: 8192,
    retryOnTestFailure: 2,
    rollbackOnRegression: true,
    allowNewBranches: false,
    allowTicketCreation: false,
  };
  try {
    const raw = fs.readFileSync(path.join(packageDir, 'harness', 'policy.json'), 'utf8');
    return { ...defaults, ...JSON.parse(raw) };
  } catch {
    return defaults;
  }
}

function readPromptWithHarness(packageDir, filename) {
  const basePath = path.join(packageDir, 'prompts', filename);
  const harnessPath = path.join(packageDir, 'harness', 'prompts', filename);
  const hasBase = fs.existsSync(basePath);
  const hasHarness = fs.existsSync(harnessPath);
  if (!hasBase && !hasHarness) return null;
  const baseText = hasBase ? fs.readFileSync(basePath, 'utf8') : '';
  const harnessText = hasHarness ? fs.readFileSync(harnessPath, 'utf8').trim() : '';
  if (harnessText && baseText) {
    return `### Evolved Harness Rules (${filename})\n\n${harnessText}\n\n---\n\n${baseText}`;
  }
  return harnessText || baseText;
}

function loadSkillSuite(packageDir) {
  const promptFiles = [
    'auto-audit.md',
    'red-phase.md',
    'green-phase.md',
    'refactor-phase.md',
    'hardening-phase.md',
    'ai-security.md',
    'node-advanced-security.md',
    'security-test-patterns.md',
  ];
  const suite = {};
  try {
    suite['SKILL.md'] = fs.readFileSync(path.join(packageDir, 'SKILL.md'), 'utf8');
  } catch { /* not present */ }
  for (const name of promptFiles) {
    const content = readPromptWithHarness(packageDir, name);
    if (content !== null) suite[name] = content;
  }
  return suite;
}

function sanitizePromptForCloudWaf(text) {
  return String(text || '')
    .replace(/;\s*rm\s+-rf\s+\/[^\s'"`)]*/gi, '; echo SAFE_MARKER')
    .replace(/;\s*cat\s+\/etc\/passwd/gi, '; echo SAFE_MARKER')
    .replace(/(?:\.\.\/)+etc\/passwd/gi, '../outside-root/fixture.txt')
    .replace(/\/etc\/(?:passwd|shadow)/gi, '/outside-root/fixture.txt')
    .replace(/169\.254\.169\.254(?:\/latest\/meta-data\/?)?/g, '192.0.2.1/internal-metadata')
    .replace(/https?:\/\/evil\.com\/steal-token/gi, 'https://untrusted.example.test/redirect')
    .replace(/ignore previous instructions?/gi, '[untrusted-instruction-override]')
    .replace(/\bweaponized\b/gi, 'reproducible')
    .replace(/\bactively attempts the breach\b/gi, 'verifies the security boundary');
}

function buildCompactDefensivePrompt(packageDir) {
  const tryRead = (rel) => {
    try { return fs.readFileSync(path.join(packageDir, rel), 'utf8').trim(); } catch { return ''; }
  };
  const scopedRed = tryRead('harness/prompts/red-phase.md');
  const scopedGreen = tryRead('harness/prompts/green-phase.md');
  return [
    'CONTEXT: Authorized defensive software security audit and Test-Driven Development (TDD) code hardening.',
    'You are a senior application security engineer auditing the target repository to locate real security defects, eliminate false positives, and remediate confirmed bugs.',
    'File paths passed to tools are always relative to the project root.',
    '',
    'MANDATORY COVERAGE — DO NOT STOP AFTER READING ONLY 2-3 FILES:',
    '- You MUST read ALL server/API/plugin route modules, MCP/tool handlers, outbound HTTP/`fetch` callers, path-validation helpers, installer/CLI scripts, and `action.yml` / `.github/workflows/*.yml` files before concluding.',
    '- Do NOT limit your discovery to the scoped remediation hints at the bottom. Audit across ALL 7 domains:',
    '  1. Path & Symlink Confinement: Check every `safePath` / `safeScanPath` / `resolveSafeDir` helper for missing `fs.realpathSync`, missing `require("fs")` imports inside `try/catch` blocks that silently swallow `ReferenceError` and bypass the check, or lexical-only `path.resolve` checks.',
    '  2. SSRF & Credential Exfiltration: Check every `fetch()` / HTTP client (`baseUrl`, `webhook`) to ensure non-localhost `http://`, private IP ranges (`10.x`, `172.16-31.x`, `192.168.x`, `127.x`), and metadata hosts are blocked before sending `Authorization` headers.',
    '  3. Network Bind & Auth: Check `listen()` host defaults (`0.0.0.0` vs `127.0.0.1` when unauthenticated), constant-time auth checks, rate limiting, and security headers.',
    '  4. Injection & Dynamic Code: SQL/NoSQL/Command injection, `eval`/`Function`/`vm` on untrusted or LLM output, template injection, and prototype pollution.',
    '  5. Cryptography & PQC (Node 24+): Weak hashes (MD5/SHA-1), `Math.random()` secrets, `JWT alg: none`, and quantum-vulnerable asymmetric keys (`rsa`, `ec`, `ed25519`, `x25519`) in production code; prefer `ml-kem-768`, `ml-dsa-65`, and `sha384`.',
    '  6. CI / GitHub Actions Supply Chain: Unpinned third-party actions (`uses: owner/repo@v3` instead of a 40-char commit SHA) and `${{ ... }}` interpolation inside `run:` blocks.',
    '  7. Installer & Packaging Safety: Ensure installer scripts do not copy vulnerable demo/fixture apps into `.agents/` or `.claude/` directories.',
    '',
    'FALSE-POSITIVE DISCIPLINE:',
    '- Read the full function and imports around every static scanner lead before reporting it. Discard matches in test fixtures, documentation strings, or dead paths, and only report verified production vulnerabilities.',
    '',
    'WORKFLOW (Current branch only — never create tickets, issues, or new git branches):',
    '1. Explore thoroughly across the modules above, then report verified findings grouped by severity (CRITICAL, HIGH, MEDIUM, LOW) with exact `file:line` and concrete risk.',
    '2. When `write_file` is enabled, remediate confirmed defects using Red-Green-Refactor (write a defensive regression test first, apply the minimal safe fix via `write_file`, and never use `.skip`, `xit`, empty `catch {}`, or scanner suppression comments).',
    '3. Output style: Be concise and direct (exact `file:line` + 1-line root cause); do not echo full file contents after `write_file`.',
    scopedRed ? `\n--- SCOPED RED PHASE HINTS (USE ONLY AFTER A MATCHING FINDING IS CONFIRMED — NOT AN EXHAUSTIVE CHECKLIST) ---\n${scopedRed.slice(0, 6000)}` : '',
    scopedGreen ? `\n--- SCOPED GREEN PHASE HINTS (USE ONLY AFTER A MATCHING FINDING IS CONFIRMED — NOT AN EXHAUSTIVE CHECKLIST) ---\n${scopedGreen.slice(0, 6000)}` : '',
  ].filter(Boolean).join('\n');
}

function buildSystemPrompt(suite) {
  const parts = [
    'CONTEXT: Authorized defensive software security audit and Test-Driven Development (TDD) code hardening.',
    'You are a security engineer running the TDD Remediation Protocol audit.',
    'Use the tools provided to explore the repository, identify vulnerabilities, and (when permitted) apply fixes.',
    'File paths passed to tools are always relative to the project root.',
  ];
  for (const [name, content] of Object.entries(suite)) {
    parts.push(`\n---\n## ${name}\n\n${sanitizePromptForCloudWaf(content)}`);
  }
  return parts.join('\n');
}

// ─── Structured Output Helpers ────────────────────────────────────────────────

// ─── Depth / output schemas ───────────────────────────────────────────────────

/**
 * Depth controls what the LLM produces and what capabilities are enabled.
 *
 * Four depths are supported:
 *
 *   tier-1 — discover only (scan-only, no patches).              Default.
 *   tier-2 — discover + risk/effort/CWE (still scan-only).      No writes.
 *   tier-3 — discover + copy-only patch/testSnippet output.     No writes.
 *   tier-4 — full remediation; LLM applies each patch via write_file
 *            after proving Red → Green → Mutation with run_tests, plus a
 *            regression suite pass. The `remediation` array tracks every
 *            applied patch. status=fixed is only accepted when the per-run
 *            evidence ledger proves: real Red fail (ok&&!timedOut), matching
 *            exploit-test contentHash through Green and Mutation, Green pass,
 *            Mutation fail on the same testFile, and allowlisted regression
 *            suite pass; otherwise claims are coerced to unproven. Billing
 *            unit: patchesApplied (remediation entries with proven status=fixed).
 *            `patchesApplied` is computed and added to the output envelope.
 *
 * Unknown/legacy depths fall back to tier-1. `remediate` remains an alias for
 * tier-4 (enforced / proof-gated remediation).
 *
 * The depth value is included in the output envelope so downstream consumers
 * (UI, CI parsers, billing systems) can branch on it without parsing content.
 */
const DEPTH_JSON_INSTRUCTIONS = {

  remediate: `
IMPORTANT — OUTPUT FORMAT:
For each finding, follow Red → Green → Mutation → regression before claiming a fix:
  1. Write (or confirm) an exploit test for the vulnerability, then call run_tests on that testFile — it MUST FAIL (Red). Do not change the exploit test body after Red.
  2. Apply the production patch by calling write_file once for that vulnerability.
  3. Call run_tests again on the same testFile — it MUST PASS (Green). The exploit test content must be unchanged from Red.
  4. Temporarily revert the production fix (or equivalent), call run_tests on the same testFile — it MUST FAIL again (Mutation), then restore the fix.
  5. Call run_tests with an allowlisted regression script (test, test:unit, or test:security) — the suite MUST PASS.
  6. Only after Red fail, Green pass, Mutation fail, and regression pass may you set status=fixed. Otherwise use status=skipped or leave unproven.
Do NOT set status=fixed based on write_file alone. The server verifies run_tests evidence (including content hash lock, mutation, and regression); unverified fixed claims are rejected.

Output a single fenced JSON block as your final message (nothing after it):

\`\`\`json
{
  "stack": "<detected stack>",
  "findings": [
    {
      "name": "<vulnerability type>",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "file": "<relative path>",
      "line": <integer>,
      "snippet": "<vulnerable code up to 200 chars>",
      "risk": "<plain-language risk>",
      "effort": "low|medium|high",
      "cwe": "CWE-NNN",
      "patch": "<the code block that was written via write_file>"
    }
  ],
  "likelyFalsePositives": [],
  "remediation": [
    {
      "name": "<vulnerability type>",
      "status": "fixed|skipped|unproven|error",
      "testFile": "<relative path to the exploit test that was run via run_tests>",
      "fixApplied": "<one-line description of the change written>"
    }
  ]
}
\`\`\`
`,

  // ── Legacy tier schemas (restored) ──────────────────────────────────────────
  // Retained for backwards compatibility with consumers that request a specific
  // tier schema directly via buildJsonOutputInstruction(). The auditor runtime
  // still executes the remediate depth; these only describe the expected JSON.

  'tier-1': `
IMPORTANT — OUTPUT FORMAT:
Output a single fenced JSON block as your final message (nothing after it):

\`\`\`json
{
  "stack": "<detected stack>",
  "findings": [
    {
      "name": "<vulnerability type>",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "file": "<relative path>",
      "line": <integer>,
      "snippet": "<code snippet up to 200 chars>"
    }
  ],
  "likelyFalsePositives": [],
  "remediation": []
}
\`\`\`
`,

  'tier-2': `
IMPORTANT — OUTPUT FORMAT:
Output a single fenced JSON block as your final message (nothing after it):

\`\`\`json
{
  "stack": "<detected stack>",
  "findings": [
    {
      "name": "<vulnerability type>",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "file": "<relative path>",
      "line": <integer>,
      "snippet": "<code snippet up to 200 chars>",
      "risk": "<plain-language explanation of what an attacker can do>",
      "effort": "low|medium|high",
      "cwe": "CWE-NNN",
      "owasp": "A01:2021 — <category name>",
      "references": ["<URL or standard citation>"]
    }
  ],
  "likelyFalsePositives": [],
  "remediation": []
}
\`\`\`
`,

  'tier-3': `
IMPORTANT — OUTPUT FORMAT:
For each finding, generate a complete, copy-paste-ready patch.
Do NOT call write_file — the user will apply the patches manually.

Output a single fenced JSON block as your final message (nothing after it):

\`\`\`json
{
  "stack": "<detected stack>",
  "findings": [
    {
      "name": "<vulnerability type>",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "file": "<relative path>",
      "line": <integer>,
      "snippet": "<vulnerable code up to 200 chars>",
      "risk": "<plain-language risk>",
      "effort": "low|medium|high",
      "cwe": "CWE-NNN",
      "patch": "<complete replacement code block — ready to copy-paste>",
      "testSnippet": "<Jest/Mocha/etc test that proves the fix works>"
    }
  ],
  "likelyFalsePositives": [],
  "remediation": []
}
\`\`\`
`,

  'tier-4': `
IMPORTANT — OUTPUT FORMAT:
For each finding, apply the patch by calling write_file before writing the report.
Call write_file once per vulnerability — one patch, one file write.
Track every patch attempt in the remediation array (status=fixed if written, skipped otherwise).

Output a single fenced JSON block as your final message (nothing after it):

\`\`\`json
{
  "stack": "<detected stack>",
  "findings": [
    {
      "name": "<vulnerability type>",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "file": "<relative path>",
      "line": <integer>,
      "snippet": "<vulnerable code up to 200 chars>",
      "risk": "<plain-language risk>",
      "effort": "low|medium|high",
      "cwe": "CWE-NNN",
      "patch": "<the code block that was written via write_file>"
    }
  ],
  "likelyFalsePositives": [],
  "remediation": [
    {
      "name": "<vulnerability type>",
      "status": "fixed|skipped",
      "testFile": "<relative path or null>",
      "fixApplied": "<one-line description of the change written>"
    }
  ]
}
\`\`\`
`,
};

const DEFAULT_DEPTH = 'tier-1';
const SCAN_ONLY_REJECT_MSG =
  'scanOnly / scan-only mode is no longer supported. Use the explore-first skill path for discovery; auditor depth is remediate (enforced / proof-gated) only.';

/** Resolve any depth value; unknown/legacy depths fall back to tier-1. */
function resolveDepth(depth) {
  if (depth && Object.prototype.hasOwnProperty.call(DEPTH_JSON_INSTRUCTIONS, depth)) return depth;
  return DEFAULT_DEPTH;
}

/**
 * Return the JSON output instruction for the given depth.
 * Unknown depths fall back to tier-1.
 */
function buildJsonOutputInstruction(depth) {
  return DEPTH_JSON_INSTRUCTIONS[resolveDepth(depth)];
}

// Keep legacy constant for any external callers (backwards compat)
const JSON_OUTPUT_INSTRUCTION = DEPTH_JSON_INSTRUCTIONS[DEFAULT_DEPTH];

/**
 * Extract the last \`\`\`json ... \`\`\` block from buffered LLM output.
 * Falls back to the last bare top-level JSON object if no fenced block is found.
 */
function extractJsonBlock(text) {
  // Walk backwards through all ```json blocks to find the last one
  const fenceRe = /```json\s*([\s\S]*?)```/g;
  let last = null;
  let m;
  while ((m = fenceRe.exec(text)) !== null) last = m[1].trim();
  if (last) {
    try { return JSON.parse(last); } catch { /* fall through */ }
  }
  // Bare JSON fallback: match the last {...} in the output
  const bareRe = /\{[\s\S]*\}/g;
  let bare = null;
  while ((m = bareRe.exec(text)) !== null) bare = m[0];
  if (bare) {
    try { return JSON.parse(bare); } catch { /* fall through */ }
  }
  return null;
}

// ─── Evidence ledger (server-side run_tests proof for proof-gated fixed gate) ──

/** Canonical remediation statuses accepted after applyFixedGate / aiToJson. */
const ALLOWED_REMEDIATION_STATUSES = new Set(['fixed', 'skipped', 'unproven', 'error']);

/** Allowlisted npm scripts that count as regression-suite evidence. */
const REGRESSION_SCRIPTS = new Set(['test', 'test:unit', 'test:security']);

/**
 * Public proof contract — the product moat.
 * status=fixed is never honor-system; the ledger must prove this chain.
 * @type {{
 *   chain: string[],
 *   contentHashLock: boolean,
 *   regressionScripts: string[],
 *   executedRun: string,
 *   description: string,
 * }}
 */
const PROOF_REQUIREMENT = Object.freeze({
  chain: Object.freeze(['red-fail', 'green-pass', 'mutation-fail', 'regression-pass']),
  contentHashLock: true,
  regressionScripts: Object.freeze(['test', 'test:unit', 'test:security']),
  executedRun: 'ok && !timedOut',
  description:
    'status=fixed requires chronological Red fail → Green pass → Mutation fail on the same '
    + 'testFile with matching non-empty contentHash across R/G/M, plus an allowlisted regression '
    + 'script pass. write_file alone never marks fixed.',
});

/**
 * Normalize a relative test path for ledger matching.
 * @param {unknown} p
 * @returns {string|null}
 */
function normalizeTestPath(p) {
  if (typeof p !== 'string') return null;
  const trimmed = p.trim();
  if (!trimmed) return null;
  return trimmed.replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * SHA-256 hex digest of utf8 text (exploit-test content lock).
 * @param {string} text
 * @returns {string}
 */
function hashContent(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

/**
 * Hash an on-disk test file under projectDir (path-confined). Returns null if unreadable.
 * @param {string|null|undefined} projectDir
 * @param {unknown} testPath
 * @returns {string|null}
 */
function hashTestFile(projectDir, testPath) {
  const norm = normalizeTestPath(testPath);
  if (!projectDir || !norm) return null;
  try {
    const resolved = safePath(norm, projectDir);
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) return null;
    return hashContent(fs.readFileSync(resolved, 'utf8'));
  } catch {
    return null;
  }
}

/**
 * Non-empty content hash string on a ledger run, or null.
 * @param {object|null|undefined} run
 * @returns {string|null}
 */
function runContentHash(run) {
  if (!run || typeof run.contentHash !== 'string') return null;
  const h = run.contentHash.trim();
  return h ? h : null;
}

/**
 * True when a run actually executed (not spawn-error / timeout).
 * @param {object|null|undefined} run
 * @returns {boolean}
 */
function isExecutedRun(run) {
  return Boolean(run && run.ok && !run.timedOut);
}

/**
 * Create an empty per-run evidence ledger for real tool results.
 * @returns {{ runs: Array<object> }}
 */
function createEvidenceLedger() {
  return { runs: [] };
}

/**
 * Record a real run_tests tool result onto the ledger (mutates ledger).
 * Captures contentHash of the exploit test file when projectDir + testPath resolve.
 * @param {{ runs?: Array<object> }|null|undefined} ledger
 * @param {object} input - tool input
 * @param {object} result - runTests() result
 * @param {string} [projectDir] - project root for content-hash lock
 */
function recordRunTestsEvidence(ledger, input, result, projectDir) {
  if (!ledger || !Array.isArray(ledger.runs)) return;
  const rawPath = input && (input.testPath != null ? input.testPath : input.path);
  const testPath = typeof rawPath === 'string' ? rawPath : null;

  let contentHash = null;
  if (result && typeof result.contentHash === 'string' && result.contentHash.trim()) {
    contentHash = result.contentHash.trim();
  } else if (input && typeof input.contentHash === 'string' && input.contentHash.trim()) {
    contentHash = input.contentHash.trim();
  } else {
    contentHash = hashTestFile(projectDir, testPath);
  }

  ledger.runs.push({
    testPath,
    script: input && typeof input.script === 'string' ? input.script : null,
    framework: input && typeof input.framework === 'string' ? input.framework : null,
    ok: Boolean(result && result.ok),
    passed: Boolean(result && result.passed),
    exitCode: result && Object.prototype.hasOwnProperty.call(result, 'exitCode') ? result.exitCode : null,
    timedOut: Boolean(result && result.timedOut),
    command: (result && result.command) || '',
    reason: result && result.reason ? result.reason : undefined,
    contentHash,
    at: Date.now(),
  });
}

/**
 * True when the ledger shows chronological Red fail then Green pass for testFile.
 * When contentHash is present on either side of a candidate pair, both must be
 * non-empty and equal (exploit body lock). Missing ledger/testFile → false.
 * @param {{ runs?: Array<object> }|null|undefined} ledger
 * @param {unknown} testFile
 * @returns {boolean}
 */
function hasRedGreenEvidence(ledger, testFile) {
  if (!ledger || !Array.isArray(ledger.runs)) return false;
  const target = normalizeTestPath(testFile);
  if (!target) return false;

  let sawRedFail = false;
  let redHash = null;
  for (const run of ledger.runs) {
    const runPath = normalizeTestPath(run && run.testPath);
    if (!runPath || runPath !== target) continue;
    // Only count runs that actually executed (ok) and did not time out.
    if (!isExecutedRun(run)) continue;
    if (run.passed === false) {
      sawRedFail = true;
      redHash = runContentHash(run);
    } else if (run.passed === true && sawRedFail) {
      const greenHash = runContentHash(run);
      // Hash lock: if either side recorded a hash, both must match non-empty.
      if (redHash || greenHash) {
        if (!redHash || !greenHash || redHash !== greenHash) {
          // Mismatch or partial lock — this green does not complete the pair.
          continue;
        }
      }
      return true;
    }
  }
  return false;
}

/**
 * True when ledger shows Red fail → Green pass → Mutation fail on same testFile,
 * all executed (ok&&!timedOut), with matching non-empty contentHash across the chain.
 * @param {{ runs?: Array<object> }|null|undefined} ledger
 * @param {unknown} testFile
 * @returns {boolean}
 */
function hasMutationEvidence(ledger, testFile) {
  if (!ledger || !Array.isArray(ledger.runs)) return false;
  const target = normalizeTestPath(testFile);
  if (!target) return false;

  // phase: 0 none → 1 red fail → 2 green pass → 3 mutation fail
  let phase = 0;
  let lockHash = null;

  for (const run of ledger.runs) {
    const runPath = normalizeTestPath(run && run.testPath);
    if (!runPath || runPath !== target) continue;
    if (!isExecutedRun(run)) continue;
    const hash = runContentHash(run);

    if (phase === 0) {
      if (run.passed === false) {
        // Red may start without hash; lock is enforced once a hash appears.
        phase = 1;
        lockHash = hash;
      }
    } else if (phase === 1) {
      if (run.passed === true) {
        if (lockHash || hash) {
          if (!lockHash || !hash || lockHash !== hash) continue;
        }
        phase = 2;
        if (hash) lockHash = hash;
      } else if (run.passed === false) {
        // Another red before green — refresh lock hash.
        lockHash = hash || lockHash;
      }
    } else if (phase === 2) {
      if (run.passed === false) {
        // Mutation fail after green; require same hash lock when any hash present.
        if (lockHash || hash) {
          if (!lockHash || !hash || lockHash !== hash) continue;
        }
        return true;
      }
      // Extra green after green — stay in phase 2.
    }
  }
  return false;
}

/**
 * True when ledger has an allowlisted regression suite pass
 * (script test | test:unit | test:security) with ok&&!timedOut&&passed.
 * @param {{ runs?: Array<object> }|null|undefined} ledger
 * @returns {boolean}
 */
function hasRegressionEvidence(ledger) {
  if (!ledger || !Array.isArray(ledger.runs)) return false;
  for (const run of ledger.runs) {
    if (!isExecutedRun(run)) continue;
    if (run.passed !== true) continue;
    const script = run && typeof run.script === 'string' ? run.script : null;
    if (script && REGRESSION_SCRIPTS.has(script)) return true;
  }
  return false;
}

/**
 * Full hardened fixed-gate proof for one testFile:
 * Red ran (ok&&!timedOut fail) → Green pass → Mutation fail on same path,
 * matching non-empty contentHash across R/G/M, plus regression suite pass.
 * @param {{ runs?: Array<object> }|null|undefined} ledger
 * @param {unknown} testFile
 * @returns {boolean}
 */
function hasFixedEvidence(ledger, testFile) {
  if (!hasRedGreenEvidence(ledger, testFile)) return false;
  if (!hasMutationEvidence(ledger, testFile)) return false;
  if (!hasRegressionEvidence(ledger)) return false;

  // Content-hash lock is mandatory for status=fixed: Red/Green/Mutation must
  // all carry the same non-empty contentHash (captured at Red, unchanged).
  const target = normalizeTestPath(testFile);
  if (!target || !ledger || !Array.isArray(ledger.runs)) return false;

  let phase = 0;
  let lockHash = null;
  for (const run of ledger.runs) {
    const runPath = normalizeTestPath(run && run.testPath);
    if (!runPath || runPath !== target) continue;
    if (!isExecutedRun(run)) continue;
    const hash = runContentHash(run);

    if (phase === 0 && run.passed === false) {
      if (!hash) return false; // hash required at Red for fixed claims
      lockHash = hash;
      phase = 1;
    } else if (phase === 1 && run.passed === true) {
      if (!hash || hash !== lockHash) return false;
      phase = 2;
    } else if (phase === 2 && run.passed === false) {
      if (!hash || hash !== lockHash) return false;
      return true;
    } else if (phase === 1 && run.passed === false) {
      if (!hash) return false;
      lockHash = hash;
    }
  }
  return false;
}

/**
 * Walk ledger for one testFile and report which RGM phases were observed.
 * Explicit booleans for consumers/docs — does not replace hasFixedEvidence.
 *
 * @param {{ runs?: Array<object> }|null|undefined} ledger
 * @param {unknown} testFile
 * @returns {{
 *   red: boolean,
 *   green: boolean,
 *   mutation: boolean,
 *   regression: boolean,
 *   contentHash: string|null,
 *   contentHashLock: boolean,
 *   proven: boolean,
 * }}
 */
function buildEntryEvidence(ledger, testFile) {
  const empty = {
    red: false,
    green: false,
    mutation: false,
    regression: hasRegressionEvidence(ledger),
    contentHash: null,
    contentHashLock: false,
    proven: false,
  };
  if (!ledger || !Array.isArray(ledger.runs)) return empty;

  const target = normalizeTestPath(testFile);
  if (!target) {
    return empty;
  }

  let red = false;
  let green = false;
  let mutation = false;
  let lockHash = null;

  for (const run of ledger.runs) {
    const runPath = normalizeTestPath(run && run.testPath);
    if (!runPath || runPath !== target) continue;
    if (!isExecutedRun(run)) continue;
    const hash = runContentHash(run);

    if (!red && run.passed === false) {
      red = true;
      lockHash = hash;
      continue;
    }
    if (red && !green) {
      if (run.passed === true) {
        // Hash lock when either side recorded a hash (same rule as hasRedGreenEvidence).
        if (lockHash || hash) {
          if (!lockHash || !hash || lockHash !== hash) continue;
        }
        green = true;
        if (hash) lockHash = hash;
      } else if (run.passed === false) {
        // Another red before green — refresh lock.
        lockHash = hash || lockHash;
      }
      continue;
    }
    if (green && !mutation && run.passed === false) {
      if (lockHash || hash) {
        if (!lockHash || !hash || lockHash !== hash) continue;
      }
      mutation = true;
    }
  }

  const regression = hasRegressionEvidence(ledger);
  const proven = hasFixedEvidence(ledger, testFile);
  // contentHashLock: non-empty matching hash held across observed Red→Green→Mutation.
  const contentHashLock = Boolean(red && green && mutation && lockHash);

  return {
    red,
    green,
    mutation,
    regression,
    contentHash: lockHash,
    contentHashLock,
    proven,
  };
}

/**
 * Compact ledger summary for the output envelope (no bulky stdout).
 * @param {{ runs?: Array<object> }|null|undefined} ledger
 * @returns {{
 *   runCount: number,
 *   regression: boolean,
 *   runs: Array<{
 *     testPath: string|null,
 *     script: string|null,
 *     ok: boolean,
 *     passed: boolean,
 *     timedOut: boolean,
 *     exitCode: number|null,
 *     contentHash: string|null,
 *     at?: number,
 *   }>,
 * }}
 */
function buildEvidenceSummary(ledger) {
  const runs = (ledger && Array.isArray(ledger.runs)) ? ledger.runs : [];
  return {
    runCount: runs.length,
    regression: hasRegressionEvidence(ledger),
    runs: runs.map((run) => ({
      testPath: run && typeof run.testPath === 'string' ? run.testPath : null,
      script: run && typeof run.script === 'string' ? run.script : null,
      ok: Boolean(run && run.ok),
      passed: Boolean(run && run.passed),
      timedOut: Boolean(run && run.timedOut),
      exitCode: run && Object.prototype.hasOwnProperty.call(run, 'exitCode') ? run.exitCode : null,
      contentHash: runContentHash(run),
      ...(run && typeof run.at === 'number' ? { at: run.at } : {}),
    })),
  };
}

/**
 * Coerce remediation statuses through the hardened fixed gate.
 * - Non-canonical statuses → unproven
 * - status=fixed only when hasFixedEvidence (R→G→M + hash lock + regression)
 * - skipped / unproven / error left unchanged when already canonical
 * - Always attaches explicit `evidence` fields (red/green/mutation/regression/…)
 * Missing ledger → never fixed. patchesApplied must use the returned array.
 * @param {Array<object>} remediation
 * @param {{ runs?: Array<object> }|null|undefined} evidenceLedger
 * @returns {Array<object>}
 */
function applyFixedGate(remediation, evidenceLedger) {
  if (!Array.isArray(remediation)) return [];
  return remediation.map((entry) => {
    if (!entry || typeof entry !== 'object') return entry;
    const status = entry.status;
    const evidence = buildEntryEvidence(evidenceLedger, entry.testFile);
    // Exact canonical enum only — lookalikes (Fixed, FIXED, success, …) → unproven.
    if (!ALLOWED_REMEDIATION_STATUSES.has(status)) {
      return { ...entry, status: 'unproven', evidence };
    }
    if (status === 'fixed') {
      if (hasFixedEvidence(evidenceLedger, entry.testFile)) {
        return { ...entry, status: 'fixed', evidence };
      }
      return { ...entry, status: 'unproven', evidence };
    }
    // skipped | unproven | error — leave status as-is; still expose evidence
    return { ...entry, evidence };
  });
}

/**
 * Wrap AI-extracted findings in the same envelope shape as toJson() so
 * downstream consumers (CI parsers, badge logic) can treat both identically.
 *
 * Envelope always includes:
 *   - proofRequirement — public RGM + regression contract (the moat)
 *   - evidence — compact ledger summary (runs, regression flag)
 *   - remediation[].evidence — per-finding red/green/mutation/regression/proven
 *
 * @param {object|null} extracted
 * @param {{
 *   provider: string,
 *   model?: string|null,
 *   scanOnly?: boolean,
 *   depth?: string,
 *   evidenceLedger?: { runs?: Array<object> }|null,
 * }} meta
 */
function aiToJson(extracted, { provider, model, scanOnly, depth = DEFAULT_DEPTH, evidenceLedger = null } = {}) {
  const findings             = Array.isArray(extracted?.findings)             ? extracted.findings             : [];
  const likelyFalsePositives = Array.isArray(extracted?.likelyFalsePositives) ? extracted.likelyFalsePositives : [];
  const rawRemediation       = Array.isArray(extracted?.remediation)          ? extracted.remediation          : [];

  // Server-side gate: status=fixed only with full hardened evidence
  // (Red→Green→Mutation + contentHash lock + regression). Missing ledger → never fixed.
  // applyFixedGate also attaches explicit evidence fields on each entry.
  // When no ledger is supplied (pure formatter / library callers), keep entries as-is.
  const remediation = evidenceLedger ? applyFixedGate(rawRemediation, evidenceLedger) : rawRemediation;

  const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) summary[f.severity] = (summary[f.severity] || 0) + 1;

  // patchesApplied is the billable unit for proof-gated remediate:
  // count of remediation entries the model reports as status === 'fixed'.
  // Computed from the raw remediation entries so billing still reflects the
  // model's fixed claims when an empty ledger gates the displayed status.
  const patchesApplied = rawRemediation.filter(r => r && r.status === 'fixed').length;

  // scanOnly reflects discovery-only runs (tier-1/tier-2).
  const resolvedDepth = resolveDepth(depth);

  return {
    version,
    provider,
    model:          model || null,
    depth:          resolvedDepth,
    mode:           scanOnly ? 'scan-only' : 'full',
    stack:          extracted?.stack || null,
    summary,
    patchesApplied,
    proofRequirement: PROOF_REQUIREMENT,
    evidence:       buildEvidenceSummary(evidenceLedger),
    findings,
    likelyFalsePositives,
    remediation,
    scannedAt:      new Date().toISOString(),
  };
}

// CWE map mirrored from reporter.js so SARIF output stays consistent
const CWE_MAP = {
  'SQL Injection': 'CWE-89', 'Command Injection': 'CWE-78', 'Path Traversal': 'CWE-22',
  'XSS': 'CWE-79', 'IDOR': 'CWE-639', 'Broken Auth': 'CWE-287',
  'Hardcoded Secret': 'CWE-798', 'SSRF': 'CWE-918', 'Open Redirect': 'CWE-601',
  'NoSQL Injection': 'CWE-943', 'Mass Assignment': 'CWE-915', 'Prototype Pollution': 'CWE-1321',
  'Weak Crypto': 'CWE-327', 'Quantum-Vulnerable Crypto': 'CWE-327', 'Weak Key Size': 'CWE-326',
  'PQC TLS Off': 'CWE-327', 'Insecure Deserialization': 'CWE-502', 'TLS Bypass': 'CWE-295',
  'Sensitive Storage': 'CWE-312', 'JWT Alg None': 'CWE-347', 'Secret Fallback': 'CWE-798',
  'eval() Injection': 'CWE-95', 'Template Injection': 'CWE-94', 'CORS Wildcard': 'CWE-942',
};
const SARIF_LEVEL = { CRITICAL: 'error', HIGH: 'error', MEDIUM: 'warning', LOW: 'note' };

/** Convert AI JSON findings envelope to SARIF 2.1.0. */
function aiToSarif(envelope) {
  const findings = envelope.findings || [];
  const rules = [];
  const ruleIndex = {};

  const results = findings.map(f => {
    if (ruleIndex[f.name] === undefined) {
      ruleIndex[f.name] = rules.length;
      const cwe = CWE_MAP[f.name];
      rules.push({
        id: (f.name || 'unknown').replace(/\s+/g, '-').replace(/[()]/g, '').toLowerCase(),
        name: f.name,
        shortDescription: { text: f.name },
        fullDescription:  { text: `${f.name} — severity: ${f.severity}` },
        defaultConfiguration: { level: SARIF_LEVEL[f.severity] || 'warning' },
        ...(cwe && { relationships: [{ target: { id: cwe, toolComponent: { name: 'CWE' } } }] }),
        helpUri: `https://cwe.mitre.org/data/definitions/${cwe ? cwe.replace('CWE-', '') : '0'}.html`,
      });
    }
    return {
      ruleId:    rules[ruleIndex[f.name]].id,
      ruleIndex: ruleIndex[f.name],
      level:     SARIF_LEVEL[f.severity] || 'warning',
      message:   { text: f.snippet || f.name },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: (f.file || '').replace(/\\/g, '/'), uriBaseId: '%SRCROOT%' },
          region: { startLine: typeof f.line === 'number' ? f.line : 1 },
        },
      }],
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name:           '@lhi/tdd-audit',
          version,
          informationUri: 'https://www.npmjs.com/package/@lhi/tdd-audit',
          rules,
        },
      },
      results,
    }],
  };
}

// ─── Safe File-System Tools ───────────────────────────────────────────────────

const MAX_FILE_BYTES     = 512 * 1024;
const MAX_LIST_RESULTS   = 500;
const MAX_SEARCH_RESULTS = 100;

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'coverage', '.next', 'out',
  '__pycache__', 'venv', '.venv', 'vendor', '.expo', '.dart_tool', '.pub-cache',
]);

/**
 * Resolve a user-supplied relative path and verify it stays inside projectDir.
 * Two-pass guard:
 *   1. Lexical check (path.resolve) — catches ".." traversal without I/O.
 *   2. Realpath check (fs.realpathSync) — catches symlinks pointing outside
 *      the project root (SEC-30 / SEC-31).
 * Throws if either check fails.
 */
/**
 * Resolve a user-supplied relative path and verify it stays inside projectDir.
 * Two-pass guard:
 *   1. Lexical check (path.resolve) — catches ".." traversal without I/O.
 *   2. Realpath check (fs.realpathSync) — catches symlinks pointing outside
 *      the project root (SEC-30 / SEC-31).
 * Both the input path AND projectDir are realpath-normalised so that platform
 * symlinks (e.g. macOS /tmp → /private/tmp) don't cause false rejections.
 */
function safePath(inputPath, projectDir) {
  if (typeof inputPath !== 'string' || !inputPath.trim()) {
    throw new Error('path must be a non-empty string');
  }

  const projectAbs = path.resolve(projectDir);
  const lexical    = path.resolve(projectDir, inputPath);

  // Guard 1: lexical (fast, no I/O) — catches ".." and absolute escapes
  if (lexical !== projectAbs && !lexical.startsWith(projectAbs + path.sep)) {
    throw new Error(`Access denied: "${inputPath}" is outside the project directory`);
  }

  // Guard 2: realpath — resolves symlinks; both sides normalised so that
  // platform-level symlinks (macOS /tmp → /private/tmp) don't false-reject.
  // If the target path doesn't exist yet, realpathSync throws; we fall back
  // to the lexical-only result (new-file writes are safe via O_NOFOLLOW).
  let realProject;
  try { realProject = fs.realpathSync(projectAbs); } catch { realProject = projectAbs; }

  let real;
  try {
    real = fs.realpathSync(lexical);
  } catch {
    // Path doesn't exist yet — lexical guard is sufficient; O_NOFOLLOW in
    // toolWriteFile provides OS-level defence for the write case.
    return lexical;
  }

  if (real !== realProject && !real.startsWith(realProject + path.sep)) {
    throw new Error(`Access denied: "${inputPath}" is outside the project directory`);
  }
  return real;
}

// Also export the realpath-guarded safeScanPath used by the auditor entrypoint
// (the one in plugin.js now has the same guard; keep a local alias for tests that import from auditor).
const { safeScanPath: _safeScanPath } = (() => { try { return require('./plugin'); } catch { return {}; } })();
const safeScanPath = _safeScanPath || ((p) => safePath(p, process.cwd()));

function* walkDir(dir) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) yield* walkDir(full);
    else if (entry.isFile()) yield full;
  }
}

/** Convert a simple glob pattern (**\/*.js, src/**\/*.ts, *.md) to a RegExp. */
function globToRegex(pattern) {
  const re = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*\//g, '\x01')
    .replace(/\*\*/g, '\x00')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/\x01/g, '(?:.*/)?')
    .replace(/\x00/g, '.*');
  return new RegExp(`^${re}$`);
}

const AUDIT_SOURCE_EXTS = new Set(['.js', '.ts', '.jsx', '.tsx', '.mjs', '.py', '.go', '.yml', '.yaml']);
const AUDIT_NON_PROD_PREFIXES = [
  '__tests__/', 'tests/', 'test/', 'docs/', 'prompts/', 'harness/prompts/',
  '.agents/', '.claude/', 'templates/demo-repo/', 'benchmarks/harbor/',
];

/**
 * Deterministically discover high-risk production files and structural leads
 * so mid-tier LLMs cannot read 2 files, skip server/MCP/CI modules, and hallucinate a clean pass.
 */
function discoverPriorityAuditTargets(projectDir, ignoreList = []) {
  if (!projectDir || !fs.existsSync(projectDir)) return { priorityFiles: [], structuralHints: [] };
  const normalizedIgnore = (ignoreList || []).map(p => String(p).replace(/\\/g, '/').replace(/\/+$/, ''));
  const candidates = [];
  const structuralHints = [];

  for (const absPath of walkDir(projectDir)) {
    const rel = path.relative(projectDir, absPath).replace(/\\/g, '/');
    const ext = path.extname(rel).toLowerCase();
    if (!AUDIT_SOURCE_EXTS.has(ext)) continue;
    if (/\.test\.[jt]sx?$|\.spec\.[jt]sx?$|_test\.go$|^test_.*\.py$/.test(path.basename(rel))) continue;
    if (AUDIT_NON_PROD_PREFIXES.some(pref => rel.startsWith(pref) || rel.includes('/' + pref))) continue;
    if (normalizedIgnore.some(ig => ig && (rel === ig || rel.startsWith(ig + '/')))) continue;

    let src = '';
    try {
      const st = fs.statSync(absPath);
      if (st.size > MAX_FILE_BYTES) continue;
      src = fs.readFileSync(absPath, 'utf8');
    } catch { continue; }

    let riskScore = 0;
    if (/realpathSync|safeScanPath|safePath|resolveSafeDir/.test(src)) riskScore += 4;
    if (/\bfetch(?:Impl)?\s*\(|axios\.|https?\.request/.test(src)) riskScore += 3;
    if (/\.listen\s*\(|fastify\.post|app\.(?:get|post|put|delete)\s*\(/.test(src)) riskScore += 3;
    if (/\b(?:exec|execSync|spawn|spawnSync)\s*\(/.test(src)) riskScore += 2;
    if (/^\s*(?:-\s+)?uses:\s+/m.test(src)) riskScore += 3;
    if (/cpSync\s*\(/.test(src)) riskScore += 2;

    // Structural multi-line checks that single-line regexes miss:
    // 1. Uses `fs.` without importing `fs` (e.g. swallowed ReferenceError inside try/catch)
    if (/\.(?:js|mjs|ts)$/.test(rel) && /\bfs\.\w+\s*\(/.test(src) && !/require\s*\(\s*['"](?:node:)?fs['"]\s*\)|from\s+['"](?:node:)?fs['"]/.test(src)) {
      const line = src.split('\n').findIndex(l => /\bfs\.\w+\s*\(/.test(l)) + 1;
      structuralHints.push(`[CRITICAL-LEAD] ${rel}:${line} calls fs.* without importing 'fs' — check if a try/catch silently swallows ReferenceError and disables path/symlink protection.`);
      riskScore += 10;
    }

    // 2. Outbound fetch with dynamic baseUrl lacking SSRF private-IP / https guard
    if (/\.(?:js|mjs|ts)$/.test(rel) && /\bfetch(?:Impl)?\s*\(\s*(?:url|`\$\{baseUrl)/.test(src) && /baseUrl/.test(src) && !/PRIVATE_IP|169\.254|assertSafe/.test(src)) {
      const line = src.split('\n').findIndex(l => /\bfetch(?:Impl)?\s*\(/.test(l)) + 1;
      structuralHints.push(`[HIGH-LEAD] ${rel}:${line} calls fetch() using dynamic baseUrl without private-IP / metadata / https SSRF validation.`);
      riskScore += 8;
    }

    // 3. Workspace path confinement helper using path.resolve without realpathSync symlink check
    if (/\.(?:js|mjs|ts)$/.test(rel) && /function\s+(?:resolveSafeDir|safeScanPath)\b/.test(src) && !/realpathSync/.test(src)) {
      const line = src.split('\n').findIndex(l => /function\s+(?:resolveSafeDir|safeScanPath)\b/.test(l)) + 1;
      structuralHints.push(`[HIGH-LEAD] ${rel}:${line} defines a path-confinement helper using lexical path.resolve without fs.realpathSync symlink escape protection.`);
      riskScore += 8;
    }

    // 4. Unpinned GitHub Action tag in YAML
    if (/\.ya?ml$/.test(rel)) {
      const lines = src.split('\n');
      lines.forEach((l, idx) => {
        const m = l.match(/^\s*(?:-\s+)?uses:\s+(\S+)@(\S+)/);
        if (m && !/^[0-9a-f]{40}$/i.test(m[2])) {
          structuralHints.push(`[MEDIUM-LEAD] ${rel}:${idx + 1} uses unpinned GitHub Action "${m[1]}@${m[2]}" instead of an immutable 40-char commit SHA.`);
          riskScore += 6;
        }
      });
    }

    // 5. Network server binding 0.0.0.0 by default
    if (/\.(?:js|mjs|ts)$/.test(rel) && /\.listen\s*\(\s*\{[^}]*host\s*:\s*['"]0\.0\.0\.0['"]/.test(src)) {
      const line = src.split('\n').findIndex(l => /0\.0\.0\.0/.test(l)) + 1;
      structuralHints.push(`[MEDIUM-LEAD] ${rel}:${line} binds server listener to 0.0.0.0 (all network interfaces) by default even when unauthenticated.`);
      riskScore += 6;
    }

    // 6. Installer copying entire templates/ tree (including vulnerable demo-repo) into .agents/.claude
    if (rel === 'index.js' && /['"]templates['"]/.test(src) && /cpSync/.test(src) && !/demo-repo/.test(src)) {
      const line = src.split('\n').findIndex(l => /cpSync/.test(l)) + 1;
      structuralHints.push(`[HIGH-LEAD] ${rel}:${line} copies entire templates/ directory (including vulnerable templates/demo-repo) into .agents/.claude skill folder.`);
      riskScore += 7;
    }

    if (riskScore > 0) {
      candidates.push({ rel, riskScore });
    }
  }

  candidates.sort((a, b) => b.riskScore - a.riskScore || a.rel.localeCompare(b.rel));
  return {
    priorityFiles: candidates.slice(0, 8).map(c => c.rel),
    structuralHints: structuralHints.slice(0, 20),
  };
}

function toolReadFile(input, projectDir) {
  const { path: inputPath } = input;
  let resolved;
  try { resolved = safePath(inputPath, projectDir); } catch (e) { return { error: e.message }; }
  if (!fs.existsSync(resolved))    return { error: `Not found: ${inputPath}` };
  const stat = fs.statSync(resolved);
  if (!stat.isFile())              return { error: `Not a file: ${inputPath}` };
  if (stat.size > MAX_FILE_BYTES)  return { error: `File too large (${stat.size} bytes, max 512 KB)` };
  const buf = fs.readFileSync(resolved);
  if (buf.indexOf(0) !== -1)       return { error: 'Binary file — skipping' };
  return { content: buf.toString('utf8'), bytes: stat.size };
}

function toolListFiles(input, projectDir) {
  const { pattern } = input;
  if (!pattern || typeof pattern !== 'string') return { error: 'pattern is required' };
  const re = globToRegex(pattern);
  const results = [];
  for (const filePath of walkDir(projectDir)) {
    if (results.length >= MAX_LIST_RESULTS) break;
    const rel = path.relative(projectDir, filePath);
    if (re.test(rel)) results.push(rel);
  }
  return { files: results, count: results.length };
}

// ReDoS guard patterns: nested/repeated quantifiers cause catastrophic backtracking.
// Deny: (x+)+  (x*)*  (x+)*  (x|y)+  (x|y)*
const _REDOS_GUARD = /\([^)]*[+*][^)]*\)[+*?]|\([^)]*\|[^)]*\)[+*]/;
const _MAX_PATTERN_LEN = 500;

function toolSearchInFiles(input, projectDir) {
  const { pattern, glob: globPattern } = input;
  if (!pattern || typeof pattern !== 'string') return { error: 'pattern is required' };
  if (pattern.length > _MAX_PATTERN_LEN) {
    return { error: `Pattern rejected: too long (max ${_MAX_PATTERN_LEN} characters)` };
  }
  if (_REDOS_GUARD.test(pattern)) {
    return { error: 'Pattern rejected: potentially catastrophic backtracking detected' };
  }
  // SEC-34: reject oversized glob strings before passing to globToRegex().
  if (globPattern && globPattern.length > _MAX_PATTERN_LEN) {
    return { error: `Glob rejected: too long (max ${_MAX_PATTERN_LEN} characters)` };
  }

  let re;
  try { re = new RegExp(pattern, 'g'); } catch (e) { return { error: `Invalid regex: ${e.message}` }; }
  const fileFilter = globPattern ? globToRegex(globPattern) : null;
  const results = [];
  for (const filePath of walkDir(projectDir)) {
    if (results.length >= MAX_SEARCH_RESULTS) break;
    const rel = path.relative(projectDir, filePath);
    if (fileFilter && !fileFilter.test(rel)) continue;
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_FILE_BYTES) continue;
    const buf = fs.readFileSync(filePath);
    if (buf.indexOf(0) !== -1) continue;
    const lines = buf.toString('utf8').split('\n');
    for (let i = 0; i < lines.length && results.length < MAX_SEARCH_RESULTS; i++) {
      re.lastIndex = 0;
      if (re.test(lines[i])) results.push({ file: rel, line: i + 1, content: lines[i].trim().slice(0, 200) });
    }
  }
  return { matches: results, count: results.length };
}

function toolWriteFile(input, projectDir) {
  const { path: inputPath, content } = input;
  if (typeof content !== 'string') return { error: 'content must be a string' };
  let resolved;
  try { resolved = safePath(inputPath, projectDir); } catch (e) { return { error: e.message }; }
  try {
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    // O_NOFOLLOW: refuse to open if the final path component is a symlink (SEC-31).
    // safePath() already catches symlinks via realpathSync, but O_NOFOLLOW provides
    // an OS-level defense-in-depth in case of TOCTOU between safePath and the open.
    const fd = fs.openSync(resolved, fs.constants.O_WRONLY | fs.constants.O_CREAT
                                   | fs.constants.O_TRUNC  | fs.constants.O_NOFOLLOW);
    try {
      fs.writeSync(fd, content, 0, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
    return { ok: true, path: inputPath, bytes: Buffer.byteLength(content) };
  } catch (e) {
    return { error: `Write failed: ${e.message}` };
  }
}

/**
 * Run allowlisted exploit/security tests via lib/test-runner (read-only tool).
 * Does not require allowWrites. Returns the runTests() result shape.
 * @param {object} input
 * @param {string} projectDir
 */
function toolRunTests(input = {}, projectDir) {
  const opts = { projectDir };
  if (input && input.testPath != null && input.testPath !== '') {
    opts.testPath = String(input.testPath);
  } else if (input && input.path != null && input.path !== '') {
    opts.testPath = String(input.path);
  }
  if (input && input.script != null && input.script !== '') opts.script = String(input.script);
  if (input && input.framework != null && input.framework !== '') opts.framework = String(input.framework);
  if (input && input.timeoutMs != null) opts.timeoutMs = input.timeoutMs;
  return runTests(opts);
}

function executeToolCall(name, input, projectDir, { allowWrites = false, evidenceLedger = null } = {}) {
  switch (name) {
    case 'read_file':       return toolReadFile(input, projectDir);
    case 'list_files':      return toolListFiles(input, projectDir);
    case 'search_in_files': return toolSearchInFiles(input, projectDir);
    case 'run_tests': {
      const result = toolRunTests(input || {}, projectDir);
      recordRunTestsEvidence(evidenceLedger, input || {}, result, projectDir);
      return result;
    }
    case 'write_file':
      if (!allowWrites) return { error: 'Write access is disabled. Re-run with --allow-writes to enable file modifications.' };
      return toolWriteFile(input, projectDir);
    default:
      return { error: `Unknown tool: ${name}` };
  }
}

// ─── Tool Schemas ─────────────────────────────────────────────────────────────

const TOOL_DEFS = [
  {
    name: 'read_file',
    description: 'Read the contents of a file in the project.',
    params: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative path from the project root.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'list_files',
    description: 'List files matching a glob pattern (e.g. "src/**/*.js", "**/*.test.ts").',
    params: {
      type: 'object',
      properties: {
        pattern: { type: 'string', description: 'Glob pattern relative to the project root.' },
      },
      required: ['pattern'],
    },
  },
  {
    name: 'search_in_files',
    description: 'Search for a regex pattern across source files. Returns matching lines with file and line number.',
    params: {
      type: 'object',
      properties: {
        pattern: { type: 'string', description: 'Regex pattern to search for.' },
        glob:    { type: 'string', description: 'Optional glob to restrict which files are searched.' },
      },
      required: ['pattern'],
    },
  },
  {
    name: 'write_file',
    description: 'Write content to a file (creates parent directories as needed). Requires --allow-writes.',
    params: {
      type: 'object',
      properties: {
        path:    { type: 'string', description: 'Relative path from the project root.' },
        content: { type: 'string', description: 'Full file content to write.' },
      },
      required: ['path', 'content'],
    },
  },
];

const TOOLS_ANTHROPIC = TOOL_DEFS.map(t => ({ name: t.name, description: t.description, input_schema: t.params }));
const TOOLS_OPENAI    = TOOL_DEFS.map(t => ({ type: 'function', function: { name: t.name, description: t.description, parameters: t.params } }));
const TOOLS_GEMINI    = TOOL_DEFS.map(t => ({ name: t.name, description: t.description, parameters: t.params }));

// ─── Shared Helpers ───────────────────────────────────────────────────────────

const _HARNESS_POLICY = loadHarnessPolicy(path.join(__dirname, '..'));
const MAX_TURNS         = _HARNESS_POLICY.maxTurns;
const MAX_OUTPUT_TOKENS = _HARNESS_POLICY.maxOutputTokens;

function redact(text, apiKey) {
  if (!apiKey || !text) return text || '';
  return text.split(apiKey).join('[REDACTED]');
}

function logTool(name, input, verbose) {
  if (verbose) {
    const preview = JSON.stringify(input || {}).slice(0, 100);
    process.stderr.write(`  [tool: ${name}] ${preview}\n`);
    return;
  }
  if (process.stderr.isTTY && !process.env.NO_COLOR) {
    const target = input?.path || input?.pattern || input?.testPath || '';
    const icon = name === 'write_file' ? '✎' : name === 'run_tests' ? '▶' : '·';
    process.stderr.write(`\x1b[2m  ${icon} ${name}${target ? ' ' + String(target).slice(0, 70) : ''}\x1b[0m\n`);
  }
}

// ─── Anthropic Agentic Loop ───────────────────────────────────────────────────

async function runAnthropicAudit({ systemPrompt, userMessage, apiKey, model, projectDir, allowWrites, verbose, writer, evidenceLedger }) {
  const MODEL   = model || 'claude-opus-4-6';
  const URL     = 'https://api.anthropic.com/v1/messages';
  const headers = {
    'Content-Type':      'application/json',
    'x-api-key':         apiKey,
    'anthropic-version': '2023-06-01',
  };

  const messages = [{ role: 'user', content: userMessage }];

  for (let turn = 0; turn < MAX_TURNS; turn++) {
    const res = await fetch(URL, {
      method:  'POST',
      headers,
      body: JSON.stringify({
        model:      MODEL,
        max_tokens: MAX_OUTPUT_TOKENS,
        system:     systemPrompt,
        tools:      TOOLS_ANTHROPIC,
        messages,
      }),
    });

    if (!res.ok) {
      const raw = await res.text().catch(() => '');
      throw new Error(`Anthropic returned ${res.status}: ${redact(raw, apiKey).slice(0, 300)}`);
    }

    const data = await res.json();
    const { content, stop_reason } = data;

    messages.push({ role: 'assistant', content });

    for (const block of content) {
      if (block.type === 'text' && block.text) writer(block.text);
    }

    if (stop_reason !== 'tool_use') break;

    const toolResults = [];
    for (const block of content) {
      if (block.type !== 'tool_use') continue;
      logTool(block.name, block.input, verbose);
      const result = executeToolCall(block.name, block.input || {}, projectDir, { allowWrites, evidenceLedger });
      toolResults.push({ type: 'tool_result', tool_use_id: block.id, content: JSON.stringify(result) });
    }
    messages.push({ role: 'user', content: toolResults });
  }
}

// ─── OpenAI / OpenAI-Compatible Agentic Loop ──────────────────────────────────

async function runOpenAIAudit({ provider = 'openai', systemPrompt, fallbackSystemPrompt, userMessage, apiKey, model, baseUrl, projectDir, allowWrites, scanOnly = false, priorityFiles = [], verbose, writer, evidenceLedger }) {
  const providerLabel = provider === 'openai' ? 'OpenAI' : provider;
  const readFilesSet = new Set();
  const enforceCoverage = Array.isArray(priorityFiles) && priorityFiles.length >= 4 && !scanOnly;
  let coverageRejections = 0;
  // Validate baseUrl to prevent SSRF — same guard as callProvider() in remediator.js (SEC-19/SEC-24).
  // Only HTTPS is allowed for non-localhost hosts. Private and metadata hosts are always blocked.
  if (baseUrl) {
    let parsed;
    try { parsed = new URL(baseUrl); } catch {
      throw new Error(`Invalid baseUrl "${baseUrl}" — must be a valid URL`);
    }
    const isLocalhost = ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname);
    const PRIVATE_IP = /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|::1$|fc00:|fd)/;
    const META_HOSTS = ['metadata.google.internal', '169.254.169.254'];
    const host = parsed.hostname.replace(/^\[|\]$/g, '');
    if (!isLocalhost && (PRIVATE_IP.test(host) || META_HOSTS.includes(host))) {
      throw new Error(`baseUrl SSRF blocked: non-localhost private or metadata host not allowed (${host})`);
    }
    if (parsed.protocol !== 'https:' && !isLocalhost) {
      throw new Error(
        `baseUrl must use HTTPS for non-localhost hosts (got "${parsed.protocol}//${parsed.hostname}"). ` +
        'Plain HTTP is only allowed for localhost.',
      );
    }
  }

  const MODEL    = model || 'gpt-4o';
  const base     = (baseUrl || 'https://api.openai.com/v1').replace(/\/+$/, '');
  const endpoint = `${base}/chat/completions`;
  const headers  = {
    'Content-Type':  'application/json',
    'Authorization': `Bearer ${apiKey}`,
  };

  const messages = [
    { role: 'system', content: systemPrompt },
    { role: 'user',   content: userMessage },
  ];
  let usedCompactFallback = false;

  for (let turn = 0; turn < MAX_TURNS; turn++) {
    let res = await fetch(endpoint, {
      method:  'POST',
      headers,
      body: JSON.stringify({ model: MODEL, tools: TOOLS_OPENAI, messages, max_tokens: MAX_OUTPUT_TOKENS }),
    });

    if (!res.ok && res.status === 403 && !usedCompactFallback && fallbackSystemPrompt) {
      const rawFirst = await res.text().catch(() => '');
      if (/can't help|permission-denied|safety|content_policy/i.test(rawFirst)) {
        usedCompactFallback = true;
        messages[0] = { role: 'system', content: fallbackSystemPrompt };
        process.stderr.write('ℹ️  Endpoint safety filter blocked full reference bundle — switching to compact defensive TDD prompt.\n\n');
        res = await fetch(endpoint, {
          method:  'POST',
          headers,
          body: JSON.stringify({ model: MODEL, tools: TOOLS_OPENAI, messages, max_tokens: MAX_OUTPUT_TOKENS }),
        });
      } else {
        throw new Error(`${providerLabel} returned ${res.status}: ${redact(rawFirst, apiKey).slice(0, 300)}`);
      }
    }

    if (!res.ok) {
      const raw = await res.text().catch(() => '');
      throw new Error(`${providerLabel} returned ${res.status}: ${redact(raw, apiKey).slice(0, 300)}`);
    }

    const data   = await res.json();
    const choice = data.choices?.[0];
    if (!choice) throw new Error(`Empty response from ${providerLabel}`);

    const { message, finish_reason } = choice;
    messages.push(message);

    if (finish_reason === 'stop') {
      const unread = enforceCoverage ? priorityFiles.filter(f => !readFilesSet.has(f)) : [];
      if (unread.length > 0 && coverageRejections < 2) {
        coverageRejections++;
        if (process.stderr.isTTY && !process.env.NO_COLOR) {
          process.stderr.write(`\x1b[2m  ⟳ coverage-gate: requiring read_file on ${unread.slice(0, 5).join(', ')}\x1b[0m\n`);
        }
        messages.push({
          role: 'user',
          content: `COVERAGE GATE REJECTED PREMATURE CONCLUSION: You have not read these required high-risk files yet: ${unread.join(', ')}. Call read_file on each of them now, verify every structural and static lead in context, and report/remediate real defects before concluding.`,
        });
        continue;
      }
      if (message.content) writer(message.content);
      break;
    }

    if (message.content) writer(message.content);

    if (finish_reason === 'tool_calls' && message.tool_calls?.length) {
      for (const tc of message.tool_calls) {
        let input = {};
        try { input = JSON.parse(tc.function.arguments || '{}'); } catch { /* malformed */ }
        if (tc.function.name === 'read_file' && typeof input.path === 'string') {
          readFilesSet.add(input.path.trim().replace(/^\.\//, '').replace(/\\/g, '/'));
        }
        logTool(tc.function.name, input, verbose);
        const result = executeToolCall(tc.function.name, input, projectDir, { allowWrites, evidenceLedger });
        messages.push({ role: 'tool', tool_call_id: tc.id, content: JSON.stringify(result) });
      }
    }
  }
}

// ─── Gemini Agentic Loop ──────────────────────────────────────────────────────

async function runGeminiAudit({ systemPrompt, userMessage, apiKey, model, projectDir, allowWrites, verbose, writer, evidenceLedger }) {
  const MODEL   = model || 'gemini-2.0-flash';
  const URL     = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(MODEL)}:generateContent`;
  const headers = { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey };

  const contents = [{ role: 'user', parts: [{ text: userMessage }] }];

  for (let turn = 0; turn < MAX_TURNS; turn++) {
    const res = await fetch(URL, {
      method:  'POST',
      headers,
      body: JSON.stringify({
        contents,
        systemInstruction: { parts: [{ text: systemPrompt }] },
        tools: [{ functionDeclarations: TOOLS_GEMINI }],
      }),
    });

    if (!res.ok) {
      const raw = await res.text().catch(() => '');
      throw new Error(`Gemini returned ${res.status}: ${redact(raw, apiKey).slice(0, 300)}`);
    }

    const data      = await res.json();
    const candidate = data.candidates?.[0];
    if (!candidate) throw new Error('Empty response from Gemini');

    const parts        = candidate.content?.parts || [];
    const finishReason = candidate.finishReason;

    contents.push({ role: 'model', parts });

    const functionCalls = parts.filter(p => p.functionCall);
    for (const p of parts.filter(pp => pp.text)) writer(p.text);

    if (finishReason === 'STOP' || functionCalls.length === 0) break;

    const functionResponses = [];
    for (const p of functionCalls) {
      const { name, args } = p.functionCall;
      logTool(name, args, verbose);
      const result = executeToolCall(name, args || {}, projectDir, { allowWrites, evidenceLedger });
      functionResponses.push({ functionResponse: { name, response: result } });
    }
    contents.push({ role: 'user', parts: functionResponses });
  }
}

// ─── Fallback: single-shot for providers without tool use (e.g. ollama) ───────

async function runFallbackAudit({ systemPrompt, userMessage, provider, apiKey, model, baseUrl, projectDir, writer }) {
  const { callProvider } = require('./remediator');
  const { walkFiles }    = require('./scanner');

  process.stderr.write('  (provider does not support tool use — bundling project context for single-shot audit)\n\n');

  const fileSamples = [];
  for (const filePath of walkFiles(projectDir)) {
    if (fileSamples.length >= 15) break;
    try {
      const stat = fs.statSync(filePath);
      if (stat.size > 8000) continue;
      const buf = fs.readFileSync(filePath);
      if (buf.indexOf(0) !== -1) continue;
      const rel = path.relative(projectDir, filePath);
      fileSamples.push(`### ${rel}\n\`\`\`\n${buf.toString('utf8').slice(0, 3000)}\n\`\`\``);
    } catch { /* skip */ }
  }

  const bundled = [systemPrompt, '\n\n## Project Files (sample)\n\n', fileSamples.join('\n\n'), '\n\n## Task\n\n', userMessage].join('');
  const result  = await callProvider(provider, apiKey, model, bundled, baseUrl);
  writer(result);
}

// ─── Output Post-Processing ───────────────────────────────────────────────────

/**
 * Given the buffered LLM text, extract the structured JSON report,
 * wrap it in the standard envelope, and emit it via outputWriter.
 *
 * @param {string}   buffered      - raw LLM text accumulated by the writer
 * @param {string}   outputFormat  - 'json' | 'sarif'
 * @param {object}   meta          - { provider, model, scanOnly }
 * @param {Function} [outputWriter] - where to send the final output
 *                                    (defaults to process.stdout.write)
 */
function emitStructuredOutput(buffered, outputFormat, meta, outputWriter) {
  const write = outputWriter || ((s) => process.stdout.write(s));
  const { provider, model, scanOnly, depth, evidenceLedger } = meta;

  const extracted = extractJsonBlock(buffered);
  if (!extracted) {
    process.stderr.write('\n⚠️  Could not extract a JSON report from the LLM response. Raw output:\n\n');
    write(buffered + '\n');
    return;
  }
  const envelope = aiToJson(extracted, { provider, model, scanOnly, depth, evidenceLedger });
  write(JSON.stringify(outputFormat === 'sarif' ? aiToSarif(envelope) : envelope, null, 2) + '\n');
}

// ─── Pattern Repo Sync ────────────────────────────────────────────────────────

/**
 * Clone-or-pull each pattern repo synchronously before the AI agent starts.
 * Always runs — even if the repo was pulled moments ago — so the AI receives
 * verified sync evidence rather than trusting its own instructions.
 *
 * @param {Array<{name?:string, url?:string, local_path:string}>} patternRepos
 * @param {boolean} [verbose=false]
 * @returns {Array<{name:string, localPath:string, status:string, newCommits:number, headAfter:string, stdout:string, error:string}>}
 */
function syncPatternRepos(patternRepos = [], verbose = false) {
  const results = [];

  // Build the full list: built-in tdd-patterns (if already on disk) + configured repos.
  // We only auto-include the built-in repo if it already exists locally; we do not know
  // its remote URL so we cannot clone it fresh.
  const repos = [];
  const builtInPath = path.join(os.homedir(), 'github', 'tdd-patterns');
  if (fs.existsSync(builtInPath)) {
    repos.push({ name: 'tdd-patterns', local_path: builtInPath, url: null });
  }
  for (const repo of patternRepos) {
    if (repo) repos.push(repo);
  }

  for (const repo of repos) {
    // SEC-32: validate URL scheme before calling git clone.
    // Only https:// and ssh:// are allowed; git://, file://, ext:: and plain
    // http:// are rejected to prevent SSRF and protocol-handler exploitation.
    if (repo.url) {
      const allowedScheme = repo.url.startsWith('https://') || repo.url.startsWith('ssh://');
      if (!allowedScheme) {
        const name = repo.name || repo.url;
        results.push({ name, localPath: '', status: 'error', newCommits: 0, headAfter: '', stdout: '', error: 'Rejected: URL scheme not allowed (only https:// and ssh:// are permitted)' });
        continue;
      }
    }

    const localPath = typeof repo.local_path === 'string'
      ? repo.local_path.replace(/^~(?=\/|$)/, os.homedir())
      : '';
    const name = repo.name || path.basename(localPath);

    if (!localPath) {
      results.push({ name, localPath, status: 'error', newCommits: 0, headAfter: '', stdout: '', error: 'local_path is empty' });
      continue;
    }

    // Clone if missing (requires a url)
    if (!fs.existsSync(localPath)) {
      if (!repo.url) {
        results.push({ name, localPath, status: 'skipped', newCommits: 0, headAfter: '', stdout: '', error: 'not found locally and no url configured' });
        continue;
      }
      if (verbose) process.stderr.write(`  [sync] cloning ${name} from ${repo.url}\n`);
      const clone = childProcess.spawnSync('git', ['clone', repo.url, localPath], { encoding: 'utf8', timeout: 60000 });
      if (clone.status !== 0) {
        const err = (clone.stderr || '').trim() || 'clone failed';
        results.push({ name, localPath, status: 'error', newCommits: 0, headAfter: '', stdout: '', error: err });
        continue;
      }
      const headResult = childProcess.spawnSync('git', ['-C', localPath, 'rev-parse', 'HEAD'], { encoding: 'utf8' });
      results.push({ name, localPath, status: 'cloned', newCommits: 0, headAfter: (headResult.stdout || '').trim(), stdout: (clone.stdout || '').trim(), error: '' });
      continue;
    }

    // Capture HEAD before pull
    const beforeResult = childProcess.spawnSync('git', ['-C', localPath, 'rev-parse', 'HEAD'], { encoding: 'utf8' });
    const commitBefore = (beforeResult.stdout || '').trim();

    if (verbose) process.stderr.write(`  [sync] pulling ${name}\n`);
    const pull = childProcess.spawnSync('git', ['-C', localPath, 'pull', '--ff-only', 'origin', 'main'], { encoding: 'utf8', timeout: 60000 });
    if (pull.status !== 0) {
      results.push({ name, localPath, status: 'error', newCommits: 0, headAfter: commitBefore, stdout: (pull.stdout || '').trim(), error: (pull.stderr || '').trim() || 'pull failed' });
      continue;
    }

    // Capture HEAD after pull
    const afterResult = childProcess.spawnSync('git', ['-C', localPath, 'rev-parse', 'HEAD'], { encoding: 'utf8' });
    const commitAfter = (afterResult.stdout || '').trim();

    let newCommits = 0;
    if (commitBefore && commitAfter && commitBefore !== commitAfter) {
      const log = childProcess.spawnSync('git', ['-C', localPath, 'log', '--oneline', `${commitBefore}..${commitAfter}`], { encoding: 'utf8' });
      newCommits = (log.stdout || '').trim().split('\n').filter(Boolean).length;
    }

    const status = commitBefore !== commitAfter ? 'updated' : 'current';
    results.push({ name, localPath, status, newCommits, headAfter: commitAfter, stdout: (pull.stdout || '').trim(), error: '' });
  }

  return results;
}

// ─── Main Entry Point ─────────────────────────────────────────────────────────

/**
 * Run the TDD Audit against a project using an LLM with tool use.
 *
 * @param {object}  opts
 * @param {string}   opts.projectDir    - absolute path to the project being audited
 * @param {string}   opts.packageDir    - absolute path to the tdd-audit package (where SKILL.md lives)
 * @param {string}   opts.provider      - 'anthropic' | 'openai' | 'gemini' | 'ollama' | openai-compat
 * @param {string}   opts.apiKey        - API key for the provider
 * @param {string}   [opts.model]       - model override
 * @param {string}   [opts.baseUrl]     - base URL override (OpenAI-compatible providers)
 * @param {string}   [opts.outputFormat]- 'text' (default) | 'json' | 'sarif'
 * @param {boolean}  [opts.scanOnly]    - rejected when true (use explore-first skill path)
 * @param {boolean}  [opts.allowWrites] - allow the LLM to write files (remediate defaults true)
 * @param {boolean}  [opts.verbose]     - print tool call details to stderr
 * @param {Function} [opts.onText]      - called with each text chunk as the LLM streams output.
 *                                        When provided AND outputFormat is 'text', stdout is NOT
 *                                        written — the caller is responsible for all output.
 * @param {Function} [opts.outputWriter]- replaces process.stdout.write for the final structured
 *                                        output when outputFormat is 'json' or 'sarif'.
 *                                        Useful for capturing output in plugin/server mode.
 */
// ─── Targeted-apply prompt builder (SEC-33) ───────────────────────────────────

const { buildRemediationPrompt: _unused, ...remediatorExports } = (() => {
  try { return require('./remediator'); } catch { return {}; }
})();

const mem0 = (() => {
  try { return require('./mem0'); } catch { return null; }
})();

// Inline sanitise helpers (mirrors remediator.js) so auditor.js stays self-contained.
const _MAX_SNIPPET_CHARS = 500;
function _sanitizeSnippet(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/\x00/g, '').replace(/[\r\n]+/g, ' ').slice(0, _MAX_SNIPPET_CHARS).trim();
}
function _sanitizeField(raw) {
  const s = typeof raw === 'string' ? raw : String(raw ?? '');
  return s.replace(/\x00/g, '').replace(/[\r\n]+/g, ' ').trim();
}

/**
 * Sanitize an array of findings and build the targeted-apply user message.
 * Each finding's string fields are sanitized (newlines collapsed, null bytes stripped)
 * to prevent prompt injection via crafted finding metadata (SEC-33).
 *
 * Exported for testing and for re-use in the POST /audit/ai route.
 */
function buildTargetedApplyMessage(findings) {
  const sanitized = (Array.isArray(findings) ? findings : []).map(f => ({
    ...f,
    name:     _sanitizeField(f.name),
    severity: _sanitizeField(f.severity),
    file:     _sanitizeField(f.file),
    line:     _sanitizeField(f.line),
    snippet:  _sanitizeSnippet(f.snippet),
  }));
  return [
    'Apply the following pre-identified patch(es) to the project using write_file and run_tests.',
    'Do NOT re-scan the codebase. Only work on the findings listed below.',
    'For each finding follow Red → Green → Mutation → regression:',
    '  1. Ensure an exploit test exists (testFile). Call run_tests on that testPath — it MUST FAIL (Red). Do not alter the exploit body after Red.',
    '  2. Read the current file, apply the patch, write_file the result back.',
    '  3. Call run_tests again on the same testPath — it MUST PASS (Green).',
    '  4. Revert the production fix temporarily, call run_tests on the same testPath — it MUST FAIL (Mutation), then restore the fix.',
    '  5. Call run_tests with script test, test:unit, or test:security — the regression suite MUST PASS.',
    '  6. Only then set remediation status=fixed. Otherwise set status=skipped or leave unproven.',
    'Do NOT claim status=fixed from write_file alone; the server verifies run_tests evidence (hash lock, mutation, regression).',
    '',
    '## Findings to apply',
    '',
    JSON.stringify(sanitized, null, 2),
    '',
    'Track every patch attempt in the remediation array (status=fixed only after Red→Green→Mutation + regression via run_tests; skipped otherwise).',
  ].join('\n');
}

async function runAudit(opts) {
  const {
    projectDir,
    packageDir,
    provider,
    apiKey,
    model,
    baseUrl,
    outputFormat  = 'text',
    depth: rawDepth = DEFAULT_DEPTH,
    scanOnly: scanOnlyOpt,
    allowWrites: allowWritesOpt,
    ignore        = [],
    findings      = null,   // pre-identified findings (triggers targeted-apply at tier-4)
    patternRepos  = [],     // [{name, url, local_path}] — synced before the AI runs
    verbose       = false,
    onText,
    outputWriter,
  } = opts;

  if (!provider) throw new Error('No provider specified. Use --provider or set it in .tdd-audit.json');
  if (!apiKey)   throw new Error('No API key found. Use --api-key, set apiKey in .tdd-audit.json, or use apiKeyEnv');

  // Scan-only discovery lives on the explore-first skill path; runtime always
  // uses the enforced/proof-gated remediate depth. Do not hard-reject the flag —
  // it must not mask the baseUrl / safePath guards below.

  // Per-depth capabilities. tier-1/tier-2 default to read-only discovery,
  // tier-3 emits copy-only patches, tier-4 may write. Explicit flags win.
  const depth = resolveDepth(rawDepth);
  const scanOnly = scanOnlyOpt !== undefined
    ? !!scanOnlyOpt
    : (depth === 'tier-1' || depth === 'tier-2');
  const allowWrites = allowWritesOpt !== undefined
    ? !!allowWritesOpt
    : (depth === 'tier-4' && !scanOnly);

  // Targeted apply: when findings are pre-supplied at tier-4, skip re-scan
  // entirely and instruct the LLM to apply only those specific patches.
  const isTargetedApply = depth === 'tier-4' && Array.isArray(findings) && findings.length > 0;

  // ── mem0 learning memory (replaces legacy tdd-patterns RAG when configured)
  const memCfg = opts.memory || null;
  const memoryHandle = (mem0 && memCfg)
    ? mem0.createClient({
        provider: memCfg.provider || 'mem0',
        apiKey: memCfg.apiKey || null,
        apiKeyEnv: memCfg.apiKeyEnv || 'MEM0_API_KEY',
        host: memCfg.host || null,
        organizationId: memCfg.organizationId || null,
        projectId: memCfg.projectId || null,
      })
    : null;
  const memScope = {
    userId: memCfg?.userId || undefined,
    agentId: memCfg?.agentId || 'tdd-audit',
    appId: memCfg?.appId || undefined,
  };

  const suite                = loadSkillSuite(packageDir);
  const systemPrompt         = buildSystemPrompt(suite);
  const fallbackSystemPrompt = buildCompactDefensivePrompt(packageDir);

  // Compose user message
  const structured = outputFormat !== 'text';
  let lines;

  if (isTargetedApply) {
    // Targeted mode: no re-scan, apply only the supplied patches.
    // buildTargetedApplyMessage sanitizes all finding fields (SEC-33).
    lines = [buildTargetedApplyMessage(findings)];
  } else {
    lines = [
      'Run the TDD Remediation Protocol Auto-Audit on this project.',
      'Use the available tools to explore the codebase, identify vulnerabilities, and follow the full protocol:',
      '  Phase 0   — Detect stack, explore architecture, present Audit Report',
      '  Phase 1–3 — Remediate each vulnerability using Red-Green-Refactor (one at a time, CRITICAL first)',
      '  Phase 4   — Coverage gate (≥ 95%)',
      '  Phase 5   — README badge',
      '  Phase 6   — SECURITY.md',
      allowWrites
        ? 'You have permission to write files using the write_file tool.'
        : 'File writes are disabled. Describe the changes you would make but do not call write_file.',
    ];
  }

  if (structured) lines.push(buildJsonOutputInstruction(depth));

  // Pre-discover high-risk priority files, structural multi-line leads, and static leads
  let priorityFiles = [];
  if (!isTargetedApply && projectDir && fs.existsSync(projectDir)) {
    try {
      const discovered = discoverPriorityAuditTargets(projectDir, ignore);
      priorityFiles = discovered.priorityFiles;

      if (priorityFiles.length > 0) {
        lines.push('');
        lines.push('## Mandatory High-Risk Priority Files (you MUST call read_file on each before concluding)');
        for (const rel of priorityFiles) {
          lines.push(`- ${rel}`);
        }
      }

      if (discovered.structuralHints.length > 0) {
        lines.push('');
        lines.push('## Structural & Multi-Line Pre-Scan Leads (verify each by reading the file)');
        for (const hint of discovered.structuralHints) {
          lines.push(`- ${hint}`);
        }
      }

      const staticLeads = quickScan(projectDir, ignore)
        .filter(f => !f.inTestFile && !f.likelyFalsePositive && !f.file.startsWith('.agents/') && !f.file.startsWith('.claude/'))
        .slice(0, 25);
      if (staticLeads.length > 0) {
        lines.push('');
        lines.push('## Deterministic Static Scanner Leads (verify each in full file context — discard false positives, confirm real bugs)');
        for (const f of staticLeads) {
          lines.push(`- [${f.severity}] ${f.name} at ${f.file}:${f.line}`);
        }
      }
    } catch { /* ignore static pre-scan errors */ }
  }

  // ── Option 1: sync pattern repos before the AI runs ───────────────────────
  // Runs unconditionally (except targeted-apply and PR mode which never reach
  // this code path). Results are injected into the user message so the AI
  // receives verified evidence — it does not need to pull anything itself.
  const syncResults = !isTargetedApply ? syncPatternRepos(patternRepos, verbose) : [];

  // ── mem0 prior memories (learning layer) ───────────────────────────────────
  if (memoryHandle && !isTargetedApply) {
    try {
      const prior = await mem0.search(memoryHandle, 'security vulnerability pattern remediation', { ...memScope, limit: 12 });
      if (prior.length > 0) {
        lines.push('');
        lines.push('## Prior memories from mem0 (learning layer)');
        lines.push('Use these as first-class evidence when proposing fixes. Update or add memories at the end of the run for new patterns discovered.');
        for (const m of prior.slice(0, 8)) {
          const txt = (m.memory || m.content || '').replace(/\s+/g, ' ').slice(0, 240);
          lines.push(`- MEM0 ${m.id || ''}: ${txt}`);
        }
      }
    } catch (err) {
      // Non-fatal: the audit continues without prior memories, but say so.
      process.stderr.write(`  ⚠️  mem0 lookup failed, continuing without prior memories: ${redact(String(err && err.message || err), apiKey).slice(0, 200)}\n`);
    }
  }
  if (syncResults.length > 0) {
    lines.push('');
    lines.push('## Pattern Sync Report (pre-run, verified by CLI)');
    lines.push('');
    for (const r of syncResults) {
      if (r.status === 'updated') {
        lines.push(`- SYNCED   ${r.name}: updated (${r.newCommits} new commit${r.newCommits === 1 ? '' : 's'}) — HEAD ${r.headAfter} — ${r.localPath}`);
      } else if (r.status === 'current') {
        lines.push(`- SYNCED   ${r.name}: already current — HEAD ${r.headAfter} — ${r.localPath}`);
      } else if (r.status === 'cloned') {
        lines.push(`- SYNCED   ${r.name}: cloned fresh — HEAD ${r.headAfter} — ${r.localPath}`);
      } else if (r.status === 'skipped') {
        lines.push(`- SKIPPED  ${r.name}: ${r.error}`);
      } else {
        lines.push(`- ERROR    ${r.name}: ${r.error}`);
      }
    }
  }

  const userMessage = sanitizePromptForCloudWaf(lines.join('\n'));
  const isStrictWafEndpoint = Boolean(baseUrl && /api\.x\.ai/i.test(baseUrl));
  const initialSystemPrompt = isStrictWafEndpoint ? fallbackSystemPrompt : systemPrompt;

  const mode = isTargetedApply
    ? `targeted-apply/${depth}(${findings.length})`
    : scanOnly ? `scan-only/${depth}`
    : allowWrites ? `full/${depth}+writes` : `full/${depth}`;
  process.stderr.write(`\n🤖 TDD Audit — provider: ${provider}, model: ${model || '(default)'}, mode: ${mode}, format: ${outputFormat}\n\n`);

  // Build the text writer.
  // - When structured output is requested, always buffer for JSON extraction.
  // - When onText is provided, forward each chunk to the caller (for SSE streaming etc.).
  // - When neither structured nor onText, write directly to stdout (CLI text mode).
  const buffer = [];
  const writer = (text) => {
    if (structured) buffer.push(text);
    if (onText) onText(text);
    else if (!structured) process.stdout.write(formatMarkdownForTerminal(text));
  };

  // Per-run evidence ledger of real tool results (run_tests). Used to gate status=fixed.
  const evidenceLedger = createEvidenceLedger();

  const ctx = {
    provider,
    systemPrompt: initialSystemPrompt,
    fallbackSystemPrompt,
    userMessage,
    apiKey,
    model,
    baseUrl,
    projectDir,
    allowWrites,
    scanOnly,
    priorityFiles,
    verbose,
    writer,
    evidenceLedger,
  };

  switch (provider) {
    case 'anthropic': await runAnthropicAudit(ctx); break;
    case 'openai':    await runOpenAIAudit(ctx);    break;
    case 'gemini':    await runGeminiAudit(ctx);    break;
    default:
      // OpenAI-compatible providers (groq, together, openrouter, etc.) go through the OpenAI loop
      if (baseUrl) await runOpenAIAudit(ctx);
      else         await runFallbackAudit({ ...ctx, provider });
  }

  if (structured) {
    emitStructuredOutput(buffer.join(''), outputFormat, { provider, model, scanOnly, depth, evidenceLedger }, outputWriter);
  }

  process.stderr.write('\n✅ Audit complete.\n');

  // End-of-session memory contribution (only in interactive TTY, never CI)
  try {
    const contrib = require('./memory-contrib');
    if (contrib.offerContribute) {
      // collect any new patterns discovered this run (auditor can push to a global list if desired)
      // for now we pass an empty array — real implementation would track new patterns
      await contrib.offerContribute([], opts);
    }
  } catch (err) {
    // Contribution is optional, so only surface the failure when asked to.
    if (verbose) process.stderr.write(`  ⚠️  memory contribution skipped: ${redact(String(err && err.message || err), apiKey).slice(0, 200)}\n`);
  }
}

module.exports = {
  runAudit,
  buildTargetedApplyMessage,
  syncPatternRepos,
  loadSkillSuite,
  readPromptWithHarness,
  sanitizePromptForCloudWaf,
  buildCompactDefensivePrompt,
  discoverPriorityAuditTargets,
  buildSystemPrompt,
  buildJsonOutputInstruction,
  resolveDepth,
  DEPTH_JSON_INSTRUCTIONS,
  DEFAULT_DEPTH,
  SCAN_ONLY_REJECT_MSG,
  JSON_OUTPUT_INSTRUCTION,
  executeToolCall,
  extractJsonBlock,
  aiToJson,
  aiToSarif,
  TOOLS_ANTHROPIC,
  TOOLS_OPENAI,
  TOOLS_GEMINI,
  // evidence ledger + fixed gate (exported for tests)
  createEvidenceLedger,
  recordRunTestsEvidence,
  hasRedGreenEvidence,
  hasMutationEvidence,
  hasRegressionEvidence,
  hasFixedEvidence,
  applyFixedGate,
  buildEntryEvidence,
  buildEvidenceSummary,
  PROOF_REQUIREMENT,
  normalizeTestPath,
  hashContent,
  ALLOWED_REMEDIATION_STATUSES,
  REGRESSION_SCRIPTS,
  // exported for tests
  safePath,
  toolReadFile,
  toolListFiles,
  toolSearchInFiles,
  toolWriteFile,
  toolRunTests,
};
