'use strict';

/**
 * StateGraph-compiled TDD Audit & Remediation Pipeline:
 *
 *   START -> queue_files
 *     -> triage_batch (loops per batch; Role 1: Triager)
 *     -> dedupe_and_rank
 *     -> prepare_finding
 *     -> red_author (Role 2) -> verify_red --(retry)--> red_author
 *                                          --(confirmed)--> green_patcher (Role 3)
 *                                          --(unproven)--> next_finding
 *     -> verify_green --(retry)--> green_patcher
 *                     --(confirmed)--> next_finding
 *                     --(failed)--> rollback_finding -> next_finding
 *     -> finalize_report -> END
 *
 * Reliability layers (see docs/ai-remediation.md):
 *   - Run journal (lib/run-journal.js): every target is snapshotted before a write,
 *     so Ctrl-C, crashes and thrown errors restore the working tree.
 *   - Regression gate (lib/regression-gate.js): a GREEN patch must also keep the
 *     project's own suite green and is re-checked by the static rules.
 *   - Failure memory: Red and Green both see past failed approaches for the class.
 *   - Difficulty escalation: retries and known-hard classes move to escalationModel.
 */

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { version } = require('../package.json');
const { StateGraph, START, END } = require('./state-graph');
const { quickScan, detectFramework, detectTestBaseDir } = require('./scanner');
const { discoverPriorityAuditTargets, safePath, sanitizePromptForCloudWaf } = require('./auditor');
const { toSarif } = require('./reporter');
const { createInkReporter, formatDuration, formatTokens, formatFindingLines, formatSeverityBadge, renderSummaryBox } = require('./cli-ui');
const { checkDiffIntegrity } = require('../benchmarks/hitch/verifier');
const { openJournal, recoverInflight } = require('./run-journal');
const { takeBaseline, runProjectSuite, staticResidual, DEFAULT_SUITE_TIMEOUT_MS } = require('./regression-gate');
const {
  inferPatternDomain,
  extractWindowSnippet,
  extractChangedSnippet,
  writePatternToRepo,
  writeFailureCaseToRepo,
  loadPatternsFromRepo,
  findMatchingPatterns,
  findMatchingFailures,
} = require('./pattern-writer');

const PRIVATE_IP = /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|::1$|fc00:|fd)/;
const META_HOSTS = ['metadata.google.internal', '169.254.169.254'];
const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
const MAX_BATCHES = 4;
const FILES_PER_BATCH = 3;
const MAX_FILE_SLICE_CHARS = 28000;
const DEFAULT_MAX_ATTEMPTS = 3;

function loadPolicy(packageDir) {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(packageDir, 'harness', 'policy.json'), 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch { return {}; }
}

function loadDefaultMaxAttempts(packageDir) {
  const n = Number(loadPolicy(packageDir).retryOnTestFailure);
  if (Number.isFinite(n) && n >= 1) return Math.floor(n);
  return DEFAULT_MAX_ATTEMPTS;
}

/**
 * Past failure cases for this finding class that matter to one role.
 * Red only learns from tests that could not be proven; Green only from patches
 * that were rolled back. Mixing them sends the wrong lesson to the wrong role.
 */
function failureHintsFor(role, existingPatterns, finding, limit = 2) {
  const matches = findMatchingFailures(existingPatterns, `${finding.name} ${finding.summary}`, 6);
  const wanted = role === 'red' ? /unproven-red/ : /rolled-back/;
  return matches
    .filter(f => wanted.test(String(f.outcome || '')) || (!f.outcome && role === 'green'))
    .slice(0, limit);
}

function formatFailureHints(role, hints) {
  if (!hints.length) return '';
  const label = role === 'red'
    ? 'Known Red tests that could NOT be proven for this class (choose a different assertion strategy):'
    : 'Known failed approaches from tdd-patterns (avoid repeating):';
  return '\n' + label + '\n' + hints.map((f) => {
    const gate = sanitizeSourceForTriage(f.failureGate || f.problem || '').replace(/\s+/g, ' ').slice(0, 260);
    const tried = f.failedApproaches ? `\n  Tried: ${sanitizeSourceForTriage(f.failedApproaches).replace(/\s+/g, ' ').slice(0, 320)}` : '';
    return `- ${f.title}: ${gate}${tried}`;
  }).join('\n');
}

/**
 * Difficulty-aware model routing. Deterministic and explainable on purpose:
 * escalate once the role has already failed `afterAttempts` times on this
 * finding, or start escalated when tdd-patterns already holds failures for the
 * class. No model self-reported confidence is involved.
 * @returns {{ model: string|null, escalated: boolean, reason: string|null }}
 */
function pickRoleModel(s, role, attempt) {
  const base = role === 'green' ? (s.greenModel || s.modelOpts.model) : s.modelOpts.model;
  const target = s.escalationModel;
  if (!target || target === base) return { model: base, escalated: false, reason: null };
  const after = Number.isFinite(Number(s.escalateAfterFailedAttempts)) ? Number(s.escalateAfterFailedAttempts) : 1;
  if (after >= 0 && attempt > after) {
    return { model: target, escalated: true, reason: `${attempt - 1} failed ${role} attempt(s)` };
  }
  const known = failureHintsFor(role, s.existingPatterns || [], s.currentFinding, 1);
  if (known.length > 0) {
    return { model: target, escalated: true, reason: `tdd-patterns has a past ${role} failure for this class` };
  }
  return { model: base, escalated: false, reason: null };
}

function noteEscalation(s, role, pick) {
  if (!pick.escalated) return s.escalations || [];
  const prev = s.escalations || [];
  const key = `${s.currentFinding.file}::${s.currentFinding.name}::${role}`;
  if (prev.some(e => e.key === key)) return prev;
  s.status(`    ⬆️  Escalating ${role} to ${pick.model} (${pick.reason})`);
  return [...prev, { key, role, finding: s.currentFinding.name, file: s.currentFinding.file, model: pick.model, reason: pick.reason }];
}

function formatAttemptFeedback(history, latestFeedback) {
  if (!Array.isArray(history) || history.length === 0) return latestFeedback;
  const recent = history.slice(-4);
  const formatted = recent.map((entry) => {
    if (typeof entry === 'string') return `- ${entry}`;
    const header = `- Attempt ${entry.attempt} failed: ${entry.reason}`;
    if (!entry.patchSnippet) return header;
    return `${header}\n  Patch tried:\n\`\`\`\n${entry.patchSnippet}\n\`\`\``;
  }).join('\n');
  return [
    'Prior failed attempts (do NOT repeat any of these failed approaches):',
    formatted,
    '',
    `Latest failure (fix this with a different approach):\n${latestFeedback}`,
  ].join('\n');
}

function validateBaseUrl(baseUrl) {
  if (!baseUrl) return;
  let parsed;
  try { parsed = new URL(baseUrl); } catch {
    throw new Error(`Invalid baseUrl "${baseUrl}" — must be a valid URL`);
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const isLocalhost = ['localhost', '127.0.0.1', '::1'].includes(host);
  if (!isLocalhost && (PRIVATE_IP.test(host) || META_HOSTS.includes(host))) {
    throw new Error(`baseUrl SSRF blocked: private or metadata host not allowed (${host})`);
  }
  if (parsed.protocol !== 'https:' && !isLocalhost) {
    throw new Error(`baseUrl must use HTTPS for non-localhost hosts (got "${parsed.protocol}//${host}")`);
  }
}

function redactSecret(text, apiKey) {
  if (!apiKey || !text) return String(text || '');
  return String(text).split(apiKey).join('[REDACTED]');
}

function extractJsonObject(text) {
  const raw = String(text || '').trim();
  const fenced = raw.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : raw;
  const start = candidate.indexOf('{');
  const end = candidate.lastIndexOf('}');
  if (start === -1 || end === -1 || end <= start) {
    throw new Error('Role response did not contain a JSON object');
  }
  return JSON.parse(candidate.slice(start, end + 1));
}

/**
 * Parse Role 2 (Red Author) output from <test_file path="...">...</test_file>,
 * JSON {"testFile","testContent"}, or fenced ```code``` block (avoids JSON backslash-escape failures).
 */
function parseRedTestResponse(text, defaultPath) {
  const raw = String(text || '').trim();
  const xmlMatch = raw.match(/<test_file(?:\s+path=["']([^"']+)["'])?\s*>([\s\S]*?)<\/test_file>/i);
  if (xmlMatch) {
    const p = (xmlMatch[1] || defaultPath).trim();
    const body = xmlMatch[2].replace(/^\r?\n/, '').replace(/\s*$/, '') + '\n';
    return { testFile: p, testContent: body };
  }
  try {
    const parsed = extractJsonObject(raw);
    if (typeof parsed.testContent === 'string') {
      return {
        testFile: String(parsed.testFile || defaultPath),
        testContent: parsed.testContent,
      };
    }
  } catch { /* fall through to fenced block */ }
  const fenced = raw.match(/```(?:javascript|js|typescript|ts|python|py|go)?\s*\r?\n([\s\S]*?)```/i);
  if (fenced) {
    return { testFile: defaultPath, testContent: fenced[1] };
  }
  throw new Error('Red Author response did not contain <test_file>, JSON testContent, or fenced code');
}

/**
 * Parse Role 3 (Green Patcher) output from <patched_file>...</patched_file>,
 * JSON {"patchedContent"}, or fenced ```code``` block (avoids JSON regex/quote escaping failures).
 */
function parsePatchedFileResponse(text) {
  const raw = String(text || '').trim();
  const xmlMatch = raw.match(/<patched_file[^>]*>([\s\S]*?)<\/patched_file>/i);
  if (xmlMatch) {
    return xmlMatch[1].replace(/^\r?\n/, '').replace(/\s*$/, '') + '\n';
  }
  try {
    const parsed = extractJsonObject(raw);
    if (typeof parsed.patchedContent === 'string') {
      return parsed.patchedContent;
    }
  } catch { /* fall through to fenced block */ }
  const fenced = raw.match(/```(?:javascript|js|typescript|ts|python|py|go)?\s*\r?\n([\s\S]*?)```/i);
  if (fenced) {
    return fenced[1];
  }
  throw new Error('Green Patcher response did not contain <patched_file>, JSON patchedContent, or fenced code');
}

async function callRoleModel({
  provider,
  baseUrl,
  apiKey,
  model,
  systemPrompt,
  userPrompt,
  temperature = 0,
  fetchImpl = fetch,
}) {
  if (!provider) throw new Error('No provider specified');
  if (!apiKey) throw new Error('No API key found');

  if (provider === 'anthropic' && !baseUrl) {
    const res = await fetchImpl('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: model || 'claude-opus-4-6',
        max_tokens: 8192,
        temperature,
        system: systemPrompt,
        messages: [{ role: 'user', content: userPrompt }],
      }),
    });
    if (!res.ok) {
      const err = await res.text().catch(() => '');
      throw new Error(`anthropic returned ${res.status}: ${redactSecret(err, apiKey).slice(0, 240)}`);
    }
    const data = await res.json();
    const tokens = (data?.usage?.input_tokens || 0) + (data?.usage?.output_tokens || 0);
    return { content: data?.content?.[0]?.text || '', tokensUsed: tokens };
  }

  if (provider === 'gemini' && !baseUrl) {
    const m = model || 'gemini-2.0-flash';
    const res = await fetchImpl(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(m)}:generateContent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: systemPrompt }] },
        contents: [{ role: 'user', parts: [{ text: userPrompt }] }],
      }),
    });
    if (!res.ok) {
      const err = await res.text().catch(() => '');
      throw new Error(`gemini returned ${res.status}: ${redactSecret(err, apiKey).slice(0, 240)}`);
    }
    const data = await res.json();
    return {
      content: data?.candidates?.[0]?.content?.parts?.[0]?.text || '',
      tokensUsed: data?.usageMetadata?.totalTokenCount || 0,
    };
  }

  validateBaseUrl(baseUrl);
  const endpoint = `${(baseUrl || 'https://api.openai.com/v1').replace(/\/+$/, '')}/chat/completions`;
  const label = provider === 'openai' ? 'OpenAI' : provider;
  const res = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model: model || 'gpt-4o',
      temperature,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    }),
  });
  if (!res.ok) {
    const err = await res.text().catch(() => '');
    throw new Error(`${label} returned ${res.status}: ${redactSecret(err, apiKey).slice(0, 240)}`);
  }
  const data = await res.json();
  return {
    content: data?.choices?.[0]?.message?.content || '',
    tokensUsed: data?.usage?.total_tokens || 0,
  };
}

function detectPipelineRuntime(projectDir) {
  if (fs.existsSync(path.join(projectDir, 'deno.json')) || fs.existsSync(path.join(projectDir, 'deno.jsonc'))) {
    const testDir = fs.existsSync(path.join(projectDir, 'tests')) ? 'tests/security' : 'test/security';
    return { runner: 'deno', ext: '.test.ts', testDir };
  }
  const pkgPath = path.join(projectDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      const base = detectTestBaseDir(projectDir, 'jest');
      if (deps.vitest) return { runner: 'vitest', ext: '.test.js', testDir: `${base}/security` };
      if (deps.jest)   return { runner: 'jest',   ext: '.test.js', testDir: `${base}/security` };
      if (deps.mocha)  return { runner: 'mocha',  ext: '.spec.js', testDir: `${base}/security` };
    } catch { /* fall through */ }
    return { runner: 'node', ext: '.test.js', testDir: 'test/security' };
  }
  const fw = detectFramework(projectDir);
  if (fw === 'pytest') return { runner: 'pytest', ext: '.py', testDir: 'tests/security' };
  if (fw === 'go')     return { runner: 'go',     ext: '_test.go', testDir: 'security' };
  return { runner: 'node', ext: '.test.js', testDir: 'test/security' };
}

function runSingleTest(projectDir, runtime, relTestPath, spawnImpl = spawnSync) {
  const cleanRel = String(relTestPath || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!cleanRel || cleanRel.startsWith('-') || cleanRel.includes('..') || /[;&|`$()\0]/.test(cleanRel)) {
    return { ok: false, exitCode: 1, output: 'Invalid test path rejected by JS Manager' };
  }
  safePath(cleanRel, projectDir);

  let cmd;
  let args;
  switch (runtime.runner) {
    case 'deno':
      cmd = 'deno';
      args = ['test', '--no-check', '-A', cleanRel];
      break;
    case 'jest':
      cmd = 'npx';
      args = ['jest', cleanRel, '--forceExit', '--no-coverage'];
      break;
    case 'vitest':
      cmd = 'npx';
      args = ['vitest', 'run', cleanRel];
      break;
    case 'mocha':
      cmd = 'npx';
      args = ['mocha', cleanRel];
      break;
    case 'pytest':
      cmd = 'python';
      args = ['-m', 'pytest', cleanRel, '-q'];
      break;
    case 'go':
      cmd = 'go';
      args = ['test', '-v', './' + path.posix.dirname(cleanRel)];
      break;
    default:
      cmd = process.execPath;
      args = [cleanRel];
      break;
  }

  const res = spawnImpl(cmd, args, {
    cwd: projectDir,
    encoding: 'utf8',
    timeout: 60000,
  });
  const output = ((res.stdout || '') + '\n' + (res.stderr || '')).trim().slice(0, 1200);
  return {
    ok: res.status === 0 && !res.error,
    exitCode: typeof res.status === 'number' ? res.status : 1,
    output,
  };
}

function isSafetyFilterError(err) {
  const msg = String(err?.message || '');
  return /\b403\b/.test(msg) && /permission-denied|can't help|safety|content_policy/i.test(msg);
}

/**
 * Line-preserving sanitizer for read-only Triager source views.
 * Neutralizes nested prompt strings and literal cyber-WAF tokens (`169.254.169.254`,
 * `rm -rf /`, `exploit test`) without adding or removing `\n` newlines so line numbers stay exact.
 */
function sanitizeSourceForTriage(raw) {
  return sanitizePromptForCloudWaf(String(raw || ''))
    .replace(/You are a (?:defensive |senior )?(?:application )?security engineer/gi, '[embedded-prompt-persona]')
    .replace(/CONTEXT:\s*Authorized defensive/gi, '[embedded-prompt-context]')
    .replace(/\bexploit\s+test/gi, 'regression test')
    .replace(/\bexploitTest\b/g, 'regressionTest');
}

function numberLines(src, maxChars = MAX_FILE_SLICE_CHARS) {
  return sanitizeSourceForTriage(String(src || '').slice(0, maxChars))
    .split('\n')
    .map((line, idx) => `${idx + 1}: ${line}`)
    .join('\n');
}

function loadMatchingScopedRule(packageDir, phaseFile, findingName) {
  if (!packageDir || !findingName) return '';
  const p = path.join(packageDir, 'harness', 'prompts', phaseFile);
  if (!fs.existsSync(p)) return '';
  const needle = findingName.toLowerCase();
  const lines = [];
  for (const line of fs.readFileSync(p, 'utf8').split('\n')) {
    const m = line.match(/^\s*-\s*\[Only when static findings include ([^\]]+)\]\s*:\s*(.+)$/i);
    if (m && m[1].trim().toLowerCase() === needle) {
      lines.push(`- ${m[2].trim()}`);
    }
  }
  return lines.join('\n');
}

function buildAuditQueue(projectDir, ignore = []) {
  const staticFindings = quickScan(projectDir, ignore)
    .filter(f => !f.inTestFile && !f.likelyFalsePositive && !f.file.startsWith('.agents/') && !f.file.startsWith('.claude/'));

  const { priorityFiles, structuralHints } = discoverPriorityAuditTargets(projectDir, ignore);

  const fileOrder = [];
  const addFile = (rel) => {
    const norm = String(rel || '').replace(/\\/g, '/');
    if (!norm || fileOrder.includes(norm)) return;
    try {
      const abs = safePath(norm, projectDir);
      if (fs.existsSync(abs) && fs.statSync(abs).isFile()) fileOrder.push(norm);
    } catch { /* skip outside root */ }
  };

  for (const hint of structuralHints) {
    const m = hint.match(/^\[[A-Z-]+\]\s+([^:\s]+):\d+/);
    if (m) addFile(m[1]);
  }
  for (const rel of priorityFiles) addFile(rel);
  for (const f of staticFindings) addFile(f.file);

  const queued = fileOrder.slice(0, MAX_BATCHES * FILES_PER_BATCH);
  const batches = [];
  for (let i = 0; i < queued.length; i += FILES_PER_BATCH) {
    batches.push(queued.slice(i, i + FILES_PER_BATCH));
  }

  return { batches, queuedFiles: queued, staticFindings, structuralHints };
}

function slugifyFinding(finding) {
  return `${finding.name || 'issue'}-${path.basename(finding.file || 'file', path.extname(finding.file || ''))}`
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || 'regression';
}

async function runTriagerBatch({ batchFiles, projectDir, staticFindings, structuralHints, modelOpts }) {
  const fileBlocks = batchFiles.map((rel) => {
    const abs = safePath(rel, projectDir);
    const raw = fs.readFileSync(abs, 'utf8');
    const fileStatic = staticFindings
      .filter(f => f.file.replace(/\\/g, '/') === rel)
      .map(f => `  - [${f.severity}] ${f.name} at line ${f.line}`);
    const fileStruct = structuralHints
      .filter(h => h.includes(` ${rel}:`))
      .map(h => `  - ${h}`);
    const leads = [...fileStruct, ...fileStatic];
    return [
      `=== FILE: ${rel} ===`,
      leads.length ? `Pre-scan leads in this file:\n${leads.join('\n')}` : 'Pre-scan leads in this file: (none — inspect for logic/security bugs)',
      numberLines(raw),
    ].join('\n');
  }).join('\n\n');

  const systemPrompt = [
    'CONTEXT: Authorized defensive software security audit (Role 1: Triager).',
    'Inspect every numbered file provided below across 7 domains:',
    '1. Path & Symlink Confinement: missing `fs.realpathSync`, missing `require("fs")` inside `try/catch` blocks that swallow `ReferenceError` and bypass path checks, or lexical-only `path.resolve`.',
    '2. SSRF & Credential Exfiltration: outbound `fetch()` using dynamic `baseUrl`/`url` without blocking non-localhost `http://`, private IPs, and metadata hosts before sending `Authorization` headers.',
    '3. Network Bind & Auth: server `listen()` binding `0.0.0.0` by default when unauthenticated, non-constant-time token checks, missing rate limits/headers.',
    '4. Injection & Dynamic Execution: SQL/NoSQL/Command injection, `eval`/`Function`/`vm` on untrusted or LLM data, prototype pollution.',
    '5. Cryptography & PQC: MD5/SHA-1, `Math.random()` secrets, `JWT alg: none`, quantum-vulnerable asymmetric keys (`rsa`, `ec`, `ed25519`, `x25519`) in production code.',
    '6. CI / GitHub Actions Supply Chain: unpinned `uses: owner/repo@tag` (must be 40-char commit SHA) or `${{ ... }}` inside `run:`.',
    '7. Packaging Hygiene: installer copying vulnerable demo/fixture apps into `.agents/` or `.claude/`.',
    '',
    'RULES:',
    '- Discard false positives (comments, benign regex definitions in a scanner, already-guarded paths).',
    '- Set "testable": true when a unit/regression test in this project can reproduce the defect, or false for declarative YAML-only issues.',
    'Return ONLY JSON: { "findings": [ { "name": string, "severity": "CRITICAL"|"HIGH"|"MEDIUM"|"LOW", "file": string, "line": number, "summary": string, "remediationPlan": string, "testable": boolean } ] }',
  ].join('\n');

  const { content, tokensUsed } = await callRoleModel({
    ...modelOpts,
    systemPrompt,
    userPrompt: fileBlocks,
  });

  const parsed = extractJsonObject(content);
  return { findings: Array.isArray(parsed.findings) ? parsed.findings : [], tokensUsed };
}

async function runRedAuthor({ finding, targetSource, runtime, packageDir, existingPatterns = [], feedback, modelOpts }) {
  const defaultPath = runtime.runner === 'pytest'
    ? `${runtime.testDir}/test_tdd_${slugifyFinding(finding).replace(/-/g, '_')}.py`
    : `${runtime.testDir}/tdd-${slugifyFinding(finding)}${runtime.ext}`;
  const relToRoot = path.posix.relative(path.posix.dirname(defaultPath), '.') || '.';
  const exactTargetRelFromTest = `${relToRoot}/${finding.file}`;
  const evolvedRed = loadMatchingScopedRule(packageDir, 'red-phase.md', finding.name);
  const matched = findMatchingPatterns(existingPatterns, `${finding.name} ${finding.summary}`, 1)[0];
  const patternHint = matched && matched.test
    ? `\nReference verification pattern from tdd-patterns (${matched.title}):\n${sanitizeSourceForTriage(matched.test).slice(0, 700)}`
    : '';
  const failureHint = formatFailureHints('red', failureHintsFor('red', existingPatterns, finding));

  const systemPrompt = [
    'CONTEXT: Authorized defensive TDD security verification (Role 2: Red Regression Test Author).',
    `Target test runner: ${runtime.runner} (test file path: ${defaultPath}).`,
    `EXACT relative path from ${defaultPath} to ${finding.file}: "${exactTargetRelFromTest}" (use this exact relative depth — do NOT add extra "../" segments!).`,
    'Write ONE self-contained defensive regression test that asserts the secure behavior so it FAILS against the current unpatched file and PASSES once remediated.',
    '- Use benign synthetic inputs (never destructive OS commands or real external hosts).',
    '- For SSRF baseUrl checks: local `http://localhost` / `http://127.0.0.1` IS intentionally allowed for local model servers (Ollama/vLLM); test non-localhost `http://example.com` and private/metadata hosts (`http://169.254.169.254`, `https://192.168.1.10`, `https://10.0.0.1`).',
    '- Do NOT use `.skip`, `xit`, or scanner suppression comments, and include real assertions.',
    evolvedRed ? `\nEvolved Red Guidance for ${finding.name}:\n${evolvedRed}` : '',
    patternHint,
    failureHint,
    `Wrap your complete test file in XML tags (do NOT JSON-escape the code):\n<test_file path="${defaultPath}">\n...full test source...\n</test_file>`,
  ].filter(Boolean).join('\n');

  const userPrompt = [
    `Confirmed Defect: [${finding.severity}] ${finding.name} at ${finding.file}:${finding.line}`,
    `Root cause: ${finding.summary}`,
    `Planned fix: ${finding.remediationPlan}`,
    feedback ? `\nPREVIOUS RED ATTEMPT FEEDBACK:\n${feedback}` : '',
    `\n=== ${finding.file} ===\n${targetSource.slice(0, MAX_FILE_SLICE_CHARS)}`,
  ].filter(Boolean).join('\n');

  const { content, tokensUsed } = await callRoleModel({
    ...modelOpts,
    systemPrompt,
    userPrompt,
  });
  const parsed = parseRedTestResponse(content, defaultPath);
  return {
    testFile: String(parsed.testFile || defaultPath).replace(/\\/g, '/').replace(/^\.\//, ''),
    testContent: String(parsed.testContent || ''),
    tokensUsed,
  };
}

async function runGreenPatcher({ finding, targetSource, testFile, testContent, redOutput, packageDir, existingPatterns = [], feedback, modelOpts }) {
  const evolvedGreen = loadMatchingScopedRule(packageDir, 'green-phase.md', finding.name);
  const matched = findMatchingPatterns(existingPatterns, `${finding.name} ${finding.summary}`, 1)[0];
  const patternHint = matched && matched.fix
    ? `\nReference remediation pattern from tdd-patterns (${matched.title}):\n${sanitizeSourceForTriage(matched.fix).slice(0, 700)}`
    : '';
  const failureHint = formatFailureHints('green', failureHintsFor('green', existingPatterns, finding));

  const systemPrompt = [
    'CONTEXT: Authorized defensive TDD code remediation (Role 3: Green Minimal Patcher).',
    'Produce the minimal, safe updated full file content for the target file so the failing regression test PASSES and all existing exports/signatures remain intact.',
    '- Preserve all unrelated functions, exports, and behavior in the file.',
    '- For SSRF baseUrl validation: allow `https:` for public hosts AND allow `http://localhost` / `http://127.0.0.1` / `http://[::1]` for local model servers, while blocking non-localhost `http:`, RFC1918 private IPs (`10.x`, `172.16-31.x`, `192.168.x`), and metadata hosts (`169.254.169.254`, `metadata.google.internal`).',
    '- Never add `.skip`, `xit`, empty `catch {}`, `eslint-disable`, or `audit_status:safe`.',
    '- Node.js 24+ PQC: prefer `ml-kem-768`, `ml-dsa-65`, and `sha384` when migrating quantum-vulnerable crypto.',
    evolvedGreen ? `\nEvolved Green Guidance for ${finding.name}:\n${evolvedGreen}` : '',
    patternHint,
    failureHint,
    'Wrap the complete updated file inside <patched_file>...</patched_file> tags (raw unescaped code — do NOT wrap in JSON):\n<patched_file>\n...complete updated file...\n</patched_file>',
  ].filter(Boolean).join('\n');

  const userPrompt = [
    `Defect to fix: [${finding.severity}] ${finding.name} at ${finding.file}:${finding.line}`,
    `Root cause: ${finding.summary}`,
    `Failing Red test (${testFile}):\n${testContent.slice(0, 6000)}`,
    `Red test failure output:\n${redOutput.slice(0, 800)}`,
    feedback ? `\nPREVIOUS GREEN ATTEMPT FEEDBACK:\n${feedback}` : '',
    `\n=== ORIGINAL ${finding.file} ===\n${targetSource}`,
  ].filter(Boolean).join('\n');

  const { content, tokensUsed } = await callRoleModel({
    ...modelOpts,
    systemPrompt,
    userPrompt,
  });
  const patchedContent = parsePatchedFileResponse(content);
  return {
    patchedContent: String(patchedContent || ''),
    tokensUsed,
  };
}

function recordOutcomeInPatterns(s, outcome, extra = {}) {
  const prev = s.patternsRecorded || { verified: 0, failures: 0, files: [] };
  if (!s.patternsDir || !s.allowWrites || !s.currentFinding) return prev;
  const f = s.currentFinding;
  const slug = slugifyFinding(f);
  const projectLabel = path.basename(path.resolve(s.projectDir || 'project'));
  const stackLabel = s.runtime?.runner === 'deno' ? 'deno, typescript'
    : s.runtime?.runner === 'pytest' ? 'python'
    : s.runtime?.runner === 'go' ? 'go'
    : 'node.js';

  try {
    if (outcome === 'verified') {
      const res = writePatternToRepo({
        domain: inferPatternDomain(f.name, f.summary),
        slug,
        title: f.name,
        severity: f.severity.toLowerCase(),
        stack: stackLabel,
        project: projectLabel,
        problem: `${f.summary || f.name} (file pattern: ${path.basename(f.file)})`,
        rootCause: f.remediationPlan || f.summary || f.name,
        fix: extractChangedSnippet(s.originalSource, extra.patchedContent, f.line),
        test: String(extra.testContent || '').slice(0, 2200),
        detection: `# Detected in ${path.extname(f.file) || 'source'} files via @lhi/tdd-audit (${f.name})`,
      }, s.patternsDir, { overwrite: true });
      if (res.written) {
        return {
          verified: prev.verified + 1,
          failures: prev.failures,
          files: [...prev.files, res.filePath],
        };
      }
      return prev;
    }

    const res = writeFailureCaseToRepo({
      slug,
      title: f.name,
      findingClass: f.name,
      outcome,
      severity: f.severity.toLowerCase(),
      stack: stackLabel,
      project: projectLabel,
      problem: f.summary || f.name,
      failureGate: extra.failureGate || outcome,
      baselineSnippet: extractWindowSnippet(s.originalSource, f.line),
      attemptedTest: extra.testContent || '',
      failedApproaches: extra.failedApproaches || '',
    }, s.patternsDir);
    if (res.written) {
      return {
        verified: prev.verified,
        failures: prev.failures + 1,
        files: [...prev.files, res.filePath],
      };
    }
  } catch { /* never fail an audit because pattern capture encountered an FS error */ }
  return prev;
}

/**
 * Compile the Triager -> Red Author -> Green Patcher StateGraph.
 */
function buildAuditGraph() {
  const graph = new StateGraph();

  // 1. Deterministic file & lead queue builder
  graph.addNode('queue_files', (s) => {
    const runtime = detectPipelineRuntime(s.projectDir);
    const { batches, queuedFiles, staticFindings, structuralHints } = buildAuditQueue(s.projectDir, s.ignore);
    const existingPatterns = s.patternsDir ? loadPatternsFromRepo(s.patternsDir) : [];
    const verifiedCount = existingPatterns.filter(p => p.domain !== 'failures').length;
    const patNote = s.patternsDir ? `, ${verifiedCount} tdd-patterns loaded` : '';
    s.status(`  [Graph · queue_files] Queued ${queuedFiles.length} file(s) across ${batches.length} batch(es) (${staticFindings.length} static, ${structuralHints.length} structural lead(s)${patNote})`);
    return {
      runtime,
      batches,
      queuedFiles,
      staticFindings,
      structuralHints,
      existingPatterns,
      patternsRecorded: { verified: 0, failures: 0, files: [] },
      batchIndex: 0,
      rawConfirmed: [],
      totalTokens: 0,
    };
  });

  // 2. Role 1 — Triager (one batch per node invocation, with per-file split fallback on 403 safety blocks)
  graph.addNode('triage_batch', async (s) => {
    const batchFiles = s.batches[s.batchIndex];
    if (s.batchIndex === 0 && s.ui) s.ui.section('Phase 1 · Triage');
    if (s.ui) {
      s.ui.progress({
        current: s.batchIndex + 1,
        total: s.batches.length,
        label: 'Triage',
        detail: `batch ${s.batchIndex + 1}/${s.batches.length}: ${batchFiles.join(', ')}`,
      });
    } else {
      s.status(`  [Role 1 · Triager] Batch ${s.batchIndex + 1}/${s.batches.length}: ${batchFiles.join(', ')}`);
    }

    let batchFindings = [];
    let batchTokens = 0;

    try {
      const res = await runTriagerBatch({
        batchFiles,
        projectDir: s.projectDir,
        staticFindings: s.staticFindings,
        structuralHints: s.structuralHints,
        modelOpts: s.modelOpts,
      });
      batchFindings = res.findings;
      batchTokens = res.tokensUsed;
    } catch (err) {
      if (!isSafetyFilterError(err)) throw err;

      // Split multi-file batch into single-file calls so one WAF-blocked file never kills the batch
      if (batchFiles.length > 1) {
        s.status('    ℹ️  Batch hit provider safety filter (403) — retrying files individually...');
        for (const singleFile of batchFiles) {
          try {
            const subRes = await runTriagerBatch({
              batchFiles: [singleFile],
              projectDir: s.projectDir,
              staticFindings: s.staticFindings,
              structuralHints: s.structuralHints,
              modelOpts: s.modelOpts,
            });
            batchFindings.push(...subRes.findings);
            batchTokens += subRes.tokensUsed;
          } catch (subErr) {
            if (!isSafetyFilterError(subErr)) throw subErr;
            s.status(`    ⚠️  Provider safety filter skipped ${singleFile} (403)`);
          }
        }
      } else {
        s.status(`    ⚠️  Provider safety filter skipped ${batchFiles[0]} (403)`);
      }
    }

    const accepted = [];
    for (const f of batchFindings) {
      if (!f || !f.file || !f.name) continue;
      const normFile = String(f.file).replace(/\\/g, '/').replace(/^\.\//, '');
      try {
        const abs = safePath(normFile, s.projectDir);
        if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
      } catch { continue; }
      const sev = SEVERITY_RANK[String(f.severity || '').toUpperCase()]
        ? String(f.severity).toUpperCase()
        : 'MEDIUM';
      accepted.push({
        name: String(f.name).trim(),
        severity: sev,
        file: normFile,
        line: Number(f.line) || 1,
        summary: String(f.summary || '').trim(),
        remediationPlan: String(f.remediationPlan || '').trim(),
        testable: f.testable !== false && !/\.ya?ml$/i.test(normFile),
      });
    }
    return {
      batchIndex: s.batchIndex + 1,
      rawConfirmed: [...s.rawConfirmed, ...accepted],
      totalTokens: s.totalTokens + batchTokens,
    };
  });

  // 3. Deduplicate, rank, print Triage Report, and build remediation queue
  graph.addNode('dedupe_and_rank', (s) => {
    const seen = new Set();
    const findings = [];
    for (const f of s.rawConfirmed) {
      const key = `${f.file}::${f.name.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(f);
    }
    findings.sort((a, b) => (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) || a.file.localeCompare(b.file));

    const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const f of findings) summary[f.severity] = (summary[f.severity] || 0) + 1;

    if (s.isText) {
      s.log(`\nPhase 1 — Triage Report (${s.queuedFiles.length} file(s) audited, ${findings.length} verified finding(s))`);
      s.log(
        `  ${formatSeverityBadge('CRITICAL')}: ${summary.CRITICAL}   ` +
        `${formatSeverityBadge('HIGH')}: ${summary.HIGH}   ` +
        `${formatSeverityBadge('MEDIUM')}: ${summary.MEDIUM}   ` +
        `${formatSeverityBadge('LOW')}: ${summary.LOW}\n`
      );
      if (findings.length === 0) {
        s.log('  ✅ Zero verified production vulnerabilities.\n');
      } else {
        for (const f of findings) {
          for (const line of formatFindingLines(f)) s.log(line);
        }
        s.log('');
      }
    }

    const remediations = [];
    let remediableQueue = [];
    if (s.allowWrites && findings.length > 0) {
      remediableQueue = findings.filter(f => f.testable).slice(0, s.maxRemediations);
      for (const f of findings.filter(x => !x.testable)) {
        remediations.push({ file: f.file, name: f.name, status: 'manual-review', reason: 'Declarative/config finding' });
      }
    }

    let regression = s.regression || { enforce: false, reason: 'not evaluated' };
    if (s.allowWrites && remediableQueue.length > 0 && s.regressionGateEnabled) {
      s.status('  [Graph · regression_baseline] Running the project test suite once before any patch...');
      regression = takeBaseline(s.projectDir, s.runtime, { spawnImpl: s.spawnImpl, timeoutMs: s.suiteTimeoutMs });
      s.status(regression.enforce
        ? `    🧪 Regression gate ON (${regression.reason})`
        : `    ⚠️  Regression gate OFF: ${regression.reason}`);
    } else if (!s.regressionGateEnabled) {
      regression = { enforce: false, reason: 'disabled by policy or --no-regression-gate' };
    }

    return { findings, summary, remediations, remediableQueue, findingIndex: 0, regression };
  });

  // 4. Snapshot target file before Red/Green work on one finding
  graph.addNode('prepare_finding', (s) => {
    const finding = s.remediableQueue[s.findingIndex];
    if (s.findingIndex === 0 && s.ui) s.ui.section('Phase 2 · Red-Green Remediation');
    if (s.ui) {
      s.ui.progress({
        current: s.findingIndex + 1,
        total: s.remediableQueue.length,
        label: 'Remediating',
        detail: `${finding.name} (${finding.file}:${finding.line})`,
      });
    }
    const targetAbs = safePath(finding.file, s.projectDir);
    const originalSource = fs.readFileSync(targetAbs, 'utf8');
    if (originalSource.length > 48000) {
      s.status(`  [Graph · prepare_finding] Skipping auto-patch on ${finding.file} (>48 KB)`);
      return {
        currentFinding: finding,
        skipCurrentFinding: true,
        remediations: [...s.remediations, { file: finding.file, name: finding.name, status: 'skipped-large-file' }],
      };
    }
    if (s.journal) s.journal.begin(finding.file, originalSource);
    return {
      currentFinding: finding,
      targetAbs,
      originalSource,
      skipCurrentFinding: false,
      redAttempt: 0,
      redFeedback: '',
      redHistory: [],
      redDraft: null,
      redParseError: null,
      redSafetyBlocked: false,
      redStatus: 'pending',
      redFailureOutput: '',
      greenAttempt: 0,
      greenFeedback: '',
      greenHistory: [],
      greenDraft: null,
      greenSafetyBlocked: false,
      greenStatus: 'pending',
    };
  });

  // 5. Role 2 — Red Author
  graph.addNode('red_author', async (s) => {
    const attempt = s.redAttempt + 1;
    const maxAttempts = s.maxAttempts || DEFAULT_MAX_ATTEMPTS;
    if (s.ui) {
      s.ui.info(`Role 2 · Red Author — ${s.currentFinding.name} (attempt ${attempt}/${maxAttempts})`);
    }
    if (attempt === 1) {
      s.status(`  [Role 2 · Red Author] (${s.findingIndex + 1}/${s.remediableQueue.length}) ${s.currentFinding.name} @ ${s.currentFinding.file}:${s.currentFinding.line}`);
    } else {
      s.status(`  [Role 2 · Red Author] Retry ${attempt}/${maxAttempts} for ${s.currentFinding.name}...`);
    }
    const redPick = pickRoleModel(s, 'red', attempt);
    const escalations = noteEscalation(s, 'red', redPick);
    try {
      const redDraft = await runRedAuthor({
        finding: s.currentFinding,
        targetSource: sanitizeSourceForTriage(s.originalSource),
        runtime: s.runtime,
        packageDir: s.packageDir,
        existingPatterns: s.existingPatterns,
        feedback: s.redFeedback,
        modelOpts: redPick.model ? { ...s.modelOpts, model: redPick.model } : s.modelOpts,
      });
      return {
        escalations,
        redAttempt: attempt,
        redDraft,
        redParseError: null,
        redSafetyBlocked: false,
        totalTokens: s.totalTokens + redDraft.tokensUsed,
      };
    } catch (err) {
      if (isSafetyFilterError(err)) {
        s.status(`    ⚠️  Provider safety filter blocked Red generation on ${s.currentFinding.file} (403) — skipping`);
        return { redAttempt: attempt, redSafetyBlocked: true };
      }
      if (attempt < maxAttempts) {
        return {
          redAttempt: attempt,
          redDraft: { testFile: '', testContent: '' },
          redParseError: err.message,
        };
      }
      s.status(`    ⚠️  Red Author error on ${s.currentFinding.file} after ${attempt} attempt(s) (${err.message}) — skipping`);
      return { redAttempt: attempt, redSafetyBlocked: true };
    }
  });

  // 6. JS Hard RED Gate
  graph.addNode('verify_red', (s) => {
    const { redDraft, redAttempt, projectDir, runtime, spawnImpl, currentFinding } = s;
    const maxAttempts = s.maxAttempts || DEFAULT_MAX_ATTEMPTS;
    const history = s.redHistory || [];

    const failRed = (reason, { recordFailure = true } = {}) => {
      const nextHistory = [...history, `Attempt ${redAttempt}: ${String(reason).replace(/\s+/g, ' ').slice(0, 220)}`];
      if (redAttempt < maxAttempts) {
        return {
          redStatus: 'retry',
          redParseError: null,
          redHistory: nextHistory,
          redFeedback: formatAttemptFeedback(nextHistory, reason),
        };
      }
      s.status(`    ⚠️  Could not prove RED failure for ${currentFinding.name} after ${redAttempt} attempt(s) — leaving ${currentFinding.file} untouched.`);
      if (s.journal) s.journal.settle(currentFinding.file);
      return {
        redStatus: 'unproven',
        redHistory: nextHistory,
        patternsRecorded: recordFailure
          ? recordOutcomeInPatterns(s, 'unproven-red', {
              failureGate: `RED gate failed after ${redAttempt} attempt(s): ${String(reason).slice(0, 400)}`,
              testContent: redDraft?.testContent || '',
            })
          : s.patternsRecorded,
        remediations: [...s.remediations, { file: currentFinding.file, name: currentFinding.name, status: 'unproven-red' }],
      };
    };

    if (s.redSafetyBlocked || !redDraft) {
      if (s.journal) s.journal.settle(currentFinding.file);
      return {
        redStatus: 'unproven',
        remediations: [...s.remediations, { file: currentFinding.file, name: currentFinding.name, status: 'skipped-safety-filter' }],
      };
    }
    if (s.redParseError) {
      return failRed(`Previous output could not be parsed (${s.redParseError}). Wrap the test file inside <test_file path="...">...</test_file>.`);
    }
    const intCheck = checkDiffIntegrity({}, {}, redDraft.testContent);
    if (!intCheck.ok) {
      return failRed(`Integrity check rejected test (${intCheck.violations.join(', ')}). Include real assertions without .skip.`, { recordFailure: false });
    }

    let testAbs;
    try { testAbs = safePath(redDraft.testFile, projectDir); } catch (e) {
      return failRed(e.message, { recordFailure: false });
    }

    const ownTest = s.ownTestFiles && s.ownTestFiles.includes(redDraft.testFile);
    if (!ownTest && fs.existsSync(testAbs)) {
      return failRed(`${redDraft.testFile} already exists in the project. Write the regression test to a NEW file path such as ${path.posix.join(runtime.testDir, `tdd-${slugifyFinding(currentFinding)}-${redAttempt}${runtime.ext}`)}.`, { recordFailure: false });
    }
    if (s.journal) s.journal.noteTest(currentFinding.file, redDraft.testFile, false);
    fs.mkdirSync(path.dirname(testAbs), { recursive: true });
    fs.writeFileSync(testAbs, redDraft.testContent, 'utf8');

    const redRun = runSingleTest(projectDir, runtime, redDraft.testFile, spawnImpl);
    if (!redRun.ok) {
      if (/Cannot find module|ENOENT|SyntaxError|MODULE_NOT_FOUND|ImportPrefixMissing/.test(redRun.output) && !/fs is not defined/.test(redRun.output)) {
        fs.rmSync(testAbs, { force: true });
        return failRed(`Your test threw a file-path/import/syntax error instead of failing an assertion:\n${redRun.output}\nUse the exact relative path given in the system prompt.`);
      }
      s.status(`    ❌ RED confirmed (${redDraft.testFile} failed on unpatched baseline)`);
      return { redStatus: 'confirmed', testAbs, redFailureOutput: redRun.output };
    }

    // Passed on unpatched baseline -> delete test & retry or mark unproven
    fs.rmSync(testAbs, { force: true });
    return failRed('Your test PASSED (exit 0) against the unpatched vulnerable file. Tighten the assertion so it FAILS on the current code.');
  });

  // 7. Role 3 — Green Patcher
  graph.addNode('green_patcher', async (s) => {
    const attempt = s.greenAttempt + 1;
    const maxAttempts = s.maxAttempts || DEFAULT_MAX_ATTEMPTS;
    if (s.ui) {
      s.ui.info(`Role 3 · Green Patcher — ${s.currentFinding.file} (attempt ${attempt}/${maxAttempts})`);
    }
    if (attempt === 1) {
      s.status(`  [Role 3 · Green Patcher] Patching ${s.currentFinding.file}...`);
    } else {
      s.status(`  [Role 3 · Green Patcher] Retry ${attempt}/${maxAttempts} for ${s.currentFinding.file}...`);
    }
    const greenPick = pickRoleModel(s, 'green', attempt);
    const escalations = noteEscalation(s, 'green', greenPick);
    try {
      const greenDraft = await runGreenPatcher({
        finding: s.currentFinding,
        targetSource: s.originalSource,
        testFile: s.redDraft.testFile,
        testContent: s.redDraft.testContent,
        redOutput: s.redFailureOutput,
        packageDir: s.packageDir,
        existingPatterns: s.existingPatterns,
        feedback: s.greenFeedback,
        modelOpts: greenPick.model ? { ...s.modelOpts, model: greenPick.model } : s.modelOpts,
      });
      return {
        escalations,
        greenAttempt: attempt,
        greenDraft,
        greenSafetyBlocked: false,
        totalTokens: s.totalTokens + greenDraft.tokensUsed,
      };
    } catch (err) {
      if (isSafetyFilterError(err)) {
        s.status(`    ⚠️  Provider safety filter blocked Green patch on ${s.currentFinding.file} (403) — rolling back`);
        return {
          greenAttempt: maxAttempts,
          greenDraft: { patchedContent: '' },
          greenSafetyBlocked: true,
        };
      }
      s.status(`    ⚠️  Green Patcher format error (attempt ${attempt}/${maxAttempts}): ${err.message}`);
      return {
        greenAttempt: attempt,
        greenDraft: { patchedContent: '' },
        greenFeedback: `Your response could not be parsed (${err.message}). Return ONLY <patched_file>...complete updated file...</patched_file>.`,
      };
    }
  });

  // 8. JS Hard GREEN Gate
  graph.addNode('verify_green', (s) => {
    const { greenDraft, greenAttempt, currentFinding, originalSource, redDraft, targetAbs, projectDir, runtime, spawnImpl } = s;
    const maxAttempts = s.maxAttempts || DEFAULT_MAX_ATTEMPTS;
    const history = s.greenHistory || [];

    const failGreen = (reason, attemptedContent = '') => {
      const patchSnippet = attemptedContent
        ? extractChangedSnippet(originalSource, attemptedContent, currentFinding.line).slice(0, 500)
        : '';
      const nextHistory = [
        ...history,
        {
          attempt: greenAttempt,
          reason: String(reason).replace(/\s+/g, ' ').slice(0, 260),
          patchSnippet,
          rawPatch: attemptedContent || '',
        },
      ];
      if (greenAttempt < maxAttempts) {
        return {
          greenStatus: 'retry',
          greenHistory: nextHistory,
          greenFeedback: formatAttemptFeedback(nextHistory, reason),
        };
      }
      return {
        greenStatus: 'failed',
        greenHistory: nextHistory,
        greenFeedback: reason,
      };
    };

    if (s.greenSafetyBlocked) {
      return { greenStatus: 'failed' };
    }

    if (!greenDraft.patchedContent.trim()) {
      return failGreen(s.greenFeedback || 'patchedContent was empty. Return the complete updated file content.');
    }

    const dup = history.find(h => h && h.rawPatch && h.rawPatch === greenDraft.patchedContent);
    if (dup) {
      return failGreen(
        `Duplicate patch: identical to Attempt ${dup.attempt}, which already failed (${dup.reason}). You MUST produce a materially different patch.`,
        greenDraft.patchedContent
      );
    }

    const intCheck = checkDiffIntegrity(
      { [currentFinding.file]: originalSource },
      { [currentFinding.file]: greenDraft.patchedContent },
      redDraft.testContent
    );
    if (!intCheck.ok) {
      return failGreen(`Integrity violation (${intCheck.violations.join(', ')}). Do not add empty catch {} or suppression comments.`, greenDraft.patchedContent);
    }

    fs.writeFileSync(targetAbs, greenDraft.patchedContent, 'utf8');
    const greenRun = runSingleTest(projectDir, runtime, redDraft.testFile, spawnImpl);

    if (greenRun.ok && s.regression && s.regression.enforce) {
      const suite = runProjectSuite(projectDir, runtime, { spawnImpl, timeoutMs: s.suiteTimeoutMs });
      if (!suite.skipped && !suite.ok) {
        s.status(`    ❌ Regression gate: ${suite.label} was green before this patch and fails after it`);
        return failGreen(
          `The regression test passed, but your patch broke the project's existing test suite (${suite.label}, exit ${suite.exitCode}). Keep existing behavior intact. Suite output tail:\n${suite.output.slice(-900)}`,
          greenDraft.patchedContent
        );
      }
    }

    if (greenRun.ok) {
      const residual = staticResidual(originalSource, greenDraft.patchedContent, currentFinding.line);
      const verification = {
        redTest: 'passed',
        suite: s.regression && s.regression.enforce ? 'passed' : 'not-enforced',
        staticResidual: residual,
      };
      if (residual.length > 0) {
        s.status(`    🔎 Needs review: static rule(s) still match near ${currentFinding.file}:${currentFinding.line} after the patch (${residual.join(', ')})`);
      }
      if (s.journal) s.journal.settle(currentFinding.file);
      s.status(`    ✅ GREEN confirmed (${redDraft.testFile} passed after patching ${currentFinding.file} on attempt ${greenAttempt}/${maxAttempts})`);
      return {
        greenStatus: 'confirmed',
        ownTestFiles: [...(s.ownTestFiles || []), redDraft.testFile],
        patternsRecorded: recordOutcomeInPatterns(s, 'verified', {
          patchedContent: greenDraft.patchedContent,
          testContent: redDraft.testContent,
        }),
        remediations: [...s.remediations, {
          file: currentFinding.file,
          testFile: redDraft.testFile,
          name: currentFinding.name,
          status: residual.length > 0 ? 'fixed-needs-review' : 'fixed',
          attempts: greenAttempt,
          verification,
        }],
      };
    }

    return failGreen(`Test ${redDraft.testFile} still failed after your patch:\n${greenRun.output}`, greenDraft.patchedContent);
  });

  // 9. Byte-for-byte Rollback Node
  graph.addNode('rollback_finding', (s) => {
    fs.writeFileSync(s.targetAbs, s.originalSource, 'utf8');
    if (s.testAbs) fs.rmSync(s.testAbs, { force: true });
    if (s.journal) s.journal.settle(s.currentFinding.file);
    const failedApproaches = (s.greenHistory || [])
      .filter(h => h && typeof h === 'object')
      .map(h => `Attempt ${h.attempt}: ${h.reason}${h.patchSnippet ? ` | patch: ${h.patchSnippet.replace(/\s+/g, ' ').slice(0, 160)}` : ''}`)
      .join('\n');
    s.status(`    ↩️  GREEN failed — rolled back ${s.currentFinding.file} cleanly.`);
    return {
      patternsRecorded: s.greenSafetyBlocked
        ? s.patternsRecorded
        : recordOutcomeInPatterns(s, 'rolled-back', {
            failureGate: `GREEN gate failed after ${s.greenAttempt || s.maxAttempts || DEFAULT_MAX_ATTEMPTS} attempt(s): ${(s.greenFeedback || 'patch did not pass regression test').slice(0, 400)}`,
            testContent: s.redDraft?.testContent || '',
            failedApproaches,
          }),
      remediations: [...s.remediations, {
        file: s.currentFinding.file,
        name: s.currentFinding.name,
        status: 'rolled-back',
        attempts: s.greenAttempt || 0,
      }],
    };
  });

  // 10. Advance to next finding
  graph.addNode('next_finding', (s) => {
    // Every branch settles its own entry; this only catches skip paths.
    if (s.journal && s.currentFinding) s.journal.settle(s.currentFinding.file);
    return { findingIndex: s.findingIndex + 1 };
  });

  // 11. Finalize output report
  graph.addNode('finalize_report', async (s) => {
    if (s.ui) await s.ui.finish();
    if (s.isText && s.allowWrites && s.remediations.length > 0) {
      s.log('Phase 2 & 3 — Remediation Ledger (current branch working tree)');
      for (const r of s.remediations) {
        const badge = r.status === 'fixed' ? '✅ FIXED'
          : r.status === 'fixed-needs-review' ? '🔎 FIXED, REVIEW STATIC MATCH'
          : r.status === 'rolled-back' ? '↩️  ROLLED BACK'
          : `ℹ️  ${r.status.toUpperCase()}`;
        s.log(`  • ${badge} — ${r.name} (${r.file}${r.testFile ? ' + ' + r.testFile : ''})`);
      }
      if (s.patternsDir && (s.patternsRecorded.verified > 0 || s.patternsRecorded.failures > 0)) {
        s.log(`  📚 tdd-patterns updated: +${s.patternsRecorded.verified} verified pattern(s), +${s.patternsRecorded.failures} failure case(s) → ${s.patternsDir}`);
      }
      s.log('');
    }
    return {};
  });

  // ── Edges & Conditional Routers ─────────────────────────────────────────────
  graph.addEdge(START, 'queue_files');

  graph.addConditionalEdges('queue_files', (s) => (s.batches.length > 0 ? 'triage' : 'empty'), {
    triage: 'triage_batch',
    empty:  'dedupe_and_rank',
  });

  graph.addConditionalEdges('triage_batch', (s) => (s.batchIndex < s.batches.length ? 'more_batches' : 'done_batches'), {
    more_batches: 'triage_batch',
    done_batches: 'dedupe_and_rank',
  });

  graph.addConditionalEdges('dedupe_and_rank', (s) => (s.allowWrites && s.remediableQueue.length > 0 ? 'remediate' : 'report'), {
    remediate: 'prepare_finding',
    report:    'finalize_report',
  });

  graph.addConditionalEdges('prepare_finding', (s) => (s.skipCurrentFinding ? 'skip' : 'red'), {
    skip: 'next_finding',
    red:  'red_author',
  });

  graph.addEdge('red_author', 'verify_red');

  graph.addConditionalEdges('verify_red', (s) => s.redStatus, {
    retry:     'red_author',
    confirmed: 'green_patcher',
    unproven:  'next_finding',
  });

  graph.addEdge('green_patcher', 'verify_green');

  graph.addConditionalEdges('verify_green', (s) => s.greenStatus, {
    retry:     'green_patcher',
    confirmed: 'next_finding',
    failed:    'rollback_finding',
  });

  graph.addEdge('rollback_finding', 'next_finding');

  graph.addConditionalEdges('next_finding', (s) => (s.findingIndex < s.remediableQueue.length ? 'more' : 'done'), {
    more: 'prepare_finding',
    done: 'finalize_report',
  });

  graph.addEdge('finalize_report', END);

  return graph.compile();
}

const _COMPILED_AUDIT_GRAPH = buildAuditGraph();

async function runManagedPipeline({
  projectDir,
  packageDir = path.join(__dirname, '..'),
  patternsDir = null,
  provider,
  apiKey,
  model,
  greenModel = null,
  escalationModel = null,
  regressionGate = null,
  baseUrl = null,
  ignore = [],
  allowWrites = false,
  maxRemediations = 5,
  maxAttempts = null,
  outputFormat = 'text',
  quiet = false,
  noTui = false,
  fetchImpl = fetch,
  spawnImpl = spawnSync,
} = {}) {
  if (!provider) throw new Error('No provider specified. Use --preset or --provider.');
  if (!apiKey) throw new Error('No API key found. Set your key in env or pass --api-key.');

  const t0 = Date.now();
  const isText = outputFormat === 'text' && !quiet;
  const ui = await createInkReporter({ stream: process.stderr, quiet: !isText, noTui });
  const log = isText ? (...a) => ui.status(a.join(' ')) : () => {};
  const status = isText ? (msg) => ui.status(msg) : () => {};

  const policy = loadPolicy(packageDir);
  const resolvedMaxAttempts = Number.isFinite(Number(maxAttempts)) && Number(maxAttempts) >= 1
    ? Math.floor(Number(maxAttempts))
    : loadDefaultMaxAttempts(packageDir);
  const regressionGateEnabled = typeof regressionGate === 'boolean'
    ? regressionGate
    : policy.rollbackOnRegression !== false;
  const resolvedEscalationModel = escalationModel || policy.escalationModel || null;
  const suiteTimeoutMs = Number(policy.suiteTimeoutMs) > 0 ? Number(policy.suiteTimeoutMs) : DEFAULT_SUITE_TIMEOUT_MS;

  // External state: the journal on disk, not graph memory, decides what to undo.
  let journal = null;
  let recovered = [];
  if (allowWrites) {
    const rec = recoverInflight(projectDir);
    recovered = rec.recovered.filter(r => r.restored || r.removedTest);
    journal = openJournal(projectDir);
  }
  const resolvedGreenModel = greenModel || (provider === 'grok' ? 'grok-4.5' : model);
  const modeLabel = allowWrites ? 'stategraph-3-role+writes' : 'stategraph-3-role (read-only)';
  const providerDisplay = resolvedGreenModel && resolvedGreenModel !== model
    ? `${provider} (${model || 'default'}, green: ${resolvedGreenModel})`
    : `${provider}${model ? ` (${model})` : ''}`;

  ui.banner({
    title: 'TDD-AUDIT',
    version,
    subtitle: 'AI Security Remediation Pipeline',
    fields: [
      [['Provider', providerDisplay], ['Mode', modeLabel]],
      [['Target', path.basename(path.resolve(projectDir))], ['Max Attempts', resolvedMaxAttempts]],
    ],
  });

  if (recovered.length > 0) {
    status(`  ↩️  Recovered ${recovered.length} file(s) left half-patched by an interrupted run: ${recovered.map(r => r.file).join(', ')}`);
  }
  if (resolvedEscalationModel) {
    status(`  ⬆️  Escalation model: ${resolvedEscalationModel} (after ${policy.escalateAfterFailedAttempts ?? 1} failed attempt(s) or known-hard classes)`);
  }

  const maxSteps = Math.max(250, maxRemediations * (6 * resolvedMaxAttempts + 10) + 100);

  // Interrupts restore synchronously from the journal before exiting.
  const onSignal = (sig) => {
    if (journal) {
      const undone = journal.restoreAll().filter(r => r.restored || r.removedTest);
      journal.close();
      process.stderr.write(`\n↩️  ${sig}: restored ${undone.length} in-flight file(s) before exit.\n`);
    }
    process.exit(sig === 'SIGINT' ? 130 : 143);
  };
  if (journal) {
    process.once('SIGINT', onSignal);
    process.once('SIGTERM', onSignal);
  }

  let finalState;
  try {
    finalState = await _COMPILED_AUDIT_GRAPH.invoke({
      projectDir,
      packageDir,
      patternsDir,
      ignore,
      allowWrites,
      maxRemediations,
      maxAttempts: resolvedMaxAttempts,
      greenModel: resolvedGreenModel,
      escalationModel: resolvedEscalationModel,
      escalateAfterFailedAttempts: policy.escalateAfterFailedAttempts ?? 1,
      regressionGateEnabled,
      suiteTimeoutMs,
      journal,
      escalations: [],
      ownTestFiles: [],
      isText,
      ui,
      log,
      status,
      spawnImpl,
      modelOpts: { provider, baseUrl, apiKey, model, fetchImpl },
    }, { maxSteps });
  } catch (err) {
    if (journal) {
      const undone = journal.restoreAll().filter(r => r.restored || r.removedTest);
      if (undone.length > 0) status(`  ↩️  Pipeline error: restored ${undone.map(r => r.file).join(', ')} before exiting.`);
    }
    throw err;
  } finally {
    if (journal) {
      process.removeListener('SIGINT', onSignal);
      process.removeListener('SIGTERM', onSignal);
      if (journal.pending().length > 0) journal.restoreAll();
      journal.close();
    }
  }

  const envelope = {
    version,
    provider,
    model: model || null,
    mode: allowWrites ? 'stategraph-3-role+writes' : 'stategraph-3-role',
    runtime: finalState.runtime.runner,
    filesAudited: finalState.queuedFiles,
    summary: finalState.summary,
    findings: finalState.findings,
    remediations: finalState.remediations,
    patternsRecorded: finalState.patternsRecorded,
    verification: {
      regressionGate: {
        enforced: !!(finalState.regression && finalState.regression.enforce),
        reason: (finalState.regression && finalState.regression.reason) || 'not evaluated',
      },
      recoveredFromInterruptedRun: recovered.map(r => r.file),
    },
    escalations: (finalState.escalations || []).map(({ key, ...rest }) => rest),
    totalTokens: finalState.totalTokens,
    graphTrace: finalState.__trace.map(t => `${t.node}->${t.next}`),
    scannedAt: new Date().toISOString(),
  };

  if (outputFormat === 'json') {
    console.log(JSON.stringify(envelope, null, 2));
  } else if (outputFormat === 'sarif') {
    console.log(JSON.stringify(toSarif(finalState.findings, projectDir), null, 2));
  }

  if (isText) {
    const fixed = finalState.remediations.filter(r => r.status === 'fixed' || r.status === 'fixed-needs-review').length;
    const rolledBack = finalState.remediations.filter(r => r.status === 'rolled-back').length;
    const summaryBox = renderSummaryBox({
      title: 'Pipeline Complete',
      rows: [
        ['Findings', `${finalState.findings.length} total (C:${finalState.summary.CRITICAL || 0} H:${finalState.summary.HIGH || 0} M:${finalState.summary.MEDIUM || 0} L:${finalState.summary.LOW || 0})`],
        allowWrites ? ['Remediations', `${fixed} fixed, ${rolledBack} rolled back`] : null,
        finalState.patternsRecorded?.verified ? ['Training Data', `+${finalState.patternsRecorded.verified} verified pattern(s) saved`] : null,
        ['Usage', `${formatTokens(finalState.totalTokens)} · ${finalState.__trace.length} steps · ${formatDuration(Date.now() - t0)}`],
      ].filter(Boolean),
    });
    process.stderr.write(summaryBox + '\n');
  }

  return envelope;
}

module.exports = {
  buildAuditGraph,
  runManagedPipeline,
  pickRoleModel,
  failureHintsFor,
  loadPolicy,
  buildAuditQueue,
  detectPipelineRuntime,
  runSingleTest,
  callRoleModel,
  validateBaseUrl,
  sanitizeSourceForTriage,
  parseRedTestResponse,
  parsePatchedFileResponse,
  recordOutcomeInPatterns,
};
