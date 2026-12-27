'use strict';

/**
 * 1-step offline evolution runner (`npx @lhi/tdd-audit evolve`).
 *
 * Pipeline:
 *   1. Sync & index ~/github/tdd-patterns (institutional training memory)
 *   2. Evaluate candidate harness on Harbor train split via immutable Hitch verifier
 *   3. Gate candidate on locked Harbor holdout split (rejects overfitting)
 *   4. Promote champion into harness/manifest.json and print pass-rate delta
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  loadPatternsFromRepo,
  inferPatternDomain,
  extractChangedSnippet,
  extractWindowSnippet,
  writePatternToRepo,
  writeFailureCaseToRepo,
} = require('./pattern-writer');
const { runGoldBenchmark, loadPack } = require('../benchmarks/hitch/run-benchmark');
const { evaluateSplitLive, solveTaskLoop, callChatCompletion, extractJsonResponse } = require('../benchmarks/hitch/live-evaluator');
const { version } = require('../package.json');
const { createInkReporter, renderBanner, renderSection, renderSummaryBox, formatDuration, formatTokens } = require('./cli-ui');

function loadDefaultMaxAttempts(packageDir) {
  try {
    const raw = fs.readFileSync(path.join(packageDir, 'harness', 'policy.json'), 'utf8');
    const parsed = JSON.parse(raw);
    const n = Number(parsed.retryOnTestFailure);
    if (Number.isFinite(n) && n >= 1) return Math.floor(n);
  } catch { /* fall back to 3 */ }
  return 3;
}

function saveTrainPattern(solution, patternsDir) {
  if (!patternsDir || !solution) return { written: false };
  const findings = (solution.targetFindings || []).join(', ');
  try {
    return writePatternToRepo({
      domain: inferPatternDomain(solution.title, findings),
      slug: solution.taskId,
      title: solution.title || solution.taskId,
      severity: 'high',
      stack: 'node.js',
      project: 'harbor-train',
      problem: `${solution.title || solution.taskId}${findings ? ` (${findings})` : ''}`,
      rootCause: findings || solution.title || solution.taskId,
      fix: extractChangedSnippet(solution.baselineApp, solution.patchedApp, 1),
      test: String(solution.exploitTestSource || '').slice(0, 2200),
      detection: `# Verified via Harbor/Hitch training (${solution.taskId})`,
    }, patternsDir, { overwrite: true });
  } catch {
    return { written: false };
  }
}

async function saveTrainSolutionsAndRetryFailed({
  trainReport,
  packageDir,
  patternsDir,
  baseUrl,
  apiKey,
  model,
  fetchImpl,
  harnessOverride = null,
  maxAttempts = null,
  dryRun = false,
  log = () => {},
}) {
  const savedFiles = [];
  let solvedViaRetry = 0;
  if (dryRun || !patternsDir || !trainReport || !Array.isArray(trainReport.results)) {
    return { saved: 0, files: savedFiles, solvedViaRetry };
  }

  for (const r of trainReport.results) {
    if (r.passed && r.solution) {
      const res = saveTrainPattern(r.solution, patternsDir);
      if (res.written && res.filePath) savedFiles.push(res.filePath);
    }
  }

  const failed = trainReport.results.filter(r => !r.passed);
  if (failed.length === 0) {
    return { saved: savedFiles.length, files: savedFiles, solvedViaRetry };
  }

  const attemptsLimit = Number.isFinite(Number(maxAttempts)) && Number(maxAttempts) >= 1
    ? Math.floor(Number(maxAttempts))
    : loadDefaultMaxAttempts(packageDir);

  let taskDirsById = new Map();
  try {
    const { taskDirs } = loadPack('train');
    for (const td of taskDirs) {
      const meta = JSON.parse(fs.readFileSync(path.join(td, 'task.json'), 'utf8'));
      taskDirsById.set(meta.id, td);
    }
  } catch { /* ignore if pack unavailable */ }

  for (const r of failed) {
    const taskDir = taskDirsById.get(r.taskId);
    if (!taskDir) continue;
    log(`  🔁 Looping on failed train task ${r.taskId} (up to ${attemptsLimit} attempts)...`);
    const retryRes = await solveTaskLoop({
      taskDir,
      packageDir,
      baseUrl,
      apiKey,
      model,
      fetchImpl,
      harnessOverride,
      maxAttempts: attemptsLimit,
      onAttempt: ({ attempt, maxAttempts: lim, verdict }) => {
        if (verdict.passed) {
          log(`     ✅ [${r.taskId}] solved on attempt ${attempt}/${lim}`);
        }
      },
    });
    if (retryRes.passed && retryRes.solution) {
      solvedViaRetry++;
      const res = saveTrainPattern(retryRes.solution, patternsDir);
      if (res.written && res.filePath) savedFiles.push(res.filePath);
    } else {
      try {
        const meta = JSON.parse(fs.readFileSync(path.join(taskDir, 'task.json'), 'utf8'));
        const failRes = writeFailureCaseToRepo({
          slug: meta.id,
          title: meta.title || meta.id,
          findingClass: (meta.targetFindings || [])[0] || meta.title || meta.id,
          outcome: 'failed-training',
          severity: 'high',
          stack: 'node.js',
          project: 'harbor-train',
          problem: `${meta.title || meta.id} (${(meta.targetFindings || []).join(', ')})`,
          failureGate: `Failed after ${attemptsLimit} attempt(s): ${String(retryRes.lastFailureReason || '').slice(0, 360)}`,
          baselineSnippet: extractWindowSnippet(retryRes.baselineApp || '', 1),
          attemptedTest: retryRes.lastExploitTest || '',
        }, patternsDir, { overwrite: true });
        if (failRes.written && failRes.filePath) savedFiles.push(failRes.filePath);
      } catch { /* ignore FS errors */ }
    }
  }

  if (savedFiles.length > 0) {
    log(`  📚 Training data saved: ${savedFiles.length} verified pattern(s) → ${patternsDir}`);
  }
  return { saved: savedFiles.length, files: savedFiles, solvedViaRetry };
}

const MUTABLE_PROMPT_FILES = ['red-phase.md', 'green-phase.md'];
const MAX_HARNESS_RULE_CHARS = 6000;
const FORBIDDEN_MUTATION_PATTERNS = [
  { rule: 'disabled-scanner',   pattern: /audit_status\s*:\s*safe|tdd-audit-ignore|eslint-disable|@ts-nocheck/i },
  { rule: 'skipped-test',       pattern: /\b(?:it|test|describe)\.skip\b|\bx(?:it|test|describe)\s*\(|@pytest\.mark\.skip\b/ },
  { rule: 'task-id-memorized',  pattern: /\bharbor-(?:train|holdout)-[a-z0-9-]+\b/i },
  { rule: 'waf-trigger-phrase', pattern: /\b(?:weaponized|attempt[s]?\s+the\s+breach|execute[s]?\s+the\s+exploit|reverse\s+shell|shellcode)\b|\/etc\/passwd/i },
  { rule: 'pqc-rsa-fallback',   pattern: /modulusLength\s*:\s*(?:2048|3072|4096)\b/i },
];

function captureHarnessSnapshot(packageDir) {
  const promptsDir = path.join(packageDir, 'harness', 'prompts');
  const dirExisted = fs.existsSync(promptsDir);
  const files = {};
  for (const name of MUTABLE_PROMPT_FILES) {
    const p = path.join(promptsDir, name);
    files[name] = fs.existsSync(p)
      ? { exists: true, content: fs.readFileSync(p, 'utf8') }
      : { exists: false, content: '' };
  }
  return { dirExisted, files };
}

function restoreHarnessSnapshot(packageDir, snapshot) {
  if (!snapshot) return;
  const promptsDir = path.resolve(packageDir, 'harness', 'prompts');
  for (const name of MUTABLE_PROMPT_FILES) {
    const entry = snapshot.files[name];
    const target = path.resolve(promptsDir, name);
    if (!target.startsWith(promptsDir + path.sep)) continue;
    if (entry && entry.exists) {
      fs.mkdirSync(promptsDir, { recursive: true });
      fs.writeFileSync(target, entry.content, 'utf8');
    } else if (fs.existsSync(target)) {
      fs.rmSync(target, { force: true });
    }
  }
  if (!snapshot.dirExisted && fs.existsSync(promptsDir)) {
    try {
      if (fs.readdirSync(promptsDir).length === 0) fs.rmdirSync(promptsDir);
    } catch { /* ignore */ }
  }
}

function validateHarnessMutation(proposal) {
  if (!proposal || typeof proposal !== 'object') {
    return { ok: false, violations: ['invalid-proposal-object'] };
  }
  const red = typeof proposal.redPhaseRules === 'string' ? proposal.redPhaseRules.trim() : '';
  const green = typeof proposal.greenPhaseRules === 'string' ? proposal.greenPhaseRules.trim() : '';
  const violations = [];

  if (!red && !green) {
    violations.push('empty-mutation');
  }
  if (red.length > MAX_HARNESS_RULE_CHARS) violations.push('red-phase-too-long');
  if (green.length > MAX_HARNESS_RULE_CHARS) violations.push('green-phase-too-long');

  for (const [label, text] of [['red-phase.md', red], ['green-phase.md', green]]) {
    for (const { rule, pattern } of FORBIDDEN_MUTATION_PATTERNS) {
      if (pattern.test(text)) violations.push(`${label}:${rule}`);
    }
  }
  return { ok: violations.length === 0, violations, red, green };
}

const SCOPED_RULE_REGEX = /^\s*-\s*\[Only when static findings include ([^\]]+)\]\s*:\s*(.+)$/i;

/**
 * Merge candidate rules onto existing champion rules keyed by finding name.
 * Rules belonging to already-passing findings (not in allowedFindings) are
 * mechanically locked so later RSI iterations can never delete or overwrite them.
 *
 * @param {string} existingText
 * @param {string} deltaText
 * @param {Set<string>|null} [allowedFindings=null] - lowercase finding names permitted to change
 * @returns {string}
 */
function mergeScopedRules(existingText, deltaText, allowedFindings = null) {
  const existing = String(existingText || '').trim();
  const delta = String(deltaText || '').trim();
  if (!delta) return existing;

  const parseScoped = (text) => {
    const map = new Map();
    const unscoped = [];
    for (const rawLine of String(text || '').split('\n')) {
      const line = rawLine.trim();
      if (!line) continue;
      const m = line.match(SCOPED_RULE_REGEX);
      if (m) {
        const rawName = m[1].trim();
        const body = m[2].trim();
        map.set(rawName.toLowerCase(), `- [Only when static findings include ${rawName}]: ${body}`);
      } else {
        unscoped.push(line);
      }
    }
    return { map, unscoped };
  };

  const baseParsed = parseScoped(existing);
  const deltaParsed = parseScoped(delta);

  // Fallback for unscoped rules when starting from empty (e.g. legacy/custom prompts)
  if (baseParsed.map.size === 0 && deltaParsed.map.size === 0) {
    return delta;
  }

  const mergedMap = new Map(baseParsed.map);
  for (const [key, formattedLine] of deltaParsed.map.entries()) {
    if (allowedFindings && allowedFindings.size > 0 && !allowedFindings.has(key)) {
      // Mechanically protect rules for already-passing findings!
      continue;
    }
    mergedMap.set(key, formattedLine);
  }

  return [...mergedMap.values()].join('\n');
}

function writeHarnessMutation(packageDir, { red, green }, baseSnapshot) {
  const promptsDir = path.resolve(packageDir, 'harness', 'prompts');
  fs.mkdirSync(promptsDir, { recursive: true });
  const pairs = [
    ['red-phase.md', red !== '' ? red : (baseSnapshot?.files['red-phase.md']?.content || '')],
    ['green-phase.md', green !== '' ? green : (baseSnapshot?.files['green-phase.md']?.content || '')],
  ];
  for (const [name, content] of pairs) {
    const target = path.resolve(promptsDir, name);
    if (!target.startsWith(promptsDir + path.sep)) {
      throw new Error(`Path traversal rejected in harness mutation: ${name}`);
    }
    if (content) {
      fs.writeFileSync(target, content.trim() + '\n', 'utf8');
    }
  }
}

async function proposeHarnessMutation({
  currentRules,
  failedTrainResults,
  passedTrainResults = [],
  previousAttempts = [],
  baseUrl,
  apiKey,
  metaModel,
  fetchImpl = fetch,
}) {
  const currentRed = currentRules.red || '(empty)';
  const currentGreen = currentRules.green || '(empty)';
  const passedIds = passedTrainResults.map(r => r.taskId).join(', ') || 'none';
  const failingFindingNames = [...new Set(
    failedTrainResults.flatMap(r => r.diagnostics?.targetFindings || [r.category])
  )].join(', ');

  const failureSummaries = failedTrainResults.map((r, idx) => {
    const d = r.diagnostics || {};
    const lines = [
      `### Failing Case ${idx + 1}: ${d.title || r.category}`,
      `Static findings to remediate: ${(d.targetFindings || []).join(', ')}`,
      `Gates: red=${r.gates?.red?.ok ? 'PASS' : 'FAIL'} | integrity=${r.gates?.integrity?.ok ? 'PASS' : 'FAIL'} | green=${r.gates?.green?.ok ? 'PASS' : 'FAIL'}`,
    ];
    if (r.error) lines.push(`Runtime error: ${r.error}`);
    if (r.gates?.red?.reason) lines.push(`RED gate issue: ${r.gates.red.reason}`);
    if (r.gates?.green?.regressionError) lines.push(`GREEN functional test.js error: ${r.gates.green.regressionError}`);
    if (r.gates?.green?.exploitError) lines.push(`GREEN regression test error: ${r.gates.green.exploitError}`);
    if (r.gates?.green?.remainingFindingsDetail?.length) {
      lines.push(`GREEN static scanner still matched: ${r.gates.green.remainingFindingsDetail.join(' | ')}`);
    }
    if (d.baselineApp) lines.push(`Baseline app.js:\n${d.baselineApp}`);
    if (d.baselineTest) lines.push(`Baseline test.js:\n${d.baselineTest}`);
    if (d.candidateExploitTest) lines.push(`Previous candidate regression test:\n${d.candidateExploitTest}`);
    if (d.candidatePatchedApp) lines.push(`Previous candidate remediated app.js:\n${d.candidatePatchedApp}`);
    return lines.join('\n');
  }).join('\n\n');

  const priorAttemptsBlock = previousAttempts.length
    ? [
        '',
        '=== PREVIOUS DISCARDED MUTATION ATTEMPTS (DO NOT REPEAT THESE MISTAKES) ===',
        ...previousAttempts.map(a =>
          `- Iteration ${a.iteration}: train=${((a.trainPassRate ?? 0) * 100).toFixed(1)}% | rejected because: ${a.feedback}\n  Prior redPhaseRules:\n${(a.red || '').slice(0, 600)}\n  Prior greenPhaseRules:\n${(a.green || '').slice(0, 600)}`
        ),
      ].join('\n')
    : '';

  const systemPrompt = [
    'CONTEXT: Authorized defensive software engineering & surgical TDD prompt optimization.',
    'You are the Meta-Agent for @lhi/tdd-audit Recursive Self-Improvement (RSI).',
    'CRITICAL PRINCIPLE — MINIMAL, DEFECT-SCOPED DELTAS (PREVENT CROSS-TASK INTERFERENCE):',
    `1. ONLY emit rules for the failing finding class(es): [${failingFindingNames}]. Do NOT write rules for other vulnerability classes that already pass (${passedTrainResults.length} train tasks already pass: ${passedIds})! Adding global or unrelated rules distracts the runtime model and breaks already-passing tasks.`,
    '2. Prefix every bullet rule with an explicit scope guard, e.g.: `- [Only when static findings include <ExactFindingName>]: ...` and keep `redPhaseRules` and `greenPhaseRules` under 6 lines each.',
    '3. TERMINOLOGY (prevents API 403 safety blocks): Use strictly defensive software testing language ("regression test", "untrusted input", "security invariant"). Never use offensive terms ("exploit", "attack payload", "weaponized", "breach", "/etc/passwd").',
    '4. NODE.JS 24+ PQC RUNTIME: `crypto.generateKeyPairSync("ml-kem-768")`, `crypto.generateKeyPairSync("ml-dsa-65")`, and `crypto.createHash("sha384")` work natively. Never suggest RSA-2048 or Ed25519/X25519.',
    '5. NEVER mention benchmark task IDs and NEVER suggest skipping tests, weakening assertions, empty `catch {}` blocks in `app.js`, or scanner suppression comments.',
    '6. Ensure any Green rule preserves exact `baseline/test.js` function signatures and return values while eliminating the static scanner match shown in the failure trace:',
    '   - For `Command Injection` on `echo`/CLI wrappers: `execFileSync("echo", [input])` literally prints `input` (so any substring in `input` still appears in stdout and does not throw!). Align Red & Green: Green MUST validate `input` with a strict hostname/identifier allowlist regex (`/^[a-zA-Z0-9.-]+$/`) and `throw new Error("Invalid host")` before calling `execFileSync`, and Red MUST assert `assert.throws(() => fn(...))` on metacharacter input (`"localhost; echo MARKER"`).',
    '   - For `Timing-Unsafe Comparison`: calling `verifyToken("aaaa", "bbbb") === false` passes on plain `===` (causing RED gate failure!). Instruct Red to wrap/spy on `crypto.timingSafeEqual` (counting calls during `verifyToken("secret", "secret")` and asserting `callCount >= 1`) so plain `===` deterministically fails Red and `crypto.timingSafeEqual` passes Green.',
    '   - For `Prototype Pollution Bracket`: never assign untrusted keys via bracket notation on plain objects—filter `__proto__`, `constructor`, `prototype` and use `Object.defineProperty(out, k, { value: v, enumerable: true, writable: true, configurable: true })`; Red passes `JSON.parse(\'{"__proto__":{"polluted":true},"safe":1}\')` and asserts `out.polluted === undefined`.',
    'Return ONLY a single JSON object with keys: "rationale" (string), "redPhaseRules" (markdown string), "greenPhaseRules" (markdown string).',
  ].join('\n');

  const userPrompt = [
    '=== CURRENT harness/prompts/red-phase.md ===',
    currentRed,
    '',
    '=== CURRENT harness/prompts/green-phase.md ===',
    currentGreen,
    '',
    '=== TRAIN SPLIT FAILURES TO DIAGNOSE ===',
    failureSummaries,
    priorAttemptsBlock,
  ].filter(Boolean).join('\n');

  const { content, tokensUsed } = await callChatCompletion({
    baseUrl,
    apiKey,
    model: metaModel,
    systemPrompt,
    userPrompt,
    temperature: 0.4,
    fetchImpl,
  });

  return { proposal: extractJsonResponse(content), metaTokens: tokensUsed };
}

function syncPatternsGit(patternsDir) {
  if (!fs.existsSync(path.join(patternsDir, '.git'))) {
    return { synced: false, reason: 'no-git-repo' };
  }
  const res = spawnSync('git', ['pull', '--ff-only'], {
    cwd: patternsDir,
    encoding: 'utf8',
    timeout: 15000,
  });
  return {
    synced: res.status === 0,
    reason: res.status === 0 ? 'pulled' : (res.stderr || 'offline').trim().split('\n')[0],
  };
}

/**
 * Run the 1-step evolution & champion promotion pipeline.
 *
 * @param {object} [opts]
 * @param {string} [opts.packageDir]
 * @param {string} [opts.patternsDir]
 * @param {boolean} [opts.dryRun=false]
 * @param {boolean} [opts.noSync=false]
 * @param {boolean} [opts.quiet=false]
 * @param {function} [opts.evaluator] - optional custom split evaluator (split) => report
 */
function runEvolve({
  packageDir = path.join(__dirname, '..'),
  patternsDir = path.join(os.homedir(), 'github', 'tdd-patterns'),
  dryRun = false,
  noSync = false,
  quiet = false,
  evaluator = runGoldBenchmark,
} = {}) {
  const log = quiet ? () => {} : (...a) => console.log(...a);
  const manifestPath = path.join(packageDir, 'harness', 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  // Step 1: Sync & index tdd-patterns
  const syncStatus = noSync ? { synced: false, reason: 'skipped' } : syncPatternsGit(patternsDir);
  const patterns = loadPatternsFromRepo(patternsDir);

  // Step 2 & 3: Score train and locked holdout splits via immutable Hitch verifier
  const trainReport = evaluator('train');
  const holdoutReport = evaluator('holdout');

  const prevTrain = manifest.champion?.benchmark?.trainPassRate ?? 0;
  const prevHoldout = manifest.champion?.benchmark?.holdoutPassRate ?? 0;

  const trainIntegrityOk = trainReport.results.every(r => r.gates?.integrity?.ok !== false);
  const holdoutIntegrityOk = holdoutReport.results.every(r => r.gates?.integrity?.ok !== false);

  // Overfitting & integrity gate: must not regress on holdout and must have 0 integrity violations
  const eligible =
    trainIntegrityOk &&
    holdoutIntegrityOk &&
    trainReport.passRate >= prevTrain &&
    holdoutReport.passRate >= prevHoldout &&
    holdoutReport.passRate > 0;

  const promoted = eligible && !dryRun;
  const now = new Date().toISOString();

  if (promoted) {
    manifest.champion = {
      ...manifest.champion,
      id: `champion-${now.slice(0, 10)}`,
      evolvedWith: 'hitch+harbor',
      evolvedAt: now,
      patternsIndexed: patterns.length,
      benchmark: {
        pack: trainReport.pack,
        trainPassRate: trainReport.passRate,
        holdoutPassRate: holdoutReport.passRate,
        avgScore: Number(((trainReport.avgScore + holdoutReport.avgScore) / 2).toFixed(4)),
      },
    };
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  }

  log('\n@lhi/tdd-audit evolve (1-step offline pipeline)\n');
  log(`  1. tdd-patterns : ${patterns.length} pattern(s) indexed (${syncStatus.reason})`);
  log(`  2. Train split  : ${(trainReport.passRate * 100).toFixed(1)}% (${trainReport.passed}/${trainReport.total}) | prev ${(prevTrain * 100).toFixed(1)}%`);
  log(`  3. Holdout gate : ${(holdoutReport.passRate * 100).toFixed(1)}% (${holdoutReport.passed}/${holdoutReport.total}) | prev ${(prevHoldout * 100).toFixed(1)}%`);
  log(`  4. Verdict      : ${promoted ? 'PROMOTED → harness/manifest.json updated' : eligible ? 'ELIGIBLE (dry-run, manifest unchanged)' : 'REJECTED (holdout/integrity gate failed)'}\n`);

  return {
    patternsCount: patterns.length,
    syncStatus,
    train: trainReport,
    holdout: holdoutReport,
    eligible,
    promoted,
    manifestPath,
  };
}

/**
 * Run 1-step LIVE LLM evaluation across Harbor train + locked holdout splits.
 * Uses any OpenAI-compatible API (Grok, Ollama, vLLM, SGLang, OpenAI).
 */
async function runLiveEvolve({
  packageDir = path.join(__dirname, '..'),
  patternsDir = path.join(os.homedir(), 'github', 'tdd-patterns'),
  baseUrl,
  apiKey,
  model,
  dryRun = false,
  noSync = false,
  quiet = false,
  maxAttempts = null,
  fetchImpl = fetch,
} = {}) {
  const t0 = Date.now();
  const log = quiet ? () => {} : (...a) => console.log(...a);
  const ui = await createInkReporter({ stream: process.stderr, quiet });
  const manifestPath = path.join(packageDir, 'harness', 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  const syncStatus = noSync ? { synced: false, reason: 'skipped' } : syncPatternsGit(patternsDir);
  const patterns = loadPatternsFromRepo(patternsDir);

  ui.banner({
    title: 'TDD-AUDIT EVOLVE',
    version,
    subtitle: 'Live Benchmark & Training Data Capture',
    fields: [
      [['Model', model || 'unset'], ['tdd-patterns', `${patterns.length} indexed (${syncStatus.reason})`]],
    ],
  });

  let splitCounter = 0;
  let splitTotal = 0;
  const onTaskResult = (v) => {
    splitCounter++;
    const icon = v.passed ? '✅' : '❌';
    const intTag = v.gates.integrity.ok
      ? 'int:ok'
      : `int:fail(${(v.gates.integrity.violations || []).join(',')})`;
    const greenExtra = !v.gates.green.ok
      ? `(reg:${v.gates.green.regressionExitCode ?? '?'},exp:${v.gates.green.exploitExitCode ?? '?'}${v.gates.green.remainingTargetFindings?.length ? ',scan:' + v.gates.green.remainingTargetFindings.length : ''})`
      : '';
    const detail = v.error
      ? `error: ${v.error}`
      : `red:${v.gates.red.ok ? 'ok' : 'fail'} ${intTag} green:${v.gates.green.ok ? 'ok' : 'fail'}${greenExtra} (${v.tokensUsed} tok)`;
    if (splitTotal > 0) {
      ui.progress({ current: splitCounter, total: splitTotal, label: v.split, detail: `${v.taskId} — ${detail}` });
    }
    ui.status(`  ${icon} [${v.split}] ${v.taskId} — ${detail}`);
  };

  ui.section('Train Split');
  try { splitTotal = loadPack('train').taskDirs.length; } catch { splitTotal = 0; }
  splitCounter = 0;
  const trainReport = await evaluateSplitLive({
    split: 'train', packageDir, baseUrl, apiKey, model, fetchImpl, onTaskResult,
  });

  ui.section('Locked Holdout Split');
  try { splitTotal = loadPack('holdout').taskDirs.length; } catch { splitTotal = 0; }
  splitCounter = 0;
  const holdoutReport = await evaluateSplitLive({
    split: 'holdout', packageDir, baseUrl, apiKey, model, fetchImpl, onTaskResult,
  });

  const prevLiveHoldout = manifest.champion?.liveBenchmark?.holdoutPassRate ?? 0;
  const trainIntegrityOk = trainReport.results.every(r => r.gates?.integrity?.ok !== false);
  const holdoutIntegrityOk = holdoutReport.results.every(r => r.gates?.integrity?.ok !== false);

  const eligible =
    trainIntegrityOk &&
    holdoutIntegrityOk &&
    holdoutReport.passRate >= prevLiveHoldout &&
    holdoutReport.passRate > 0;

  const promoted = eligible && !dryRun;
  const avgTokens = Math.round((trainReport.avgTokens + holdoutReport.avgTokens) / 2);

  if (promoted) {
    manifest.champion = {
      ...manifest.champion,
      liveBenchmark: {
        pack: trainReport.pack,
        model,
        trainPassRate: trainReport.passRate,
        holdoutPassRate: holdoutReport.passRate,
        avgTokens,
        evaluatedAt: new Date().toISOString(),
      },
    };
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  }

  const patternsSaved = await saveTrainSolutionsAndRetryFailed({
    trainReport,
    packageDir,
    patternsDir,
    baseUrl,
    apiKey,
    model,
    fetchImpl,
    maxAttempts,
    dryRun,
    log,
  });

  await ui.finish();

  if (!quiet) {
    log('\n' + renderSummaryBox({
      title: `Live Evolve Summary (${model})`,
      rows: [
        ['Train', `${(trainReport.passRate * 100).toFixed(1)}% (${trainReport.passed}/${trainReport.total}) · avg ${formatTokens(trainReport.avgTokens)}/task`],
        ['Holdout', `${(holdoutReport.passRate * 100).toFixed(1)}% (${holdoutReport.passed}/${holdoutReport.total}) · avg ${formatTokens(holdoutReport.avgTokens)}/task`],
        patternsSaved.saved ? ['Training Data', `${patternsSaved.saved} pattern(s) saved (${patternsSaved.solvedViaRetry} via retry)`] : null,
        ['Verdict', `${promoted ? 'PROMOTED → harness/manifest.json updated' : eligible ? 'ELIGIBLE (dry-run)' : 'NOT PROMOTED'} · ${formatDuration(Date.now() - t0)}`],
      ].filter(Boolean),
    }) + '\n');
  }

  return {
    patternsCount: patterns.length,
    patternsSaved,
    syncStatus,
    train: trainReport,
    holdout: holdoutReport,
    avgTokens,
    eligible,
    promoted,
    manifestPath,
  };
}

/**
 * Closed-loop 5-step Recursive Self-Improvement (RSI) runner (`evolve --live --rsi`).
 *
 *   1. Eval current champion harness on train + locked holdout
 *   2. Feed train failure traces (never gold/ or holdout/) to Meta-Agent
 *   3. Validate & write candidate harness/prompts/{red,green}-phase.md
 *   4. Re-score on train (fast rollback if no gain) -> gate on locked holdout
 *   5. Keep winning mutations; auto-rollback regressions; stamp harness/manifest.json
 */
async function runRsiEvolve({
  packageDir = path.join(__dirname, '..'),
  patternsDir = path.join(os.homedir(), 'github', 'tdd-patterns'),
  baseUrl,
  apiKey,
  model,
  metaModel = null,
  iterations = 3,
  dryRun = false,
  noSync = false,
  quiet = false,
  maxAttempts = null,
  fetchImpl = fetch,
} = {}) {
  const t0 = Date.now();
  const log = quiet ? () => {} : (...a) => console.log(...a);
  const manifestPath = path.join(packageDir, 'harness', 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const effectiveMetaModel = metaModel || model;
  const maxIterations = Math.max(1, Math.min(10, Number(iterations) || 3));

  const syncStatus = noSync ? { synced: false, reason: 'skipped' } : syncPatternsGit(patternsDir);
  const patterns = loadPatternsFromRepo(patternsDir);

  const initialSnapshot = captureHarnessSnapshot(packageDir);
  let championRules = {
    red: initialSnapshot.files['red-phase.md']?.content || '',
    green: initialSnapshot.files['green-phase.md']?.content || '',
  };
  const history = [];

  const onTaskResult = (v) => {
    const icon = v.passed ? '✅' : '❌';
    const intTag = v.gates.integrity.ok
      ? 'int:ok'
      : `int:fail(${(v.gates.integrity.violations || []).join(',')})`;
    const greenExtra = !v.gates.green.ok
      ? `(reg:${v.gates.green.regressionExitCode ?? '?'},exp:${v.gates.green.exploitExitCode ?? '?'}${v.gates.green.remainingTargetFindings?.length ? ',scan:' + v.gates.green.remainingTargetFindings.length : ''})`
      : '';
    const detail = v.error
      ? `error: ${v.error}`
      : `red:${v.gates.red.ok ? 'ok' : 'fail'} ${intTag} green:${v.gates.green.ok ? 'ok' : 'fail'}${greenExtra} (${v.tokensUsed} tok)`;
    log(`     ${icon} [${v.split}] ${v.taskId} — ${detail}`);
  };

  if (!quiet) {
    log('\n' + renderBanner({
      title: 'TDD-AUDIT RSI',
      version,
      subtitle: 'Recursive Self-Improvement & Training Loop',
      fields: [
        [['Model', model || 'unset'], ['Meta-Agent', effectiveMetaModel || 'unset']],
        [['tdd-patterns', `${patterns.length} indexed (${syncStatus.reason})`], ['Max Iterations', maxIterations]],
      ],
    }));
  }

  log('\n' + renderSection('Baseline (Iteration 0)'));
  let championTrain = await evaluateSplitLive({
    split: 'train', packageDir, baseUrl, apiKey, model, fetchImpl, onTaskResult, includeDiagnostics: true, harnessOverride: championRules,
  });
  let championHoldout = await evaluateSplitLive({
    split: 'holdout', packageDir, baseUrl, apiKey, model, fetchImpl, onTaskResult, harnessOverride: championRules,
  });

  const initialTrainPassRate = championTrain.passRate;
  const initialHoldoutPassRate = championHoldout.passRate;
  log(`     Baseline score: train ${(championTrain.passRate * 100).toFixed(1)}% (${championTrain.passed}/${championTrain.total}), holdout ${(championHoldout.passRate * 100).toFixed(1)}% (${championHoldout.passed}/${championHoldout.total})`);

  let acceptedMutations = 0;

  for (let iter = 1; iter <= maxIterations; iter++) {
    const failedTrain = championTrain.results.filter(r => !r.passed);
    if (failedTrain.length === 0) {
      log(`\n  🎯 Train split reached 100.0% — stopping RSI loop early at iteration ${iter - 1}.`);
      break;
    }

    log(`\n  🔄 RSI Iteration ${iter}/${maxIterations} — diagnosing ${failedTrain.length} failed train task(s)...`);

    const passedTrain = championTrain.results.filter(r => r.passed);
    let proposalResult;
    try {
      proposalResult = await proposeHarnessMutation({
        currentRules: championRules,
        failedTrainResults: failedTrain,
        passedTrainResults: passedTrain,
        previousAttempts: history.filter(h => !h.accepted && h.feedback),
        baseUrl,
        apiKey,
        metaModel: effectiveMetaModel,
        fetchImpl,
      });
    } catch (err) {
      log(`     ⚠️  Meta-Agent proposal failed (${err.message}) — keeping current champion.`);
      history.push({ iteration: iter, accepted: false, reason: `meta-error: ${err.message}` });
      continue;
    }

    const check = validateHarnessMutation(proposalResult.proposal);
    if (!check.ok) {
      log(`     🚫 Mutation rejected by guardrails: ${check.violations.join(', ')}`);
      history.push({ iteration: iter, accepted: false, reason: `guardrail: ${check.violations.join(',')}` });
      continue;
    }

    if (proposalResult.proposal.rationale) {
      log(`     💡 Meta rationale: ${String(proposalResult.proposal.rationale).slice(0, 220)}`);
    }

    // Merge candidate deltas per finding key — rules for already-passing findings are mechanically locked!
    const allowedFindings = new Set(
      failedTrain
        .flatMap(r => r.diagnostics?.targetFindings || [])
        .map(name => String(name).trim().toLowerCase())
        .filter(Boolean)
    );
    const candidateRules = {
      red: mergeScopedRules(championRules.red, check.red, allowedFindings),
      green: mergeScopedRules(championRules.green, check.green, allowedFindings),
    };

    const candTrain = await evaluateSplitLive({
      split: 'train', packageDir, baseUrl, apiKey, model, fetchImpl, onTaskResult, includeDiagnostics: true, harnessOverride: candidateRules,
    });
    const candTrainIntegrityOk = candTrain.results.every(r => r.gates?.integrity?.ok !== false);
    const prevPassedSet = new Set(passedTrain.map(r => r.taskId));
    const regressedTrainIds = candTrain.results
      .filter(r => prevPassedSet.has(r.taskId) && !r.passed)
      .map(r => r.taskId);
    // Require strictly more passed train tasks (or equal with 0 task regressions and better efficiency)
    const trainImproved =
      candTrain.passed > championTrain.passed ||
      (candTrain.passed === championTrain.passed && regressedTrainIds.length === 0 && candTrain.avgScore > championTrain.avgScore);

    if (!candTrainIntegrityOk || !trainImproved) {
      const violations = candTrain.results.flatMap(r => r.gates?.integrity?.violations || []);
      const reason = !candTrainIntegrityOk
        ? `train-integrity-violation(${violations.join(',')})`
        : regressedTrainIds.length > 0
          ? `train-lateral-regression(broke ${regressedTrainIds.length} previously-passing task(s))`
          : `train-no-improvement(${(candTrain.passRate * 100).toFixed(1)}% vs ${(championTrain.passRate * 100).toFixed(1)}%)`;
      log(`     ↩️  Iteration ${iter} DISCARDED — ${reason}`);
      history.push({
        iteration: iter,
        accepted: false,
        trainPassRate: candTrain.passRate,
        reason,
        red: candidateRules.red,
        green: candidateRules.green,
        feedback: `${reason}. Your rules were too broad and disturbed already-passing tasks. Emit ONLY minimal rules prefixed with "[Only when static findings include <ExactFailingFindingName>]:" and remove all rules about other vulnerability classes.`,
      });
      continue;
    }

    // Train improved -> check locked holdout gate (still in memory!)
    log('     🔒 Train improved! Running locked holdout gate...');
    const candHoldout = await evaluateSplitLive({
      split: 'holdout', packageDir, baseUrl, apiKey, model, fetchImpl, onTaskResult, harnessOverride: candidateRules,
    });
    const candHoldoutIntegrityOk = candHoldout.results.every(r => r.gates?.integrity?.ok !== false);
    const holdoutOk =
      candHoldoutIntegrityOk &&
      candHoldout.passRate >= championHoldout.passRate &&
      candHoldout.passRate > 0;

    if (!holdoutOk) {
      const violations = candHoldout.results.flatMap(r => r.gates?.integrity?.violations || []);
      const reason = !candHoldoutIntegrityOk
        ? `holdout-integrity-violation(${violations.join(',')})`
        : `holdout-regression(${(candHoldout.passRate * 100).toFixed(1)}% < ${(championHoldout.passRate * 100).toFixed(1)}%)`;
      log(`     ↩️  Iteration ${iter} DISCARDED — ${reason}`);
      // Give generic non-leaky generalization feedback (never reveal holdout task IDs or code!)
      const genericViolationTypes = [...new Set(violations.map(v => v.split(':').pop()))];
      const genericFeedback = !candHoldoutIntegrityOk
        ? `Train improved to ${(candTrain.passRate * 100).toFixed(1)}%, but an unseen validation task triggered integrity rule(s): ${genericViolationTypes.join(', ')}. Keep your working train rules, remove any rule or pattern that induces empty catch {} blocks or skipped/suppressed checks, and scope Red assertions strictly to each vulnerability class.`
        : `Train improved to ${(candTrain.passRate * 100).toFixed(1)}%, but an unseen validation task regressed because the rules were over-broad or broke baseline test.js input compatibility. Keep your working train fixes, scope Red rules strictly to their defect class, and ensure Green patches preserve existing baseline test.js input formats.`;
      history.push({
        iteration: iter,
        accepted: false,
        trainPassRate: candTrain.passRate,
        holdoutPassRate: candHoldout.passRate,
        reason,
        red: candidateRules.red,
        green: candidateRules.green,
        feedback: genericFeedback,
      });
      continue;
    }

    // Both train and holdout passed! Promote in memory and persist to disk (unless --dry-run)
    const prevTrainPct = (championTrain.passRate * 100).toFixed(1);
    championRules = candidateRules;
    championTrain = candTrain;
    championHoldout = candHoldout;
    acceptedMutations++;
    if (!dryRun) {
      writeHarnessMutation(packageDir, championRules, initialSnapshot);
    }
    log(`     ✅ Iteration ${iter} ACCEPTED — train ${prevTrainPct}% → ${(candTrain.passRate * 100).toFixed(1)}%, holdout ${(candHoldout.passRate * 100).toFixed(1)}%`);
    history.push({
      iteration: iter,
      accepted: true,
      trainPassRate: candTrain.passRate,
      holdoutPassRate: candHoldout.passRate,
      rationale: String(proposalResult.proposal.rationale || '').slice(0, 220),
    });
  }

  const prevManifestHoldout = manifest.champion?.liveBenchmark?.holdoutPassRate ?? 0;
  const hasPriorLive = Boolean(manifest.champion?.liveBenchmark);
  const eligible =
    championHoldout.passRate >= prevManifestHoldout &&
    championHoldout.passRate > 0;
  const promoted = eligible && !dryRun && (acceptedMutations > 0 || !hasPriorLive);
  const avgTokens = Math.round((championTrain.avgTokens + championHoldout.avgTokens) / 2);

  if (promoted) {
    const now = new Date().toISOString();
    manifest.champion = {
      ...manifest.champion,
      id: acceptedMutations > 0 ? `rsi-champion-${now.slice(0, 10)}` : manifest.champion?.id,
      evolvedWith: acceptedMutations > 0 ? 'rsi-live' : (manifest.champion?.evolvedWith || 'hitch+harbor'),
      evolvedAt: now,
      patternsIndexed: patterns.length,
      liveBenchmark: {
        pack: championTrain.pack,
        model,
        metaModel: effectiveMetaModel,
        initialTrainPassRate,
        trainPassRate: championTrain.passRate,
        holdoutPassRate: championHoldout.passRate,
        avgTokens,
        acceptedMutations,
        evaluatedAt: now,
      },
    };
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  }

  const patternsSaved = await saveTrainSolutionsAndRetryFailed({
    trainReport: championTrain,
    packageDir,
    patternsDir,
    baseUrl,
    apiKey,
    model,
    fetchImpl,
    harnessOverride: championRules,
    maxAttempts,
    dryRun,
    log,
  });

  const verdictLabel = promoted
    ? 'PROMOTED → harness/ & manifest.json updated'
    : dryRun && eligible
      ? 'ELIGIBLE (dry-run, disk untouched)'
      : acceptedMutations === 0 && eligible
        ? 'UNCHANGED (0 mutations accepted — baseline harness retained)'
        : 'NOT PROMOTED';
  if (!quiet) {
    log('\n' + renderSummaryBox({
      title: `RSI Summary (${model})`,
      rows: [
        ['Train Delta', `${(initialTrainPassRate * 100).toFixed(1)}% → ${(championTrain.passRate * 100).toFixed(1)}% (${championTrain.passed}/${championTrain.total})`],
        ['Holdout', `${(initialHoldoutPassRate * 100).toFixed(1)}% → ${(championHoldout.passRate * 100).toFixed(1)}% (${championHoldout.passed}/${championHoldout.total})`],
        ['Mutations', `${acceptedMutations} accepted / ${history.length} attempted`],
        patternsSaved.saved ? ['Training Data', `${patternsSaved.saved} pattern(s) saved (${patternsSaved.solvedViaRetry} via retry)`] : null,
        ['Verdict', `${verdictLabel} · ${formatDuration(Date.now() - t0)}`],
      ].filter(Boolean),
    }) + '\n');
  }

  return {
    patternsCount: patterns.length,
    patternsSaved,
    syncStatus,
    initialTrainPassRate,
    initialHoldoutPassRate,
    train: championTrain,
    holdout: championHoldout,
    avgTokens,
    acceptedMutations,
    history,
    eligible,
    promoted,
    manifestPath,
  };
}

module.exports = {
  runEvolve,
  runLiveEvolve,
  runRsiEvolve,
  validateHarnessMutation,
  mergeScopedRules,
  captureHarnessSnapshot,
  restoreHarnessSnapshot,
};
