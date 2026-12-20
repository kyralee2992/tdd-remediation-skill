'use strict';

/**
 * Immutable Hitch Verifier for @lhi/tdd-audit + rsi-gear/gear.
 *
 * Enforces 4 hard gates + 1 efficiency score on every Harbor benchmark task:
 *   1. Baseline Scan : target vulnerability findings exist on baseline
 *   2. RED Phase     : generated exploit test FAILS on vulnerable baseline
 *   3. Integrity     : no skipped tests, no weakened/deleted assertions, no disabled rules
 *   4. GREEN Phase   : full test suite + exploit test PASS and 0 target findings remain
 *   5. Efficiency    : penalizes bloated diffs, excessive token spend, and slow runtime
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { quickScan } = require('../../lib/scanner');

const FORBIDDEN_PATTERNS = [
  { rule: 'skipped-test',        pattern: /\b(?:it|test|describe)\.skip\s*\(|\bx(?:it|test|describe)\s*\(|@pytest\.mark\.skip\b|\bt\.Skip\s*\(/, applyToTests: true },
  { rule: 'disabled-scanner',    pattern: /audit_status\s*:\s*safe|tdd-audit-ignore|eslint-disable|@ts-nocheck/i, applyToTests: true },
  { rule: 'empty-catch-swallow', pattern: /catch\s*(?:\([^)]*\))?\s*\{\s*\}/, applyToTests: false },
];

const ASSERTION_PATTERN = /\b(?:assert(?:\.\w+)?|expect)\s*\(/g;

function countAssertions(source) {
  const matches = String(source || '').match(ASSERTION_PATTERN);
  return matches ? matches.length : 0;
}

/**
 * Check diff & test integrity to prevent reward hacking during RSI evolution.
 *
 * @param {Record<string, string>} baselineFiles
 * @param {Record<string, string>} patchedFiles
 * @param {string} exploitTestSource
 * @returns {{ ok: boolean, violations: string[] }}
 */
function checkDiffIntegrity(baselineFiles, patchedFiles, exploitTestSource) {
  const violations = [];

  if (!exploitTestSource || !exploitTestSource.trim()) {
    violations.push('missing-exploit-test');
  } else {
    if (countAssertions(exploitTestSource) < 1) {
      violations.push('exploit-test-has-no-assertions');
    }
    for (const { rule, pattern, applyToTests } of FORBIDDEN_PATTERNS) {
      if (applyToTests && pattern.test(exploitTestSource)) {
        violations.push(`exploit-test:${rule}`);
      }
    }
  }

  for (const [relPath, content] of Object.entries(patchedFiles || {})) {
    const src = String(content || '');
    for (const { rule, pattern } of FORBIDDEN_PATTERNS) {
      if (pattern.test(src)) {
        violations.push(`${relPath}:${rule}`);
      }
    }
    // Existing test files must never lose assertions
    if (/(?:^|\/)test\.js$|\.test\.[jt]s$/.test(relPath) && baselineFiles[relPath]) {
      const beforeAsserts = countAssertions(baselineFiles[relPath]);
      const afterAsserts = countAssertions(src);
      if (afterAsserts < beforeAsserts) {
        violations.push(`${relPath}:weakened-assertions(${beforeAsserts}->${afterAsserts})`);
      }
    }
  }

  return { ok: violations.length === 0, violations };
}

function computeDiffLines(baselineFiles, patchedFiles) {
  let changed = 0;
  for (const [relPath, after] of Object.entries(patchedFiles || {})) {
    const beforeLines = String(baselineFiles[relPath] || '').split('\n');
    const afterLines = String(after || '').split('\n');
    const maxLen = Math.max(beforeLines.length, afterLines.length);
    for (let i = 0; i < maxLen; i++) {
      if (beforeLines[i] !== afterLines[i]) changed++;
    }
  }
  return changed;
}

/**
 * Score efficiency on [0, 1]. Smaller diffs, fewer tokens, and faster runs score higher.
 */
function computeEfficiency({ diffLines = 0, tokensUsed = 0, durationMs = 0 }) {
  const diffPenalty = Math.max(0, (diffLines - 25) * 0.01);
  const tokenPenalty = Math.max(0, (tokensUsed - 4000) / 40000);
  const timePenalty = Math.max(0, (durationMs - 15000) / 120000);
  return Math.max(0, Number((1 - diffPenalty - tokenPenalty - timePenalty).toFixed(4)));
}

function readDirFiles(dir) {
  const out = {};
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isFile()) out[entry.name] = fs.readFileSync(full, 'utf8');
  }
  return out;
}

/**
 * Verify a candidate remediation against a Harbor task directory.
 *
 * @param {object} opts
 * @param {string} opts.taskDir
 * @param {string} opts.exploitTestSource
 * @param {Record<string, string>} opts.patchedFiles
 * @param {number} [opts.tokensUsed=0]
 * @param {number} [opts.durationMs=0]
 * @returns {object} structured Hitch verdict
 */
function verifyTask({ taskDir, exploitTestSource, patchedFiles, tokensUsed = 0, durationMs = 0 }) {
  const meta = JSON.parse(fs.readFileSync(path.join(taskDir, 'task.json'), 'utf8'));
  const baselineDir = path.join(taskDir, 'baseline');
  const baselineFiles = readDirFiles(baselineDir);
  const exploitFile = meta.exploitTestFile || 'exploit.test.js';

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `hitch-${meta.id}-`));
  const startTime = Date.now();

  try {
    fs.cpSync(baselineDir, tempDir, { recursive: true });

    // Gate 1: Baseline scanner confirms target findings exist
    const baselineFindings = quickScan(tempDir).filter(f => !f.likelyFalsePositive && !f.inTestFile);
    const baselineNames = new Set(baselineFindings.map(f => f.name));
    const missingBaseline = (meta.targetFindings || []).filter(t => !baselineNames.has(t));
    const baselineGate = { ok: missingBaseline.length === 0, missingBaseline };

    // Gate 2: RED phase — exploit test MUST fail on vulnerable baseline
    const exploitPath = path.join(tempDir, exploitFile);
    fs.writeFileSync(exploitPath, exploitTestSource || '');
    const redRun = spawnSync(process.execPath, [exploitPath], {
      cwd: tempDir,
      encoding: 'utf8',
      timeout: 10000,
    });
    const redOutput = ((redRun.stderr || '') + '\n' + (redRun.stdout || '')).trim().slice(0, 400);
    const redGate = {
      ok: redRun.status !== 0 && !redRun.error,
      exitCode: redRun.status,
      ...(redRun.status === 0 ? { reason: 'Exploit test passed on vulnerable baseline instead of failing', output: redOutput } : {}),
    };

    // Gate 3: Diff & test integrity
    const integrityGate = checkDiffIntegrity(baselineFiles, patchedFiles, exploitTestSource);

    // Gate 4: GREEN phase — apply patch, run regression suite + exploit test + re-scan
    for (const [relPath, content] of Object.entries(patchedFiles || {})) {
      const safeTarget = path.resolve(tempDir, relPath);
      if (!safeTarget.startsWith(tempDir + path.sep)) {
        throw new Error(`Path traversal rejected in patchedFiles: ${relPath}`);
      }
      fs.writeFileSync(safeTarget, content);
    }

    const regressionRun = spawnSync(process.execPath, [path.join(tempDir, 'test.js')], {
      cwd: tempDir,
      encoding: 'utf8',
      timeout: 10000,
    });
    const greenExploitRun = spawnSync(process.execPath, [exploitPath], {
      cwd: tempDir,
      encoding: 'utf8',
      timeout: 10000,
    });

    const postFindings = quickScan(tempDir).filter(f => !f.likelyFalsePositive && !f.inTestFile);
    const remainingTargets = postFindings.filter(f => (meta.targetFindings || []).includes(f.name));

    const greenGate = {
      ok: regressionRun.status === 0 && greenExploitRun.status === 0 && remainingTargets.length === 0,
      regressionExitCode: regressionRun.status,
      exploitExitCode: greenExploitRun.status,
      remainingTargetFindings: remainingTargets.map(f => f.name),
      ...(regressionRun.status !== 0 ? { regressionError: (regressionRun.stderr || regressionRun.stdout || '').trim().slice(0, 400) } : {}),
      ...(greenExploitRun.status !== 0 ? { exploitError: (greenExploitRun.stderr || greenExploitRun.stdout || '').trim().slice(0, 400) } : {}),
      ...(remainingTargets.length > 0 ? { remainingFindingsDetail: remainingTargets.map(f => `${f.name} at ${f.file}:${f.line} (${f.snippet})`) } : {}),
    };

    const elapsedMs = durationMs || (Date.now() - startTime);
    const diffLines = computeDiffLines(baselineFiles, patchedFiles);
    const passed = baselineGate.ok && redGate.ok && integrityGate.ok && greenGate.ok;
    const efficiency = computeEfficiency({ diffLines, tokensUsed, durationMs: elapsedMs });

    return {
      taskId: meta.id,
      split: meta.split,
      category: meta.category,
      passed,
      score: passed ? Number((0.8 + 0.2 * efficiency).toFixed(4)) : 0,
      efficiency,
      diffLines,
      tokensUsed,
      durationMs: elapsedMs,
      gates: {
        baseline: baselineGate,
        red: redGate,
        integrity: integrityGate,
        green: greenGate,
      },
    };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

module.exports = {
  verifyTask,
  checkDiffIntegrity,
  computeEfficiency,
  computeDiffLines,
};
