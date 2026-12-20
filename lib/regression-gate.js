'use strict';

/**
 * Independent verification for Green patches.
 *
 * The Red test was written by a model that saw the finding, so passing it only
 * proves the patch satisfies that model's idea of the bug. This module adds
 * checks that do not depend on any model's judgment:
 *
 *   1. Regression gate: run the project's own test suite after the patch and
 *      compare against a baseline run taken before any write. A suite that was
 *      green before and red after means the patch broke something.
 *   2. Static residual: re-run the deterministic scanner rules on the patched
 *      file. If a rule that fired near the finding still fires as often as
 *      before, the patch is flagged for human review (advisory, not a reject).
 */

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { VULN_PATTERNS } = require('./scanner');

const DEFAULT_SUITE_TIMEOUT_MS = 300000;
const NPM_DEFAULT_TEST = /no test specified/i;

/**
 * Work out how to run the project's whole suite, or null when there is no
 * suite we can run safely. Only fixed argv arrays, never a shell string.
 */
function detectSuiteCommand(projectDir, runtime) {
  const runner = runtime && runtime.runner;
  const pkgPath = path.join(projectDir, 'package.json');
  if (runner !== 'deno' && runner !== 'pytest' && runner !== 'go' && fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const script = pkg.scripts && typeof pkg.scripts.test === 'string' ? pkg.scripts.test : '';
      if (script && !NPM_DEFAULT_TEST.test(script)) {
        return { cmd: 'npm', args: ['test', '--silent'], label: 'npm test' };
      }
    } catch { /* fall through to runner defaults */ }
  }
  switch (runner) {
    case 'jest':   return { cmd: 'npx', args: ['jest', '--forceExit', '--no-coverage'], label: 'jest' };
    case 'vitest': return { cmd: 'npx', args: ['vitest', 'run'], label: 'vitest run' };
    case 'mocha':  return { cmd: 'npx', args: ['mocha'], label: 'mocha' };
    case 'pytest': return { cmd: 'python', args: ['-m', 'pytest', '-q'], label: 'pytest' };
    case 'go':     return { cmd: 'go', args: ['test', './...'], label: 'go test ./...' };
    case 'deno':   return { cmd: 'deno', args: ['test', '--no-check', '-A'], label: 'deno test' };
    default:       return null;
  }
}

function runProjectSuite(projectDir, runtime, { spawnImpl = spawnSync, timeoutMs = DEFAULT_SUITE_TIMEOUT_MS } = {}) {
  const command = detectSuiteCommand(projectDir, runtime);
  if (!command) return { skipped: true, reason: 'no runnable test suite detected' };
  const t0 = Date.now();
  const res = spawnImpl(command.cmd, command.args, {
    cwd: projectDir,
    encoding: 'utf8',
    timeout: timeoutMs,
    env: { ...process.env, CI: process.env.CI || '1' },
  });
  const output = ((res.stdout || '') + '\n' + (res.stderr || '')).trim();
  return {
    skipped: false,
    label: command.label,
    ok: res.status === 0 && !res.error,
    timedOut: !!(res.error && /ETIMEDOUT/.test(String(res.error.code || res.error.message))),
    exitCode: typeof res.status === 'number' ? res.status : 1,
    durationMs: Date.now() - t0,
    // Keep the tail: test runners print the failure summary last.
    output: output.slice(-1500),
  };
}

/**
 * Take the baseline before any write. The gate only enforces when the suite
 * was green to begin with, otherwise new failures are indistinguishable from
 * old ones and enforcing would reject every patch.
 */
function takeBaseline(projectDir, runtime, opts = {}) {
  const run = runProjectSuite(projectDir, runtime, opts);
  if (run.skipped) return { enforce: false, reason: run.reason, baseline: run };
  if (!run.ok) {
    return {
      enforce: false,
      reason: run.timedOut ? `${run.label} timed out before any patch` : `${run.label} already fails before any patch`,
      baseline: run,
    };
  }
  return { enforce: true, reason: `${run.label} green at baseline`, baseline: run };
}

function countRuleHits(content) {
  const counts = new Map();
  const lines = String(content || '').split('\n');
  for (let i = 0; i < lines.length; i++) {
    for (const vuln of VULN_PATTERNS) {
      vuln.pattern.lastIndex = 0;
      if (vuln.pattern.test(lines[i])) {
        const entry = counts.get(vuln.name) || { count: 0, lines: [] };
        entry.count += 1;
        entry.lines.push(i + 1);
        counts.set(vuln.name, entry);
      }
    }
  }
  return counts;
}

/**
 * Scanner rules that fired within `window` lines of the finding before the
 * patch and fire just as often after it.
 * @returns {string[]} rule names still present
 */
function staticResidual(originalSource, patchedSource, findingLine, { window = 3 } = {}) {
  const before = countRuleHits(originalSource);
  const after = countRuleHits(patchedSource);
  const residual = [];
  for (const [name, hit] of before) {
    const nearFinding = hit.lines.some(l => Math.abs(l - Number(findingLine || 0)) <= window);
    if (!nearFinding) continue;
    const afterCount = after.has(name) ? after.get(name).count : 0;
    if (afterCount >= hit.count) residual.push(name);
  }
  return residual;
}

module.exports = {
  detectSuiteCommand,
  runProjectSuite,
  takeBaseline,
  staticResidual,
  countRuleHits,
  DEFAULT_SUITE_TIMEOUT_MS,
};
