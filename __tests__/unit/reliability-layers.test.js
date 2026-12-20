'use strict';

/**
 * Reliability layers for the managed pipeline:
 *   - run journal (crash-safe writes + lease)
 *   - regression gate (project suite + static residual)
 *   - role-specific failure memory
 *   - difficulty-aware model escalation
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { openJournal, recoverInflight, journalPath } = require('../../lib/run-journal');
const { detectSuiteCommand, takeBaseline, staticResidual } = require('../../lib/regression-gate');
const { runManagedPipeline, pickRoleModel, failureHintsFor } = require('../../lib/pipeline');
const { writeFailureCaseToRepo, loadPatternsFromRepo } = require('../../lib/pattern-writer');

const ROOT = path.join(__dirname, '..', '..');
const VULN_SRC = "'use strict';\nfunction getUser(id) {\n  return `SELECT * FROM users WHERE id = '${id}'`;\n}\nmodule.exports = { getUser };\n";
const SAFE_SRC = "'use strict';\nfunction getUser(id) {\n  return { text: 'SELECT * FROM users WHERE id = $1', params: [String(id)] };\n}\nmodule.exports = { getUser };\n";
const RED_TEST = [
  "'use strict';",
  "const assert = require('assert');",
  "const { getUser } = require('../../db');",
  "const q = getUser(\"1' OR '1'='1\");",
  "assert.ok(typeof q === 'object' && Array.isArray(q.params), 'Must parameterize SQL');",
].join('\n');

function mkRepo(prefix, pkg = { name: 'demo', version: '1.0.0' }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg));
  fs.writeFileSync(path.join(dir, 'db.js'), VULN_SRC);
  return dir;
}

function reply(content, tokens = 100) {
  return { ok: true, json: async () => ({ choices: [{ message: { content } }], usage: { total_tokens: tokens } }) };
}

/** Mock model: one SQLi finding, a fixed Red test, and a Green patch from `greenFn`. */
function mockModel({ greenFn = () => SAFE_SRC, testFile = 'test/security/tdd-sqli-db.test.js', calls = [] } = {}) {
  return async (_url, opts) => {
    const body = JSON.parse(opts.body);
    const sys = body.messages[0].content;
    calls.push({ model: body.model, sys, user: body.messages[1].content });
    if (sys.includes('Role 1: Triager')) {
      return reply(JSON.stringify({ findings: [{
        name: 'SQL Injection', severity: 'CRITICAL', file: 'db.js', line: 3,
        summary: 'String interpolation in SQL query', remediationPlan: 'Parameterize', testable: true,
      }] }));
    }
    if (sys.includes('Role 2: Red Regression Test Author')) {
      return reply(JSON.stringify({ testFile, testContent: RED_TEST }));
    }
    if (sys.includes('Role 3: Green Minimal Patcher')) {
      return reply(JSON.stringify({ patchedContent: greenFn(calls.filter(c => c.sys.includes('Role 3')).length) }));
    }
    throw new Error(`Unexpected prompt: ${sys.slice(0, 80)}`);
  };
}

const baseOpts = (projectDir, fetchImpl, extra = {}) => ({
  projectDir,
  packageDir: ROOT,
  provider: 'grok',
  baseUrl: 'https://api.x.ai/v1',
  apiKey: 'xai-test',
  model: 'grok-base',
  greenModel: 'grok-green',
  allowWrites: true,
  maxAttempts: 2,
  quiet: true,
  patternsDir: null,
  fetchImpl,
  ...extra,
});

describe('run journal', () => {
  test('restoreAll puts original bytes back and removes tests it created', () => {
    const dir = mkRepo('tdd-journal-');
    try {
      const j = openJournal(dir);
      j.begin('db.js', VULN_SRC);
      j.noteTest('db.js', 'test/security/x.test.js', false);
      fs.mkdirSync(path.join(dir, 'test/security'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'test/security/x.test.js'), 'x');
      fs.writeFileSync(path.join(dir, 'db.js'), 'half-patched');
      const restored = j.restoreAll();
      j.close();
      expect(restored[0]).toMatchObject({ file: 'db.js', restored: true, removedTest: 'test/security/x.test.js' });
      expect(fs.readFileSync(path.join(dir, 'db.js'), 'utf8')).toBe(VULN_SRC);
      expect(fs.existsSync(path.join(dir, 'test/security/x.test.js'))).toBe(false);
      expect(fs.existsSync(journalPath(dir))).toBe(false);
      expect(fs.readFileSync(path.join(dir, '.tdd-audit', '.gitignore'), 'utf8')).toBe('*\n');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('settle keeps the patched file (verified fixes are never reverted)', () => {
    const dir = mkRepo('tdd-journal-settle-');
    try {
      const j = openJournal(dir);
      j.begin('db.js', VULN_SRC);
      fs.writeFileSync(path.join(dir, 'db.js'), SAFE_SRC);
      j.settle('db.js');
      expect(j.restoreAll()).toEqual([]);
      j.close();
      expect(fs.readFileSync(path.join(dir, 'db.js'), 'utf8')).toBe(SAFE_SRC);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('recoverInflight restores entries left by a dead process', () => {
    const dir = mkRepo('tdd-journal-recover-');
    try {
      const j = openJournal(dir);
      j.begin('db.js', VULN_SRC);
      fs.writeFileSync(path.join(dir, 'db.js'), 'half-patched');
      // Simulate a crashed run: rewrite the lease to a PID that cannot exist.
      const raw = JSON.parse(fs.readFileSync(journalPath(dir), 'utf8'));
      raw.pid = 2 ** 22 + 12345;
      fs.writeFileSync(journalPath(dir), JSON.stringify(raw));
      const { recovered } = recoverInflight(dir);
      expect(recovered).toEqual([expect.objectContaining({ file: 'db.js', restored: true })]);
      expect(fs.readFileSync(path.join(dir, 'db.js'), 'utf8')).toBe(VULN_SRC);
      expect(fs.existsSync(journalPath(dir))).toBe(false);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('a live run holds the lease and blocks a second writer', () => {
    const dir = mkRepo('tdd-journal-lease-');
    try {
      openJournal(dir);
      const raw = JSON.parse(fs.readFileSync(journalPath(dir), 'utf8'));
      raw.pid = process.ppid; // alive, and not us
      fs.writeFileSync(journalPath(dir), JSON.stringify(raw));
      expect(() => recoverInflight(dir)).toThrow(/Another tdd-audit run/);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('journal refuses paths outside the project root', () => {
    const dir = mkRepo('tdd-journal-escape-');
    try {
      const j = openJournal(dir);
      j.begin('../outside.js', 'x');
      const raw = JSON.parse(fs.readFileSync(journalPath(dir), 'utf8'));
      raw.pid = 2 ** 22 + 999;
      fs.writeFileSync(journalPath(dir), JSON.stringify(raw));
      const { recovered } = recoverInflight(dir);
      expect(recovered[0].restored).toBe(false);
      expect(fs.existsSync(path.join(dir, '..', 'outside.js'))).toBe(false);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('regression gate', () => {
  test('detectSuiteCommand ignores the npm placeholder script and prefers a real test script', () => {
    const dir = mkRepo('tdd-suite-', { name: 'x', scripts: { test: 'echo "Error: no test specified" && exit 1' } });
    try {
      expect(detectSuiteCommand(dir, { runner: 'node' })).toBeNull();
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', scripts: { test: 'node check.js' } }));
      expect(detectSuiteCommand(dir, { runner: 'node' })).toMatchObject({ cmd: 'npm', args: ['test', '--silent'] });
      expect(detectSuiteCommand(dir, { runner: 'pytest' })).toMatchObject({ cmd: 'python' });
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('baseline that already fails turns the gate off instead of rejecting every patch', () => {
    const dir = mkRepo('tdd-baseline-', { name: 'x', scripts: { test: 'node check.js' } });
    try {
      const spawnImpl = () => ({ status: 1, stdout: '1 failing', stderr: '' });
      const res = takeBaseline(dir, { runner: 'node' }, { spawnImpl });
      expect(res.enforce).toBe(false);
      expect(res.reason).toMatch(/already fails/);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('staticResidual flags a rule that still fires near the finding after the patch', () => {
    const before = "const h = crypto.createHash('md5');\n";
    expect(staticResidual(before, "const h = crypto.createHash('sha384');\n", 1)).toEqual([]);
    expect(staticResidual(before, `// comment\n${before}`, 1)).toEqual(['Weak Crypto']);
  });

  test('pipeline rolls back a patch that passes the Red test but breaks the existing suite', async () => {
    const dir = mkRepo('tdd-regress-', { name: 'x', version: '1.0.0', scripts: { test: 'node check.js' } });
    const calls = [];
    let suiteRuns = 0;
    const spawnImpl = (cmd, args, opts) => {
      if (cmd === 'npm') {
        suiteRuns += 1;
        return suiteRuns === 1
          ? { status: 0, stdout: 'all good', stderr: '' }
          : { status: 1, stdout: 'existing test: getUser().text is undefined', stderr: '' };
      }
      return spawnSync(cmd, args, opts);
    };
    try {
      const report = await runManagedPipeline(baseOpts(dir, mockModel({ calls }), { spawnImpl }));
      expect(report.verification.regressionGate).toEqual({ enforced: true, reason: 'npm test green at baseline' });
      expect(report.remediations).toMatchObject([{ file: 'db.js', status: 'rolled-back', attempts: 2 }]);
      expect(fs.readFileSync(path.join(dir, 'db.js'), 'utf8')).toBe(VULN_SRC);
      const secondGreen = calls.filter(c => c.sys.includes('Role 3'))[1];
      expect(secondGreen.user).toContain("broke the project's existing test suite");
      // Baseline + first attempt. The mock repeats the same patch, so attempt 2 is
      // rejected as a duplicate before the suite runs again.
      expect(suiteRuns).toBe(2);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('--no-regression-gate skips the suite entirely', async () => {
    const dir = mkRepo('tdd-regress-off-', { name: 'x', version: '1.0.0', scripts: { test: 'node check.js' } });
    let suiteRuns = 0;
    const spawnImpl = (cmd, args, opts) => (cmd === 'npm' ? (suiteRuns++, { status: 1 }) : spawnSync(cmd, args, opts));
    try {
      const report = await runManagedPipeline(baseOpts(dir, mockModel(), { spawnImpl, regressionGate: false }));
      expect(suiteRuns).toBe(0);
      expect(report.remediations).toMatchObject([{ status: 'fixed', verification: { suite: 'not-enforced' } }]);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('crash-safe writes in the pipeline', () => {
  test('an error mid-GREEN restores the target and removes the Red test', async () => {
    const dir = mkRepo('tdd-crash-');
    let nodeRuns = 0;
    const spawnImpl = (cmd, args, opts) => {
      if (cmd === process.execPath) {
        nodeRuns += 1;
        if (nodeRuns === 2) throw new Error('simulated crash while running the GREEN test');
      }
      return spawnSync(cmd, args, opts);
    };
    try {
      await expect(runManagedPipeline(baseOpts(dir, mockModel(), { spawnImpl }))).rejects.toThrow(/simulated crash/);
      expect(fs.readFileSync(path.join(dir, 'db.js'), 'utf8')).toBe(VULN_SRC);
      expect(fs.existsSync(path.join(dir, 'test/security/tdd-sqli-db.test.js'))).toBe(false);
      expect(fs.existsSync(journalPath(dir))).toBe(false);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('a new run recovers a half-patched file left by a killed run', async () => {
    const dir = mkRepo('tdd-killed-');
    try {
      const j = openJournal(dir);
      j.begin('db.js', VULN_SRC);
      fs.writeFileSync(path.join(dir, 'db.js'), '/* half written');
      const raw = JSON.parse(fs.readFileSync(journalPath(dir), 'utf8'));
      raw.pid = 2 ** 22 + 4242;
      fs.writeFileSync(journalPath(dir), JSON.stringify(raw));

      const report = await runManagedPipeline(baseOpts(dir, mockModel()));
      expect(report.verification.recoveredFromInterruptedRun).toEqual(['db.js']);
      expect(report.remediations).toMatchObject([{ status: 'fixed' }]);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('Red Author can never overwrite a test file that already exists', async () => {
    const dir = mkRepo('tdd-clobber-');
    const userTest = path.join(dir, 'test/security/existing.test.js');
    fs.mkdirSync(path.dirname(userTest), { recursive: true });
    fs.writeFileSync(userTest, '// the user wrote this');
    try {
      const report = await runManagedPipeline(baseOpts(dir, mockModel({ testFile: 'test/security/existing.test.js' })));
      expect(fs.readFileSync(userTest, 'utf8')).toBe('// the user wrote this');
      expect(report.remediations).toMatchObject([{ status: 'unproven-red' }]);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('failure memory and escalation', () => {
  function seedFailures(patternsDir) {
    writeFailureCaseToRepo({
      slug: 'sql-injection-red', title: 'SQL Injection', findingClass: 'SQL Injection', outcome: 'unproven-red',
      problem: 'String interpolation in SQL query', failureGate: 'RED gate failed: test passed on baseline because it only checked typeof string',
    }, patternsDir);
    writeFailureCaseToRepo({
      slug: 'sql-injection-green', title: 'SQL Injection', findingClass: 'SQL Injection', outcome: 'rolled-back',
      problem: 'String interpolation in SQL query', failureGate: 'GREEN gate failed after 3 attempt(s)',
      failedApproaches: 'Attempt 1: escaped quotes with replace() | patch: id.replace(/\'/g, "")',
    }, patternsDir);
  }

  test('failure hints are role-specific and carry failed approaches', () => {
    const patternsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-patterns-mem-'));
    try {
      seedFailures(patternsDir);
      const pats = loadPatternsFromRepo(patternsDir);
      const finding = { name: 'SQL Injection', summary: 'String interpolation in SQL query' };
      expect(failureHintsFor('red', pats, finding).map(f => f.outcome)).toEqual(['unproven-red']);
      const green = failureHintsFor('green', pats, finding);
      expect(green.map(f => f.outcome)).toEqual(['rolled-back']);
      expect(green[0].failedApproaches).toContain('escaped quotes');
    } finally { fs.rmSync(patternsDir, { recursive: true, force: true }); }
  });

  test('pickRoleModel escalates after a failed attempt or for a known-hard class', () => {
    const s = {
      modelOpts: { model: 'base' }, greenModel: 'green', escalationModel: 'big',
      escalateAfterFailedAttempts: 1, existingPatterns: [],
      currentFinding: { name: 'SQL Injection', summary: 'x', file: 'db.js' },
    };
    expect(pickRoleModel(s, 'green', 1)).toMatchObject({ model: 'green', escalated: false });
    expect(pickRoleModel(s, 'green', 2)).toMatchObject({ model: 'big', escalated: true });
    expect(pickRoleModel({ ...s, escalationModel: null }, 'red', 3)).toMatchObject({ model: 'base', escalated: false });
    const hard = { ...s, existingPatterns: [{ domain: 'failures', outcome: 'unproven-red', title: 'SQL Injection', problem: '' }] };
    expect(pickRoleModel(hard, 'red', 1)).toMatchObject({ model: 'big', escalated: true });
  });

  test('pipeline sends Red the past Red failure and escalates Green on retry', async () => {
    const dir = mkRepo('tdd-escalate-');
    const patternsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-patterns-esc-'));
    const calls = [];
    try {
      writeFailureCaseToRepo({
        slug: 'sql-injection-red', title: 'SQL Injection', findingClass: 'SQL Injection', outcome: 'unproven-red',
        problem: 'String interpolation in SQL query', failureGate: 'RED gate failed: only checked typeof string',
      }, patternsDir);
      const greenFn = (n) => (n === 1 ? VULN_SRC.replace('id =', 'id  =') : SAFE_SRC);
      const report = await runManagedPipeline(baseOpts(dir, mockModel({ calls, greenFn }), {
        patternsDir, escalationModel: 'grok-big',
      }));
      const red = calls.find(c => c.sys.includes('Role 2'));
      expect(red.sys).toContain('could NOT be proven');
      expect(red.sys).toContain('only checked typeof string');
      expect(red.model).toBe('grok-big'); // known-hard class starts escalated
      const greens = calls.filter(c => c.sys.includes('Role 3')).map(c => c.model);
      expect(greens).toEqual(['grok-green', 'grok-big']);
      expect(report.escalations.map(e => e.role)).toEqual(['red', 'green']);
      expect(report.remediations).toMatchObject([{ status: 'fixed', attempts: 2 }]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(patternsDir, { recursive: true, force: true });
    }
  });
});
