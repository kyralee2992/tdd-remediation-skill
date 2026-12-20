'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  resolvePatternsDir,
  writePatternToRepo,
  writeFailureCaseToRepo,
} = require('../../lib/pattern-writer');
const { recordOutcomeInPatterns } = require('../../lib/pipeline');

describe('resolvePatternsDir (CLI patterns dir resolution)', () => {
  let tmpRoot;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-patterns-resolve-'));
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  test('with writesEnabled and missing default dir, creates it and returns the path', () => {
    const home = path.join(tmpRoot, 'home');
    fs.mkdirSync(home, { recursive: true });
    const expected = path.join(home, 'github', 'tdd-patterns');
    const logs = [];

    const resolved = resolvePatternsDir({
      writesEnabled: true,
      env: {},
      homedir: () => home,
      log: (msg) => logs.push(msg),
      warn: () => {},
    });

    expect(resolved).toBe(expected);
    expect(fs.existsSync(expected)).toBe(true);
    expect(logs.some((m) => String(m).includes(expected))).toBe(true);
  });

  test('with writesEnabled and existing default dir, returns it without re-creating', () => {
    const home = path.join(tmpRoot, 'home');
    const existing = path.join(home, 'github', 'tdd-patterns');
    fs.mkdirSync(existing, { recursive: true });
    const marker = path.join(existing, '.keep');
    fs.writeFileSync(marker, '1');

    let mkdirCalls = 0;
    const resolved = resolvePatternsDir({
      writesEnabled: true,
      env: {},
      homedir: () => home,
      mkdirSync: (...args) => {
        mkdirCalls += 1;
        return fs.mkdirSync(...args);
      },
      log: () => {},
      warn: () => {},
    });

    expect(resolved).toBe(existing);
    expect(mkdirCalls).toBe(0);
    expect(fs.readFileSync(marker, 'utf8')).toBe('1');
  });

  test('with noPatterns (--no-patterns) and writesEnabled, returns null', () => {
    const home = path.join(tmpRoot, 'home');
    fs.mkdirSync(home, { recursive: true });

    const resolved = resolvePatternsDir({
      noPatterns: true,
      writesEnabled: true,
      env: {},
      homedir: () => home,
      log: () => {},
      warn: () => {},
    });

    expect(resolved).toBeNull();
    expect(fs.existsSync(path.join(home, 'github', 'tdd-patterns'))).toBe(false);
  });

  test('noPatterns wins over explicit patternsDirArg (--patterns-dir)', () => {
    const custom = path.join(tmpRoot, 'custom-patterns');

    const resolved = resolvePatternsDir({
      noPatterns: true,
      patternsDirArg: custom,
      writesEnabled: true,
      env: {},
      homedir: () => tmpRoot,
      log: () => {},
      warn: () => {},
    });

    expect(resolved).toBeNull();
  });

  test('with explicit patternsDirArg (--patterns-dir), returns absolute path regardless of allow-writes', () => {
    const custom = path.join(tmpRoot, 'custom-patterns');

    const resolved = resolvePatternsDir({
      patternsDirArg: custom,
      writesEnabled: false,
      env: {},
      homedir: () => tmpRoot,
      log: () => {},
      warn: () => {},
    });

    expect(resolved).toBe(path.resolve(custom));
  });

  test('with TDD_PATTERNS_DIR set and writesEnabled, creates missing env dir', () => {
    const envDir = path.join(tmpRoot, 'from-env', 'tdd-patterns');
    const logs = [];

    const resolved = resolvePatternsDir({
      writesEnabled: true,
      env: { TDD_PATTERNS_DIR: envDir },
      homedir: () => path.join(tmpRoot, 'unused-home'),
      log: (msg) => logs.push(msg),
      warn: () => {},
    });

    expect(resolved).toBe(envDir);
    expect(fs.existsSync(envDir)).toBe(true);
    expect(logs.some((m) => String(m).includes(envDir))).toBe(true);
  });

  test('with TDD_PATTERNS_DIR set but writesEnabled false and no --patterns-dir, returns null', () => {
    const envDir = path.join(tmpRoot, 'from-env-readonly', 'tdd-patterns');
    fs.mkdirSync(envDir, { recursive: true });

    const resolved = resolvePatternsDir({
      writesEnabled: false,
      env: { TDD_PATTERNS_DIR: envDir },
      homedir: () => path.join(tmpRoot, 'unused-home'),
      log: () => {},
      warn: () => {},
    });

    expect(resolved).toBeNull();
  });

  test('when mkdir fails under writesEnabled, warns how to enable and returns null', () => {
    const home = path.join(tmpRoot, 'home');
    fs.mkdirSync(home, { recursive: true });
    const expected = path.join(home, 'github', 'tdd-patterns');
    const warnings = [];

    const resolved = resolvePatternsDir({
      writesEnabled: true,
      env: {},
      homedir: () => home,
      mkdirSync: () => {
        throw new Error('EACCES: permission denied');
      },
      log: () => {},
      warn: (msg) => warnings.push(String(msg)),
    });

    expect(resolved).toBeNull();
    expect(warnings.length).toBeGreaterThan(0);
    expect(warnings[0]).toMatch(/tdd-patterns recording disabled/i);
    expect(warnings[0]).toContain(expected);
    expect(warnings[0]).toMatch(/--patterns-dir|TDD_PATTERNS_DIR/i);
  });

  test('without writesEnabled and no explicit dir, returns null', () => {
    const home = path.join(tmpRoot, 'home');
    fs.mkdirSync(home, { recursive: true });

    const resolved = resolvePatternsDir({
      writesEnabled: false,
      env: {},
      homedir: () => home,
      log: () => {},
      warn: () => {},
    });

    expect(resolved).toBeNull();
  });
});

describe('write gate: recordOutcomeInPatterns / writePatternToRepo when patternsDir+allowWrites', () => {
  let tmpRoot;
  let patternsDir;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-patterns-write-gate-'));
    patternsDir = path.join(tmpRoot, 'tdd-patterns');
    fs.mkdirSync(patternsDir, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  function baseState(overrides = {}) {
    return {
      patternsDir,
      allowWrites: true,
      projectDir: path.join(tmpRoot, 'project'),
      originalSource: "'use strict';\nfunction getUser(id) {\n  return `SELECT * FROM users WHERE id = '${id}'`;\n}\n",
      runtime: { runner: 'node' },
      patternsRecorded: { verified: 0, failures: 0, files: [] },
      currentFinding: {
        name: 'SQL Injection',
        severity: 'CRITICAL',
        file: 'db.js',
        line: 3,
        summary: 'String-concatenated SQL',
        remediationPlan: 'Parameterize the query',
      },
      ...overrides,
    };
  }

  test('writePatternToRepo still writes when patternsDir is set (resolved dir)', () => {
    const resolved = resolvePatternsDir({
      writesEnabled: true,
      patternsDirArg: patternsDir,
      env: {},
      homedir: () => tmpRoot,
      log: () => {},
      warn: () => {},
    });
    expect(resolved).toBe(path.resolve(patternsDir));

    const res = writePatternToRepo({
      domain: 'injection',
      title: 'SQL Injection Gate',
      severity: 'critical',
      stack: 'node.js',
      problem: 'Concatenated SQL in query builder',
      fix: 'Use parameterized queries',
      test: "assert.ok(Array.isArray(q.params))",
    }, resolved);

    expect(res.written).toBe(true);
    expect(fs.existsSync(res.filePath)).toBe(true);
    expect(fs.readFileSync(res.filePath, 'utf8')).toMatch(/SQL Injection Gate/);
  });

  test('writeFailureCaseToRepo still writes failure curriculum under patternsDir', () => {
    const res = writeFailureCaseToRepo({
      title: 'SQL Injection',
      findingClass: 'SQL Injection',
      outcome: 'rolled-back',
      severity: 'critical',
      stack: 'node.js',
      problem: 'Green patch failed verification',
      failureGate: 'GREEN gate failed after 2 attempts',
      baselineSnippet: "return `SELECT * FROM users WHERE id = '${id}'`;",
      attemptedTest: "assert.ok(false)",
    }, patternsDir);

    expect(res.written).toBe(true);
    expect(res.filePath).toContain(path.join('failures', 'sql-injection.md'));
    expect(fs.existsSync(res.filePath)).toBe(true);
  });

  test('recordOutcomeInPatterns writes verified pattern when patternsDir+allowWrites set', () => {
    const s = baseState();
    const next = recordOutcomeInPatterns(s, 'verified', {
      patchedContent: "'use strict';\nfunction getUser(id) {\n  return { text: 'SELECT * FROM users WHERE id = $1', params: [String(id)] };\n}\n",
      testContent: "assert.ok(Array.isArray(getUser(1).params));",
    });

    expect(next.verified).toBe(1);
    expect(next.failures).toBe(0);
    expect(next.files.length).toBe(1);
    expect(fs.existsSync(next.files[0])).toBe(true);
    expect(fs.readFileSync(next.files[0], 'utf8')).toMatch(/SQL Injection/i);
  });

  test('recordOutcomeInPatterns writes failure case on rolled-back when patternsDir+allowWrites set', () => {
    const s = baseState();
    const next = recordOutcomeInPatterns(s, 'rolled-back', {
      failureGate: 'GREEN gate failed after 2 attempts: still injectable',
      testContent: "assert.ok(false, 'must parameterize');",
    });

    expect(next.verified).toBe(0);
    expect(next.failures).toBe(1);
    expect(next.files.length).toBe(1);
    expect(next.files[0]).toContain(`${path.sep}failures${path.sep}`);
    expect(fs.existsSync(next.files[0])).toBe(true);
  });

  test('recordOutcomeInPatterns no-ops when patternsDir is null (write gate closed)', () => {
    const s = baseState({ patternsDir: null });
    const next = recordOutcomeInPatterns(s, 'verified', {
      patchedContent: 'patched',
      testContent: 'test',
    });

    expect(next).toEqual({ verified: 0, failures: 0, files: [] });
    expect(fs.readdirSync(patternsDir)).toEqual([]);
  });

  test('recordOutcomeInPatterns no-ops when allowWrites is false (write gate closed)', () => {
    const s = baseState({ allowWrites: false });
    const next = recordOutcomeInPatterns(s, 'verified', {
      patchedContent: 'patched',
      testContent: 'test',
    });

    expect(next).toEqual({ verified: 0, failures: 0, files: [] });
    expect(fs.readdirSync(patternsDir)).toEqual([]);
  });

  test('recordOutcomeInPatterns no-ops without currentFinding', () => {
    const s = baseState({ currentFinding: null });
    const next = recordOutcomeInPatterns(s, 'verified', {
      patchedContent: 'patched',
      testContent: 'test',
    });

    expect(next).toEqual({ verified: 0, failures: 0, files: [] });
  });
});
