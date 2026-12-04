'use strict';

/**
 * TDD Remediation — Unit Tests for lib/test-runner.js
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  runTests,
  hashContent,
  normalizeTestPath,
  safePath,
  getTestCommand,
  calculateContentHash,
  DEFAULT_TIMEOUT_MS,
  MAX_TIMEOUT_MS,
} = require('../../lib/test-runner');

// ─── Helpers ──────────────────────────────────────────────────────────────────

function makeTmpProject(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-audit-test-runner-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    if (content !== null) {
      fs.writeFileSync(full, content);
    }
  }
  return dir;
}

function cleanupTmp(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('lib/test-runner.js', () => {
  let tmpDir;

  afterEach(() => {
    if (tmpDir) cleanupTmp(tmpDir);
    tmpDir = null;
  });

  describe('hashContent', () => {
    test('returns SHA-256 hex digest', () => {
      const hash = hashContent('hello world');
      expect(hash).toHaveLength(64);
      expect(hash).toMatch(/^[a-f0-9]+$/);
      // Deterministic
      expect(hashContent('hello world')).toBe(hash);
    });

    test('handles empty string', () => {
      const hash = hashContent('');
      expect(hash).toHaveLength(64);
    });

    test('handles unicode', () => {
      const hash = hashContent('🎉 test 中文');
      expect(hash).toHaveLength(64);
    });
  });

  describe('normalizeTestPath', () => {
    test('normalizes relative paths', () => {
      expect(normalizeTestPath('tests/foo.test.js')).toBe('tests/foo.test.js');
      expect(normalizeTestPath('./tests/foo.test.js')).toBe('tests/foo.test.js');
      expect(normalizeTestPath('tests\\foo.test.js')).toBe('tests/foo.test.js');
    });

    test('trims whitespace', () => {
      expect(normalizeTestPath('  tests/foo.test.js  ')).toBe('tests/foo.test.js');
    });

    test('returns null for non-strings', () => {
      expect(normalizeTestPath(null)).toBeNull();
      expect(normalizeTestPath(undefined)).toBeNull();
      expect(normalizeTestPath(123)).toBeNull();
      expect(normalizeTestPath('')).toBeNull();
    });
  });

  describe('safePath', () => {
    test('resolves relative paths within projectDir', () => {
      tmpDir = makeTmpProject({ 'src/index.js': 'console.log(1);' });
      const resolved = safePath('src/index.js', tmpDir);
      // On macOS, /var is a symlink to /private/var, so compare realpaths
      expect(fs.realpathSync(resolved)).toBe(fs.realpathSync(path.join(tmpDir, 'src/index.js')));
    });

    test('throws on directory traversal', () => {
      tmpDir = makeTmpProject({ 'src/index.js': '' });
      expect(() => safePath('../../etc/passwd', tmpDir)).toThrow('Access denied');
    });

    test('throws on absolute path outside project', () => {
      tmpDir = makeTmpProject({ 'src/index.js': '' });
      expect(() => safePath('/etc/passwd', tmpDir)).toThrow('Access denied');
    });

    test('throws on empty path', () => {
      tmpDir = makeTmpProject({});
      expect(() => safePath('', tmpDir)).toThrow('path must be a non-empty string');
    });
  });

  describe('getTestCommand', () => {
    beforeEach(() => {
      tmpDir = makeTmpProject({
        'package.json': JSON.stringify({
          scripts: { 'test:security': 'jest --testPathPattern=security' },
        }),
      });
    });

    test('jest command with testPath', () => {
      const cmd = getTestCommand('jest', 'tests/security.test.js', null, tmpDir);
      expect(cmd.command).toBe('npx');
      expect(cmd.args).toContain('jest');
      expect(cmd.args).toContain('--testPathPattern');
      expect(cmd.args).toContain('tests/security.test.js');
    });

    test('jest command without testPath', () => {
      const cmd = getTestCommand('jest', null, null, tmpDir);
      expect(cmd.args).toContain('jest');
      expect(cmd.args).not.toContain('--testPathPattern');
    });

    test('vitest command', () => {
      const cmd = getTestCommand('vitest', 'tests/foo.test.js', null, tmpDir);
      expect(cmd.command).toBe('npx');
      expect(cmd.args).toEqual(['vitest', 'run', 'tests/foo.test.js']);
    });

    test('mocha command', () => {
      const cmd = getTestCommand('mocha', 'tests/foo.test.js', null, tmpDir);
      expect(cmd.command).toBe('npx');
      expect(cmd.args).toEqual(['mocha', 'tests/foo.test.js']);
    });

    test('pytest command', () => {
      const cmd = getTestCommand('pytest', 'tests/test_foo.py', null, tmpDir);
      expect(cmd.command).toBe('python');
      expect(cmd.args).toContain('-m');
      expect(cmd.args).toContain('pytest');
      expect(cmd.args).toContain('tests/test_foo.py');
    });

    test('go command', () => {
      const cmd = getTestCommand('go', 'tests/foo_test.go', null, tmpDir);
      expect(cmd.command).toBe('go');
      expect(cmd.args).toContain('test');
      expect(cmd.args).toContain('-v');
    });

    test('flutter command', () => {
      const cmd = getTestCommand('flutter', 'tests/foo_test.dart', null, tmpDir);
      expect(cmd.command).toBe('flutter');
      expect(cmd.args).toEqual(['test', 'tests/foo_test.dart']);
    });

    test('allowlisted npm script uses npm run', () => {
      const cmd = getTestCommand('jest', 'tests/foo.test.js', 'test:security', tmpDir);
      expect(cmd.command).toBe('npm');
      expect(cmd.args).toEqual(['run', 'test:security', '--', 'tests/foo.test.js']);
    });

    test('non-allowlisted script throws', () => {
      expect(() => getTestCommand('jest', null, 'test:evil', tmpDir)).toThrow('not allowlisted');
    });

    test('unknown framework defaults to jest', () => {
      const cmd = getTestCommand('unknown-framework', 'tests/foo.test.js', null, tmpDir);
      expect(cmd.args).toContain('jest');
    });
  });

  describe('calculateContentHash', () => {
    test('returns hash for existing test file', () => {
      tmpDir = makeTmpProject({ 'tests/foo.test.js': 'test content' });
      const hash = calculateContentHash(tmpDir, 'tests/foo.test.js');
      expect(hash).toBe(hashContent('test content'));
    });

    test('returns null for non-existent file', () => {
      tmpDir = makeTmpProject({});
      const hash = calculateContentHash(tmpDir, 'tests/missing.test.js');
      expect(hash).toBeNull();
    });

    test('returns null for directory', () => {
      tmpDir = makeTmpProject({ 'tests/foo.test.js': 'x' });
      // Create a directory
      fs.mkdirSync(path.join(tmpDir, 'tests_dir'), { recursive: true });
      const hash = calculateContentHash(tmpDir, 'tests_dir');
      expect(hash).toBeNull();
    });

    test('returns null for null/empty testPath', () => {
      tmpDir = makeTmpProject({ 'tests/foo.test.js': 'x' });
      expect(calculateContentHash(tmpDir, null)).toBeNull();
      expect(calculateContentHash(tmpDir, '')).toBeNull();
    });

    test('returns null for path traversal attempt', () => {
      tmpDir = makeTmpProject({ 'tests/foo.test.js': 'x' });
      const hash = calculateContentHash(tmpDir, '../../etc/passwd');
      expect(hash).toBeNull();
    });
  });

  describe('runTests', () => {
    test('fails without projectDir', () => {
      const result = runTests({});
      expect(result.ok).toBe(false);
      expect(result.reason).toContain('projectDir is required');
    });

    test('fails with non-existent projectDir', () => {
      const result = runTests({ projectDir: '/nonexistent/path' });
      expect(result.ok).toBe(false);
      expect(result.reason).toContain('does not exist');
    });

    test('fails with non-allowlisted script', () => {
      tmpDir = makeTmpProject({ 'package.json': '{}' });
      const result = runTests({ projectDir: tmpDir, script: 'test:evil' });
      expect(result.ok).toBe(false);
      expect(result.reason).toContain('not allowlisted');
    });

    test('returns correct shape', () => {
      tmpDir = makeTmpProject({ 'package.json': '{}' });
      const result = runTests({ projectDir: tmpDir, framework: 'jest' });
      expect(result).toHaveProperty('ok');
      expect(result).toHaveProperty('passed');
      expect(result).toHaveProperty('exitCode');
      expect(result).toHaveProperty('timedOut');
      expect(result).toHaveProperty('command');
      expect(result).toHaveProperty('contentHash');
    });
  });

  describe('timeout constants', () => {
    test('DEFAULT_TIMEOUT_MS is 5 minutes', () => {
      expect(DEFAULT_TIMEOUT_MS).toBe(5 * 60 * 1000);
    });

    test('MAX_TIMEOUT_MS is 10 minutes', () => {
      expect(MAX_TIMEOUT_MS).toBe(10 * 60 * 1000);
    });
  });
});
