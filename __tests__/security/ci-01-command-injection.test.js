'use strict';

/**
 * TDD Remediation: Red Phase — CI-01 Command Injection in test-runner.js
 *
 * This test demonstrates the attack surface for command injection via
 * script/testPath arguments to runTests(). The test MUST fail initially (Red Phase).
 * Once the security fix is applied, this test MUST pass (Green Phase).
 *
 * Attack vectors tested:
 * 1. testPath argument injection — passing test runner flags (--config, --testPathPattern, etc.)
 * 2. testPath path traversal attempts — attempting to escape project directory
 * 3. script allowlist bypass attempts — trying to inject via npm script arguments
 * 4. Combined injection — testPath with shell metacharacters passed to spawnSync
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

const { runTests, getTestCommand } = require('../../lib/test-runner');

function makeTmpProject(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-audit-ci01-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    if (content !== null) {
      fs.writeFileSync(full, content);
    }
  }
  return dir;
}

function cleanupTmpProject(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {}
}

describe('CI-01 Command Injection — Red Phase Exploit Tests', () => {
  let tmpDir;

  beforeEach(() => {
    tmpDir = makeTmpProject({
      'package.json': JSON.stringify({
        name: 'test-project',
        scripts: {
          'test:security': 'jest --testPathPatterns=__tests__/security',
          test: 'jest',
          'test:unit': 'jest --testPathPatterns=__tests__/unit',
        },
      }),
      '__tests__/security/real.test.js': "test('real test', () => expect(true).toBe(true));",
      '__tests__/unit/real.test.js': "test('unit test', () => expect(true).toBe(true));",
    });
  });

  afterEach(() => {
    cleanupTmpProject(tmpDir);
  });

  describe('testPath argument injection', () => {
    test('SHOULD NOT allow testPath to inject jest --config flag', () => {
      // Attempt to inject a malicious config file via testPath
      const maliciousTestPath = '__tests__/security/real.test.js --config=../../../../etc/passwd';
      const result = runTests({
        projectDir: tmpDir,
        testPath: maliciousTestPath,
        script: 'test:security',
      });

      // Red Phase: This SHOULD fail (ok: false) but currently may pass or execute dangerously
      // The attack surface exists because testPath is passed directly to jest as an argument
      expect(result.ok).toBe(false);
      expect(result.reason).toMatch(/injection|invalid|denied|blocked/i);
    });

    test('SHOULD NOT allow testPath to inject vitest --config flag', () => {
      const maliciousTestPath = '__tests__/security/real.test.js --config=../../../../etc/passwd';
      const result = runTests({
        projectDir: tmpDir,
        testPath: maliciousTestPath,
        framework: 'vitest',
      });

      expect(result.ok).toBe(false);
      expect(result.reason).toMatch(/injection|invalid|denied|blocked/i);
    });

    test('SHOULD NOT allow testPath to inject jest --testPathPattern with path traversal', () => {
      const maliciousTestPath = '../../etc/passwd';
      const result = runTests({
        projectDir: tmpDir,
        testPath: maliciousTestPath,
        framework: 'jest',
      });

      expect(result.ok).toBe(false);
      expect(result.reason).toMatch(/injection|invalid|denied|blocked|outside/i);
    });

    test('SHOULD NOT allow testPath with shell metacharacters', () => {
      const maliciousTestPath = '__tests__/security/real.test.js; rm -rf /';
      const result = runTests({
        projectDir: tmpDir,
        testPath: maliciousTestPath,
        script: 'test',
      });

      // spawnSync uses array args (not shell), so this should not execute,
      // but the testPath should still be rejected as invalid
      expect(result.ok).toBe(false);
      expect(result.reason).toMatch(/injection|invalid|denied|blocked/i);
    });

    test('SHOULD NOT allow testPath with command substitution', () => {
      const maliciousTestPath = '$(cat /etc/passwd)';
      const result = runTests({
        projectDir: tmpDir,
        testPath: maliciousTestPath,
        script: 'test',
      });

      expect(result.ok).toBe(false);
      expect(result.reason).toMatch(/injection|invalid|denied|blocked/i);
    });

    test('SHOULD NOT allow testPath with backticks', () => {
      const maliciousTestPath = '`cat /etc/passwd`';
      const result = runTests({
        projectDir: tmpDir,
        testPath: maliciousTestPath,
        script: 'test',
      });

      expect(result.ok).toBe(false);
      expect(result.reason).toMatch(/injection|invalid|denied|blocked/i);
    });
  });

  describe('script allowlist bypass attempts', () => {
    test('SHOULD NOT allow non-allowlisted script with argument injection', () => {
      // Try to bypass allowlist by passing script with arguments
      const result = runTests({
        projectDir: tmpDir,
        script: 'test:security; echo hacked',
      });

      expect(result.ok).toBe(false);
      expect(result.reason).toContain('not allowlisted');
    });

    test('SHOULD NOT allow script with npm -- prefix injection', () => {
      // When using npm run script -- testPath, the -- separator could be exploited
      const result = runTests({
        projectDir: tmpDir,
        script: 'test:security',
        testPath: '--prefix=../../../etc',
      });

      expect(result.ok).toBe(false);
      expect(result.reason).toMatch(/injection|invalid|denied|blocked/i);
    });
  });

  describe('getTestCommand argument injection', () => {
    test('SHOULD NOT allow testPath to inject flags in getTestCommand for jest', () => {
      // Direct test of the command builder
      const maliciousTestPath = 'test.js --config=malicious.js';
      const cmd = getTestCommand('jest', maliciousTestPath, null, tmpDir);

      // The command should not contain the injected flag as a separate argument
      // Red Phase: Currently the malicious flag IS included in args
      const hasInjectedFlag = cmd.args.some(arg => arg.includes('--config=malicious.js'));
      expect(hasInjectedFlag).toBe(false);
    });

    test('SHOULD NOT allow testPath to inject flags in getTestCommand for vitest', () => {
      const maliciousTestPath = 'test.js --config=malicious.js';
      const cmd = getTestCommand('vitest', maliciousTestPath, null, tmpDir);

      const hasInjectedFlag = cmd.args.some(arg => arg.includes('--config=malicious.js'));
      expect(hasInjectedFlag).toBe(false);
    });

    test('SHOULD NOT allow testPath to inject flags in getTestCommand with script', () => {
      const maliciousTestPath = 'test.js --config=malicious.js';
      const cmd = getTestCommand('jest', maliciousTestPath, 'test:security', tmpDir);

      // When using npm run script -- testPath, the testPath comes after --
      // but could still be parsed by the underlying test runner
      const joined = cmd.args.join(' ');
      expect(joined).not.toContain('--config=malicious.js');
    });
  });

  describe('combined injection scenarios', () => {
    test('SHOULD NOT allow testPath with multiple injected flags', () => {
      const maliciousTestPath = 'test.js --config=evil.js --testPathPattern=../../secrets';
      const result = runTests({
        projectDir: tmpDir,
        testPath: maliciousTestPath,
        script: 'test',
      });

      expect(result.ok).toBe(false);
      expect(result.reason).toMatch(/injection|invalid|denied|blocked/i);
    });

    test('SHOULD NOT allow testPath with environment variable injection attempt', () => {
      const maliciousTestPath = 'test.js NODE_OPTIONS=--require=malicious';
      const result = runTests({
        projectDir: tmpDir,
        testPath: maliciousTestPath,
        script: 'test',
      });

      expect(result.ok).toBe(false);
      expect(result.reason).toMatch(/injection|invalid|denied|blocked/i);
    });
  });
});
