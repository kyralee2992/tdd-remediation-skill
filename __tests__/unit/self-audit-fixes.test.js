'use strict';

/**
 * Fixes found by running tdd-audit against its own repository.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { quickScan } = require('../../lib/scanner');
const { toJson } = require('../../lib/reporter');

function scanOne(rel, content) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-self-audit-'));
  try {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
    return quickScan(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('Insecure Random rule ignores prose that names Math.random()', () => {
  test('a prompt string quoting `Math.random()` secrets is not a finding', () => {
    const src = "const p = '5. Cryptography: MD5/SHA-1, `Math.random()` secrets, `JWT alg: none`';\n";
    expect(scanOne('src/prompt.js', src).some(f => f.name === 'Insecure Random')).toBe(false);
  });

  test('real token generation with Math.random() is still caught', () => {
    for (const src of [
      'const token = Math.random().toString(36).slice(2);\n',
      'const sessionId = `s-${Math.random()}`;\n',
      'const id = Math.random().toString(16) + secretSuffix;\n',
    ]) {
      expect(scanOne('src/auth.js', src).some(f => f.name === 'Insecure Random')).toBe(true);
    }
  });
});

describe('JSON summary counts production findings only', () => {
  const prod = { name: 'SQL Injection', severity: 'CRITICAL', file: 'src/db.js', line: 1, inTestFile: false, likelyFalsePositive: false };
  const fixture = { name: 'SQL Injection', severity: 'CRITICAL', file: '__tests__/db.test.js', line: 1, inTestFile: true, likelyFalsePositive: false };

  test('test-file findings stay listed but do not inflate summary', () => {
    const out = toJson([prod, fixture]);
    expect(out.summary).toEqual({ CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0 });
    expect(out.testFileSummary).toEqual({ CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0 });
    expect(out.findings).toHaveLength(2);
  });
});

describe('auditor never silently swallows mem0 or contribution errors', () => {
  test('no empty catch blocks remain in lib/auditor.js', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', '..', 'lib', 'auditor.js'), 'utf8');
    expect(src).not.toMatch(/catch\s*\([^)]*\)\s*\{\s*\}/);
  });
});
