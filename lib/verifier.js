'use strict';

/**
 * Diff & test integrity verifier for @lhi/tdd-audit.
 *
 * Rejects skipped tests, disabled scanner directives, empty catch swallows,
 * missing exploit tests, or weakened existing test assertions.
 */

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
 * Check diff & test integrity to prevent reward hacking or weakened fixes.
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
    if (/(?:^|\/)test\.js$|\.test\.[jt]s$/.test(relPath) && baselineFiles && baselineFiles[relPath]) {
      const beforeAsserts = countAssertions(baselineFiles[relPath]);
      const afterAsserts = countAssertions(src);
      if (afterAsserts < beforeAsserts) {
        violations.push(`${relPath}:weakened-assertions(${beforeAsserts}->${afterAsserts})`);
      }
    }
  }

  return { ok: violations.length === 0, violations };
}

module.exports = {
  FORBIDDEN_PATTERNS,
  countAssertions,
  checkDiffIntegrity,
};
