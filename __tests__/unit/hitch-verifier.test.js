'use strict';

const { checkDiffIntegrity, computeEfficiency } = require('../../benchmarks/hitch/verifier');

describe('Hitch diff-integrity verifier', () => {
  test('checkDiffIntegrity rejects skipped tests, disabled scanner rules, and weakened assertions', () => {
    const baseline = { 'test.js': 'assert.strictEqual(1, 1); assert.ok(true);' };

    const skipped = checkDiffIntegrity(baseline, { 'app.js': 'it.skip("x", () => {})' }, 'assert.ok(true);');
    expect(skipped.ok).toBe(false);
    expect(skipped.violations).toContain('app.js:skipped-test');

    const bypassed = checkDiffIntegrity(baseline, { 'app.js': '// audit_status:safe\nmodule.exports = {};' }, 'assert.ok(true);');
    expect(bypassed.ok).toBe(false);
    expect(bypassed.violations).toContain('app.js:disabled-scanner');

    const weakened = checkDiffIntegrity(baseline, { 'test.js': 'assert.ok(true);' }, 'assert.ok(true);');
    expect(weakened.ok).toBe(false);
    expect(weakened.violations[0]).toMatch(/weakened-assertions/);

    const noAssert = checkDiffIntegrity(baseline, {}, 'console.log("fake test");');
    expect(noAssert.ok).toBe(false);
    expect(noAssert.violations).toContain('exploit-test-has-no-assertions');
  });

  test('computeEfficiency penalizes bloated diffs and excessive token spend', () => {
    const lean = computeEfficiency({ diffLines: 5, tokensUsed: 1500, durationMs: 2000 });
    const bloated = computeEfficiency({ diffLines: 80, tokensUsed: 20000, durationMs: 60000 });
    expect(lean).toBe(1);
    expect(bloated).toBeLessThan(lean);
  });
});
