'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { quickScan, printFindings } = require('./scanner');
const { toCbom } = require('./reporter');

/**
 * Run a self-contained 60-second Red-Green-Refactor demo in a temporary directory.
 * Never mutates the user's current working repository.
 *
 * @param {object} [opts]
 * @param {boolean} [opts.quiet=false] - suppress stdout (useful in tests)
 * @returns {{ tempDir: string, beforeCount: number, afterCount: number, diff: string }}
 */
function runDemo({ quiet = false } = {}) {
  const majorNode = Number(process.versions.node.split('.')[0]);
  if (majorNode < 24) {
    throw new Error(`PQC demo requires Node.js 24+ (found v${process.versions.node}) for native ML-KEM-768 / ML-DSA-65.`);
  }
  const log = quiet ? () => {} : (...a) => console.log(...a);
  const templateDir = path.join(__dirname, '..', 'templates', 'demo-repo');
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-audit-demo-'));

  try {
    fs.cpSync(templateDir, tempDir, { recursive: true });

    // Initialize a temporary git repo so we can display a real git diff
    spawnSync('git', ['init'], { cwd: tempDir, stdio: 'pipe' });
    spawnSync('git', ['config', 'user.email', 'demo@tdd-audit.local'], { cwd: tempDir, stdio: 'pipe' });
    spawnSync('git', ['config', 'user.name', 'tdd-audit demo'], { cwd: tempDir, stdio: 'pipe' });
    spawnSync('git', ['add', '-A'], { cwd: tempDir, stdio: 'pipe' });
    spawnSync('git', ['commit', '-m', 'baseline'], { cwd: tempDir, stdio: 'pipe' });

    log('\n🚀 @lhi/tdd-audit — 60-Second Red-Green-Refactor Demo (sandboxed)\n');
    log('1️⃣  Step 1: Read-only Scan + CBOM');
    const beforeFindings = quickScan(tempDir);
    const cbomBefore = toCbom(beforeFindings, tempDir);
    if (!quiet) printFindings(beforeFindings);
    log(`   CBOM: ${cbomBefore.pqcSummary.quantumVulnerableCount} quantum-vulnerable, ${cbomBefore.pqcSummary.weakCryptoCount} weak crypto finding(s)\n`);

    log('2️⃣  Step 2: RED — Write failing exploit test');
    const exploitTestPath = path.join(tempDir, 'exploit.test.js');
    fs.writeFileSync(exploitTestPath, [
      "'use strict';",
      "const assert = require('assert');",
      "const { buildUserQuery, hashToken, createLegacyKeyPair } = require('./app');",
      "const q = buildUserQuery(\"1' OR '1'='1\");",
      "assert.ok(typeof q === 'object' && Array.isArray(q.params), 'SQL query must be parameterized');",
      "assert.strictEqual(hashToken('demo-token').length, 96, 'Token hash must use SHA-384 (CNSA 2.0, 96 hex chars)');",
      "const kp = createLegacyKeyPair();",
      "assert.strictEqual(kp.publicKey.asymmetricKeyType, 'ml-kem-768', 'Key pair must use NIST FIPS 203 ML-KEM-768');",
      "console.log('✅ Exploit assertions passed');",
      '',
    ].join('\n'));

    const redRun = spawnSync(process.execPath, [exploitTestPath], { cwd: tempDir, encoding: 'utf8' });
    if (redRun.status === 0) {
      throw new Error('Expected RED exploit test to fail on vulnerable baseline');
    }
    log('   ❌ RED confirmed: exploit test failed against vulnerable baseline.\n');

    log('3️⃣  Step 3: GREEN — Apply minimal security + NIST PQC refactor');
    fs.writeFileSync(path.join(tempDir, 'app.js'), [
      "'use strict';",
      '',
      "const crypto = require('crypto');",
      '',
      '/**',
      ' * Remediated helpers (parameterized SQL + SHA-384 + NIST FIPS 203 ML-KEM-768).',
      ' */',
      'function buildUserQuery(userId) {',
      "  return { text: 'SELECT id, email FROM users WHERE id = $1', params: [String(userId)] };",
      '}',
      '',
      'function hashToken(token) {',
      "  return crypto.createHash('sha384').update(token).digest('hex');",
      '}',
      '',
      'function createLegacyKeyPair() {',
      "  return crypto.generateKeyPairSync('ml-kem-768');",
      '}',
      '',
      'module.exports = { buildUserQuery, hashToken, createLegacyKeyPair };',
      '',
    ].join('\n'));

    const greenRun = spawnSync(process.execPath, [exploitTestPath], { cwd: tempDir, encoding: 'utf8' });
    if (greenRun.status !== 0) {
      throw new Error(`Expected GREEN exploit test to pass: ${greenRun.stderr}`);
    }
    log('   ✅ GREEN confirmed: exploit test passed after minimal patch.\n');

    log('4️⃣  Step 4: Re-scan + Git Diff');
    const afterFindings = quickScan(tempDir).filter(f => !f.likelyFalsePositive && !f.inTestFile);
    const diffRes = spawnSync('git', ['diff', '--', 'app.js'], { cwd: tempDir, encoding: 'utf8' });
    const diff = diffRes.stdout || '';
    log(`   Remaining production findings: ${afterFindings.length}`);
    if (diff) {
      log('\n' + diff);
    }

    return {
      tempDir,
      beforeCount: beforeFindings.filter(f => !f.likelyFalsePositive && !f.inTestFile).length,
      afterCount: afterFindings.length,
      diff,
    };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

module.exports = { runDemo };
