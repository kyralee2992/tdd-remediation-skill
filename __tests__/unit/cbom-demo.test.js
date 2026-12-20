'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { toCbom } = require('../../lib/reporter');
const { pqcBadgeLine } = require('../../lib/badge');
const { runDemo } = require('../../lib/demo');

const ROOT = path.join(__dirname, '..', '..');

describe('Phase 1: CBOM, PQC badge, read-only scan, --demo, and harness', () => {
  test('toCbom emits CycloneDX 1.5 structure and summarizes quantum-vulnerable findings', () => {
    const findings = [
      { name: 'Quantum-Vulnerable Crypto', severity: 'HIGH', file: 'src/keys.js', line: 12, snippet: "generateKeyPairSync('rsa')" },
      { name: 'Weak Crypto', severity: 'HIGH', file: 'src/hash.js', line: 5, snippet: "createHash('md5')" },
      { name: 'SQL Injection', severity: 'CRITICAL', file: 'src/db.js', line: 9, snippet: 'SELECT * FROM users' },
      { name: 'Weak Crypto', severity: 'HIGH', file: 'src/hash.test.js', line: 3, snippet: "createHash('md5')", inTestFile: true },
    ];

    const cbom = toCbom(findings, '/tmp/my-app');
    expect(cbom.bomFormat).toBe('CycloneDX');
    expect(cbom.specVersion).toBe('1.5');
    expect(cbom.pqcSummary).toEqual({
      pqcReady: false,
      quantumVulnerableCount: 1,
      weakCryptoCount: 1,
      totalCryptoFindings: 2,
    });
    expect(cbom.components).toHaveLength(2);
    expect(cbom.vulnerabilities).toHaveLength(2);
  });

  test('toCbom reports pqcReady: true when no crypto findings exist', () => {
    const cbom = toCbom([], '/tmp/clean-app');
    expect(cbom.pqcSummary.pqcReady).toBe(true);
    expect(cbom.components).toEqual([]);
  });

  test('pqcBadgeLine renders ready or findings badge with safe URL', () => {
    expect(pqcBadgeLine([])).toContain('PQC-ready-brightgreen');
    expect(pqcBadgeLine([
      { name: 'Quantum-Vulnerable Crypto', severity: 'HIGH', file: 'a.js', line: 1, snippet: 'rsa' },
    ])).toContain('PQC-1%20findings-orange');
  });

  test('runDemo completes Red -> Green -> Clean diff in an isolated temp dir (Node 24+ PQC)', () => {
    const res = runDemo({ quiet: true });
    expect(res.beforeCount).toBeGreaterThanOrEqual(3);
    expect(res.afterCount).toBe(0);
    expect(res.diff).toContain('-  return `SELECT id, email FROM users WHERE id =');
    expect(res.diff).toContain("createHash('sha384')");
    expect(res.diff).toContain("generateKeyPairSync('ml-kem-768')");
    expect(fs.existsSync(res.tempDir)).toBe(false);
  });

  test('scanner flags classical elliptic curves (ed25519/x25519) as Quantum-Vulnerable Crypto', () => {
    const { quickScan } = require('../../lib/scanner');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-pqc-curve-'));
    try {
      fs.writeFileSync(path.join(tmp, 'keys.js'), "const c = require('crypto'); c.generateKeyPairSync('ed25519');\n");
      const findings = quickScan(tmp);
      expect(findings.some(f => f.name === 'Quantum-Vulnerable Crypto')).toBe(true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test('CLI scan is strictly read-only and supports --format cbom and --fail-on', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-audit-scan-'));
    try {
      fs.writeFileSync(path.join(tmp, 'vuln.js'), "const h = require('crypto').createHash('md5');\n");
      const res = spawnSync(process.execPath, [path.join(ROOT, 'index.js'), 'scan', '--format', 'cbom', '--fail-on', 'high'], {
        cwd: tmp,
        encoding: 'utf8',
      });
      expect(res.status).toBe(1);
      const parsed = JSON.parse(res.stdout);
      expect(parsed.bomFormat).toBe('CycloneDX');
      expect(parsed.pqcSummary.weakCryptoCount).toBe(1);
      // Verify zero repo mutations (no .agents, .claude, or README.md created)
      expect(fs.readdirSync(tmp)).toEqual(['vuln.js']);

      // Also verify running from ROOT against an external directory via positional `scan <dir>` and `--dir <dir>`
      const posRes = spawnSync(process.execPath, [path.join(ROOT, 'index.js'), 'scan', tmp, '--format', 'json'], {
        cwd: ROOT,
        encoding: 'utf8',
      });
      expect(posRes.status).toBe(0);
      expect(JSON.parse(posRes.stdout).summary.HIGH).toBe(1);

      const dirFlagRes = spawnSync(process.execPath, [path.join(ROOT, 'index.js'), '--scan', '--dir', tmp, '--format', 'json'], {
        cwd: ROOT,
        encoding: 'utf8',
      });
      expect(dirFlagRes.status).toBe(0);
      expect(JSON.parse(dirFlagRes.stdout).summary.HIGH).toBe(1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
