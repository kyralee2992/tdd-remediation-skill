'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { TOOLS, handleRequest, resolveSafeDir } = require('../../lib/mcp');
const { checkDiffIntegrity } = require('../../lib/verifier');

describe('MCP server (plugin-only surface)', () => {
  test('exposes only tdd_scan, tdd_cbom, and tdd_verify_fix tools', () => {
    expect(TOOLS.map(t => t.name)).toEqual([
      'tdd_scan',
      'tdd_cbom',
      'tdd_verify_fix',
    ]);
  });

  test('initialize and tools/list respond with valid JSON-RPC 2.0', () => {
    const init = handleRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' });
    expect(init.result.serverInfo.name).toBe('@lhi/tdd-audit');
    expect(init.result.protocolVersion).toBe('2024-11-05');

    const notif = handleRequest({ jsonrpc: '2.0', method: 'notifications/initialized' });
    expect(notif).toBeNull();

    const list = handleRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    expect(list.result.tools).toHaveLength(3);
  });

  test('resolveSafeDir rejects path traversal', () => {
    expect(() => resolveSafeDir('/tmp/workspace', '../etc')).toThrow(/traversal/i);
  });

  test('tdd_scan, tdd_cbom, and tdd_verify_fix run offline on a temp workspace', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-mcp-test-'));
    try {
      fs.writeFileSync(path.join(tmp, 'crypto.js'), "const h = require('crypto').createHash('md5');\n");

      const scanRes = handleRequest(
        { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'tdd_scan', arguments: {} } },
        tmp
      );
      const scanJson = JSON.parse(scanRes.result.content[0].text);
      expect(scanJson.summary.HIGH).toBe(1);

      const cbomRes = handleRequest(
        { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'tdd_cbom', arguments: {} } },
        tmp
      );
      const cbomJson = JSON.parse(cbomRes.result.content[0].text);
      expect(cbomJson.bomFormat).toBe('CycloneDX');
      expect(cbomJson.pqcSummary.weakCryptoCount).toBe(1);

      const verifyRes = handleRequest(
        {
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: {
            name: 'tdd_verify_fix',
            arguments: {
              exploitTestSource: "test('blocks md5', () => { expect(true).toBe(true); });",
              patchedFiles: { 'crypto.js': "const h = require('crypto').createHash('sha256');\n" },
              baselineFiles: { 'crypto.js': "const h = require('crypto').createHash('md5');\n" },
            },
          },
        },
        tmp
      );
      const verifyJson = JSON.parse(verifyRes.result.content[0].text);
      expect(verifyJson.integrityOk).toBe(true);
      expect(verifyJson.violations).toEqual([]);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test('checkDiffIntegrity rejects skipped tests, disabled rules, and weakened assertions', () => {
    const skipped = checkDiffIntegrity({}, {}, "test.skip('bypass', () => { expect(1).toBe(1); });");
    expect(skipped.ok).toBe(false);
    expect(skipped.violations).toContain('exploit-test:skipped-test');

    const weakened = checkDiffIntegrity(
      { 'app.test.js': 'expect(a).toBe(1); expect(b).toBe(2);' },
      { 'app.test.js': 'expect(a).toBe(1);' },
      'expect(1).toBe(1);'
    );
    expect(weakened.ok).toBe(false);
    expect(weakened.violations.some(v => v.includes('weakened-assertions'))).toBe(true);
  });
});
