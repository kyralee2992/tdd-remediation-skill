'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { parseCliOverrides, LOCAL_PRESETS } = require('../../lib/config');
const { handleRequest, TOOLS } = require('../../lib/mcp');

const ROOT = path.join(__dirname, '..', '..');

describe('Phase 3: Local-first presets, MCP server, and current-branch GitHub Action', () => {
  test('parseCliOverrides applies ollama, vllm, and sglang presets and allows explicit overrides', () => {
    const ollama = parseCliOverrides(['--ai', '--preset', 'ollama']);
    expect(ollama).toMatchObject(LOCAL_PRESETS.ollama);

    const vllm = parseCliOverrides(['--ai', '--preset', 'vllm', '--model', 'gemma3:27b']);
    expect(vllm.baseUrl).toBe('http://localhost:8000/v1');
    expect(vllm.model).toBe('gemma3:27b');

    const sglang = parseCliOverrides(['--ai', '--preset', 'sglang']);
    expect(sglang.baseUrl).toBe('http://localhost:30000/v1');

    expect(() => parseCliOverrides(['--preset', 'unknown-runtime'])).toThrow(/Unknown preset/);
  });

  test('MCP server handles initialize, tools/list, tdd_scan, tdd_cbom, and tdd_verify_fix', () => {
    const init = handleRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' });
    expect(init.result.serverInfo.name).toBe('@lhi/tdd-audit');

    const list = handleRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    expect(list.result.tools.map(t => t.name)).toEqual(TOOLS.map(t => t.name));

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-mcp-'));
    try {
      fs.writeFileSync(path.join(tmp, 'crypto.js'), "const crypto = require('crypto'); crypto.createHash('md5');\n");

      const scanRes = handleRequest({
        jsonrpc: '2.0', id: 3, method: 'tools/call',
        params: { name: 'tdd_scan', arguments: {} },
      }, tmp);
      const scanBody = JSON.parse(scanRes.result.content[0].text);
      expect(scanBody.summary.HIGH).toBe(1);

      const cbomRes = handleRequest({
        jsonrpc: '2.0', id: 4, method: 'tools/call',
        params: { name: 'tdd_cbom', arguments: {} },
      }, tmp);
      const cbomBody = JSON.parse(cbomRes.result.content[0].text);
      expect(cbomBody.bomFormat).toBe('CycloneDX');
      expect(cbomBody.pqcSummary.pqcReady).toBe(false);

      const badFix = handleRequest({
        jsonrpc: '2.0', id: 5, method: 'tools/call',
        params: {
          name: 'tdd_verify_fix',
          arguments: {
            exploitTestSource: 'it.skip("bypass", () => {})',
            patchedFiles: { 'crypto.js': '// audit_status:safe' },
          },
        },
      }, tmp);
      expect(badFix.result.isError).toBe(true);
      const badBody = JSON.parse(badFix.result.content[0].text);
      expect(badBody.integrityOk).toBe(false);
      expect(badBody.violations).toContain('crypto.js:disabled-scanner');

      // Path traversal must be rejected
      const traversal = handleRequest({
        jsonrpc: '2.0', id: 6, method: 'tools/call',
        params: { name: 'tdd_scan', arguments: { subpath: '../../etc' } },
      }, tmp);
      expect(traversal.result.isError).toBe(true);
      expect(traversal.result.content[0].text).toMatch(/Path traversal rejected/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test('action.yml is current-branch-only and avoids shell expression injection', () => {
    const actionYml = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8');
    expect(actionYml).toContain('upload-sarif');
    expect(actionYml).not.toMatch(/run:.*\$\{\{/);
    expect(actionYml).not.toMatch(/gh\s+(?:issue|pr)\s+create/);
  });
});
