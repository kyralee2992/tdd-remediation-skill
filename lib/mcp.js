'use strict';

/**
 * Zero-dependency JSON-RPC 2.0 stdio MCP server for @lhi/tdd-audit.
 * Exposes deterministic, read-only security & PQC verification tools:
 *   - tdd_scan       : static security scan (JSON summary + findings)
 *   - tdd_cbom       : CycloneDX 1.5 Cryptographic Bill of Materials + PQC readiness
 *   - tdd_verify_fix : diff/test integrity check + post-patch scan verification
 */

const path = require('path');
const readline = require('readline');
const { version } = require('../package.json');
const { quickScan } = require('./scanner');
const { toJson, toCbom } = require('./reporter');
const { checkDiffIntegrity } = require('./verifier');

const TOOLS = [
  {
    name: 'tdd_scan',
    description: 'Run a strictly read-only vulnerability scan on the current workspace (no file writes, no tickets, no new branches).',
    inputSchema: {
      type: 'object',
      properties: {
        subpath: { type: 'string', description: 'Optional relative directory inside the workspace to scan.' },
      },
    },
  },
  {
    name: 'tdd_cbom',
    description: 'Generate a CycloneDX 1.5 Cryptographic Bill of Materials (CBOM) and PQC readiness summary.',
    inputSchema: {
      type: 'object',
      properties: {
        subpath: { type: 'string', description: 'Optional relative directory inside the workspace to scan.' },
      },
    },
  },
  {
    name: 'tdd_verify_fix',
    description: 'Verify diff/test integrity (rejects .skip, audit_status:safe, weakened assertions) and re-scan the workspace.',
    inputSchema: {
      type: 'object',
      properties: {
        subpath: { type: 'string', description: 'Optional relative directory inside the workspace to scan.' },
        exploitTestSource: { type: 'string', description: 'Source code of the generated exploit test.' },
        patchedFiles: { type: 'object', description: 'Map of relative file path to patched file contents.' },
        baselineFiles: { type: 'object', description: 'Optional map of relative file path to baseline file contents.' },
      },
      required: ['exploitTestSource'],
    },
  },
];

function resolveSafeDir(baseDir, subpath) {
  const root = path.resolve(baseDir);
  if (!subpath) return root;
  const resolved = path.resolve(root, String(subpath));
  if (resolved !== root && !resolved.startsWith(root + path.sep)) {
    throw new Error('Path traversal rejected: subpath must stay inside workspace');
  }
  return resolved;
}

function handleRequest(req, cwd = process.cwd()) {
  if (!req || typeof req !== 'object') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }

  const { id, method, params = {} } = req;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: '@lhi/tdd-audit', version },
      },
    };
  }

  if (method === 'notifications/initialized') {
    return null;
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }

  if (method === 'tools/call') {
    const toolName = params.name;
    const args = params.arguments || {};

    try {
      if (toolName === 'tdd_scan') {
        const targetDir = resolveSafeDir(cwd, args.subpath);
        const findings = quickScan(targetDir);
        const report = toJson(findings);
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] },
        };
      }

      if (toolName === 'tdd_cbom') {
        const targetDir = resolveSafeDir(cwd, args.subpath);
        const findings = quickScan(targetDir);
        const cbom = toCbom(findings, targetDir);
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(cbom, null, 2) }] },
        };
      }

      if (toolName === 'tdd_verify_fix') {
        const targetDir = resolveSafeDir(cwd, args.subpath);
        const integrity = checkDiffIntegrity(
          args.baselineFiles || {},
          args.patchedFiles || {},
          args.exploitTestSource || ''
        );
        const findings = quickScan(targetDir).filter(f => !f.likelyFalsePositive && !f.inTestFile);
        const payload = {
          integrityOk: integrity.ok,
          violations: integrity.violations,
          remainingFindingsCount: findings.length,
          remainingFindings: findings,
        };
        return {
          jsonrpc: '2.0',
          id,
          result: {
            isError: !integrity.ok,
            content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          },
        };
      }

      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${toolName}` } };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: { isError: true, content: [{ type: 'text', text: err.message }] },
      };
    }
  }

  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

function startMcpServer(cwd = process.cwd()) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = handleRequest(req, cwd);
      if (res) process.stdout.write(JSON.stringify(res) + '\n');
    } catch {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      }) + '\n');
    }
  });
}

module.exports = { TOOLS, handleRequest, startMcpServer, resolveSafeDir };
