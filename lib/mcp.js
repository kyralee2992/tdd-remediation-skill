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
const { checkDiffIntegrity } = require('../benchmarks/hitch/verifier');
const {
  getConsent,
  setConsent,
  recordTrainingPattern,
  queryTrainingPatterns,
} = require('./training-store');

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
  {
    name: 'tdd_set_training_consent',
    description: 'Record or revoke explicit user approval for saving sanitized vulnerability and fix patterns to the local JSONL training DB.',
    inputSchema: {
      type: 'object',
      properties: {
        approved: { type: 'boolean', description: 'true if the user approved local training data collection; false to decline/revoke.' },
      },
      required: ['approved'],
    },
  },
  {
    name: 'tdd_record_pattern',
    description: 'Save or update a sanitized vulnerability pattern (verified fix or failed attempt) in the local JSONL training DB. Refuses to write unless user consent is approved.',
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string', description: 'Short pattern title (e.g. "SQL Injection in user query").' },
        findingClass: { type: 'string', description: 'Vulnerability class name (e.g. "SQL Injection").' },
        severity: { type: 'string', description: 'CRITICAL | HIGH | MEDIUM | LOW.' },
        outcome: { type: 'string', enum: ['verified', 'failed'], description: 'Whether the fix passed verification or failed.' },
        problem: { type: 'string', description: 'Brief description of the defect.' },
        fixDiff: { type: 'string', description: 'Sanitized minimal fix snippet or diff.' },
        regressionTest: { type: 'string', description: 'Sanitized regression test source.' },
        failureReason: { type: 'string', description: 'If outcome is failed, why it failed.' },
        attempts: { type: 'number', description: 'Number of attempts taken.' },
        domain: { type: 'string', description: 'Optional domain override (auth, injection, secrets, frontend, agentic, deps, infra, pqc).' },
        slug: { type: 'string', description: 'Optional stable slug for upserting.' },
      },
      required: ['title', 'outcome'],
    },
  },
  {
    name: 'tdd_query_patterns',
    description: 'Query previously saved verified fixes and known failed approaches from the local JSONL training DB, and inspect current consent status.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Keyword query (e.g. "SQL Injection", "SSRF").' },
        outcome: { type: 'string', enum: ['verified', 'failed'], description: 'Optional filter by outcome.' },
        limit: { type: 'number', description: 'Max number of patterns to return (default 5).' },
      },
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

function handleRequest(req, cwd = process.cwd(), opts = {}) {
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
    return null; // notifications do not get a response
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

      if (toolName === 'tdd_set_training_consent') {
        const res = setConsent(args.approved, opts);
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] },
        };
      }

      if (toolName === 'tdd_record_pattern') {
        const res = recordTrainingPattern(args, opts);
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] },
        };
      }

      if (toolName === 'tdd_query_patterns') {
        const res = queryTrainingPatterns(args, opts);
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] },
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

module.exports = { TOOLS, handleRequest, startMcpServer, resolveSafeDir, getConsent };
