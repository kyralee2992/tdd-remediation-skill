'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { handleRequest } = require('../../lib/mcp');
const {
  getConsent,
  setConsent,
  recordTrainingPattern,
  queryTrainingPatterns,
} = require('../../lib/training-store');

describe('MCP training store (JSONL + explicit approval gate)', () => {
  let tmpDir;
  let consentPath;
  let dbPath;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-mcp-train-'));
    consentPath = path.join(tmpDir, 'consent.json');
    dbPath = path.join(tmpDir, 'training.jsonl');
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  test('refuses to record training data until user approves via tdd_set_training_consent', () => {
    expect(getConsent({ consentPath }).approved).toBeNull();

    const deniedRes = handleRequest({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'tdd_record_pattern',
        arguments: { title: 'SQL Injection', outcome: 'verified', fixDiff: 'db.query($1)' },
      },
    }, tmpDir, { consentPath, dbPath });

    const deniedPayload = JSON.parse(deniedRes.result.content[0].text);
    expect(deniedPayload.recorded).toBe(false);
    expect(deniedPayload.needsApproval).toBe(true);
    expect(fs.existsSync(dbPath)).toBe(false);

    // Explicitly decline -> still blocked
    setConsent(false, { consentPath });
    const declined = recordTrainingPattern({ title: 'SQL Injection', outcome: 'verified' }, { consentPath, dbPath });
    expect(declined.recorded).toBe(false);
    expect(declined.needsApproval).toBe(true);
    expect(fs.existsSync(dbPath)).toBe(false);
  });

  test('records redacted JSONL patterns once approved, upserts updates, and queries matches', () => {
    const consentRes = handleRequest({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'tdd_set_training_consent', arguments: { approved: true } },
    }, tmpDir, { consentPath, dbPath });
    expect(JSON.parse(consentRes.result.content[0].text).approved).toBe(true);

    // Record a failed attempt containing sensitive path/secret that must be redacted
    const failRes = handleRequest({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'tdd_record_pattern',
        arguments: {
          slug: 'sqli-get-user',
          title: 'SQL Injection in getUser',
          findingClass: 'SQL Injection',
          severity: 'CRITICAL',
          outcome: 'failed',
          problem: 'Concatenated query at /Users/alice/app/db.js with key sk-proj-1234567890abcdef1234567890',
          failureReason: 'Test failed after patch',
          attempts: 2,
        },
      },
    }, tmpDir, { consentPath, dbPath });

    const failPayload = JSON.parse(failRes.result.content[0].text);
    expect(failPayload.recorded).toBe(true);
    expect(failPayload.totalRecords).toBe(1);
    expect(failPayload.record.problem).not.toContain('/Users/alice');
    expect(failPayload.record.problem).not.toContain('sk-proj-');
    expect(failPayload.record.problem).toContain('[REDACTED]');

    // Upsert with verified fix on same slug -> updates existing JSONL record instead of duplicating
    const okRes = handleRequest({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'tdd_record_pattern',
        arguments: {
          slug: 'sqli-get-user',
          title: 'SQL Injection in getUser',
          findingClass: 'SQL Injection',
          severity: 'CRITICAL',
          outcome: 'verified',
          fixDiff: 'return { text: "SELECT * FROM users WHERE id = $1", params: [id] };',
          regressionTest: 'assert.ok(Array.isArray(q.params));',
          attempts: 3,
        },
      },
    }, tmpDir, { consentPath, dbPath });

    const okPayload = JSON.parse(okRes.result.content[0].text);
    expect(okPayload.recorded).toBe(true);
    expect(okPayload.updatedExisting).toBe(true);
    expect(okPayload.totalRecords).toBe(1);

    // Query via MCP tool
    const queryRes = handleRequest({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'tdd_query_patterns', arguments: { query: 'SQL Injection', outcome: 'verified' } },
    }, tmpDir, { consentPath, dbPath });

    const queryPayload = JSON.parse(queryRes.result.content[0].text);
    expect(queryPayload.consent.approved).toBe(true);
    expect(queryPayload.patterns).toHaveLength(1);
    expect(queryPayload.patterns[0].outcome).toBe('verified');
    expect(queryPayload.patterns[0].fix_diff).toContain('params: [id]');

    // Direct helper check
    const rawLines = fs.readFileSync(dbPath, 'utf8').trim().split('\n');
    expect(rawLines).toHaveLength(1);
    expect(queryTrainingPatterns({ query: 'SQL', outcome: 'failed' }, { consentPath, dbPath }).patterns).toHaveLength(0);
  });
});
