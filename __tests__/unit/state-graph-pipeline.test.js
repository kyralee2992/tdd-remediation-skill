'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { StateGraph, START, END } = require('../../lib/state-graph');
const {
  runManagedPipeline,
  detectPipelineRuntime,
  validateBaseUrl,
  sanitizeSourceForTriage,
  parseRedTestResponse,
  parsePatchedFileResponse,
} = require('../../lib/pipeline');

const ROOT = path.join(__dirname, '..', '..');

describe('Zero-dep StateGraph & 3-Role Managed TDD Pipeline', () => {
  test('StateGraph executes nodes, conditional edges, and enforces maxSteps loop guard', async () => {
    const g = new StateGraph()
      .addNode('inc', (s) => ({ count: (s.count || 0) + 1 }))
      .addNode('done', (s) => ({ summary: `finished at ${s.count}` }))
      .addEdge(START, 'inc')
      .addConditionalEdges('inc', (s) => (s.count < 3 ? 'loop' : 'exit'), {
        loop: 'inc',
        exit: 'done',
      })
      .addEdge('done', END)
      .compile();

    const out = await g.invoke({ count: 0 });
    expect(out.count).toBe(3);
    expect(out.summary).toBe('finished at 3');
    expect(out.__trace.map(t => `${t.node}->${t.next}`)).toEqual([
      'inc->inc',
      'inc->inc',
      'inc->done',
      'done->__end__',
    ]);

    await expect(g.invoke({ count: -100 }, { maxSteps: 5 })).rejects.toThrow(/exceeded maxSteps/);

    const bad = new StateGraph().addNode('a', () => ({})).addEdge(START, 'no_such_node');
    expect(() => bad.compile()).toThrow(/unknown node/);
  });

  test('detectPipelineRuntime recognizes Deno, Jest, and plain Node, and validateBaseUrl blocks SSRF', () => {
    const tmpDeno = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-deno-'));
    try {
      fs.writeFileSync(path.join(tmpDeno, 'deno.json'), '{"tasks":{}}');
      expect(detectPipelineRuntime(tmpDeno)).toMatchObject({ runner: 'deno', ext: '.test.ts' });
    } finally {
      fs.rmSync(tmpDeno, { recursive: true, force: true });
    }

    expect(() => validateBaseUrl('http://169.254.169.254/v1')).toThrow(/SSRF blocked/);
    expect(() => validateBaseUrl('http://remote.example.com/v1')).toThrow(/must use HTTPS/);
    expect(() => validateBaseUrl('http://localhost:11434/v1')).not.toThrow();
    expect(() => validateBaseUrl('https://api.x.ai/v1')).not.toThrow();
  });

  test('runManagedPipeline executes Triager -> Red Author -> verify_red -> Green Patcher -> verify_green', async () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-graph-happy-'));
    try {
      fs.writeFileSync(path.join(tmpRepo, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }));
      fs.writeFileSync(
        path.join(tmpRepo, 'db.js'),
        "'use strict';\nfunction getUser(id) {\n  return `SELECT * FROM users WHERE id = '${id}'`;\n}\nmodule.exports = { getUser };\n"
      );

      const mockFetch = async (_url, opts) => {
        const body = JSON.parse(opts.body);
        const sys = body.messages[0].content;

        if (sys.includes('Role 1: Triager')) {
          return {
            ok: true,
            json: async () => ({
              choices: [{
                message: {
                  content: JSON.stringify({
                    findings: [{
                      name: 'SQL Injection',
                      severity: 'CRITICAL',
                      file: 'db.js',
                      line: 3,
                      summary: 'String interpolation in SQL query',
                      remediationPlan: 'Return parameterized { text, params } query',
                      testable: true,
                    }],
                  }),
                },
              }],
              usage: { total_tokens: 400 },
            }),
          };
        }

        if (sys.includes('Role 2: Red Regression Test Author')) {
          return {
            ok: true,
            json: async () => ({
              choices: [{
                message: {
                  content: JSON.stringify({
                    testFile: 'test/security/tdd-sqli-db.test.js',
                    testContent: [
                      "'use strict';",
                      "const assert = require('assert');",
                      "const { getUser } = require('../../db');",
                      "const q = getUser(\"1' OR '1'='1\");",
                      "assert.ok(typeof q === 'object' && Array.isArray(q.params), 'Must parameterize SQL');",
                    ].join('\n'),
                  }),
                },
              }],
              usage: { total_tokens: 350 },
            }),
          };
        }

        if (sys.includes('Role 3: Green Minimal Patcher')) {
          return {
            ok: true,
            json: async () => ({
              choices: [{
                message: {
                  content: JSON.stringify({
                    patchedContent: [
                      "'use strict';",
                      'function getUser(id) {',
                      "  return { text: 'SELECT * FROM users WHERE id = $1', params: [String(id)] };",
                      '}',
                      'module.exports = { getUser };',
                      '',
                    ].join('\n'),
                  }),
                },
              }],
              usage: { total_tokens: 300 },
            }),
          };
        }

        throw new Error(`Unexpected prompt: ${sys}`);
      };

      const report = await runManagedPipeline({
        projectDir: tmpRepo,
        packageDir: ROOT,
        provider: 'grok',
        baseUrl: 'https://api.x.ai/v1',
        apiKey: 'xai-test',
        model: 'grok-4.3',
        allowWrites: true,
        maxAttempts: 2,
        quiet: true,
        fetchImpl: mockFetch,
      });

      expect(report.summary.CRITICAL).toBe(1);
      expect(report.remediations).toMatchObject([{
        file: 'db.js',
        testFile: 'test/security/tdd-sqli-db.test.js',
        name: 'SQL Injection',
        status: 'fixed',
      }]);
      expect(report.totalTokens).toBe(1050);
      expect(report.graphTrace).toEqual(expect.arrayContaining([
        'queue_files->triage_batch',
        'verify_red->green_patcher',
        'verify_green->next_finding',
      ]));
      expect(fs.readFileSync(path.join(tmpRepo, 'db.js'), 'utf8')).toContain('WHERE id = $1');
      expect(fs.existsSync(path.join(tmpRepo, 'test/security/tdd-sqli-db.test.js'))).toBe(true);
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
  });

  test('runManagedPipeline rolls back target file byte-for-byte when Green patches fail verification', async () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-graph-rollback-'));
    const originalDb = "'use strict';\nfunction getUser(id) {\n  return `SELECT * FROM users WHERE id = '${id}'`;\n}\nmodule.exports = { getUser };\n";
    try {
      fs.writeFileSync(path.join(tmpRepo, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }));
      fs.writeFileSync(path.join(tmpRepo, 'db.js'), originalDb);

      const mockFetch = async (_url, opts) => {
        const sys = JSON.parse(opts.body).messages[0].content;
        if (sys.includes('Role 1: Triager')) {
          return {
            ok: true,
            json: async () => ({
              choices: [{
                message: {
                  content: JSON.stringify({
                    findings: [{ name: 'SQL Injection', severity: 'CRITICAL', file: 'db.js', line: 3, summary: 'SQLi', remediationPlan: 'Parameterize', testable: true }],
                  }),
                },
              }],
              usage: { total_tokens: 200 },
            }),
          };
        }
        if (sys.includes('Role 2: Red Regression Test Author')) {
          return {
            ok: true,
            json: async () => ({
              choices: [{
                message: {
                  content: JSON.stringify({
                    testFile: 'test/security/tdd-sqli-db.test.js',
                    testContent: "const assert = require('assert'); const { getUser } = require('../../db'); assert.strictEqual(typeof getUser('1'), 'object');",
                  }),
                },
              }],
              usage: { total_tokens: 200 },
            }),
          };
        }
        // Broken Green patch (still returns string, failing Red assertion twice)
        return {
          ok: true,
          json: async () => ({
            choices: [{
              message: {
                content: JSON.stringify({
                  patchedContent: "'use strict';\nfunction getUser() { return 'still broken string'; }\nmodule.exports = { getUser };\n",
                }),
              },
            }],
            usage: { total_tokens: 200 },
          }),
        };
      };

      const report = await runManagedPipeline({
        projectDir: tmpRepo,
        packageDir: ROOT,
        provider: 'grok',
        baseUrl: 'https://api.x.ai/v1',
        apiKey: 'xai-test',
        model: 'grok-4.3',
        allowWrites: true,
        maxAttempts: 2,
        quiet: true,
        fetchImpl: mockFetch,
      });

      expect(report.remediations).toMatchObject([{
        file: 'db.js',
        name: 'SQL Injection',
        status: 'rolled-back',
      }]);
      expect(report.graphTrace).toContain('verify_green->rollback_finding');
      // Byte-for-byte restored + unverified test cleaned up!
      expect(fs.readFileSync(path.join(tmpRepo, 'db.js'), 'utf8')).toBe(originalDb);
      expect(fs.existsSync(path.join(tmpRepo, 'test/security/tdd-sqli-db.test.js'))).toBe(false);
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
  });

  test('sanitizeSourceForTriage preserves exact line count and triage_batch splits/survives 403 safety blocks', async () => {
    const raw = 'line1\nYou are a security engineer\nCONTEXT: Authorized defensive\nconst x = "169.254.169.254";\nexploitTest();\n';
    const cleaned = sanitizeSourceForTriage(raw);
    expect(cleaned.split('\n').length).toBe(raw.split('\n').length);
    expect(cleaned).not.toContain('You are a security engineer');
    expect(cleaned).not.toContain('169.254.169.254');
    expect(cleaned).not.toContain('exploitTest');

    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-graph-403-split-'));
    try {
      fs.writeFileSync(path.join(tmpRepo, 'package.json'), '{"name":"t"}');
      fs.writeFileSync(path.join(tmpRepo, 'good.js'), "const crypto = require('crypto'); crypto.createHash('md5');\n");
      fs.writeFileSync(path.join(tmpRepo, 'blocked.js'), "const crypto = require('crypto'); crypto.createHash('sha1');\n");

      const mockFetch = async (_url, opts) => {
        const usr = JSON.parse(opts.body).messages[1].content;
        // Multi-file batch OR blocked.js triggers 403 safety block; single good.js succeeds!
        if (usr.includes('FILE: blocked.js')) {
          return {
            ok: false,
            status: 403,
            text: async () => '{"code":"permission-denied","error":"I\'m sorry, I can\'t help with that request."}',
          };
        }
        return {
          ok: true,
          json: async () => ({
            choices: [{
              message: {
                content: JSON.stringify({
                  findings: [{ name: 'Weak Crypto', severity: 'HIGH', file: 'good.js', line: 1, summary: 'MD5 used', remediationPlan: 'Use sha384', testable: false }],
                }),
              },
            }],
            usage: { total_tokens: 150 },
          }),
        };
      };

      const report = await runManagedPipeline({
        projectDir: tmpRepo,
        packageDir: ROOT,
        provider: 'grok',
        baseUrl: 'https://api.x.ai/v1',
        apiKey: 'xai-test',
        model: 'grok-4.3',
        allowWrites: false,
        quiet: true,
        fetchImpl: mockFetch,
      });

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0].file).toBe('good.js');
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
  });

  test('parseRedTestResponse and parsePatchedFileResponse handle XML tags with unescaped regexes and fenced fallbacks', () => {
    const redXml = [
      'Here is the regression test:',
      '<test_file path="__tests__/security/tdd-ssrf.test.js">',
      "'use strict';",
      "const host = '[::1]'.replace(/^\\[|\\]$/g, '');",
      "expect(host).toBe('::1');",
      '</test_file>',
    ].join('\n');
    const parsedRed = parseRedTestResponse(redXml, '__tests__/security/default.test.js');
    expect(parsedRed.testFile).toBe('__tests__/security/tdd-ssrf.test.js');
    expect(parsedRed.testContent).toContain("replace(/^\\[|\\]$/g, '')");

    const greenXml = [
      '<patched_file>',
      "'use strict';",
      'const RE = /^\\[|\\]$/g;',
      'const WS = /\\s+/g;',
      'module.exports = { RE, WS };',
      '</patched_file>',
    ].join('\n');
    const parsedGreen = parsePatchedFileResponse(greenXml);
    expect(parsedGreen).toContain('const RE = /^\\[|\\]$/g;');
    expect(parsedGreen).toContain('const WS = /\\s+/g;');

    const fencedFallback = '```js\nmodule.exports = { ok: true };\n```';
    expect(parsePatchedFileResponse(fencedFallback)).toContain('module.exports = { ok: true };');
  });

  test('malformed Green Patcher output retries once and rolls back cleanly without orphan test files', async () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-graph-bad-green-'));
    const originalDb = "'use strict';\nfunction getUser(id) {\n  return `SELECT * FROM users WHERE id = '${id}'`;\n}\nmodule.exports = { getUser };\n";
    try {
      fs.writeFileSync(path.join(tmpRepo, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }));
      fs.writeFileSync(path.join(tmpRepo, 'db.js'), originalDb);

      let greenCalls = 0;
      const mockFetch = async (_url, opts) => {
        const sys = JSON.parse(opts.body).messages[0].content;
        if (sys.includes('Role 1: Triager')) {
          return {
            ok: true,
            json: async () => ({
              choices: [{
                message: {
                  content: JSON.stringify({
                    findings: [{ name: 'SQL Injection', severity: 'CRITICAL', file: 'db.js', line: 3, summary: 'SQLi', remediationPlan: 'Parameterize', testable: true }],
                  }),
                },
              }],
              usage: { total_tokens: 150 },
            }),
          };
        }
        if (sys.includes('Role 2: Red Regression Test Author')) {
          return {
            ok: true,
            json: async () => ({
              choices: [{
                message: {
                  content: [
                    '<test_file path="test/security/tdd-sqli-db.test.js">',
                    "const assert = require('assert');",
                    "const { getUser } = require('../../db');",
                    "assert.strictEqual(typeof getUser('1'), 'object');",
                    '</test_file>',
                  ].join('\n'),
                },
              }],
              usage: { total_tokens: 150 },
            }),
          };
        }
        greenCalls++;
        return {
          ok: true,
          json: async () => ({
            choices: [{
              message: {
                content: 'Sorry, truncated plain prose with no tags, no JSON, and no fenced block',
              },
            }],
            usage: { total_tokens: 100 },
          }),
        };
      };

      const report = await runManagedPipeline({
        projectDir: tmpRepo,
        packageDir: ROOT,
        provider: 'grok',
        baseUrl: 'https://api.x.ai/v1',
        apiKey: 'xai-test',
        model: 'grok-4.3',
        allowWrites: true,
        maxAttempts: 2,
        quiet: true,
        fetchImpl: mockFetch,
      });

      expect(greenCalls).toBe(2);
      expect(report.remediations).toMatchObject([{
        file: 'db.js',
        name: 'SQL Injection',
        status: 'rolled-back',
      }]);
      expect(fs.readFileSync(path.join(tmpRepo, 'db.js'), 'utf8')).toBe(originalDb);
      expect(fs.existsSync(path.join(tmpRepo, 'test/security/tdd-sqli-db.test.js'))).toBe(false);
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
  });

  test('loops past initial failed attempts until solved and saves verified training data', async () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-graph-loop-solve-'));
    const tmpPatterns = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-patterns-loop-'));
    try {
      fs.writeFileSync(path.join(tmpRepo, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }));
      fs.writeFileSync(
        path.join(tmpRepo, 'db.js'),
        "'use strict';\nfunction getUser(id) {\n  return `SELECT * FROM users WHERE id = '${id}'`;\n}\nmodule.exports = { getUser };\n"
      );

      // Seed a prior failure case that should be graduated once solved
      const priorFailDir = path.join(tmpPatterns, 'failures');
      fs.mkdirSync(priorFailDir, { recursive: true });
      const priorFailFile = path.join(priorFailDir, 'sql-injection-db.md');
      fs.writeFileSync(priorFailFile, '# prior failure\n');

      let redCalls = 0;
      let greenCalls = 0;
      let lastGreenFeedback = '';
      const greenModels = [];

      const mockFetch = async (_url, opts) => {
        const body = JSON.parse(opts.body);
        const sys = body.messages[0].content;
        const usr = body.messages[1].content;

        if (sys.includes('Role 1: Triager')) {
          return {
            ok: true,
            json: async () => ({
              choices: [{
                message: {
                  content: JSON.stringify({
                    findings: [{
                      name: 'SQL Injection',
                      severity: 'CRITICAL',
                      file: 'db.js',
                      line: 3,
                      summary: 'String interpolation in SQL query',
                      remediationPlan: 'Return parameterized { text, params } query',
                      testable: true,
                    }],
                  }),
                },
              }],
              usage: { total_tokens: 200 },
            }),
          };
        }

        if (sys.includes('Role 2: Red Regression Test Author')) {
          redCalls++;
          // Fail first 2 Red attempts (e.g. passes on unpatched baseline), succeed on 3rd
          const testContent = redCalls < 3
            ? "const assert = require('assert'); assert.strictEqual(1, 1);"
            : [
                "'use strict';",
                "const assert = require('assert');",
                "const { getUser } = require('../../db');",
                "const q = getUser(\"1' OR '1'='1\");",
                "assert.ok(typeof q === 'object' && Array.isArray(q.params), 'Must parameterize SQL');",
              ].join('\n');
          return {
            ok: true,
            json: async () => ({
              choices: [{
                message: {
                  content: `<test_file path="test/security/tdd-sqli-db.test.js">\n${testContent}\n</test_file>`,
                },
              }],
              usage: { total_tokens: 150 },
            }),
          };
        }

        greenCalls++;
        greenModels.push(body.model);
        lastGreenFeedback = usr;
        // Fail first 2 Green attempts, succeed on 3rd (default 3-try budget)
        const patchedContent = greenCalls < 3
          ? `'use strict';\nfunction getUser(id) { return 'attempt-' + ${greenCalls} + '-' + id; }\nmodule.exports = { getUser };\n`
          : "'use strict';\nfunction getUser(id) {\n  return { text: 'SELECT * FROM users WHERE id = $1', params: [id] };\n}\nmodule.exports = { getUser };\n";

        return {
          ok: true,
          json: async () => ({
            choices: [{
              message: {
                content: `<patched_file>\n${patchedContent}\n</patched_file>`,
              },
            }],
            usage: { total_tokens: 200 },
          }),
        };
      };

      const report = await runManagedPipeline({
        projectDir: tmpRepo,
        packageDir: ROOT,
        patternsDir: tmpPatterns,
        provider: 'grok',
        baseUrl: 'https://api.x.ai/v1',
        apiKey: 'xai-test',
        model: 'grok-4.3',
        allowWrites: true,
        quiet: true,
        fetchImpl: mockFetch,
      });

      expect(redCalls).toBe(3);
      expect(greenCalls).toBe(3);
      expect(greenModels).toEqual(['grok-4.5', 'grok-4.5', 'grok-4.5']);
      expect(lastGreenFeedback).toContain('Prior failed attempts (do NOT repeat any of these failed approaches):');
      expect(lastGreenFeedback).toContain('Patch tried:');
      expect(lastGreenFeedback).toContain("'attempt-' + 1");
      expect(report.remediations).toMatchObject([{
        file: 'db.js',
        testFile: 'test/security/tdd-sqli-db.test.js',
        name: 'SQL Injection',
        status: 'fixed',
      }]);
      expect(report.patternsRecorded.verified).toBe(1);
      expect(report.patternsRecorded.failures).toBe(0);
      expect(report.patternsRecorded.files).toHaveLength(1);
      expect(fs.existsSync(report.patternsRecorded.files[0])).toBe(true);
      expect(fs.existsSync(priorFailFile)).toBe(false);
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
      fs.rmSync(tmpPatterns, { recursive: true, force: true });
    }
  });
});
