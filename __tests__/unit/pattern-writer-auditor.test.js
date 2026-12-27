'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { redactText, writePatternToRepo, loadPatternsFromRepo } = require('../../lib/pattern-writer');
const { parseCliOverrides } = require('../../lib/config');
const { sanitizePromptForCloudWaf, buildCompactDefensivePrompt, discoverPriorityAuditTargets, toolListFiles, runAudit } = require('../../lib/auditor');
const { formatMarkdownForTerminal } = require('../../lib/term-format');

const ROOT = path.join(__dirname, '..', '..');

describe('Post-audit tdd-patterns writer, presets, and auditor resilience', () => {
  test('redactText strips secrets, emails, and absolute local paths', () => {
    const raw = 'Leak sk-proj-1234567890abcdef1234567890 by dev@acme.com at /Users/alice/secret/app.js';
    const clean = redactText(raw);
    expect(clean).not.toContain('sk-proj-');
    expect(clean).not.toContain('dev@acme.com');
    expect(clean).not.toContain('/Users/alice');
    expect(clean).toContain('[REDACTED]');
  });

  test('writePatternToRepo writes valid tdd-patterns markdown and loadPatternsFromRepo parses it', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-patterns-test-'));
    try {
      const res1 = writePatternToRepo({
        domain: 'pqc',
        title: 'RSA 1024 Keygen',
        severity: 'high',
        stack: 'node.js',
        problem: 'Uses 1024-bit RSA in /Users/dev/app.js',
        fix: "crypto.generateKeyPairSync('x25519')",
        test: "assert.notStrictEqual(kp.publicKey.asymmetricKeyType, 'rsa')",
      }, tmp);
      expect(res1.written).toBe(true);
      expect(res1.filePath).toContain(path.join('pqc', 'rsa-1024-keygen.md'));

      // Idempotent by default
      const res2 = writePatternToRepo({ domain: 'pqc', title: 'RSA 1024 Keygen' }, tmp);
      expect(res2.written).toBe(false);
      expect(res2.reason).toBe('already-exists');

      const loaded = loadPatternsFromRepo(tmp);
      expect(loaded).toHaveLength(1);
      expect(loaded[0]).toMatchObject({ id: 'pqc-rsa-1024-keygen', domain: 'pqc', severity: 'high' });
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test('--preset grok resolves api.x.ai/v1 and reads XAI_API_KEY / GROK_API_KEY from env', () => {
    const prevXai = process.env.XAI_API_KEY;
    const prevGrok = process.env.GROK_API_KEY;
    try {
      delete process.env.XAI_API_KEY;
      process.env.GROK_API_KEY = 'xai-test-key-from-zshrc';
      const grok = parseCliOverrides(['--ai', '--preset', 'grok']);
      expect(grok.provider).toBe('grok');
      expect(grok.baseUrl).toBe('https://api.x.ai/v1');
      expect(grok.model).toBe('grok-4.3');
      expect(grok.apiKey).toBe('xai-test-key-from-zshrc');
    } finally {
      if (prevXai === undefined) delete process.env.XAI_API_KEY; else process.env.XAI_API_KEY = prevXai;
      if (prevGrok === undefined) delete process.env.GROK_API_KEY; else process.env.GROK_API_KEY = prevGrok;
    }
  });

  test('auditor sanitizes WAF tripwires and auto-recovers from 403 safety-filter blocks via compact prompt', async () => {
    const cleaned = sanitizePromptForCloudWaf("file: 'img.jpg; rm -rf /' and ../../../etc/passwd and http://169.254.169.254/latest/meta-data/");
    expect(cleaned).not.toContain('rm -rf /');
    expect(cleaned).not.toContain('/etc/passwd');
    expect(cleaned).not.toContain('169.254.169.254');

    const compact = buildCompactDefensivePrompt(ROOT);
    expect(compact).toContain('Authorized defensive software security audit');

    const prevFetch = global.fetch;
    const tmpTarget = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-403-fallback-'));
    let calls = 0;
    try {
      global.fetch = async (_url, opts) => {
        calls++;
        if (calls === 1) {
          return {
            ok: false,
            status: 403,
            text: async () => '{"code":"permission-denied","error":"I\'m sorry, I can\'t help with that request."}',
          };
        }
        const sentBody = JSON.parse(opts.body);
        expect(sentBody.messages[0].content).toContain('Authorized defensive software security audit');
        return {
          ok: true,
          status: 200,
          json: async () => ({
            choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: 'Audit complete: 0 findings.' } }],
          }),
        };
      };

      const chunks = [];
      await runAudit({
        projectDir: tmpTarget,
        packageDir: ROOT,
        provider: 'openai',
        apiKey: 'test-key',
        model: 'gpt-4o',
        outputFormat: 'text',
        allowWrites: true,
        depth: 'tier-4',
        onText: (t) => chunks.push(t),
      });
      expect(calls).toBe(2);
      expect(chunks.join('')).toContain('Audit complete');
    } finally {
      global.fetch = prevFetch;
      fs.rmSync(tmpTarget, { recursive: true, force: true });
    }
  });

  test('formatMarkdownForTerminal strips raw markdown syntax and aligns pipe tables cleanly', () => {
    const raw = [
      '## Audit Summary',
      '',
      '- **Critical** issue in `src/db.js` matching `**/*.js`',
      '',
      '| Severity | File | Issue |',
      '|---|---|---|',
      '| **HIGH** | `auth.js:12` | Weak Crypto |',
      '',
      '```js',
      'const safe = true;',
      '```',
    ].join('\n');

    const plain = formatMarkdownForTerminal(raw, { color: false });
    expect(plain).toContain('AUDIT SUMMARY');
    expect(plain).toContain('• Critical issue in src/db.js matching **/*.js');
    expect(plain).not.toContain('```');
    expect(plain).not.toContain('|---|');
    expect(plain).toContain('│ const safe = true;');
    expect(plain).toContain('HIGH       auth.js:12   Weak Crypto');

    const colored = formatMarkdownForTerminal(raw, { color: true });
    expect(colored).toContain('\x1b[1m');
    expect(colored).not.toContain('**HIGH**');
  });

  test('toolListFiles **/* matches root files and Anti-Lazy Coverage Gate blocks premature 2-file conclusion', async () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-lazy-gate-'));
    const prevFetch = global.fetch;
    try {
      fs.writeFileSync(path.join(tmpRepo, 'index.js'), "const { execSync } = require('child_process'); execSync('ls');\n");
      fs.writeFileSync(path.join(tmpRepo, 'action.yml'), 'steps:\n  - name: up\n    uses: org/act@v3\n');
      fs.mkdirSync(path.join(tmpRepo, 'lib'), { recursive: true });
      fs.writeFileSync(path.join(tmpRepo, 'lib', 'plugin.js'), 'function safeScanPath(p) { try { return fs.realpathSync(p); } catch (e) { return p; } }\n');
      fs.writeFileSync(path.join(tmpRepo, 'lib', 'server.js'), "app.listen({ port: 3000, host: '0.0.0.0' });\n");
      fs.writeFileSync(path.join(tmpRepo, 'lib', 'client.js'), 'async function go(baseUrl) { const url = baseUrl + "/x"; return fetch(url); }\n');

      // 1. toolListFiles('**/*') now includes root-level index.js and action.yml
      const listed = toolListFiles({ pattern: '**/*' }, tmpRepo);
      expect(listed.files).toEqual(expect.arrayContaining(['index.js', 'action.yml', 'lib/plugin.js']));

      // 2. discoverPriorityAuditTargets catches multi-line structural leads
      const targets = discoverPriorityAuditTargets(tmpRepo);
      expect(targets.priorityFiles.length).toBeGreaterThanOrEqual(4);
      expect(targets.structuralHints.join('\n')).toMatch(/without importing 'fs'/);
      expect(targets.structuralHints.join('\n')).toMatch(/unpinned GitHub Action/);

      // 3. Lazy LLM tries to stop on turn 1 without reading priority files -> rejected by coverage gate!
      let turnCalls = 0;
      const seenMessages = [];
      global.fetch = async (_url, opts) => {
        turnCalls++;
        const body = JSON.parse(opts.body);
        seenMessages.push(body.messages[body.messages.length - 1]);

        if (turnCalls === 1) {
          // Premature lazy stop!
          return {
            ok: true,
            status: 200,
            json: async () => ({
              choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: 'Fake premature clean report' } }],
            }),
          };
        }
        if (turnCalls === 2) {
          // Forced by gate -> reads all priority files
          return {
            ok: true,
            status: 200,
            json: async () => ({
              choices: [{
                finish_reason: 'tool_calls',
                message: {
                  role: 'assistant',
                  content: null,
                  tool_calls: targets.priorityFiles.map((p, idx) => ({
                    id: `tc_${idx}`,
                    type: 'function',
                    function: { name: 'read_file', arguments: JSON.stringify({ path: p }) },
                  })),
                },
              }],
            }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: 'Real report: found missing fs import in lib/plugin.js' } }],
          }),
        };
      };

      const outputChunks = [];
      await runAudit({
        projectDir: tmpRepo,
        packageDir: ROOT,
        provider: 'grok',
        baseUrl: 'https://api.x.ai/v1',
        apiKey: 'test-key',
        model: 'grok-4.3',
        outputFormat: 'text',
        allowWrites: true,
        depth: 'tier-4',
        onText: (t) => outputChunks.push(t),
      });

      expect(turnCalls).toBe(3);
      expect(seenMessages[1].content).toContain('COVERAGE GATE REJECTED PREMATURE CONCLUSION');
      // Premature fake report was suppressed; real report was emitted!
      expect(outputChunks.join('')).not.toContain('Fake premature clean report');
      expect(outputChunks.join('')).toContain('Real report: found missing fs import');
    } finally {
      global.fetch = prevFetch;
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
  });

});
