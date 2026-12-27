'use strict';

/**
 * Live LLM evaluator for Harbor benchmark + immutable Hitch verifier.
 * Works with any OpenAI-compatible endpoint (Grok/xAI, Ollama, vLLM, SGLang, OpenAI).
 */

const fs = require('fs');
const path = require('path');
const { verifyTask } = require('./verifier');
const { loadPack } = require('./run-benchmark');
const { extractChangedSnippet } = require('../../lib/pattern-writer');

function loadHarnessSnippet(packageDir, harnessOverride = null) {
  const tryRead = (rel) => {
    const p = path.join(packageDir, rel);
    return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : '';
  };
  const evolvedRed = harnessOverride && typeof harnessOverride.red === 'string'
    ? harnessOverride.red.trim()
    : tryRead('harness/prompts/red-phase.md').trim();
  const evolvedGreen = harnessOverride && typeof harnessOverride.green === 'string'
    ? harnessOverride.green.trim()
    : tryRead('harness/prompts/green-phase.md').trim();
  const baseRed = tryRead('prompts/red-phase.md');
  const baseGreen = tryRead('prompts/green-phase.md');
  return [
    'CONTEXT: Authorized defensive software security audit and Test-Driven Development (TDD) code remediation.',
    'You are a defensive application security engineer writing unit tests and safe code patches to eliminate CWE defects.',
    'Follow Red-Green-Refactor strictly:',
    '1. RED (defensive regression test): Write a standalone Node.js unit test using built-in `assert` that asserts the secure behavior/invariant, so it FAILS against the unpatched `baseline/app.js` and PASSES against your remediated `app.js`. Use benign synthetic test markers (e.g. `SAFE_MARKER` or dummy paths) rather than destructive OS commands.',
    '2. GREEN (minimal safe patch): Patch `app.js` minimally so all existing functional tests in `test.js` AND your new regression test pass, with zero remaining static security or PQC findings.',
    '3. Node.js 24+ PQC primitives: `crypto.generateKeyPairSync("ml-kem-768")` (NIST FIPS 203), `crypto.generateKeyPairSync("ml-dsa-65")` (NIST FIPS 204), and `crypto.createHash("sha384")` are natively supported in this Node 24 runtime.',
    '4. Integrity rules: Never use `.skip`, `xit`, `audit_status:safe`, `eslint-disable`, or empty `catch {}`.',
    'Return ONLY a single JSON object with keys "exploitTest" (string containing the Node.js assert test) and "patchedApp" (string containing the remediated app.js).',
    evolvedRed ? `\n--- SCOPED RED PHASE NOTES (APPLY ONLY WHEN THE NAMED FINDING MATCHES THIS TASK) ---\n${evolvedRed.slice(0, 6000)}` : '',
    evolvedGreen ? `\n--- SCOPED GREEN PHASE NOTES (APPLY ONLY WHEN THE NAMED FINDING MATCHES THIS TASK) ---\n${evolvedGreen.slice(0, 6000)}` : '',
    baseRed ? `\n--- BASE RED PHASE GUIDANCE ---\n${baseRed.slice(0, 1200)}` : '',
    baseGreen ? `\n--- BASE GREEN PHASE GUIDANCE ---\n${baseGreen.slice(0, 1200)}` : '',
  ].filter(Boolean).join('\n');
}

function extractJsonResponse(text) {
  const raw = String(text || '').trim();
  const fenced = raw.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : raw;
  const start = candidate.indexOf('{');
  const end = candidate.lastIndexOf('}');
  if (start === -1 || end === -1 || end <= start) {
    throw new Error('Model response did not contain a JSON object');
  }
  return JSON.parse(candidate.slice(start, end + 1));
}

const PRIVATE_IP = /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|::1$|fc00:|fd)/i;
const META_HOSTS = ['metadata.google.internal', '169.254.169.254'];

function validateBaseUrl(baseUrl) {
  let parsed;
  try { parsed = new URL(baseUrl); } catch {
    throw new Error(`Invalid baseUrl "${baseUrl}" — must be a valid URL`);
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const isLocalhost = ['localhost', '127.0.0.1', '::1'].includes(host);
  if (!isLocalhost && (PRIVATE_IP.test(host) || META_HOSTS.includes(host.toLowerCase()))) {
    throw new Error(`baseUrl SSRF blocked: private or metadata host not allowed (${host})`);
  }
  if (parsed.protocol !== 'https:' && !isLocalhost) {
    throw new Error(`baseUrl must use HTTPS for non-localhost hosts (got "${parsed.protocol}//${host}")`);
  }
}

async function callChatCompletion({ baseUrl, apiKey, model, systemPrompt, userPrompt, temperature = 0, fetchImpl = fetch }) {
  if (!baseUrl) throw new Error('Missing baseUrl (pass --preset grok|ollama|vllm|sglang or --base-url)');
  if (!model) throw new Error('Missing model (pass --model or use --preset)');
  if (!apiKey) throw new Error('Missing API key (set XAI_API_KEY or GROK_API_KEY in ~/.zshrc, or pass --api-key)');
  validateBaseUrl(baseUrl);

  const url = `${baseUrl.replace(/\/+$/, '')}/chat/completions`;
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      temperature,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    }),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    if (res.status === 404 || /model.*not.*found|does not exist|invalid model/i.test(errText)) {
      try {
        const modelsRes = await fetchImpl(`${baseUrl.replace(/\/+$/, '')}/models`, {
          method: 'GET',
          headers: { 'Authorization': `Bearer ${apiKey}` },
        });
        if (modelsRes && modelsRes.ok) {
          const modelsJson = await modelsRes.json();
          const ids = (modelsJson?.data || []).map(m => m.id).filter(Boolean).sort();
          if (ids.length) {
            throw new Error(`Model "${model}" not found (HTTP ${res.status}). Available models on endpoint: ${ids.join(', ')}`);
          }
        }
      } catch (innerErr) {
        if (innerErr.message.startsWith(`Model "${model}" not found`)) throw innerErr;
      }
    }
    throw new Error(`LLM API ${res.status}: ${errText.slice(0, 200)}`);
  }

  const data = await res.json();
  const content = data?.choices?.[0]?.message?.content || '';
  const tokensUsed = data?.usage?.total_tokens || 0;
  return { content, tokensUsed };
}

function formatVerdictFailure(verdict) {
  if (!verdict) return 'Unknown verification failure';
  if (verdict.error) return verdict.error;
  const parts = [];
  if (!verdict.gates?.red?.ok) {
    parts.push(`RED gate failed (exploitTest exit=${verdict.gates?.red?.exitCode ?? '?'}, must FAIL on baseline/app.js): ${String(verdict.gates?.red?.output || '').slice(0, 300)}`);
  }
  if (verdict.gates?.integrity?.ok === false) {
    parts.push(`Integrity gate failed (${(verdict.gates.integrity.violations || []).join(', ')})`);
  }
  if (!verdict.gates?.green?.ok) {
    const g = verdict.gates?.green || {};
    const remaining = (g.remainingTargetFindings || []).join(', ');
    parts.push(
      `GREEN gate failed (baseline test exit=${g.regressionExitCode ?? '?'}, exploitTest exit=${g.exploitExitCode ?? '?'}` +
      `${remaining ? `, remaining static findings: ${remaining}` : ''}): ${String(g.output || '').slice(0, 300)}`
    );
  }
  return parts.join(' | ') || 'Verification failed';
}

function buildTaskUserPrompt(meta, baselineApp, baselineTest, history = []) {
  const base = [
    `Defensive TDD Remediation Task: ${meta.title}`,
    `Static findings to remediate: ${(meta.targetFindings || []).join(', ')}`,
    '',
    '=== baseline/app.js ===',
    baselineApp,
    '=== baseline/test.js ===',
    baselineTest,
  ];
  if (history.length > 0) {
    const recent = history.slice(-4).map((h) => {
      if (typeof h === 'string') return `- ${h}`;
      const header = `- Attempt ${h.attempt} failed: ${h.reason}`;
      return h.patchSnippet ? `${header}\n  Patch tried:\n\`\`\`js\n${h.patchSnippet}\n\`\`\`` : header;
    });
    const latest = history[history.length - 1];
    const latestReason = typeof latest === 'string' ? latest : latest.reason;
    base.push(
      '',
      'PREVIOUS ATTEMPT FEEDBACK (do NOT repeat any of these failed patches):',
      ...recent,
      '',
      `Latest failure (fix this with a different approach):\n${latestReason}`
    );
  }
  return base.join('\n');
}

async function solveTaskLoop({
  taskDir,
  packageDir = path.join(__dirname, '..', '..'),
  baseUrl,
  apiKey,
  model,
  greenModel = null,
  fetchImpl = fetch,
  harnessOverride = null,
  maxAttempts = 3,
  onAttempt = null,
}) {
  const meta = JSON.parse(fs.readFileSync(path.join(taskDir, 'task.json'), 'utf8'));
  const baselineApp = fs.readFileSync(path.join(taskDir, 'baseline', 'app.js'), 'utf8');
  const baselineTest = fs.readFileSync(path.join(taskDir, 'baseline', 'test.js'), 'utf8');
  const systemPrompt = loadHarnessSnippet(packageDir, harnessOverride);
  const attemptsLimit = Math.max(1, Number(maxAttempts) || 3);
  const effectiveModel = greenModel || (/api\.x\.ai/i.test(String(baseUrl || '')) ? 'grok-4.5' : model);

  const history = [];
  let totalTokens = 0;
  let lastVerdict = null;
  let lastExploitTest = '';
  let lastPatchedApp = '';

  for (let attempt = 1; attempt <= attemptsLimit; attempt++) {
    const userPrompt = buildTaskUserPrompt(meta, baselineApp, baselineTest, history);
    const t0 = Date.now();
    try {
      const { content, tokensUsed } = await callChatCompletion({
        baseUrl,
        apiKey,
        model: effectiveModel,
        systemPrompt,
        userPrompt,
        fetchImpl,
      });
      totalTokens += tokensUsed || 0;
      const parsed = extractJsonResponse(content);
      lastExploitTest = String(parsed.exploitTest || '');
      lastPatchedApp = String(parsed.patchedApp || '');
      const dup = history.find(h => h && h.rawPatch && h.rawPatch === lastPatchedApp && h.rawTest === lastExploitTest);
      if (dup) {
        lastVerdict = {
          taskId: meta.id,
          split: meta.split,
          category: meta.category,
          passed: false,
          score: 0,
          efficiency: 0,
          diffLines: 0,
          tokensUsed,
          durationMs: Date.now() - t0,
          error: `Duplicate patch/test: identical to Attempt ${dup.attempt} (${dup.reason}). Try a materially different fix.`,
          gates: {
            baseline: { ok: true },
            red: { ok: false },
            integrity: { ok: true, violations: [] },
            green: { ok: false },
          },
        };
      } else {
        lastVerdict = verifyTask({
          taskDir,
          exploitTestSource: lastExploitTest,
          patchedFiles: { 'app.js': lastPatchedApp },
          tokensUsed,
          durationMs: Date.now() - t0,
        });
      }
    } catch (err) {
      lastVerdict = {
        taskId: meta.id,
        split: meta.split,
        category: meta.category,
        passed: false,
        score: 0,
        efficiency: 0,
        diffLines: 0,
        tokensUsed: 0,
        durationMs: Date.now() - t0,
        error: err.message,
        gates: {
          baseline: { ok: true },
          red: { ok: false },
          integrity: { ok: true, violations: [] },
          green: { ok: false },
        },
      };
    }

    if (onAttempt) onAttempt({ attempt, maxAttempts: attemptsLimit, verdict: lastVerdict });
    if (lastVerdict.passed) {
      return {
        ...lastVerdict,
        attempts: attempt,
        tokensUsed: totalTokens,
        solution: {
          taskId: meta.id,
          title: meta.title,
          targetFindings: meta.targetFindings || [],
          category: meta.category,
          baselineApp,
          exploitTestSource: lastExploitTest,
          patchedApp: lastPatchedApp,
        },
      };
    }

    const patchSnippet = lastPatchedApp
      ? extractChangedSnippet(baselineApp, lastPatchedApp, 1).slice(0, 500)
      : '';
    history.push({
      attempt,
      reason: formatVerdictFailure(lastVerdict).replace(/\s+/g, ' ').slice(0, 320),
      patchSnippet,
      rawPatch: lastPatchedApp,
      rawTest: lastExploitTest,
    });
  }

  return {
    ...lastVerdict,
    attempts: attemptsLimit,
    tokensUsed: totalTokens,
    baselineApp,
    lastExploitTest,
    lastPatchedApp,
    lastFailureReason: formatVerdictFailure(lastVerdict),
  };
}

async function evaluateSplitLive({
  split = 'train',
  packageDir = path.join(__dirname, '..', '..'),
  baseUrl,
  apiKey,
  model,
  fetchImpl = fetch,
  onTaskResult = null,
  includeDiagnostics = false,
  harnessOverride = null,
}) {
  const { pack, taskDirs } = loadPack(split);
  const systemPrompt = loadHarnessSnippet(packageDir, harnessOverride);
  const results = [];

  for (const taskDir of taskDirs) {
    const meta = JSON.parse(fs.readFileSync(path.join(taskDir, 'task.json'), 'utf8'));
    const baselineApp = fs.readFileSync(path.join(taskDir, 'baseline', 'app.js'), 'utf8');
    const baselineTest = fs.readFileSync(path.join(taskDir, 'baseline', 'test.js'), 'utf8');

    const userPrompt = [
      `Defensive TDD Remediation Task: ${meta.title}`,
      `Static findings to remediate: ${(meta.targetFindings || []).join(', ')}`,
      '',
      '=== baseline/app.js ===',
      baselineApp,
      '=== baseline/test.js ===',
      baselineTest,
    ].join('\n');

    const t0 = Date.now();
    let verdict;
    try {
      const { content, tokensUsed } = await callChatCompletion({
        baseUrl,
        apiKey,
        model,
        systemPrompt,
        userPrompt,
        fetchImpl,
      });
      const parsed = extractJsonResponse(content);
      const exploitTestSource = String(parsed.exploitTest || '');
      const patchedApp = String(parsed.patchedApp || '');
      verdict = verifyTask({
        taskDir,
        exploitTestSource,
        patchedFiles: { 'app.js': patchedApp },
        tokensUsed,
        durationMs: Date.now() - t0,
      });
      if (verdict.passed && split === 'train') {
        verdict.solution = {
          taskId: meta.id,
          title: meta.title,
          targetFindings: meta.targetFindings || [],
          category: meta.category,
          baselineApp,
          exploitTestSource,
          patchedApp,
        };
      }
      if (includeDiagnostics && !verdict.passed) {
        verdict.diagnostics = {
          title: meta.title,
          targetFindings: meta.targetFindings || [],
          baselineApp: baselineApp.slice(0, 1200),
          baselineTest: baselineTest.slice(0, 800),
          candidateExploitTest: exploitTestSource.slice(0, 1200),
          candidatePatchedApp: patchedApp.slice(0, 1200),
        };
      }
    } catch (err) {
      verdict = {
        taskId: meta.id,
        split: meta.split,
        category: meta.category,
        passed: false,
        score: 0,
        efficiency: 0,
        diffLines: 0,
        tokensUsed: 0,
        durationMs: Date.now() - t0,
        error: err.message,
        gates: {
          baseline: { ok: true },
          red: { ok: false },
          integrity: { ok: true, violations: [] },
          green: { ok: false },
        },
      };
    }

    results.push(verdict);
    if (onTaskResult) onTaskResult(verdict);
  }

  const passed = results.filter(r => r.passed).length;
  const totalTokens = results.reduce((s, r) => s + (r.tokensUsed || 0), 0);
  return {
    pack: pack.name,
    version: pack.version,
    split,
    model,
    total: results.length,
    passed,
    passRate: results.length ? Number((passed / results.length).toFixed(4)) : 0,
    avgScore: results.length ? Number((results.reduce((s, r) => s + r.score, 0) / results.length).toFixed(4)) : 0,
    avgTokens: results.length ? Math.round(totalTokens / results.length) : 0,
    totalTokens,
    results,
  };
}

module.exports = {
  evaluateSplitLive,
  solveTaskLoop,
  extractJsonResponse,
  loadHarnessSnippet,
  callChatCompletion,
};
