'use strict';

/**
 * Post-audit pattern writer & loader for ~/github/tdd-patterns.
 *
 * Keeps training data in one GitHub-native repo (tdd-patterns) using its
 * exact markdown frontmatter format, while keeping production repos strictly
 * on their current branch with zero ticket/issue spam.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

const VALID_DOMAINS = new Set(['auth', 'injection', 'secrets', 'frontend', 'agentic', 'deps', 'infra', 'pqc']);

const SECRET_PATTERNS = [
  /sk-(?:proj-|ant-api03-)?[A-Za-z0-9_\-]{16,}/g,
  /xai-[A-Za-z0-9_\-]{16,}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /AIza[A-Za-z0-9_\-]{30,}/g,
  /hf_[A-Za-z0-9]{20,}/g,
  /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  /(?:\/Users|\/home|\/private)\/[^\s'"`):]+/g,
];

function redactText(text) {
  let out = String(text || '');
  for (const rx of SECRET_PATTERNS) {
    out = out.replace(rx, '[REDACTED]');
  }
  return out.trim();
}

function slugify(str) {
  return String(str || 'pattern')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60) || 'pattern';
}

function normalizeDomain(domain) {
  const d = String(domain || 'injection').toLowerCase().trim();
  return VALID_DOMAINS.has(d) ? d : 'injection';
}

/**
 * Infer a tdd-patterns domain folder from finding name & summary.
 */
function inferPatternDomain(name = '', summary = '') {
  const hay = `${name} ${summary}`.toLowerCase();
  if (/\b(?:pqc|quantum|ml-kem|ml-dsa|rsa|ecdsa|ed25519|x25519|md5|sha-?1|weak crypto|key size)\b/.test(hay)) {
    return 'pqc';
  }
  if (/\b(?:hardcoded|api[-_ ]?key|secret|credential|math\.random)\b/.test(hay) && !/\bssrf\b/.test(hay)) {
    return 'secrets';
  }
  if (/\b(?:jwt|auth|timing|idor|session|csrf|permission|privilege)\b/.test(hay) && !/\b0\.0\.0\.0\b/.test(hay)) {
    return 'auth';
  }
  if (/\b(?:mcp|llm|prompt|agent|github action|workflow|sarif)\b/.test(hay)) {
    return 'agentic';
  }
  if (/\b(?:xss|csp|cookie|innerhtml|dom)\b/.test(hay)) {
    return 'frontend';
  }
  if (/\b(?:0\.0\.0\.0|bind|rate[- ]?limit|cors|helmet|docker)\b/.test(hay)) {
    return 'infra';
  }
  if (/\b(?:unpinned|lockfile|dependency|package\.json)\b/.test(hay)) {
    return 'deps';
  }
  return 'injection';
}

/**
 * Extract a bounded, redacted source window around a 1-based line number.
 */
function extractWindowSnippet(source, lineNumber = 1, radius = 10) {
  const lines = String(source || '').split('\n');
  if (lines.length === 0) return '';
  const center = Math.max(1, Math.min(lines.length, Number(lineNumber) || 1)) - 1;
  const start = Math.max(0, center - radius);
  const end = Math.min(lines.length, center + radius + 1);
  return redactText(lines.slice(start, end).join('\n')).slice(0, 1800);
}

/**
 * Extract the changed region from patchedSource compared against originalSource,
 * falling back to a window around lineNumber so full proprietary files are never stored.
 */
function extractChangedSnippet(originalSource, patchedSource, lineNumber = 1) {
  const orig = String(originalSource || '').split('\n');
  const next = String(patchedSource || '').split('\n');
  if (!patchedSource) return extractWindowSnippet(originalSource, lineNumber);

  let top = 0;
  while (top < orig.length && top < next.length && orig[top] === next[top]) top++;

  let botOrig = orig.length - 1;
  let botNext = next.length - 1;
  while (botOrig >= top && botNext >= top && orig[botOrig] === next[botNext]) {
    botOrig--;
    botNext--;
  }

  if (top > botNext) {
    return extractWindowSnippet(patchedSource, lineNumber);
  }
  const padStart = Math.max(0, top - 3);
  const padEnd = Math.min(next.length, botNext + 4);
  return redactText(next.slice(padStart, padEnd).join('\n')).slice(0, 2200);
}

/**
 * Render a sanitized pattern markdown document matching tdd-patterns' schema.
 */
function renderPatternMarkdown(entry) {
  const domain = normalizeDomain(entry.domain);
  const slug = slugify(entry.slug || entry.title || entry.id);
  const id = entry.id ? slugify(entry.id) : `${domain}-${slug}`;
  const severity = String(entry.severity || 'high').toLowerCase();
  const stack = redactText(entry.stack || 'node.js');
  const dateAdded = entry.date_added || new Date().toISOString().slice(0, 10);
  const project = redactText(entry.project || 'general');
  const title = redactText(entry.title || slug);

  const problem = redactText(entry.problem || 'Describe the vulnerable pattern.');
  const rootCause = redactText(entry.rootCause || 'Explain why this pattern occurs.');
  const fix = redactText(entry.fix || '// Minimal remediated implementation');
  const test = redactText(entry.test || '// Red exploit test that fails before patching');
  const detection = redactText(entry.detection || '# grep or scanner rule');

  return [
    '---',
    `id: ${id}`,
    `domain: ${domain}`,
    `severity: ${severity}`,
    `stack: "${stack}"`,
    `date_added: ${dateAdded}`,
    `project: ${project}`,
    '---',
    '',
    `# ${title}`,
    '',
    '## Problem',
    problem,
    '',
    '## Root Cause',
    rootCause,
    '',
    '## Fix',
    '```javascript',
    fix,
    '```',
    '',
    '## Test',
    '```javascript',
    test,
    '```',
    '',
    '## Detection',
    '```bash',
    detection,
    '```',
    '',
  ].join('\n');
}

/**
 * Render a sanitized failure-curriculum markdown file for `<patternsDir>/failures/<slug>.md`
 * when an `--ai` remediation cannot prove RED or rolls back on GREEN.
 */
function renderFailureMarkdown(entry) {
  const slug = slugify(entry.slug || entry.title || entry.findingClass || entry.id);
  const id = entry.id ? slugify(entry.id) : `failure-${slug}`;
  const outcome = redactText(entry.outcome || 'rolled-back');
  const findingClass = redactText(entry.findingClass || entry.title || slug);
  const severity = String(entry.severity || 'high').toLowerCase();
  const stack = redactText(entry.stack || 'node.js');
  const dateAdded = entry.date_added || new Date().toISOString().slice(0, 10);
  const project = redactText(entry.project || 'general');
  const title = redactText(entry.title || findingClass);
  const problem = redactText(entry.problem || 'Vulnerability reproduced in triage; automated Red/Green loop did not converge.');
  const failureGate = redactText(entry.failureGate || outcome);
  const baselineSnippet = redactText(entry.baselineSnippet || '// Vulnerable baseline snippet');
  const attemptedTest = redactText(entry.attemptedTest || '');
  const failedApproaches = redactText(entry.failedApproaches || '');

  return [
    '---',
    `id: ${id}`,
    'domain: failures',
    `outcome: ${outcome}`,
    `finding_class: "${findingClass.replace(/"/g, "'")}"`,
    `severity: ${severity}`,
    `stack: "${stack}"`,
    `date_added: ${dateAdded}`,
    `project: ${project}`,
    '---',
    '',
    `# ${title}`,
    '',
    '## Problem',
    problem,
    '',
    '## Failure Gate',
    failureGate,
    '',
    '## Baseline Snippet',
    '```javascript',
    baselineSnippet,
    '```',
    ...(failedApproaches ? ['', '## Failed Approaches', failedApproaches.slice(0, 1200)] : []),
    ...(attemptedTest ? ['', '## Attempted Test', '```javascript', attemptedTest.slice(0, 1800), '```'] : []),
    '',
  ].join('\n');
}

/**
 * Write a sanitized pattern file into <patternsDir>/<domain>/<slug>.md.
 * Never mutates the target production repo or opens tickets.
 * If a prior failure record exists at <patternsDir>/failures/<slug>.md, removes it (graduated).
 */
function writePatternToRepo(entry, patternsDir = path.join(os.homedir(), 'github', 'tdd-patterns'), { overwrite = false } = {}) {
  const root = path.resolve(patternsDir);
  const domain = normalizeDomain(entry.domain || inferPatternDomain(entry.title, entry.problem));
  const slug = slugify(entry.slug || entry.title || entry.id);
  const domainDir = path.resolve(root, domain);
  const filePath = path.resolve(domainDir, `${slug}.md`);

  if (!filePath.startsWith(root + path.sep)) {
    throw new Error('Path traversal rejected in pattern path');
  }

  // Graduate any prior failure case with the same slug once verified fixed
  const priorFailure = path.resolve(root, 'failures', `${slug}.md`);
  if (priorFailure.startsWith(root + path.sep) && fs.existsSync(priorFailure)) {
    fs.rmSync(priorFailure, { force: true });
  }

  if (fs.existsSync(filePath) && !overwrite) {
    return { written: false, filePath, reason: 'already-exists' };
  }

  fs.mkdirSync(domainDir, { recursive: true });
  fs.writeFileSync(filePath, renderPatternMarkdown({ ...entry, domain }), 'utf8');
  return { written: true, filePath };
}

/**
 * Record an unproven-RED or rolled-back-GREEN finding into <patternsDir>/failures/<slug>.md
 * so `npm run evolve -- --rsi` can diagnose real-world failure patterns.
 */
function writeFailureCaseToRepo(entry, patternsDir = path.join(os.homedir(), 'github', 'tdd-patterns'), { overwrite = true } = {}) {
  const root = path.resolve(patternsDir);
  const slug = slugify(entry.slug || entry.title || entry.findingClass || entry.id);
  const failuresDir = path.resolve(root, 'failures');
  const filePath = path.resolve(failuresDir, `${slug}.md`);

  if (!filePath.startsWith(root + path.sep)) {
    throw new Error('Path traversal rejected in failure pattern path');
  }

  // Do not record a failure if a verified pattern with the same slug already exists
  for (const dom of VALID_DOMAINS) {
    if (fs.existsSync(path.join(root, dom, `${slug}.md`))) {
      return { written: false, filePath, reason: 'already-verified' };
    }
  }

  if (fs.existsSync(filePath) && !overwrite) {
    return { written: false, filePath, reason: 'already-exists' };
  }

  fs.mkdirSync(failuresDir, { recursive: true });
  fs.writeFileSync(filePath, renderFailureMarkdown(entry), 'utf8');
  return { written: true, filePath };
}

function extractMarkdownSection(raw, heading) {
  const escaped = heading.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const rx = new RegExp(`^##\\s+${escaped}\\s*\\n([\\s\\S]*?)(?=^##\\s+|\\Z)`, 'm');
  const lines = String(raw || '').split('\n');
  let capturing = false;
  const buf = [];
  for (const line of lines) {
    if (new RegExp(`^##\\s+${escaped}\\s*$`, 'i').test(line)) {
      capturing = true;
      continue;
    }
    if (capturing && /^##\s+/.test(line)) break;
    if (capturing) buf.push(line);
  }
  return (buf.join('\n').trim() || (raw.match(rx)?.[1] || '').trim()).slice(0, 1200);
}

/**
 * Parse frontmatter + key sections from all markdown patterns in tdd-patterns.
 */
function loadPatternsFromRepo(patternsDir = path.join(os.homedir(), 'github', 'tdd-patterns')) {
  const root = path.resolve(patternsDir);
  if (!fs.existsSync(root)) return [];

  const patterns = [];
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
    const subDir = path.join(root, entry.name);
    for (const file of fs.readdirSync(subDir, { withFileTypes: true })) {
      if (!file.isFile() || !file.name.endsWith('.md')) continue;
      const fullPath = path.join(subDir, file.name);
      const raw = fs.readFileSync(fullPath, 'utf8');
      const fmMatch = raw.match(/^---\n([\s\S]*?)\n---/);
      const titleMatch = raw.match(/^#\s+(.+)$/m);
      const meta = {
        domain: entry.name,
        file: path.relative(root, fullPath),
        title: titleMatch ? titleMatch[1].trim() : file.name.replace(/\.md$/, ''),
      };
      if (fmMatch) {
        for (const line of fmMatch[1].split('\n')) {
          const idx = line.indexOf(':');
          if (idx === -1) continue;
          const k = line.slice(0, idx).trim();
          const v = line.slice(idx + 1).trim().replace(/^["']|["']$/g, '');
          if (k) meta[k] = v;
        }
      }
      meta.problem = extractMarkdownSection(raw, 'Problem');
      if (entry.name === 'failures') {
        meta.failureGate = extractMarkdownSection(raw, 'Failure Gate');
        meta.baselineSnippet = extractMarkdownSection(raw, 'Baseline Snippet');
        meta.failedApproaches = extractMarkdownSection(raw, 'Failed Approaches');
      } else {
        meta.fix = extractMarkdownSection(raw, 'Fix');
        meta.test = extractMarkdownSection(raw, 'Test');
      }
      patterns.push(meta);
    }
  }
  return patterns;
}

/**
 * Find up to `limit` verified patterns matching a finding name/summary by keyword overlap.
 */
function findMatchingPatterns(patterns, queryText, limit = 2) {
  if (!Array.isArray(patterns) || patterns.length === 0 || !queryText) return [];
  const stop = new Set(['the', 'and', 'for', 'with', 'via', 'from', 'that', 'this', 'missing', 'without', 'using', 'into', 'when', 'code', 'file']);
  const tokens = String(queryText)
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(t => t.length >= 3 && !stop.has(t));
  if (tokens.length === 0) return [];

  const targetDomain = inferPatternDomain(queryText, '');
  const scored = [];
  for (const p of patterns) {
    if (p.domain === 'failures') continue;
    const hay = `${p.id || ''} ${p.title || ''} ${(p.problem || '').slice(0, 300)}`.toLowerCase();
    let score = p.domain === targetDomain ? 1 : 0;
    for (const tok of tokens) {
      if (hay.includes(tok)) score += 2;
    }
    if (score >= 3) scored.push({ pattern: p, score });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, limit).map(s => s.pattern);
}

/**
 * Find up to `limit` prior failure cases (`domain === 'failures'`) matching a finding query
 * so the patcher knows what approaches already failed in past runs.
 */
function findMatchingFailures(patterns, queryText, limit = 2) {
  if (!Array.isArray(patterns) || patterns.length === 0 || !queryText) return [];
  const stop = new Set(['the', 'and', 'for', 'with', 'via', 'from', 'that', 'this', 'missing', 'without', 'using', 'into', 'when', 'code', 'file']);
  const tokens = String(queryText)
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(t => t.length >= 3 && !stop.has(t));
  if (tokens.length === 0) return [];

  const scored = [];
  for (const p of patterns) {
    if (p.domain !== 'failures') continue;
    const hay = `${p.id || ''} ${p.title || ''} ${p.finding_class || ''} ${(p.problem || '').slice(0, 300)}`.toLowerCase();
    let score = 0;
    for (const tok of tokens) {
      if (hay.includes(tok)) score += 2;
    }
    if (score >= 2) scored.push({ pattern: p, score });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, limit).map(s => s.pattern);
}

/**
 * Resolve the tdd-patterns directory for AI audit recording.
 *
 * - `--no-patterns` → null
 * - explicit `--patterns-dir PATH` → absolute path (always; no create)
 * - default (`TDD_PATTERNS_DIR` or `~/github/tdd-patterns`) only when writes
 *   are enabled: create if missing; warn + null if create fails
 * - without writes and no explicit dir → null
 *
 * @param {object} [opts]
 * @param {boolean} [opts.noPatterns]
 * @param {string|null} [opts.patternsDirArg] raw CLI `--patterns-dir` value
 * @param {boolean} [opts.writesEnabled]
 * @param {NodeJS.ProcessEnv} [opts.env]
 * @param {() => string} [opts.homedir]
 * @param {typeof fs.existsSync} [opts.existsSync]
 * @param {typeof fs.mkdirSync} [opts.mkdirSync]
 * @param {(...args: any[]) => void} [opts.log]
 * @param {(...args: any[]) => void} [opts.warn]
 * @returns {string|null}
 */
function resolvePatternsDir({
  noPatterns = false,
  patternsDirArg = null,
  writesEnabled = false,
  env = process.env,
  homedir = os.homedir,
  existsSync = fs.existsSync,
  mkdirSync = fs.mkdirSync,
  log = console.log.bind(console),
  warn = console.error.bind(console),
} = {}) {
  if (noPatterns) return null;

  if (patternsDirArg) {
    return path.resolve(String(patternsDirArg));
  }

  if (!writesEnabled) return null;

  const home = typeof homedir === 'function' ? homedir() : homedir;
  const defaultPatternsDir = env.TDD_PATTERNS_DIR || path.join(home, 'github', 'tdd-patterns');

  if (existsSync(defaultPatternsDir)) {
    return defaultPatternsDir;
  }

  try {
    mkdirSync(defaultPatternsDir, { recursive: true });
    log(`📁 tdd-patterns dir ready: ${defaultPatternsDir}`);
    return defaultPatternsDir;
  } catch (err) {
    const msg = err && err.message ? err.message : String(err);
    warn(
      `⚠️  tdd-patterns recording disabled: could not create ${defaultPatternsDir} (${msg}). ` +
        'Pass --patterns-dir <path>, set TDD_PATTERNS_DIR, or create the directory manually.'
    );
    return null;
  }
}

module.exports = {
  VALID_DOMAINS,
  slugify,
  redactText,
  inferPatternDomain,
  extractWindowSnippet,
  extractChangedSnippet,
  renderPatternMarkdown,
  renderFailureMarkdown,
  writePatternToRepo,
  writeFailureCaseToRepo,
  loadPatternsFromRepo,
  findMatchingPatterns,
  findMatchingFailures,
  resolvePatternsDir,
};
