'use strict';

/**
 * Local JSONL training store with explicit user approval gating.
 *
 * Consent is stored in ~/.tdd-audit/consent.json (default: unset -> not approved).
 * Patterns are stored in ~/.tdd-audit/training.jsonl, redacted via redactText
 * so secrets, emails, and local paths are never persisted.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { redactText, inferPatternDomain, slugify } = require('./pattern-writer');

const DEFAULT_STORE_DIR = path.join(os.homedir(), '.tdd-audit');
const DEFAULT_CONSENT_PATH = path.join(DEFAULT_STORE_DIR, 'consent.json');
const DEFAULT_DB_PATH = path.join(DEFAULT_STORE_DIR, 'training.jsonl');

function resolvePaths(opts = {}) {
  const consentPath = path.resolve(opts.consentPath || process.env.TDD_AUDIT_CONSENT_PATH || DEFAULT_CONSENT_PATH);
  const dbPath = path.resolve(opts.dbPath || process.env.TDD_AUDIT_TRAINING_DB || DEFAULT_DB_PATH);
  return { consentPath, dbPath };
}

function getConsent(opts = {}) {
  const { consentPath } = resolvePaths(opts);
  if (!fs.existsSync(consentPath)) {
    return { approved: null, updatedAt: null, consentPath };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(consentPath, 'utf8'));
    return {
      approved: typeof parsed.approved === 'boolean' ? parsed.approved : null,
      updatedAt: parsed.updatedAt || null,
      consentPath,
    };
  } catch {
    return { approved: null, updatedAt: null, consentPath };
  }
}

function setConsent(approved, opts = {}) {
  const { consentPath } = resolvePaths(opts);
  const record = {
    approved: Boolean(approved),
    updatedAt: new Date().toISOString(),
  };
  fs.mkdirSync(path.dirname(consentPath), { recursive: true });
  fs.writeFileSync(consentPath, JSON.stringify(record, null, 2) + '\n', 'utf8');
  return { ...record, consentPath };
}

function readAllRecords(dbPath) {
  if (!fs.existsSync(dbPath)) return [];
  const raw = fs.readFileSync(dbPath, 'utf8');
  const records = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      records.push(JSON.parse(trimmed));
    } catch { /* skip malformed line */ }
  }
  return records;
}

function recordTrainingPattern(entry = {}, opts = {}) {
  const { consentPath, dbPath } = resolvePaths(opts);
  const consent = getConsent({ consentPath });
  if (consent.approved !== true) {
    return {
      recorded: false,
      needsApproval: true,
      consentApproved: consent.approved,
      dbPath,
      prompt: 'Ask the user for approval to save sanitized vulnerability and fix patterns to the local JSONL training DB, then call tdd_set_training_consent.',
    };
  }

  const title = redactText(entry.title || entry.findingClass || 'Unnamed Pattern').slice(0, 160);
  const findingClass = redactText(entry.findingClass || title).slice(0, 160);
  const slug = slugify(entry.slug || `${findingClass}-${entry.domain || ''}`);
  const domain = inferPatternDomain(findingClass, entry.problem || title);
  const outcome = entry.outcome === 'failed' ? 'failed' : 'verified';

  const record = {
    slug,
    domain: entry.domain ? slugify(entry.domain) : domain,
    finding_class: findingClass,
    title,
    severity: String(entry.severity || 'high').toLowerCase(),
    outcome,
    problem: redactText(entry.problem || '').slice(0, 800),
    fix_diff: redactText(entry.fixDiff || entry.fix || '').slice(0, 2200),
    regression_test: redactText(entry.regressionTest || entry.test || '').slice(0, 2200),
    failure_reason: outcome === 'failed' ? redactText(entry.failureReason || '').slice(0, 600) : '',
    attempts: Math.max(1, Math.min(20, Number(entry.attempts) || 1)),
    updated_at: new Date().toISOString(),
  };

  const existing = readAllRecords(dbPath);
  const idx = existing.findIndex(r => r.slug === slug);
  if (idx >= 0) {
    existing[idx] = record;
  } else {
    existing.push(record);
  }

  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  fs.writeFileSync(
    dbPath,
    existing.map(r => JSON.stringify(r)).join('\n') + '\n',
    'utf8'
  );

  return {
    recorded: true,
    updatedExisting: idx >= 0,
    slug,
    dbPath,
    totalRecords: existing.length,
    record,
  };
}

function queryTrainingPatterns({ query = '', outcome = null, limit = 5 } = {}, opts = {}) {
  const { consentPath, dbPath } = resolvePaths(opts);
  const consent = getConsent({ consentPath });
  let records = readAllRecords(dbPath);

  if (outcome === 'verified' || outcome === 'failed') {
    records = records.filter(r => r.outcome === outcome);
  }

  const maxResults = Math.max(1, Math.min(50, Number(limit) || 5));
  const tokens = String(query || '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(t => t.length >= 2);

  if (tokens.length === 0) {
    return {
      consent,
      dbPath,
      totalRecords: records.length,
      patterns: records.slice(-maxResults).reverse(),
    };
  }

  const scored = records.map((r) => {
    const hay = `${r.slug} ${r.domain} ${r.finding_class} ${r.title} ${r.problem} ${r.failure_reason}`.toLowerCase();
    let score = 0;
    for (const tok of tokens) {
      if (hay.includes(tok)) score += 1;
    }
    return { r, score };
  }).filter(x => x.score > 0);

  scored.sort((a, b) => b.score - a.score);
  return {
    consent,
    dbPath,
    totalRecords: records.length,
    patterns: scored.slice(0, maxResults).map(x => x.r),
  };
}

module.exports = {
  DEFAULT_CONSENT_PATH,
  DEFAULT_DB_PATH,
  getConsent,
  setConsent,
  recordTrainingPattern,
  queryTrainingPatterns,
};
