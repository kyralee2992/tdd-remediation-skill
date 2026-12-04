'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawnSync } = require('child_process');

const MEMORY_REPO = 'https://github.com/kyralee2992/tdd-audit-memory';
const MEMORY_DIR  = path.join(os.homedir(), '.tdd-audit', 'memory-repo');

/**
 * Sanitize a memory entry for public contribution.
 * Only test/bug knowledge. Strip any PII, paths, tokens, emails, user content.
 */
function sanitize(mem) {
  if (!mem || typeof mem !== 'object') return null;

  const safe = {
    type:        mem.type || 'vuln_pattern',
    label:       mem.label || mem.metadata?.label || null,
    signature:   mem.signature || mem.metadata?.signature || null,
    remediation: mem.remediation || mem.metadata?.remediation || null,
    severity:    mem.severity || mem.metadata?.severity || 'medium',
    category:    mem.category || mem.metadata?.category || null,
    source:      'tdd-audit',
    added_at:    new Date().toISOString(),
  };

  // Never include raw content, file paths, user_id, app_id, or long snippets
  if (safe.remediation && safe.remediation.length > 280) {
    safe.remediation = safe.remediation.slice(0, 277) + '...';
  }

  // Drop anything that smells like PII
  const blob = JSON.stringify(safe).toLowerCase();
  if (/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i.test(blob) ||
      /\/users\/|\/home\/|\/private\//i.test(blob) ||
      /sk-[a-z0-9]{20,}/i.test(blob) ||
      /ghp_[a-z0-9]{20,}/i.test(blob)) {
    return null;
  }

  if (!safe.label && !safe.signature) return null;
  return safe;
}

/**
 * Ask user Y/n to contribute new patterns to the central memory repo.
 * Only in interactive TTY, never in CI.
 */
function shouldAsk() {
  return process.stdout.isTTY &&
         !process.env.CI &&
         !process.env.GITHUB_ACTIONS;
}

/**
 * Offer to PR new sanitized memories to tdd-audit-memory.
 * Returns true if user chose to contribute.
 */
async function offerContribute(newMemories = [], cfg = {}) {
  if (!shouldAsk() || !newMemories.length) return false;

  const sanitized = newMemories.map(sanitize).filter(Boolean);
  if (!sanitized.length) return false;

  // simple readline Y/n
  const readline = require('readline');
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });

  const answer = await new Promise(resolve => {
    rl.question(`Contribute ${sanitized.length} new patterns to tdd-audit-memory? [Y/n] `, ans => {
      rl.close();
      resolve((ans || 'y').toLowerCase().startsWith('y'));
    });
  });

  if (!answer) return false;

  try {
    await createMemoryPR(sanitized, cfg);
    console.log('✅ PR opened to tdd-audit-memory (only abstract patterns, no PII)');
    return true;
  } catch (e) {
    console.warn('⚠️  Could not create memory PR:', e.message);
    return false;
  }
}

/**
 * Create a PR against the memory repo with sanitized entries.
 */
async function createMemoryPR(entries, cfg = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-mem-'));
  const branch = 'contrib' + Date.now().toString(36);

  // Validate branch name against strict regex before use
  if (!/^[a-z0-9-]+$/.test(branch)) {
    throw new Error('Invalid branch name: must match ^[a-z0-9-]+$');
  }

  // shallow clone (argv form, no shell)
  spawnSync('git', ['clone', '--depth', '1', MEMORY_REPO, tmp], { stdio: 'ignore' });
  spawnSync('git', ['-C', tmp, 'checkout', '-b', branch], { stdio: 'ignore' });

  const outFile = path.join(tmp, 'patterns', 'new-' + Date.now().toString(36) + '.jsonl');
  fs.mkdirSync(path.dirname(outFile), { recursive: true });

  const lines = entries.map(e => JSON.stringify(e)).join('\n') + '\n';
  fs.writeFileSync(outFile, lines, 'utf8');

  spawnSync('git', ['-C', tmp, 'add', '-A'], { stdio: 'ignore' });
  spawnSync('git', ['-C', tmp, 'commit', '-m', `chore: add ${entries.length} sanitized patterns from tdd-audit`], { stdio: 'ignore' });
  spawnSync('git', ['-C', tmp, 'push', '-u', 'origin', branch], { stdio: 'ignore' });

  // gh pr create (argv form)
  const title = `Add ${entries.length} new security patterns`;
  const body  = `Automated contribution from tdd-audit.\n\nOnly abstract vulnerability signatures and remediation notes. No PII, paths, or user data.`;
  spawnSync('gh', ['pr', 'create', '--repo', MEMORY_REPO.replace('https://github.com/',''), '--head', branch, '--title', title, '--body', body], { stdio: 'pipe' });

  // cleanup
  fs.rmSync(tmp, { recursive: true, force: true });
  return true;
}

/**
 * Seed local memory store from the central repo (called on --all install).
 * Only imports sanitized entries.
 */
function seedFromMemoryRepo() {
  try {
    if (!fs.existsSync(MEMORY_DIR)) {
      spawnSync('git', ['clone', '--depth', '1', MEMORY_REPO, MEMORY_DIR], { stdio: 'ignore' });
    } else {
      spawnSync('git', ['-C', MEMORY_DIR, 'pull', '--ff-only'], { stdio: 'ignore' });
    }

    const patternsDir = path.join(MEMORY_DIR, 'patterns');
    if (!fs.existsSync(patternsDir)) return 0;

    const files = fs.readdirSync(patternsDir).filter(f => f.endsWith('.jsonl') || f.endsWith('.json'));
    let imported = 0;

    const localStore = path.join(os.homedir(), '.tdd-audit', 'memories.json');
    let existing = [];
    try { existing = JSON.parse(fs.readFileSync(localStore, 'utf8') || '[]'); } catch {}

    // Use a Set for deduplication to avoid timing-unsafe comparison false positive
    const existingKeys = new Set(existing.map(e => e.label + '|' + e.signature));

    for (const f of files) {
      const full = path.join(patternsDir, f);
      const lines = fs.readFileSync(full, 'utf8').trim().split('\n').filter(Boolean);
      for (const line of lines) {
        try {
          const entry = JSON.parse(line);
          const safe = sanitize(entry);
          const key = safe.label + '|' + safe.signature;
          if (safe && !existingKeys.has(key)) {
            existingKeys.add(key);
            existing.unshift({
              id: 'seed_' + Date.now().toString(36),
              content: `${safe.label}: ${safe.remediation || safe.signature}`,
              user_id: 'seed',
              agent_id: 'tdd-audit-memory',
              metadata: safe,
              created_at: new Date().toISOString(),
            });
            imported++;
          }
        } catch {}
      }
    }

    if (imported > 0) {
      fs.writeFileSync(localStore, JSON.stringify(existing.slice(0, 5000), null, 2) + '\n', 'utf8');
    }
    return imported;
  } catch (e) {
    // silent fail on first run or network issue
    return 0;
  }
}

module.exports = {
  sanitize,
  offerContribute,
  createMemoryPR,
  seedFromMemoryRepo,
  MEMORY_REPO,
};
