'use strict';

/**
 * Crash-safe write journal for the managed remediation pipeline.
 *
 * Before the pipeline touches a target file it snapshots the original bytes to
 * `<project>/.tdd-audit/inflight/` and records the entry in `journal.json`.
 * The journal is the source of truth, not the in-memory graph state, so a
 * Ctrl-C, a thrown error or a killed process can always be undone:
 *
 *   - `restoreAll()` runs from SIGINT/SIGTERM handlers and from a `finally`
 *   - `recoverInflight()` runs at the start of the next run and restores any
 *     entries left behind by a process that is no longer alive
 *   - a live PID in the journal acts as a lease, so two runs never patch the
 *     same working tree at once
 *
 * Entries are cleared as soon as a finding settles (verified, rolled back or
 * unproven), so a verified fix is never reverted by recovery.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const STATE_DIRNAME = '.tdd-audit';
const INFLIGHT_DIRNAME = 'inflight';
const JOURNAL_FILE = 'journal.json';

function stateDir(projectDir) {
  return path.join(path.resolve(projectDir), STATE_DIRNAME);
}

function inflightDir(projectDir) {
  return path.join(stateDir(projectDir), INFLIGHT_DIRNAME);
}

function journalPath(projectDir) {
  return path.join(inflightDir(projectDir), JOURNAL_FILE);
}

/** Resolve a project-relative path and refuse anything that escapes the root. */
function confine(projectDir, rel) {
  const root = path.resolve(projectDir);
  const abs = path.resolve(root, String(rel || ''));
  if (abs !== root && !abs.startsWith(root + path.sep)) {
    throw new Error(`Journal path escapes project root: ${rel}`);
  }
  return abs;
}

function ensureStateDir(projectDir) {
  const dir = inflightDir(projectDir);
  fs.mkdirSync(dir, { recursive: true });
  // Self-ignoring state folder: git never shows these files as untracked.
  const ignoreFile = path.join(stateDir(projectDir), '.gitignore');
  if (!fs.existsSync(ignoreFile)) fs.writeFileSync(ignoreFile, '*\n', 'utf8');
  return dir;
}

function readJournal(projectDir) {
  try {
    const parsed = JSON.parse(fs.readFileSync(journalPath(projectDir), 'utf8'));
    if (parsed && Array.isArray(parsed.entries)) return parsed;
  } catch { /* missing or corrupt journal */ }
  return null;
}

function writeJournalAtomic(projectDir, journal) {
  ensureStateDir(projectDir);
  const target = journalPath(projectDir);
  const tmp = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(journal, null, 2), 'utf8');
  fs.renameSync(tmp, target);
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';
  }
}

/** Undo one journal entry: restore target bytes and delete any test it created. */
function restoreEntry(projectDir, entry) {
  const restored = { file: entry.target, restored: false, removedTest: null };
  try {
    const backupAbs = path.join(inflightDir(projectDir), path.basename(entry.backup));
    const original = fs.readFileSync(backupAbs);
    const targetAbs = confine(projectDir, entry.target);
    let current = null;
    try { current = fs.readFileSync(targetAbs); } catch { /* deleted */ }
    if (!current || !current.equals(original)) {
      fs.writeFileSync(targetAbs, original);
      restored.restored = true;
    }
  } catch { /* backup missing: nothing safe to restore */ }
  if (entry.testFile && entry.testCreated) {
    try {
      fs.rmSync(confine(projectDir, entry.testFile), { force: true });
      restored.removedTest = entry.testFile;
    } catch { /* already gone */ }
  }
  return restored;
}

function removeBackup(projectDir, entry) {
  try { fs.rmSync(path.join(inflightDir(projectDir), path.basename(entry.backup)), { force: true }); } catch { /* ignore */ }
}

/**
 * Restore anything a dead run left half-done. Throws when a live run holds the lease.
 * @returns {{ recovered: Array<{file:string, restored:boolean, removedTest:string|null}>, staleRunId: string|null }}
 */
function recoverInflight(projectDir) {
  const journal = readJournal(projectDir);
  if (!journal) return { recovered: [], staleRunId: null };
  if (journal.pid !== process.pid && isPidAlive(journal.pid)) {
    throw new Error(`Another tdd-audit run (pid ${journal.pid}) is writing to this project. Wait for it to finish, or delete ${path.relative(projectDir, journalPath(projectDir))} if that process is gone.`);
  }
  const recovered = journal.entries.map(e => restoreEntry(projectDir, e));
  for (const e of journal.entries) removeBackup(projectDir, e);
  try { fs.rmSync(journalPath(projectDir), { force: true }); } catch { /* ignore */ }
  return { recovered, staleRunId: journal.runId || null };
}

/**
 * Open a journal for this run. All methods are synchronous so they are safe
 * to call from signal handlers.
 */
function openJournal(projectDir, { runId = crypto.randomBytes(6).toString('hex') } = {}) {
  const journal = { runId, pid: process.pid, startedAt: new Date().toISOString(), entries: [] };
  writeJournalAtomic(projectDir, journal);

  const find = (target) => journal.entries.find(e => e.target === target);

  return {
    runId,
    /** Snapshot the target file before any write. Idempotent per target. */
    begin(target, originalContent) {
      if (find(target)) return;
      ensureStateDir(projectDir);
      const backup = `${runId}-${crypto.createHash('sha256').update(target).digest('hex').slice(0, 16)}.orig`;
      fs.writeFileSync(path.join(inflightDir(projectDir), backup), originalContent);
      journal.entries.push({ target, backup, testFile: null, testCreated: false, at: new Date().toISOString() });
      writeJournalAtomic(projectDir, journal);
    },
    /** Record a test file the pipeline is about to create for `target`. */
    noteTest(target, testFile, existedBefore = false) {
      const e = find(target);
      if (!e) return;
      e.testFile = testFile;
      e.testCreated = !existedBefore;
      writeJournalAtomic(projectDir, journal);
    },
    /** The finding settled: keep whatever is on disk now and drop the backup. */
    settle(target) {
      const idx = journal.entries.findIndex(e => e.target === target);
      if (idx === -1) return;
      removeBackup(projectDir, journal.entries[idx]);
      journal.entries.splice(idx, 1);
      writeJournalAtomic(projectDir, journal);
    },
    /** Undo every unsettled entry (interrupt or crash path). */
    restoreAll() {
      const restored = journal.entries.map(e => restoreEntry(projectDir, e));
      for (const e of journal.entries) removeBackup(projectDir, e);
      journal.entries = [];
      writeJournalAtomic(projectDir, journal);
      return restored;
    },
    pending() {
      return journal.entries.map(e => e.target);
    },
    /** Normal completion: release the lease. */
    close() {
      for (const e of journal.entries) removeBackup(projectDir, e);
      try { fs.rmSync(journalPath(projectDir), { force: true }); } catch { /* ignore */ }
    },
  };
}

module.exports = {
  openJournal,
  recoverInflight,
  readJournal,
  journalPath,
  isPidAlive,
  STATE_DIRNAME,
};
