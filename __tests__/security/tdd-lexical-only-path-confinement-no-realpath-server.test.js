'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { safeScanPath } = require('../../lib/server.js');

describe('safeScanPath lexical-only confinement regression (no realpath)', () => {
  let tmpDir;
  let outsideDir;
  let symlinkPath;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-safeScanPath-'));
    outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-outside-'));
    symlinkPath = path.join(tmpDir, 'escape-link');
    fs.symlinkSync(outsideDir, symlinkPath, 'dir');
  });

  afterEach(() => {
    try { fs.unlinkSync(symlinkPath); } catch {}
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(outsideDir, { recursive: true, force: true }); } catch {}
  });

  it('rejects a path that resolves via symlink to outside the working directory', () => {
    const cwd = process.cwd();
    process.chdir(tmpDir);
    try {
      expect(() => safeScanPath('escape-link')).toThrow(/outside working directory/i);
    } finally {
      process.chdir(cwd);
    }
  });
});
