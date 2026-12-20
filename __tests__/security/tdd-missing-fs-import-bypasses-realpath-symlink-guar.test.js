const fs = require('fs');
const os = require('os');
const path = require('path');
const { safeScanPath } = require('../../lib/plugin.js');

describe('safeScanPath realpath symlink guard (regression)', () => {
  let tmpDir;
  let outsideDir;
  let symlinkPath;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-safe-'));
    outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-outside-'));
    symlinkPath = path.join(tmpDir, 'evil-link');
    fs.symlinkSync(outsideDir, symlinkPath, 'dir');
  });

  afterEach(() => {
    try { fs.unlinkSync(symlinkPath); } catch {}
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(outsideDir, { recursive: true, force: true }); } catch {}
  });

  it('rejects symlink that resolves outside cwd', () => {
    const origCwd = process.cwd();
    try {
      process.chdir(tmpDir);
      expect(() => safeScanPath('evil-link')).toThrow(/outside working directory/);
    } finally {
      process.chdir(origCwd);
    }
  });
});
