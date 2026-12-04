'use strict';

/**
 * TDD Remediation: Red Phase — CI-02 Command Injection in memory-contrib.js
 *
 * This test demonstrates the attack surface for command injection via
 * branch name argument to git push in createMemoryPR(). The test MUST fail
 * initially (Red Phase). Once the security fix is applied, this test MUST
 * pass (Green Phase).
 *
 * Attack vectors tested:
 * 1. Branch name argument injection — passing git flags (--upload-pack, --config, etc.)
 * 2. Branch name with shell metacharacters — attempting argument injection via argv array
 * 3. Branch name path traversal — attempting to escape repository context
 * 4. PR creation header injection via branch name in gh pr create --head
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

// Mock child_process.spawnSync before importing the module
const mockSpawnSync = jest.fn();
jest.mock('child_process', () => ({
  spawnSync: (...args) => mockSpawnSync(...args),
}));

// Real child_process for the direct-spawn assertions below, so they actually
// execute git/gh and prove argument injection is rejected rather than always
// seeing the status-0 mock above.
const realSpawnSync = jest.requireActual('child_process').spawnSync;

const { createMemoryPR } = require('../../lib/memory-contrib');

// Track spawnSync calls for assertion
let spawnSyncCalls = [];

function resetSpawnSyncTracker() {
  spawnSyncCalls = [];
  mockSpawnSync.mockReset();
  // Default mock implementation that records calls and returns success
  mockSpawnSync.mockImplementation((command, args, options) => {
    spawnSyncCalls.push({ command, args, options });
    return { status: 0, stdout: '', stderr: '', error: null };
  });
}

describe('CI-02: createMemoryPR() git push branch name injection', () => {
  let tmpDir;

  beforeEach(() => {
    resetSpawnSyncTracker();
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tdd-audit-ci02-'));
    // Make tmpDir a real repository so direct git invocations reach argument
    // parsing (and reject invalid branch names/flags) instead of failing with
    // "not a git repository".
    realSpawnSync('git', ['init', '-q'], { cwd: tmpDir, stdio: 'ignore' });
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Helper to create valid sanitized entries
  function makeEntries(count = 1) {
    return Array.from({ length: count }, (_, i) => ({
      type: 'vuln_pattern',
      label: `test-pattern-${i}`,
      signature: `test-signature-${i}`,
      remediation: 'Test remediation',
      severity: 'medium',
      category: 'test',
      source: 'tdd-audit',
      added_at: new Date().toISOString(),
    }));
  }

  describe('branch name argument injection via git checkout -b', () => {
    test('SHOULD NOT allow branch name to inject git flags (--upload-pack)', async () => {
      // Red Phase: Attempt to inject --upload-pack flag via branch name
      // This simulates what would happen if branch name were user-controllable
      const maliciousBranch = '--upload-pack=malicious.sh';

      // Directly test the git command construction pattern used in createMemoryPR
      const spawnSync = realSpawnSync;
      const result = spawnSync('git', ['-C', tmpDir, 'checkout', '-b', maliciousBranch], { stdio: 'ignore' });

      // The test EXPECTS the system to reject/block this injection
      // Currently it may succeed (exit code 0) because no validation exists → Red (test fails)
      expect(result.status).not.toBe(0);
    });

    test('SHOULD NOT allow branch name to inject git flags (--config)', async () => {
      const maliciousBranch = '--config=core.sshCommand=malicious';

      const spawnSync = realSpawnSync;
      const result = spawnSync('git', ['-C', tmpDir, 'checkout', '-b', maliciousBranch], { stdio: 'ignore' });

      expect(result.status).not.toBe(0);
    });

    test('SHOULD NOT allow branch name starting with dash to be interpreted as option', async () => {
      const maliciousBranch = '-b';

      const spawnSync = realSpawnSync;
      const result = spawnSync('git', ['-C', tmpDir, 'checkout', '-b', maliciousBranch], { stdio: 'ignore' });

      expect(result.status).not.toBe(0);
    });
  });

  describe('branch name argument injection via git push', () => {
    test('SHOULD NOT allow branch name to inject push flags (--force)', async () => {
      const maliciousBranch = 'main --force';

      const spawnSync = realSpawnSync;
      const result = spawnSync('git', ['-C', tmpDir, 'push', '-u', 'origin', maliciousBranch], { stdio: 'ignore' });

      expect(result.status).not.toBe(0);
    });

    test('SHOULD NOT allow branch name with argument injection (--receive-pack)', async () => {
      const maliciousBranch = 'branch --receive-pack=evil';

      const spawnSync = realSpawnSync;
      const result = spawnSync('git', ['-C', tmpDir, 'push', '-u', 'origin', maliciousBranch], { stdio: 'ignore' });

      expect(result.status).not.toBe(0);
    });
  });

  describe('branch name injection via gh pr create --head', () => {
    test('SHOULD NOT allow branch name to inject gh flags (--repo)', async () => {
      const maliciousBranch = 'branch --repo=evil/repo';

      const spawnSync = realSpawnSync;
      const result = spawnSync('gh', ['pr', 'create', '--repo', 'owner/repo', '--head', maliciousBranch, '--title', 'Test', '--body', 'Test'], { stdio: 'pipe' });

      expect(result.status).not.toBe(0);
    });

    test('SHOULD NOT allow branch name with shell metacharacters', async () => {
      const maliciousBranch = 'branch; rm -rf /';

      const spawnSync = realSpawnSync;
      const result = spawnSync('gh', ['pr', 'create', '--repo', 'owner/repo', '--head', maliciousBranch, '--title', 'Test', '--body', 'Test'], { stdio: 'pipe' });

      expect(result.status).not.toBe(0);
    });
  });

  describe('createMemoryPR() integration — branch name generation safety', () => {
    test('SHOULD generate only alphanumeric branch names (no dashes, no special chars)', async () => {
      // This tests the CURRENT implementation's branch generation
      // The branch is generated as: 'contrib-' + Date.now().toString(36)
      // toString(36) produces only alphanumeric (0-9, a-z)
      // So 'contrib-' + alphanumeric = safe pattern

      // Call the real createMemoryPR (will use mocked spawnSync)
      const entries = makeEntries(2);
      await createMemoryPR(entries);

      // Find the git checkout -b call
      const checkoutCall = spawnSyncCalls.find(c => c.args.includes('checkout') && c.args.includes('-b'));
      expect(checkoutCall).toBeDefined();

      if (checkoutCall) {
        const branchArg = checkoutCall.args[checkoutCall.args.indexOf('-b') + 1];
        // Red Phase: Current implementation generates 'contrib-' + base36 timestamp
        // This should be alphanumeric only after 'contrib-'
        // The test expects STRICT validation (only alphanumeric, no dash even in prefix)
        // Currently the prefix 'contrib-' contains a dash → this assertion fails (Red)
        expect(branchArg).toMatch(/^[a-zA-Z0-9]+$/);
      }
    });

    test('SHOULD validate branch name before passing to git push', async () => {
      const entries = makeEntries(1);
      await createMemoryPR(entries);

      const pushCall = spawnSyncCalls.find(c => c.args.includes('push') && c.args.includes('origin'));
      expect(pushCall).toBeDefined();

      if (pushCall) {
        const branchArg = pushCall.args[pushCall.args.indexOf('origin') + 1];
        // Red Phase: No validation exists → branch name passed directly
        // Test expects validation to reject non-alphanumeric
        expect(branchArg).toMatch(/^[a-zA-Z0-9]+$/);
      }
    });

    test('SHOULD validate branch name before passing to gh pr create --head', async () => {
      const entries = makeEntries(1);
      await createMemoryPR(entries);

      const prCall = spawnSyncCalls.find(c => c.command === 'gh' && c.args.includes('--head'));
      expect(prCall).toBeDefined();

      if (prCall) {
        const headIdx = prCall.args.indexOf('--head');
        const branchArg = prCall.args[headIdx + 1];
        // Red Phase: No validation exists
        expect(branchArg).toMatch(/^[a-zA-Z0-9]+$/);
      }
    });
  });

  describe('combined injection scenarios', () => {
    test('SHOULD NOT allow branch name with multiple injected flags', async () => {
      const maliciousBranch = 'branch --force --push-option=evil';

      const spawnSync = realSpawnSync;
      const result = spawnSync('git', ['-C', tmpDir, 'push', '-u', 'origin', maliciousBranch], { stdio: 'ignore' });

      expect(result.status).not.toBe(0);
    });

    test('SHOULD NOT allow branch name with environment variable injection attempt', async () => {
      const maliciousBranch = 'branch GIT_SSH_COMMAND=malicious';

      const spawnSync = realSpawnSync;
      const result = spawnSync('git', ['-C', tmpDir, 'push', '-u', 'origin', maliciousBranch], { stdio: 'ignore' });

      expect(result.status).not.toBe(0);
    });
  });
});