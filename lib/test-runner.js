'use strict';

/**
 * @fileoverview Safe test runner for exploit/security tests.
 * Runs allowlisted test commands and returns structured results for the evidence ledger.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const { detectFramework } = require('./scanner');

/**
 * Default timeout in milliseconds (5 minutes).
 * @type {number}
 */
const DEFAULT_TIMEOUT_MS = 5 * 60 * 1000;

/**
 * Maximum allowed timeout (10 minutes).
 * @type {number}
 */
const MAX_TIMEOUT_MS = 10 * 60 * 1000;

/**
 * SHA-256 hex digest of utf8 text.
 * @param {string} text
 * @returns {string}
 */
function hashContent(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

/**
 * Normalize a relative test path for consistent handling.
 * @param {unknown} p
 * @returns {string|null}
 */
function normalizeTestPath(p) {
  if (typeof p !== 'string') return null;
  const trimmed = p.trim();
  if (!trimmed) return null;
  return trimmed.replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * Validate testPath for injection attempts.
 * Rejects: flag injection (--flag), shell metacharacters (; & | $() `),
 * env var assignments (FOO=bar), and path traversal (../).
 * @param {string|null} testPath
 * @throws {Error} if testPath contains injection patterns
 */
function validateTestPath(testPath) {
  if (testPath === null || testPath === undefined) return;

  // Flag injection: starts with -- or contains --flag= or --flag
  if (/^--/.test(testPath) || /\s--\w/.test(testPath) || /\s--$/.test(testPath)) {
    throw new Error('injection: flag injection detected');
  }

  // Shell metacharacters that could be dangerous even with array args
  // (some test runners may parse args further)
  if (/[;&|`$()]/.test(testPath)) {
    throw new Error('injection: shell metacharacter detected');
  }

  // Environment variable injection (e.g., NODE_OPTIONS=--require=malicious)
  if (/^\w+=/.test(testPath) || /\s\w+=/.test(testPath)) {
    throw new Error('injection: environment variable injection detected');
  }

  // Path traversal attempts
  if (testPath.includes('../') || testPath.startsWith('..') || testPath.includes('..\\')) {
    throw new Error('injection: path traversal detected');
  }

  // Null bytes
  if (testPath.includes('\0')) {
    throw new Error('injection: null byte detected');
  }
}

/**
 * Sanitize testPath by extracting only the leading valid path portion.
 * Used by getTestCommand to handle direct calls that bypass runTests validation.
 * Returns the safe path portion, or throws if the input is entirely malicious.
 * @param {string|null} testPath
 * @returns {string|null}
 */
function sanitizeTestPath(testPath) {
  if (testPath === null || testPath === undefined) return null;
  const trimmed = testPath.trim();
  if (!trimmed) return null;

  // If it passes validation, use as-is
  try {
    validateTestPath(trimmed);
    return trimmed;
  } catch {
    // Validation failed - try to extract a safe leading path portion
    // Take the first token that looks like a file path (before any space, flag, or metacharacter)
    const match = trimmed.match(/^([^\s;&|`$()]+)/);
    if (match) {
      const candidate = match[1];
      // Verify the candidate is safe
      try {
        validateTestPath(candidate);
        return candidate;
      } catch {
        // Candidate still unsafe - reject entirely
        throw new Error('Invalid testPath: injection detected and cannot be sanitized');
      }
    }
    throw new Error('Invalid testPath: injection detected and cannot be sanitized');
  }
}

/**
 * Resolve a path safely within projectDir (lexical + realpath guards).
 * @param {string} inputPath
 * @param {string} projectDir
 * @returns {string}
 * @throws {Error} if path escapes projectDir
 */
function safePath(inputPath, projectDir) {
  if (typeof inputPath !== 'string' || !inputPath.trim()) {
    throw new Error('path must be a non-empty string');
  }

  const projectAbs = path.resolve(projectDir);
  const lexical = path.resolve(projectDir, inputPath);

  // Guard 1: lexical (fast, no I/O) — catches ".." and absolute escapes
  if (lexical !== projectAbs && !lexical.startsWith(projectAbs + path.sep)) {
    throw new Error(`Access denied: "${inputPath}" is outside the project directory`);
  }

  // Guard 2: realpath — resolves symlinks; both sides normalised
  let realProject;
  try { realProject = fs.realpathSync(projectAbs); } catch { realProject = projectAbs; }

  let real;
  try {
    real = fs.realpathSync(lexical);
  } catch {
    // Path doesn't exist yet — lexical guard is sufficient
    return lexical;
  }

  if (real !== realProject && !real.startsWith(realProject + path.sep)) {
    throw new Error(`Access denied: "${inputPath}" is outside the project directory`);
  }
  return real;
}

/**
 * Get the test command for a given framework.
 * @param {string} framework
 * @param {string|null} testPath - relative test path (if any), pre-normalized and validated
 * @param {string|null} script - npm script name (if any)
 * @param {string} projectDir
 * @returns {{ command: string, args: string[] }}
 */
function getTestCommand(framework, testPath, script, projectDir) {
  const normTestPath = testPath; // already normalized and validated by caller

  // Sanitize testPath: extract only the leading path portion, reject injection attempts
  // This handles direct calls to getTestCommand that bypass runTests validation
  const safeTestPath = sanitizeTestPath(normTestPath);

  // If an npm script is explicitly provided, use it (allowlisted)
  if (script) {
    const allowlisted = ['test:security', 'test', 'test:unit'];
    if (!allowlisted.includes(script)) {
      throw new Error(`Script "${script}" is not allowlisted. Use: test:security | test | test:unit`);
    }
    // Check if package.json exists and has the script
    const pkgPath = path.join(projectDir, 'package.json');
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        if (pkg.scripts && pkg.scripts[script]) {
          return { command: 'npm', args: ['run', script, '--', safeTestPath || ''].filter(Boolean) };
        }
      } catch {}
    }
    // Fallback to npx for scripts that might be in node_modules
    return { command: 'npx', args: [script, safeTestPath || ''].filter(Boolean) };
  }

  // Framework-specific commands
  switch (framework) {
    case 'jest': {
      const args = ['jest'];
      if (safeTestPath) args.push('--testPathPattern', safeTestPath);
      args.push('--forceExit', '--no-coverage', '--verbose');
      return { command: 'npx', args };
    }
    case 'vitest': {
      const args = ['vitest', 'run'];
      if (safeTestPath) args.push(safeTestPath);
      return { command: 'npx', args };
    }
    case 'mocha': {
      const args = ['mocha'];
      if (safeTestPath) args.push(safeTestPath);
      return { command: 'npx', args };
    }
    case 'pytest': {
      const args = ['pytest', '-v'];
      if (safeTestPath) args.push(safeTestPath);
      return { command: 'python', args: ['-m', ...args] };
    }
    case 'go': {
      const args = ['test', '-v'];
      if (safeTestPath) {
        // Go expects a package path, not a file path
        args.push('./' + safeTestPath.replace(/\.go$/, '').replace(/\/[^/]+$/, ''));
      } else {
        args.push('./...');
      }
      return { command: 'go', args };
    }
    case 'flutter': {
      const args = ['test'];
      if (normTestPath) args.push(normTestPath);
      return { command: 'flutter', args };
    }
    default: {
      // Default to jest-like behavior
      const args = ['jest'];
      if (normTestPath) args.push('--testPathPattern', normTestPath);
      args.push('--forceExit', '--no-coverage', '--verbose');
      return { command: 'npx', args };
    }
  }
}

/**
 * Calculate content hash of the test file if it exists and is a file.
 * @param {string} projectDir
 * @param {string|null} testPath
 * @returns {string|null}
 */
function calculateContentHash(projectDir, testPath) {
  const norm = normalizeTestPath(testPath);
  if (!projectDir || !norm) return null;
  try {
    const resolved = safePath(norm, projectDir);
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) return null;
    return hashContent(fs.readFileSync(resolved, 'utf8'));
  } catch {
    return null;
  }
}

/**
 * Run allowlisted exploit/security tests.
 *
 * @param {object} opts
 * @param {string} opts.projectDir - absolute path to project root (required)
 * @param {string} [opts.testPath] - relative path to test file or directory
 * @param {string} [opts.script] - allowlisted npm script: 'test:security' | 'test' | 'test:unit'
 * @param {string} [opts.framework] - test framework override: 'jest' | 'vitest' | 'mocha' | 'pytest' | 'go' | 'flutter'
 * @param {number} [opts.timeoutMs] - timeout in milliseconds (clamped to 10 min max)
 * @returns {{
 *   ok: boolean,
 *   passed: boolean,
 *   exitCode: number|null,
 *   timedOut: boolean,
 *   command: string,
 *   reason: string|undefined,
 *   contentHash: string|null
 * }}
 */
function runTests(opts = {}) {
  const { projectDir, testPath, script, framework, timeoutMs } = opts;

  // Validate required projectDir
  if (!projectDir || typeof projectDir !== 'string') {
    return {
      ok: false,
      passed: false,
      exitCode: null,
      timedOut: false,
      command: '',
      reason: 'projectDir is required and must be a string',
      contentHash: null,
    };
  }

  if (!fs.existsSync(projectDir) || !fs.statSync(projectDir).isDirectory()) {
    return {
      ok: false,
      passed: false,
      exitCode: null,
      timedOut: false,
      command: '',
      reason: 'projectDir does not exist or is not a directory',
      contentHash: null,
    };
  }

  // Detect framework if not provided
  const detectedFramework = framework || detectFramework(projectDir);

  // Validate script if provided
  if (script && !['test:security', 'test', 'test:unit'].includes(script)) {
    return {
      ok: false,
      passed: false,
      exitCode: null,
      timedOut: false,
      command: '',
      reason: `Script "${script}" is not allowlisted. Use: test:security | test | test:unit`,
      contentHash: null,
    };
  }

  // Validate testPath for injection attempts
  const normTestPath = normalizeTestPath(testPath);
  try {
    validateTestPath(normTestPath);
  } catch (e) {
    return {
      ok: false,
      passed: false,
      exitCode: null,
      timedOut: false,
      command: '',
      reason: e.message,
      contentHash: null,
    };
  }

  // Build the test command
  let cmd;
  try {
    cmd = getTestCommand(detectedFramework, normTestPath, script, projectDir);
  } catch (e) {
    return {
      ok: false,
      passed: false,
      exitCode: null,
      timedOut: false,
      command: '',
      reason: e.message,
      contentHash: null,
    };
  }

  // Clamp timeout
  const timeout = Math.min(
    Math.max(typeof timeoutMs === 'number' ? timeoutMs : DEFAULT_TIMEOUT_MS, 1000),
    MAX_TIMEOUT_MS
  );

  // Calculate content hash before running (captures pre-run state)
  const contentHash = calculateContentHash(projectDir, testPath);

  // Execute the test command
  const commandString = [cmd.command, ...cmd.args].join(' ');
  let result;

  try {
    result = spawnSync(cmd.command, cmd.args, {
      cwd: projectDir,
      timeout,
      encoding: 'utf8',
      maxBuffer: 10 * 1024 * 1024, // 10 MB
      env: { ...process.env, FORCE_COLOR: '0' },
    });
  } catch (e) {
    // spawnSync throws on timeout or other spawn errors
    if (e.code === 'ETIMEDOUT' || e.message?.includes('timeout')) {
      return {
        ok: false,
        passed: false,
        exitCode: null,
        timedOut: true,
        command: commandString,
        reason: `Test timed out after ${timeout}ms`,
        contentHash,
      };
    }
    return {
      ok: false,
      passed: false,
      exitCode: null,
      timedOut: false,
      command: commandString,
      reason: `Spawn error: ${e.message}`,
      contentHash,
    };
  }

  // Build result object
  const timedOut = result.signal === 'SIGTERM' || (result.error && result.error.code === 'ETIMEDOUT');
  const exitCode = result.status;
  const ok = !timedOut && exitCode === 0;
  const passed = ok; // For test runners, exit code 0 = passed

  let reason;
  if (timedOut) {
    reason = `Test timed out after ${timeout}ms`;
  } else if (!ok && exitCode !== null) {
    // Capture stderr/stdout for failure reason
    const output = (result.stdout || '') + (result.stderr || '');
    reason = output.trim().slice(0, 500) || `Test failed with exit code ${exitCode}`;
  }

  return {
    ok,
    passed,
    exitCode,
    timedOut,
    command: commandString,
    reason,
    contentHash,
  };
}

module.exports = {
  runTests,
  hashContent,
  normalizeTestPath,
  safePath,
  getTestCommand,
  calculateContentHash,
  DEFAULT_TIMEOUT_MS,
  MAX_TIMEOUT_MS,
};
