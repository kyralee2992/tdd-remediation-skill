# @lhi/tdd-audit
![Coverage](https://img.shields.io/badge/coverage-80%25-brightgreen)
[![tdd-audit](https://img.shields.io/badge/tdd--audit-passing-brightgreen)](https://www.npmjs.com/package/@lhi/tdd-audit) <!-- tdd-audit-badge -->

Security skill installer and `/tdd-audit` agent plugin for Claude Code, Gemini CLI, Codex, OpenCode, and Cursor. Installs the TDD security remediation skill, scaffolds exploit-test boilerplate, and runs an initial static pattern scan.

## Install

```bash
# Claude Code (recommended)
npx @lhi/tdd-audit --local --claude

# Gemini CLI / Codex / OpenCode / Cursor
npx @lhi/tdd-audit --local
```

On first run, the installer:

1. Copies the `/tdd-audit` skill (`SKILL.md`, `prompts/`, `templates/`) and command shortcode into `.claude/` or `.agents/` (omit `--local` to install globally in `~/`).
2. Scaffolds a security test directory (`__tests__/security/`, `tests/security/`, `security/`, or `test/security/` depending on your framework) with starter exploit-test boilerplate.
3. Adds `"test:security"` to `package.json` for Node.js projects (Jest, Vitest, Mocha).
4. Runs a quick regex scan for common vulnerability patterns and updates your `README.md` badge (skip with `--skip-scan`).

Then open your coding agent and run `/tdd-audit`.

### Install flags

| Flag | What it does |
|---|---|
| `--local` | Install into the current project (default is global `~/`) |
| `--claude` | Install into `.claude/skills/` and `.claude/commands/` for Claude Code |
| `--with-hooks` | Append a `test:security` gate to `.git/hooks/pre-commit` |
| `--skip-scan` | Skip the initial regex pattern scan and badge update |
| `--config <path>` | Load `.tdd-audit.json` from a specific path |

## How it works

### 1. Installer (local setup and quick scan)
The CLI detects your test framework (`jest`, `vitest`, `mocha`, `pytest`, `go`, `flutter`) and app stack, scaffolds the security test suite, and runs `quickScan` to flag common regex patterns.

### 2. `/tdd-audit` plugin (inside your AI coding agent)
When you run `/tdd-audit` in your agent, it follows Red-Green-Refactor for each finding:

1. Detect & Explore: identifies your stack and scans controllers, routes, middleware, auth, and AI/LLM layers.
2. Report: lists findings from `CRITICAL` to `LOW` with risk and effort estimates, then waits for confirmation before editing code.
3. Red: writes an exploit test that fails.
4. Green: applies the minimal patch so the exploit test passes.
5. Refactor: runs the full test suite to check for regressions.
6. Harden: checks security headers, rate limiting, dependency audits, secret scans, and production error handling.

## What gets caught

100+ static patterns across Node.js, Python, Go, React, React Native, Flutter, and Expo, plus agent-level review when running `/tdd-audit`:

- Standard OWASP: SQL/NoSQL/Command injection, path traversal, broken auth, XSS, IDOR, mass assignment, SSRF, open redirect, XXE, insecure deserialization, prototype pollution, weak crypto, hardcoded secrets, TLS bypass.
- AI / LLM-specific: prompt injection, `eval` of model output, LangChain `ShellTool` / `ExecChain`, unbounded agent loops, MCP credential leakage, GitHub Actions expression injection, hardcoded provider keys (OpenAI, Anthropic, Gemini, etc.), dynamic `require` from user input, VM sandbox escape, Electron `nodeIntegration: true`.
- Vibecoding anti-patterns: `localStorage` token storage, `Math.random()` for session IDs, `process.env.SECRET || "hardcoded-fallback"`, sensitive console logging, insecure WebSocket/HTTP URLs.

Each static pattern finding carries a confidence score from `0.0` to `1.0` (noisier patterns are tagged at `0.65`–`0.75`, others default to `0.85`).

## Testing (this repository)

```bash
npm test                  # full Jest suite
npm run test:unit         # unit tests with coverage
npm run test:security     # security regression tests
npm run test:e2e          # end-to-end tests
npm run test:smoke        # installer smoke test
```

## Documentation

| | |
|---|---|
| [Vulnerability Patterns](docs/vulnerability-patterns.md) | Static patterns, descriptions, and fix pointers |
| [TDD Protocol](docs/tdd-protocol.md) | Red-Green-Refactor across supported stacks |
| [Agentic AI Security](docs/agentic-ai-security.md) | ASI01–ASI10: prompt injection, MCP supply chain, Actions injection |
| [Hardening](docs/hardening.md) | Phase 4 controls: Helmet, CSP, CSRF, rate limiting, secret scanning |

## License

MIT
