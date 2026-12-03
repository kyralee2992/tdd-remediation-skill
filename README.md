# @lhi/tdd-audit
![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)
[![tdd-audit](https://img.shields.io/badge/tdd--audit-passing-brightgreen)](https://www.npmjs.com/package/@lhi/tdd-audit) <!-- tdd-audit-badge -->

> **Security skill installer and `/tdd-audit` agent plugin.** Installs the TDD security remediation skill into your AI coding agent, scaffolds exploit-test boilerplate and SHA-pinned GitHub Actions workflows, and runs an initial static pattern scan.

---

## What this is (and isn't)

`@lhi/tdd-audit` is two things:

1. **The CLI installer** (`npx @lhi/tdd-audit`) — sets up the skill files, security test directory, `test:security` script, GitHub Actions CI/CD templates, optional pre-commit hook, and an initial regex pattern scan.
2. **The `/tdd-audit` agent plugin** (`SKILL.md` + `prompts/`) — runs inside your AI coding agent (Claude Code, Gemini CLI, Codex, OpenCode, or Cursor) to audit your codebase and fix vulnerabilities using Red-Green-Refactor exploit tests.

> [!NOTE]
> AI remediation only runs inside your coding agent via `/tdd-audit` — it does **not** run in CI/CD. In CI/CD, the scaffolded GitHub Actions workflows run your committed exploit test suite (`npm run test:security` or language equivalent) to prevent regressions, rather than running AI or regex-only pattern matching.

---

## Install

```bash
# Claude Code (recommended)
npx @lhi/tdd-audit --local --claude

# Gemini CLI / Codex / OpenCode / Cursor
npx @lhi/tdd-audit --local
```

On first run the installer:

1. Detects your test framework and app stack, then installs the `/tdd-audit` skill (`SKILL.md`, `prompts/`, `templates/`) plus the `/tdd-audit` command/workflow shortcode into `.claude/skills/tdd-remediation` (or `.agents/`) — omit `--local` to install globally under `~/`
2. Scaffolds a security test directory (`__tests__/security/`, `tests/security/`, `security/`, or `test/security/`) with framework-matched exploit-test boilerplate
3. Adds `"test:security"` to `package.json` for Node projects (Jest/Vitest/Mocha) when missing
4. Creates `.github/workflows/security-tests.yml` and `.github/workflows/ci.yml` (SHA-pinned actions, only if the files do not already exist)
5. Runs a fast static regex scan (`quickScan`) and injects the tdd-audit badge into your `README.md` (skip with `--skip-scan`)

Then open your coding agent and run `/tdd-audit`.

### Install flags

| Flag | What it does |
|---|---|
| `--local` | Install into the current project (recommended; default is global `~/`) |
| `--claude` | Install into `.claude/skills/` and `.claude/commands/` for Claude Code |
| `--with-hooks` | Append a `test:security` gate to `.git/hooks/pre-commit` |
| `--skip-scan` | Skip the initial regex pattern scan and badge update |
| `--config <path>` | Load `.tdd-audit.json` from a specific path |

---

## How it works

### 1. Installer (local setup + quick scan)
The CLI detects your test framework (`jest`, `vitest`, `mocha`, `pytest`, `go`, `flutter`) and app stack, scaffolds the security test suite and CI workflows, and runs a fast static regex scan (`quickScan`) to surface obvious anti-patterns right away.

### 2. `/tdd-audit` plugin (inside your AI coding agent)
When you run `/tdd-audit` in your agent, it follows Red-Green-Refactor for every finding:

1. **Detect & Explore** — identifies your stack and scans controllers, routes, middleware, auth, and AI/LLM layers
2. **Report** — presents a `CRITICAL` → `LOW` findings summary with risk and effort estimates, waiting for your confirmation before editing code
3. **Red** — writes an exploit test that **fails** (proving the vulnerability is real)
4. **Green** — applies the minimal patch so the exploit test passes
5. **Refactor** — runs the full test suite to verify zero regressions
6. **Harden** — checks security headers, rate limiting, dependency audits, secret scans, and production error handling

---

## What gets caught

100+ static patterns across Node.js, Python, Go, React, React Native, Flutter, and Expo — plus deeper contextual analysis when running `/tdd-audit` in your agent:

- **Standard OWASP** — SQL/NoSQL/Command injection · Path traversal · Broken auth · XSS · IDOR · Mass assignment · SSRF · Open redirect · XXE · Insecure deserialization · Prototype pollution · Weak crypto · Hardcoded secrets · TLS bypass
- **AI / LLM-specific** — LLM prompt injection · Eval of model output · LangChain ShellTool / ExecChain · Unbounded agent loops · MCP credential leakage · GitHub Actions expression injection · Hardcoded provider keys (OpenAI, Anthropic, Gemini, etc.) · Dynamic `require` from user input · VM sandbox escape · Electron `nodeIntegration: true`
- **Vibecoding anti-patterns** — `localStorage` token storage · `Math.random()` for session IDs · `process.env.SECRET || "hardcoded-fallback"` · Sensitive console logging · Insecure WebSocket/HTTP URLs

Each static pattern finding carries a confidence score (`0.0`–`1.0`; noisier patterns are pre-tagged at `0.65`–`0.75`, others default to `0.85`).

---

## CI/CD integration

The installer scaffolds two SHA-pinned GitHub Actions workflows (without overwriting existing files):

- **`.github/workflows/security-tests.yml`** — runs your security exploit test suite on every push and pull request to `main`/`master`
- **`.github/workflows/ci.yml`** — runs lint, unit tests, and security tests across language version matrices

| Stack | Command run in CI |
|---|---|
| Node.js (`jest` / `vitest` / `mocha`) | `npm run test:security` |
| Python (`pytest`) | `pytest tests/security/ -v` |
| Go | `go test ./security/... -v` |
| Flutter / Dart | `flutter test test/security/` |

Because CI/CD runs your committed exploit tests rather than an AI agent or regex-only scan, every vulnerability closed during `/tdd-audit` stays permanently regression-tested on every PR.

For local enforcement before commits, install with `--with-hooks` to run `test:security` in `.git/hooks/pre-commit`.

See [docs/ci-cd.md](docs/ci-cd.md) for details and instructions on adding the security test step to an existing pipeline.

---

## Testing (this repository)

```bash
npm test                  # full Jest suite
npm run test:unit         # unit tests with coverage
npm run test:security     # security regression tests
npm run test:e2e          # end-to-end tests
npm run test:smoke        # installer smoke test
```

---

## Documentation

| | |
|---|---|
| [Vulnerability Patterns](docs/vulnerability-patterns.md) | Static patterns, descriptions, and fix pointers |
| [TDD Protocol](docs/tdd-protocol.md) | Red-Green-Refactor in full across supported stacks |
| [Agentic AI Security](docs/agentic-ai-security.md) | ASI01–ASI10 — prompt injection, MCP supply chain, Actions injection |
| [Hardening](docs/hardening.md) | Phase 4 controls — Helmet, CSP, CSRF, rate limiting, secret scanning |
| [CI/CD](docs/ci-cd.md) | Workflow templates, existing pipeline integration, pre-commit hooks |

---

## License

MIT
