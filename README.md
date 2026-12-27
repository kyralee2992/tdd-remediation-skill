# @lhi/tdd-audit

An AI agent security plugin and zero-dependency stdio MCP server for Claude Code, Gemini CLI, Cursor, Codex, and OpenCode. It ships the `/tdd-audit` skill, exploit test templates, a static scanner, CycloneDX 1.5 CBOM and SARIF output, and a diff-integrity checker.

Everything runs on Node.js built-ins. The only dependency in `package.json` is `jest` for tests.

## Install the plugin

Install the skill, prompts, templates, and `/tdd-audit` workflow into a repository:

```bash
# Gemini CLI, Codex, OpenCode, or Cursor (.agents/)
npx @lhi/tdd-audit --local

# Claude Code (.claude/skills/ and .claude/commands/)
npx @lhi/tdd-audit --local --claude

# Skip the initial scan during install
npx @lhi/tdd-audit --local --skip-scan
```

The repo also includes a plugin manifest at `.claude-plugin/plugin.json` that registers the MCP server automatically:

```json
{
  "mcpServers": {
    "tdd-audit": {
      "command": "node",
      "args": ["${CLAUDE_PLUGIN_ROOT}/index.js", "mcp", "--dir", "${CLAUDE_PROJECT_DIR}"]
    }
  }
}
```

Pass `--with-hooks` during install to append `npm run test:security` (or `pytest` / `go test`) to `.git/hooks/pre-commit`.

## MCP server

Start the stdio JSON-RPC 2.0 server against the current directory or a target path:

```bash
node index.js mcp
node index.js mcp --dir /path/to/app
```

It exposes three tools:

- `tdd_scan`: Read-only static scan returning JSON findings and severity counts. Accepts an optional `subpath` constrained inside the workspace root.
- `tdd_cbom`: CycloneDX 1.5 Cryptographic Bill of Materials and PQC readiness summary (`pqcReady`, `quantumVulnerableCount`, `weakCryptoCount`).
- `tdd_verify_fix`: Checks exploit test and patch integrity (`lib/verifier.js`), then re-scans the workspace. It rejects missing exploit tests, tests with no assertions, skipped tests (`.skip`, `xit`, `@pytest.mark.skip`, `t.Skip`), disabled scanner directives (`audit_status: safe`, `tdd-audit-ignore`, `eslint-disable`, `@ts-nocheck`), empty `catch {}` blocks in app code, and existing test files that lost assertions.

## Static scan CLI

Scan commands are read-only and print to stdout without modifying files:

```bash
node index.js scan
node index.js scan /path/to/app
node index.js scan --format json
node index.js scan --format cbom
node index.js scan --format sarif --fail-on high
```

`--fail-on` exits with status `1` when non-test, non-false-positive findings meet or exceed the given severity (`critical`, `high`, `medium`, or `low`).

## What the scanner checks

`lib/scanner.js` runs regex and config checks across Node.js, Python, Go, React, React Native, Expo, and Flutter:

- Web and OWASP: SQL, NoSQL, and command injection, path traversal, XSS, IDOR, mass assignment, SSRF, open redirect, XXE, insecure deserialization, prototype pollution, timing-unsafe comparisons, hardcoded secrets, and disabled TLS verification.
- Crypto and PQC: MD5 and SHA-1 hashing, quantum-vulnerable asymmetric keys (`rsa`, `ec`, `ed25519`, `x25519`, `dsa`, `dh`), weak key sizes, disabled PQC TLS curves, and JWT `alg: none`.
- AI and CI: prompt injection patterns, `eval()` or `exec()` on model output, LangChain `ShellTool`, unbounded agent loops, MCP credential leaks, GitHub Actions expression injection, and hardcoded provider keys.
- Client and app config: tokens in `localStorage`, `Math.random()` session IDs, hardcoded `process.env` fallbacks, sensitive console logs, and cleartext HTTP or WS endpoints.

## Layout

- `.claude-plugin/`: Claude plugin and marketplace manifests
- `skills/`, `SKILL.md`, `prompts/`, `workflows/`: `/tdd-audit` instructions and phase prompts
- `templates/`: sample exploit tests for Jest, Vitest, pytest, Go, and Flutter
- `lib/mcp.js`: stdio JSON-RPC 2.0 MCP server
- `lib/scanner.js`: static security and PQC scanner
- `lib/reporter.js`: JSON, SARIF 2.1.0, and CycloneDX 1.5 CBOM formatters
- `lib/verifier.js`: diff and test integrity verifier

## CLI reference

| Flag or command | Behavior |
|---|---|
| `mcp` | Start the stdio MCP server |
| `scan [dir]` / `--scan` | Run a read-only static scan |
| `--dir <path>` / `--target <path>` | Target directory (defaults to current working directory) |
| `--format text\|json\|sarif\|cbom` | Output format for `scan` |
| `--json` | Shorthand for `--format json` |
| `--fail-on critical\|high\|medium\|low` | Exit `1` on production findings at or above the threshold |
| `--local` | Install into the target repo instead of `$HOME` |
| `--claude` | Install into `.claude/` instead of `.agents/` |
| `--with-hooks` | Add the security test gate to `.git/hooks/pre-commit` |
| `--skip-scan` | Skip the post-install scan |

## Tests and docs

```bash
npm test            # full Jest suite (16 suites, 313 tests)
npm run test:unit   # unit tests
npm run test:security
npm run test:smoke  # installer smoke test
```

- [Scanner](docs/scanner.md)
- [TDD Protocol](docs/tdd-protocol.md)
- [Vulnerability Patterns](docs/vulnerability-patterns.md)
- [Agentic AI Security](docs/agentic-ai-security.md)
- [Hardening](docs/hardening.md)

MIT License.
