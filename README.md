# @lhi/tdd-audit
![Coverage](https://img.shields.io/badge/coverage-80%25-brightgreen)
[![tdd-audit](https://img.shields.io/badge/tdd--audit-3%20high-orange)](https://www.npmjs.com/package/@lhi/tdd-audit) <!-- tdd-audit-badge -->
[![PQC Ready](https://img.shields.io/badge/PQC-ready-brightgreen)](https://www.npmjs.com/package/@lhi/tdd-audit) <!-- tdd-audit-pqc-badge -->

Static security scanner, CycloneDX 1.5 CBOM generator, and Test-Driven Development (TDD) remediation CLI for Node.js, Python, Go, React, React Native, Expo, and Flutter.

You stay on your current branch. Read-only scans print to stdout without touching files, and `--ai --allow-writes` writes Red-Green-verified fixes straight into your working tree so you can inspect `git diff` and commit through your own ticketing workflow. Nothing opens GitHub issues, creates branches, or submits PRs behind your back.

## Quick start

Scan the current repo or point at another directory (no API key required):

```bash
npx @lhi/tdd-audit scan
npx @lhi/tdd-audit scan /path/to/app
npx @lhi/tdd-audit scan --format cbom
npx @lhi/tdd-audit scan --format sarif --fail-on high
```

Run a 60-second Red-Green-Refactor sandbox in `/tmp` without modifying your working directory:

```bash
npx @lhi/tdd-audit --demo
```

`--demo` copies a small vulnerable Node app into `/tmp`, flags SQL injection, MD5 hashing, and 1024-bit RSA key generation, runs a failing regression test (Red), patches the code with parameterized SQL, SHA-384, and NIST FIPS 203 `ml-kem-768` (Green), confirms zero remaining findings, prints `git diff`, and deletes the temp folder.

Native post-quantum key generation (`ml-kem-768` and `ml-dsa-65`) requires Node.js 24+ (OpenSSL 3.5). Static scanning and CBOM generation run on Node.js 16.7+.

## AI remediation (local and OpenAI-compatible presets)

Run autonomous Red-Green remediation against a local model server or an OpenAI-compatible API:

```bash
# Local Ollama (http://localhost:11434/v1, defaults to qwen2.5-coder:32b)
npx @lhi/tdd-audit --ai --preset ollama --allow-writes

# Local vLLM (http://localhost:8000/v1) or SGLang (http://localhost:30000/v1)
npx @lhi/tdd-audit --ai --preset vllm --allow-writes
npx @lhi/tdd-audit --ai --preset sglang --allow-writes

# xAI Grok (reads XAI_API_KEY or GROK_API_KEY from your shell, defaults to grok-4.3)
npx @lhi/tdd-audit --dir /path/to/app --ai --preset grok --allow-writes

# Override the model on any preset
npx @lhi/tdd-audit --ai --preset ollama --model gemma3:27b --allow-writes
```

Anthropic, OpenAI, and Gemini also work via `--provider anthropic|openai|gemini` or `.tdd-audit.json`.

Writes are crash-safe: originals are journaled under `.tdd-audit/`, so Ctrl-C, errors or a killed process never leave a half-patched file. Each GREEN patch must also keep your existing test suite green (`--no-regression-gate` to skip), and `--escalation-model <name>` routes retries and known-hard finding classes to a stronger model. See [Managed pipeline safeguards](docs/ai-remediation.md#managed-pipeline-safeguards).

## Agent skill and MCP server

Install the `/tdd-audit` skill (including any evolved rules from `harness/prompts/`) and security test boilerplate into a repository:

```bash
# Claude Code (.claude/skills/ and .claude/commands/)
npx @lhi/tdd-audit --local --claude

# Gemini CLI, Codex, OpenCode, or Cursor (.agents/)
npx @lhi/tdd-audit --local
```

Or expose `tdd_scan`, `tdd_cbom`, and `tdd_verify_fix` over stdio MCP:

```bash
npx @lhi/tdd-audit mcp
```

## GitHub Action

Gate pull requests on the current branch. The composite action uploads SARIF 2.1.0 to the GitHub Security tab, writes a CycloneDX CBOM, and exits non-zero at your chosen severity threshold without opening issues or extra PRs:

```yaml
name: Security and CBOM Gate
on: [pull_request]
permissions:
  contents: read
  security-events: write

jobs:
  tdd-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kyralee2992/tdd-remediation-skill@main
        with:
          fail-on: high
          upload-sarif: 'true'
```

## What gets caught

100+ static rules across Node.js, Python, Go, React, React Native, Flutter, and Expo:

- OWASP and web: SQL, NoSQL, and command injection, path traversal, broken auth, XSS, IDOR, mass assignment, SSRF, open redirect, XXE, insecure deserialization, prototype pollution, timing-unsafe comparisons, hardcoded secrets, and TLS verification bypasses.
- Crypto and PQC: MD5 and SHA-1 hashing, quantum-vulnerable asymmetric key generation (`rsa`, `ec`, `ed25519`, `x25519`, `dsa`, `dh`), weak key sizes, disabled PQC TLS curves, and JWT `alg: none`.
- AI and LLM apps: Prompt injection, `eval()` or `exec()` of model output, LangChain `ShellTool`, unbounded agent loops, MCP credential leaks, GitHub Actions expression injection, and hardcoded provider keys.
- Vibecoding mistakes: Token storage in `localStorage`, `Math.random()` session IDs, hardcoded `process.env` fallbacks, sensitive console logs, and cleartext HTTP/WS endpoints.

## CLI reference

| Command or flag | Behavior |
|---|---|
| `scan [dir]` / `--scan` | Read-only static scan and PQC summary (no file writes) |
| `--dir <path>` / `--target <path>` | Target repository directory (defaults to current working directory) |
| `--format text\|json\|sarif\|cbom` | Output format for `scan` or `--ai` |
| `--fail-on critical\|high\|medium\|low` | Exit 1 when production findings meet or exceed severity |
| `demo` / `--demo` | Run the 60-second sandboxed Red-Green-Refactor demo in `/tmp` (Node 24+) |
| `mcp` | Start the stdio JSON-RPC 2.0 MCP server |
| `--ai --preset ollama\|vllm\|sglang\|grok` | Run AI audit or `--allow-writes` remediation with a preset runtime |
| `--local` / `--claude` | Install `/tdd-audit` skill and test boilerplate into the target repo |
| `--with-hooks` | Append `test:security` gate to `.git/hooks/pre-commit` during install |
| `--config <path>` | Load `.tdd-audit.json` from a custom path |

## Testing and docs

```bash
npm test                  # full Jest suite
npm run test:unit         # unit tests with coverage
npm run test:security     # security regression tests
npm run test:e2e          # Fastify server end-to-end tests
npm run test:smoke        # installer smoke test
```

- [Harbor Benchmark](benchmarks/README.md): Train/holdout task layout and Hitch verifier
- [Vulnerability Patterns](docs/vulnerability-patterns.md): Static rules and fix examples
- [TDD Protocol](docs/tdd-protocol.md): Red-Green-Refactor workflow across stacks
- [Agentic AI Security](docs/agentic-ai-security.md): Prompt injection, MCP supply chain, and GitHub Actions injection
- [Hardening](docs/hardening.md): Helmet, CSP, CSRF, rate limiting, and secret history checks

MIT License.
