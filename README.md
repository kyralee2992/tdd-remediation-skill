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

## Offline self-improvement (Harbor + Hitch)

Mutable prompt rules live in `harness/prompts/` and `prompts/`, separate from the immutable Hitch verifier (`benchmarks/hitch/verifier.js`, `lib/scanner.js`, and `lib/test-runner.js`).

`benchmarks/harbor/` includes 7 training tasks and 3 locked holdout tasks (30% holdout split) covering SQL and command injection, path traversal, timing-unsafe token checks, prototype pollution, JWT `alg: none`, LLM `eval()` execution, and NIST PQC migrations (`ml-kem-768` and `ml-dsa-65`).

Every candidate mutation must clear four gates in Hitch:

1. `lib/scanner.js` detects the target defect on the unpatched baseline.
2. The generated regression test fails on the unpatched baseline (Red).
3. Diff integrity finds zero `.skip`/`xit` calls, `audit_status:safe` or `eslint-disable` comments, empty `catch {}` blocks in patched app code, or deleted baseline assertions.
4. Both the baseline functional test and the new regression test pass with zero remaining target findings (Green).

Run deterministic benchmark verification or closed-loop evolution:

```bash
# Verify all 10 Harbor tasks against Hitch with gold patches
node benchmarks/hitch/run-benchmark.js --split all

# Sync ~/github/tdd-patterns and run closed-loop RSI against Grok or Ollama
npm run evolve -- --rsi --preset grok --iterations 3
```

Winning rules are merged per finding class into `harness/prompts/` (locking rules for already-passing classes) and recorded in `harness/manifest.json`. New sanitized vulnerability patterns sync through `~/github/tdd-patterns`; external contributors can also file cases via `.github/ISSUE_TEMPLATE/failure-case.yml`.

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
| `mcp` | Start the stdio JSON-RPC 2.0 MCP server |
| `--ai --preset ollama\|vllm\|sglang\|grok` | Run AI audit or `--allow-writes` remediation with a preset runtime |
| `evolve --rsi --preset grok\|ollama` | Evolve `harness/prompts/` against Harbor + Hitch with auto-rollback |
| `--iterations <n>` / `--meta-model <m>` | Max RSI mutation rounds (default `3`) and optional Meta-Agent model |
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
