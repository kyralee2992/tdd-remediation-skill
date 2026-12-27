# Scanner Architecture

`lib/scanner.js` provides the static vulnerability pattern engine used internally by the tdd-audit skill and the `POST /audit` pipeline. It is a pure Node.js module with no runtime dependencies — only `fs` and `path`.

> The scanner is an internal pre-processing component, not a standalone product. Customer-facing output is produced by the LLM audit (`--ai` / `POST /audit/ai`), which uses the scanner's signal as one input alongside its own tool-use exploration.

---

## Exports

| Export | Purpose |
|---|---|
| `quickScan(projectDir)` | Walk all source files and return a merged findings array |
| `scanPromptFiles(projectDir)` | Walk all `.md` prompt/skill files and check for prompt-specific patterns |
| `scanAppConfig(projectDir)` | Check `app.json` / `app.config.*` for embedded secrets |
| `scanAndroidManifest(projectDir)` | Check `AndroidManifest.xml` for `android:debuggable="true"` |
| `scanPackageJson(projectDir)` | Check `package.json` lifecycle scripts for supply-chain exfiltration (postinstall curl/wget) |
| `scanEnvFiles(projectDir)` | Check `.env*` files for `NEXT_PUBLIC_*SECRET/KEY/TOKEN` leaking secrets to the browser |
| `printFindings(findings, exempted)` | Format and print a findings report to stdout |
| `detectFramework(dir)` | Detect the test framework (`jest`, `vitest`, `mocha`, `pytest`, `go`, `flutter`) |
| `detectAppFramework(dir)` | Detect the UI framework (`nextjs`, `expo`, `react-native`, `react`, `flutter`) |
| `detectTestBaseDir(dir, framework)` | Locate the test root (`__tests__`, `tests`, `test`, `spec`) |

---

## How `quickScan` works

```
projectDir
  └─ walkFiles()           — yields source files (see Scanned extensions below)
       └─ for each file:
            1. Read file content (read-first, check length after — no TOCTOU)
            2. Skip if content.length > 512 KB
            3. Skip if file contains null bytes (binary guard)
            4. For each line × each VULN_PATTERN:
                 – If pattern matches, push finding with severity / name / file / line / snippet
                 – inTestFile: true if path is under a test directory
                 – likelyFalsePositive: true if inTestFile && pattern.skipInTests
  └─ scanAppConfig()       — checks app.json / app.config.* for embedded secret patterns
  └─ scanAndroidManifest() — checks android:debuggable="true"
  └─ scanPromptFiles()     — walks .md files in agent config directories for prompt-specific patterns
  └─ scanPackageJson()     — checks postinstall/preinstall lifecycle scripts for curl/wget exfiltration
  └─ scanEnvFiles()        — checks .env* files for NEXT_PUBLIC_* keys with secret-sounding names
```

All six result sets are merged into one array and returned to the caller.

---

## File walking

### `walkFiles(dir)`

Yields scannable source files (`SCAN_EXTENSIONS`). Skips:

- **`SKIP_DIRS`**: `node_modules`, `.git`, `dist`, `build`, `coverage`, `.next`, `out`, `__pycache__`, `venv`, `.venv`, `vendor`, `.expo`, `.dart_tool`, `.pub-cache`
- **Symlinks** — never followed, preventing escape from the project root on shared/M-series filesystems

### `walkMdFiles(dir)`

Same skip rules, yields `.md` files only. Used by `scanPromptFiles`.

---

## Scanned extensions

`.js` `.ts` `.jsx` `.tsx` `.mjs` `.py` `.go` `.dart` `.yml` `.yaml`

JSON and XML files are not walked by the code scanner. `package.json` is handled by `scanPackageJson()` and `.env*` files by `scanEnvFiles()` — both run as separate targeted checks. CI workflow files (`.yml`/`.yaml`) **are** scanned by `walkFiles()` for GitHub Actions expression injection and similar patterns.

---

## Test file detection

`isTestFile(filePath, projectDir)` returns `true` for any file that matches:

| Pattern | Example |
|---|---|
| `*.test.js` / `*.spec.ts` | `auth.test.ts` |
| `*_test.dart` | `login_test.dart` |
| Path contains `__tests__/` or `tests/` | `__tests__/unit/scanner.test.js` |
| Path contains `spec/` | `spec/api/users_spec.rb` |
| Filename starts with `test_` | `test_helpers.js` |

Findings in test files are always reported (they may contain real vulnerabilities), but:
- They carry `inTestFile: true` in the finding object
- If the matched pattern has `skipInTests: true`, `likelyFalsePositive` is set to `true` and the finding is separated into a secondary "verify manually" section of the report
- In `scan --format json` and `POST /scan`, `summary` counts production findings only (the same set `--fail-on` and the badge use). Test-file findings stay in `findings` and are counted in `testFileSummary`, so `summary + testFileSummary` always equals `findings.length`

---

## Prompt file detection

`isPromptFile(filePath, projectDir)` returns `true` for:

| Condition | Example |
|---|---|
| Filename is in `PROMPT_FILE_NAMES` | `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `.clinerules` |
| First path segment is in `PROMPT_DIRS` | `prompts/`, `skills/`, `.claude/`, `workflows/` |

### `audit_status: safe` exemption

If a prompt file's YAML frontmatter contains `audit_status: safe`, it is skipped entirely. The relative path is collected into an `exempted` array and displayed at the bottom of the `printFindings` report so you can verify exemptions are intentional.

```markdown
---
name: my-prompt
audit_status: safe
---
```

This mechanism allows prompt authors to document intentional examples of vulnerable patterns (e.g., showing what `csurf` looks like before migration) without generating false positives on every scan.

### Backtick suppression

Matches inside a properly closed backtick code span on the same line are suppressed. This prevents table rows like:

```markdown
| `"command": "npx"` in MCP config | HIGH | ...
```

from triggering the `Unpinned npx MCP Server` pattern.

The rule: suppress when there is an **odd** number of backticks before the match AND at least one closing backtick after it on the same line.

---

## Finding object schema

```javascript
{
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW',
  confidence: number,     // 0.0–1.0; sourced from pattern definition (default 0.85)
  name: string,           // pattern display name, e.g. "SQL Injection"
  file: string,           // relative path from projectDir
  line: number,           // 1-indexed line number
  snippet: string,        // first 80 chars of the matched line (trimmed)
  inTestFile: boolean,
  likelyFalsePositive: boolean,
}
```

`confidence` reflects the pattern's historical signal-to-noise ratio. Values below 0.80 indicate patterns that produce frequent false positives — filter on `finding.confidence < 0.80` to separate high-confidence findings from advisory ones.

| Confidence range | Meaning |
|---|---|
| 0.85 (default) | High-signal pattern; act on it |
| 0.75 | Worth reviewing; some FPs expected (e.g. `Broken Auth`, `Timing-Unsafe Comparison`) |
| 0.70 | Moderate FP rate; manual triage recommended (e.g. `CORS Wildcard`, `JWT No Revocation`) |
| 0.65 | High FP rate; treat as advisory (e.g. `Silent Exception Swallow`, `Missing system message`) |

---

## Adding a new pattern

All line-level vulnerability patterns live in the `VULN_PATTERNS` array in `lib/scanner.js`. Each entry is:

```javascript
{
  name: 'Display Name',    // shown in the report
  severity: 'HIGH',        // CRITICAL | HIGH | MEDIUM | LOW
  confidence: 0.7,         // optional — override the default 0.85 for high-FP patterns
  pattern: /regex/i,       // matched against each line of each file
  skipInTests: true,       // optional — mark likelyFalsePositive when matched in test files
}
```

Omitting `confidence` defaults to `0.85` at finding assembly time. Set it below `0.80` when the pattern is known to produce frequent false positives. See the confidence table above for guidance.

Prompt-specific patterns live in `PROMPT_PATTERNS`:

```javascript
{
  name: 'Display Name',
  severity: 'HIGH',
  pattern: /regex/,
  skipCommentLine: true,   // optional — suppress matches on lines starting with // or #
}
```

### Structural scanners

Some catalog patterns cannot be expressed as a single-line regex (absence checks, lockfile sync, tsconfig). Those live as dedicated functions wired into `quickScan()`:

| Function | Finding name |
|---|---|
| `scanAuthChain()` | Broken Auth Chain |
| `scanMissingRateLimit()` | Missing Rate Limiting |
| `scanMissingSecurityHeaders()` | Missing Security Headers |
| `scanLockfileSync()` | Lockfile Out of Sync |
| `scanTsconfigTestExclusion()` | Tsconfig Test Exclusion |
| `scanVercelProtectionBypass()` | Vercel Protection Bypass Missing |

After adding a pattern (line-level or structural), add true-positive and false-positive cases in `__tests__/unit/scanner.test.js`.
