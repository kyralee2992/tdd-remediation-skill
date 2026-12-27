# Harbor Benchmark & Immutable Hitch Verifier

Reproducible evaluation harness for `@lhi/tdd-audit` and offline `rsi-gear/gear` evolution.

## Structure

- `harbor/pack.json` — Task manifest with a **70% train / 30% locked holdout** split so `rsi-gear/gear` cannot overfit heuristics to training tasks.
- `harbor/train/` — 7 training tasks (OWASP, legacy prototype pollution, weak crypto, and PQC RSA-1024 migration).
- `harbor/holdout/` — 3 locked holdout tasks (PQC ECDSA P-256 migration, JWT `alg: none`, and LLM `eval()` output execution).
- `hitch/verifier.js` — Immutable verifier enforcing 4 hard gates:
  1. **Baseline Scan:** `lib/scanner.js` detects the target vulnerability on baseline.
  2. **RED Phase:** Generated `exploit.test.js` fails on the vulnerable baseline.
  3. **Diff & Test Integrity:** Hard-rejects `.skip`/`xit`, `audit_status:safe`, `eslint-disable`, empty `catch {}`, or weakened/deleted assertions.
  4. **GREEN Phase:** Regression suite (`test.js`) + `exploit.test.js` pass AND 0 target findings remain in `lib/scanner.js`.
  5. **Efficiency Score:** Penalizes bloated diffs, high token spend, and slow runtime.

## Quick Verification

Validate the entire Harbor pack + Hitch verifier deterministically using gold reference patches:

```bash
node benchmarks/hitch/run-benchmark.js --split all
node benchmarks/hitch/run-benchmark.js --split holdout --format json
```

## Contributing a Failure-Case Task

When `@lhi/tdd-audit` fails on a stubborn real-world repo pattern:
1. Strip all proprietary code and secrets.
2. Add a minimal `baseline/` (`app.js`, `test.js`), `gold/` (`exploit.test.js`, patched `app.js`), and `task.json` under `harbor/train/`.
3. Register the task in `harbor/pack.json` and verify with `node benchmarks/hitch/run-benchmark.js`.
