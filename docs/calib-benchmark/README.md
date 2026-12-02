# Calibration benchmark: working records

Copied from the working notes on 2026-12-01 so they are kept with the code. Local paths are
replaced by `<scratchpad>`, `<projects>` and `<home>`.

| File | What it is |
|---|---|
| `quarantine-ledger.md` | One row per task that was not valid: evidence, root cause, proposed fix, prediction, decision, and the prediction checked against the result |
| `audit-findings.md` | The 61 findings of the 2026-11-30 audit and their status |
| `audit-reports/` | The independent reviewers' reports behind those findings, and two design reviews |
| `audit-brief.md`, `worker-brief-common.md` | The briefs the reviewers and the workers were given |
| `calib-fast.md`, `calib-pilot-fixes.md`, `calib-validate-gate.md` | Behaviour specs written before the corresponding builds |
| `gate-fixtures/` | A real Harbor 0.27 job directory, paths scrubbed, used as a test fixture shape |

The contracts that decide behaviour are in `evals/calib/CONTRACTS.md`; these files are the
reasoning and the evidence behind them.
