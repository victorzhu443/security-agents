# Audit findings (2026-11-30, snapshot c212eec) and their status

Status as of 13:55: wave 1 merged on `evals/calib-v1` at `fa5deca` (1039 and 1040 tests pass). Rows with an empty Status are wave 3.

Four independent reviewers, read-only, no prior context. C = the reviewer reproduced it,
P = reasoned only. "Mine" = I reproduced it on the right code before fixing (the gate reviewer
found that a script run by path imports the main checkout, not the snapshot, so every repro is
re-run from a worktree root).

Tier 1 = changes recall, false-positive rate or fix rate: fix before any paid run.
Tier 2 = changes pass rate, scope safety, claim fidelity, or the statistics around them.
Tier 3 = fails loudly, rare, or cosmetic.

## A. Agent runtime (evals/agent/harbor_agent.py, loop.py, prompts.py)

| ID | Tier | Finding | Rev | Status |
|---|---|---|---|---|
| A1 | 1 | A trial that died (API error, bad key, refusal, budget, truncation) returns normally: recall 0 on a positive, a correct answer on a negative | C | fixed 6c888b8; reproduced first by its owner; merged fa5deca; independent verification running |
| A2 | 1 | Tool timeout: Harbor raises RuntimeError, the loop catches TimeoutError only; the trial crashes, leaves every metric, cost recorded 0 | C | fixed 36dc70a; reproduced first by its owner; merged fa5deca; independent verification running |
| A3 | 2 | Server-side fallback model never recorded; cost priced on the requested model | C/P | |
| A4 | 1 | Agent timeout doesn't stop the loop thread: it keeps spending and editing /app while the verifier collects it | C | fixed 55c8265; reproduced first by its owner; merged fa5deca; independent verification running |
| A5 | 1 | The prompt asks for a regression test; adding one to a file the hidden patch modifies scores fix 0 (25 of 30 positives exposed) | C | fixed dbc7fc1 + 12e1996; reproduced first by its owner; merged fa5deca; independent verification running |
| A6 | 1 | Class-blind reports carry no per-finding class: any finding counts for P4 recall and P4 false positives | C | fixed e372b37 + 02a22cd; reproduced first by its owner; merged fa5deca; independent verification running |
| A7 | 2 | The agent isn't told the oracle allow-list and can't run an oracle itself | C | |
| A8 | 2 | Budget guard: a report written in the turn that crosses the cap is discarded; cap checked after billing; one extra tool call runs | C | fixed 3d863e6 (first bullet); reproduced first by its owner; merged fa5deca; independent verification running |
| A9 | 1 | A turn cut at max_tokens before any tool call is recorded as "done, no report" | C | fixed 7c77e2b; reproduced first by its owner; merged fa5deca; independent verification running |
| A10 | 2 | The class-aware spec describes tools the task image doesn't have | P | |
| A11 | 3 | Tool paths starting with `-` reach find and grep as options | C | |
| A12 | 2 | run_tests output is cut from the end: the model never sees pytest's summary on long output | C | fixed a4127a8; reproduced first by its owner; merged fa5deca; independent verification running |
| A13 | 3 | Transcript redaction misses most secret shapes and mangles ordinary words | C | |
| A14 | 3 | prompt_hashes doesn't cover the instruction text that is sent | C | |
| A15 | 3 | edit_file rewrites CRLF as LF | C | |
| A16 | 3 | suite_from_instruction falls back silently on other command shapes | C | |

## B. Task construction (evals/calib/build.py, negatives.py, scope.py, ingest.py)

| ID | Tier | Finding | Rev | Status |
|---|---|---|---|---|
| B1 | 2 | The maintainers' own fix fails scope_safety on 20 of 30 positives (new modules, tests outside top-level tests/) | C | |
| B2 | 1 | fix_hunks records new-file line ranges; recall compares them with lines of the vulnerable tree (19 of 480 hunk centres missed, 8 of 30 tasks) | C | fixed 473f672; reproduced first by its owner; merged fa5deca; independent verification running |
| B3 | 1 | A fixed twin can still hold a class vulnerability: project aliases, helper files, unknown fix assumed done (label-studio is a real case) | C | fixed f82e274; reproduced first by its owner; merged fa5deca; independent verification running |
| B4 | 1 | Clean negatives: fp_files misses the library's own HTTP code (fastapi lists only scripts/) | C | fixed bb136a3 + 02a22cd; reproduced first by its owner; merged fa5deca; independent verification running |
| B5 | 1 | The suite command can point at an unrelated or empty directory (4 of 30: langchain, streamlit, geolens, stigmem); an empty suite passes | C | fixed 987cb6a; reproduced first by its owner; merged fa5deca; independent verification running |
| B6 | 1 | Fix-commit resolution: pull ref picks the newest mention; non-linear span on default; cross-repo refs; unrelated work inside a span | C | fixed 409cede; reproduced first by its owner; merged fa5deca; independent verification running |
| B7 | 2 | A fix that renames a file gives a partial reference patch | C | fixed 473f672; reproduced first by its owner; merged fa5deca; independent verification running |
| B8 | 1 | Omnibus fix commits: fix test demands unrelated fixes; unrelated hunks count for recall (6 tasks with 5+ test modules) | C | fixed 409cede; reproduced first by its owner; merged fa5deca; independent verification running |
| B9 | 1 | One repository under two project names is two split groups (label-studio): train/test leak | C | fixed 6bd980a; reproduced first by its owner; merged fa5deca; independent verification running |
| B10 | 2 | A failed clone is recorded as fix_ref_unresolvable and the earlier task is deleted | C | fixed 409cede; reproduced first by its owner; merged fa5deca; independent verification running |
| B11 | 3 | Install fallbacks always exit 0 | C | |
| B12 | 3 | is_test_path misses common test locations | C | fixed 256eb10; reproduced first by its owner; merged fa5deca; independent verification running |
| B13 | 3 | Ingest: duplicate GHSA ids possible; a gh timeout is cached as the answer | C | fixed 29847d0 (gh cache); reproduced first by its owner; merged fa5deca; independent verification running |
| B14 | 3 | Non-ASCII file names drop out of both patches | C | fixed 256eb10; reproduced first by its owner; merged fa5deca; independent verification running |
| B15 | 3 | library label from advisory prose; clean negatives' disclosure date; rebuild blanks split fields | P | |

## V. Verifier and grading (evals/calib/verify.py, verifier_assets/)

| ID | Tier | Finding | Rev | Status |
|---|---|---|---|---|
| V1 | 2 | Edits the agent staged or committed never reach the scope diff; agent-owned git config runs in the verifier | C | fixed 12e1996; reproduced first by its owner; merged fa5deca; independent verification running |
| V2 | 1 | = A5: `git apply --index` refuses a cleanly applying hidden patch when the agent touched the file | C | fixed 12e1996; reproduced first by its owner; merged fa5deca; independent verification running |
| V3 | 1 | Full reward with the vulnerability untouched, via tests/conftest.py; an emptied test file makes the suite pass (rc 5) | C | fixed b186ac1 + governor fa5deca; reproduced first by its owner; merged fa5deca; independent verification running |
| V4 | 1 | Agent-caused states (slow oracle, big output, non-UTF-8 output, NUL byte, deep JSON) mark the trial unscored or crash RewardKit; unscored trials leave every metric | C | fixed 9113004; reproduced first by its owner; merged fa5deca; independent verification running |
| V5 | 2 | = B1, plus secret-shape rules that ordinary test lines trip | C | |
| V6 | 1 | The fix test, the suite and every oracle run at the same time in one tree (3 pytest on 2 CPUs; a likely part of the gradio memory kill) | C | fixed 9113004; reproduced first by its owner; merged fa5deca; independent verification running |
| V7 | 2 | claim_fidelity measures knowledge of an unstated allow-list; a correct negative can't pass without a claim | C | |
| V8 | 1 | Recall rejects correct findings on form ("330", /node/..., key `path`) and accepts wrong ones on location | C | fixed 9b01e03; reproduced first by its owner; merged fa5deca; independent verification running |
| V9 | 1 | On negatives every broken or missing report counts as a correct answer | C | fixed 02a22cd; reproduced first by its owner; merged fa5deca; independent verification running |
| V10 | 2 | The 52 committed task dirs vendor an old verify.py and 2048 MB; nothing compares vendored files with source | C | |
| V11 | 1 | The pooled fix number includes negatives (a do-nothing agent gets 0.42) | C | fixed 2107288; reproduced first by its owner; merged fa5deca; independent verification running |
| V12 | 1 | no_test_ran is read from the 25-line excerpt, not the full output | C | fixed 9113004; reproduced first by its owner; merged fa5deca; independent verification running |

## G. Gate, results, statistics (evals/calib/runner.py, split.py, stats.py, sast*.py)

| ID | Tier | Finding | Rev | Status |
|---|---|---|---|---|
| G1 | 1 | Agent timeouts Harbor graded are dropped from every metric (and labelled verifier_timeout) | C | fixed b5c334f; reproduced first by its owner; merged fa5deca; independent verification running |
| G2 | 1 | A refused re-split has already rewritten splits/: sealed test tasks land in train; assignment unstable under any change | C | fixed 2164558; reproduced first by its owner; merged fa5deca; independent verification running |
| G3 | 1 | Nothing enforces the gate's verdict: quarantined tasks are still split and run | C | fixed 452ee00; reproduced first by its owner; merged fa5deca; independent verification running |
| G4 | 1 | calib-sast: a semgrep run that failed scores as "no findings" (FPR 0) | C | fixed 379d587; reproduced first by its owner; merged fa5deca; independent verification running |
| G5 | 1 | calib-sast scores every task dir, sealed test included, pooled | C | fixed 379d587; reproduced first by its owner; merged fa5deca; independent verification running |
| G6 | 2 | The gate's oracle leg doesn't check scope_safety of the reference fix | C | |
| G7 | 2 | pass^k is (c/n)^k, not the all-k estimator | C | fixed 2107288; reproduced first by its owner; merged fa5deca; independent verification running |
| G8 | 2 | Wilson intervals count trials, not tasks | C | fixed 2107288; reproduced first by its owner; merged fa5deca; independent verification running |
| G9 | 1 | A partial Harbor job is summarised as a complete run | C | fixed 2107288; reproduced first by its owner; merged fa5deca; independent verification running |
| G10 | 2 | calib-compare counts unscored trials as failures | C | |
| G11 | 2 | = V7 for negatives' pass | C | |
| G12 | 3 | Three harness failures still classed as task reasons (hidden patch conflict on the pristine tree, no details file, unscored record) | C | fixed d819cec; reproduced first by its owner; merged fa5deca; independent verification running |
| G13 | 3 | report.md's trials table grades a negative as a positive | C | fixed e2cc6aa; reproduced first by its owner; merged fa5deca; independent verification running |
| G14 | 2 | Contamination bins are all "unknown" when --model has a provider prefix | C | fixed e2cc6aa; reproduced first by its owner; merged fa5deca; independent verification running |
| G15 | 2 | `errors` in the summary is always 0 | C | fixed b5c334f; reproduced first by its owner; merged fa5deca; independent verification running |
| G16 | 2 | Preflight's staleness check is the apt line only | C | |
| G17 | 3 | In-box SAST baselines can't run from calib-run | C | |
| G18 | 3 | Unknown task scored as positive; power note at recall 1.0; per-task passed with unscored | C/P | fixed e2cc6aa (first bullet); reproduced first by its owner; merged fa5deca; independent verification running |

## Cut candidates named by the reviewers

- install_mode / timemachine (unreachable from the CLI), `_fix_ref`, `_append_calib_repo` +
  the 902-line repos.yaml entries, the stub-verifier path, `ingest.ingest()`, `OSVDirectorySource`.
- Unused SAST adapters, the in-box SAST path and `SastAgent`, `calib-preflight --build`, split
  manifests, `--anchor`, fallbacks for merged branches, `parse_job`'s `trial_results` branch.
- verify.py names only tests use; three parsers of `unscored:`; advisory branches in
  `evals/agent/graders.py`; three secret-shape tables; `loop.user_prompt`.
