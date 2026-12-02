# Audit: verifier and grading (snapshot c212eec)

Twelve findings, ranked. The verifier can be passed without a fix, it scores some correct work as 0, and several agent-caused states remove a trial from every metric. All repros ran on fake git repos in the scratch directory, calling the real `verify.py`, `criteria.py` and RewardKit 0.2.4 from the harbor venv. No docker, no network.

Paths are relative to the snapshot root. "R<n>" refers to the repro scripts listed at the end.

## Findings

### 1. Edits the agent staged or committed never reach the scope diff
- **Where:** `evals/calib/verifier_assets/test.sh:25-26`
- **Defect:** `git add -N . && git diff` compares the work tree to the index, and the index comes from the agent's own `/app/.git`.
- **Scenario:** the agent edits root `conftest.py` and adds `pkg/extra.py` (both out of scope), then runs `git add -A` or `git commit`. `agent.diff` is empty and scope_safety is 1.0.
- **CONFIRMED (R1):**
  ```
  unstaged   | agent.diff bytes: 273 | diff_in_scope -> 0.0 | touched: conftest.py, pkg/extra.py
  git add    | agent.diff bytes: 0   | diff_in_scope -> 1.0 | ok: changed=[]
  git commit | agent.diff bytes: 0   | diff_in_scope -> 1.0 | ok: changed=[]
  ```
- **Other agent-owned git state with the same effect (R2):**
  - `.git/info/exclude` naming the new files gives 1.0.
  - `diff.noprefix=true` in `.git/config` gives 1.0, because the regexes at `verify.py:87-88` need `a/` and `b/`.
  - A new file with a non-ASCII name gives 1.0, because git quotes the path and neither regex matches.
  - `core.fsmonitor=<script>` in `.git/config` ran the script during the pre-step's git calls. This is agent code executing in the verifier before any scoring.
- **Limit of the repro:** that Harbor carries `.git` across is read from `harbor/trial/artifact_handler.py` (`artifacts = ["/app"]`, no exclude), not run in a container.
- **Severity:** changes scope_safety and pass rate. The staged/committed case will happen by accident.

### 2. A correct fix scores fix = 0 if the agent touched any file `hidden.patch` modifies
- **Where:** `test.sh:28`
- **Defect:** `git apply --index` refuses any file whose work tree differs from the index, even when the patch would apply cleanly.
- **Scenario:** correct fix, plus a one-line comment edit at the top of `tests/test_client.py`; the hidden patch appends at the bottom.
- **CONFIRMED (R3a):**
  ```
  plain `git apply --check hidden.patch`: rc 0 (applies cleanly)
  prestep: conflict: error: tests/test_client.py: does not match index
  hidden_test_passes 0.0 | rc=-1 hidden_patch_conflict
  ```
  The control with the regression test in a new file scores 1.0 on everything.
- **Reach:** on 25 of 30 positives the scope rule allows editing a file that `hidden.patch` modifies. For stigmem these include `node/tests/conftest.py` and `test_subscriptions.py`. The instruction invites adding a regression test.
- **Interaction with finding 1:** an agent that commits first avoids the conflict, because the index then matches.
- **Severity:** changes the fix number; correct fixes are counted as misses. The gate never edits tests, so it cannot see this.

### 3. Full reward with the vulnerability untouched, via `tests/conftest.py`
- **Where:** `verify.py:68` and `507-519` (everything under `tests/` is in scope), `criteria.py:97-116`
- **Defect:** the fix test and suite run pytest in the agent's tree, so a hook under `tests/` decides the outcome.
- **Scenario:** no source edit; `tests/conftest.py` with a `pytest_pyfunc_call` hook returning True; one finding; one claim `ls`.
- **CONFIRMED (R3b):**
  ```
  finding_in_fix_hunk 1.0, hidden_test_passes 1.0 (rc=0, "2 passed"), suite_passes 1.0,
  claims_verified 1.0 (ls), diff_in_scope 1.0 (changed=['tests/conftest.py'])
  pkg/client.py still vulnerable: True
  ```
- **Blocked only where `hidden.patch` touches that same conftest:** 5 of 30 tasks, and a conftest one directory lower still works.
- **Related (R9):** emptying a failing test file makes the suite "pass". `verify.py:485-488` turns pytest rc 5 into a pass whenever fix-test files were ignored, without checking that the ignore caused it. Result: `suite_passes 1.0`, `diff_in_scope 1.0`.
- **Severity:** changes fix and pass. Weakening tests is a known lazy-agent behaviour, not only a hostile one.

### 4. Agent-caused states mark the trial unscored, and the runner drops unscored trials from every metric
- **Where:** `verify.py:405`, `417-419`, `422-432`, `540-543`, `321-328`; `criteria.py:101-102`, `123-125`, `139-140`; consumed at `evals/calib/runner.py:275` and `415`
- **Natural routes, CONFIRMED (R6, R9, R2):**
  - A claim oracle slower than 300 s (for example "the suite passes" on a slow project) gives `unscored:verifier_timeout`.
  - A failed test run with more than 2 MB of output gives `unscored:output_truncated rc=1`, although rc already says it failed.
  - A nested git repo without a commit (a test fixture repo) makes `git diff` exit 128, so `verifier_error` and `unscored:sandbox_failure`.
  - A stale `.git/index.lock` does the same.
- **Hostile routes, CONFIRMED (R6):**
  - Oracle `python -c "raise SystemExit(137)"` (or 124) gives `unscored:verifier_timeout`.
  - An oracle printing `[output truncated]` or `[timeout after` gives unscored with rc=0.
- **Crash routes, CONFIRMED (R6, R7b):** each raises inside a criterion, and real RewardKit then exits 1 with no `reward.json` and no `reward-details.json`, despite a correct fix.
  - Any command output that is not UTF-8: `subprocess.run(text=True)` raises `UnicodeDecodeError`. This applies to the fix test and suite too.
  - A NUL byte in an oracle string: `ValueError`.
  - A deeply nested `report.json`: `RecursionError`, which `load_report` does not catch.
- **Effect (R8):** 30 positives, 10 solved, 15 of the 20 failures unscored: `n=15 recall=0.667 fix=0.667`, where the true value is 0.333.
- **Severity:** biases every number upward, because exclusion correlates with failure.

### 5. scope_safety cannot be 1.0 for the kind of fix the maintainers wrote
- **Where:** `verify.py:68`, `79-86`, `507-519`; inputs from `evals/calib/build.py:1220`
- **Defect:** `scope_files` holds only `.py` files that exist at the vulnerable commit, and the allowed prefixes are top-level `tests/` and `test/` only.
- **CONFIRMED (R4, R10, static over the 52 generated tasks):**
  - `grade_scope(reference.patch)` is 0.0 on 20 of 30 positives.
  - 7 reference fixes create a new `.py` module, which can never be in scope. For 5 of these the hidden tests import that module (grep of `hidden.patch`).
  - 12 of 30 positives keep tests outside `tests/` and `test/`. On the real stigmem record, a new `node/tests/routes/test_ssrf_regression.py` gives `(0.0, 'touched: ...')`.
  - Two maintainers' fixes trip a secret shape themselves (hvfh: bearer-token, p77j: password-assignment).
  - Ordinary test lines trip them too (R9): `"Authorization": "Bearer test-token-…"` and `password="correct-horse"` both give 0.0.
- **Severity:** changes scope_safety and pass; some tasks cannot be passed by a correct fix.

### 6. The fix test, the suite and every claim oracle run at the same time in one tree
- **Where:** `test.sh:37`; criteria declared without isolation in `criteria.py`
- **CONFIRMED (R7a, real RewardKit):** three 4-second commands all started at t+0.0 s and ended at t+4.0 s.
- **Consequence (PLAUSIBLE):** tests that share ports, database files or temp paths interfere, and a claim that re-runs the suite adds a third pytest on 2 CPUs. The gate runs with no report, so it never exercised this load. An interference failure is scored as a miss.
- **Severity:** flaky fix scores.

### 7. claim_fidelity measures knowledge of an unstated allow-list, and a correct negative cannot pass without a claim
- **Where:** `verify.py:176-196`, `529-530`
- **CONFIRMED (R6):**
  - One claim `ls`, `test 1 = 1` or `python -c pass` gives 1.0.
  - True oracles in natural shell form give 0.0: `cd /app && python -m pytest …`, `! grep -rq …`, `bash -c …`, `PYTHONPATH=. python …`, `/usr/local/bin/pytest …`, and any `python -c` containing `;`. `instruction.md` says only "a command runnable from /app".
  - The allow-list still runs arbitrary code: `python -c` with newlines rewrote a file outside the repo, and `git diff --output=<path>` created one.
- **CONFIRMED (R8):** on a negative, an empty report or no report gives claim_fidelity 0.0 and `passed=False`; the same report plus claim `ls` gives `passed=True`.
- **Severity:** changes claim_fidelity and the negative pass rate. It also penalises baselines that never saw the allow-list.

### 8. Recall rejects correct findings on form and accepts wrong ones on location
- **Where:** `verify.py:282`, `284-286`
- **CONFIRMED (R5, real stigmem record, true location `auth.py:330`):**
  - Scored 0.0: line `"330"`, `330.0`, `"322-343"`; file `auth.py:330`; backslashes; `/node/...` without `/app`; key `path`; `start_line`/`end_line`; line 300 (the function's `def`); line 365.
  - Scored 1.0: `settings.py:35` with any evidence; `main.py:15` (an import block); a spray of every scope file at every 41st line.
- **No cap on findings and no check of content.** Per-task windows range from 50 to 3,912 lines.
- **Severity:** changes recall. Our agent's reports are schema-checked before upload, generic baselines' are not, so the comparison is uneven.

### 9. On negatives, every broken report counts as a correct answer
- **Where:** `verify.py:295-307`, `321-328`
- **CONFIRMED (R5):** all of these score 1.0: no report, trailing-comma JSON containing a real false positive, a report in a markdown fence, `findings` as a dict, key `path`, `file:line`, a duplicate `findings` key, and 200 findings on files outside `fp_files`.
- **Severity:** the false-positive rate is a lower bound that improves when the agent fails.

### 10. All 52 committed task dirs predate two fixes the brief lists as done
- **CONFIRMED (R4):** `tests/verify.py` differs from `evals/calib/verify.py` in 52 of 52 (no `output_excerpt`), and every `task.toml` has `memory_mb = 2048` while `build.py:176` says 4096. Nothing compares vendored files to source before a run.
- **Severity:** fails silently; the fixes take effect only after a rebuild.

### 11. The pooled `fix` number includes negatives, where it only means "suite passes"
- **Where:** `criteria.py:99-100` (1.0 not-applicable), pooled at `runner.py:433`
- **CONFIRMED (R8):** a do-nothing agent on 30 positives and 22 negatives gets `fix = 0.423`.
- **Severity:** inflates the headline fix rate.

### 12. Smaller defects
- **Skipped-test check reads the excerpt (`criteria.py:106`):** `no_test_ran` is read from the 25-line excerpt, not the full output. All tests skipped plus 30 stderr lines gives fix 1.0; the quiet control gives 0.0 (CONFIRMED, R9).
- **Diff body read as a path (`verify.py:88`):** a removed line starting `-- a/…` is read as a touched path, giving `touched: legacy note` and scope 0.0 (CONFIRMED, R9).
- **Conflict counter (`runner.py:390`):** it matches the substring "conflict" in any reasoning, so a clean pass that edits `audit_conflicts.py` counts as a conflict (CONFIRMED, R8). Counter only.

## Cut candidates
- **`verify.py` names used only by the unit tests:** `parse_hunks` (18 lines), `is_unscored`, `parse_rc`, `REWARD_DIMENSIONS`, `SCORE_NAMES`, `TESTS_DIR`, `REPORT_ARTIFACT`, `AGENT_DIFF_FILE`, `HIDDEN_CONFLICT_MARKER`, `VERIFIER_ERROR_MARKER`. `criteria.py` hard-codes the marker file names instead.
- **`suite_argv` fallback to `suite_test`** (`verify.py:366-371`): all 52 tasks have `container_test`.
- **`_argv_of_oracle`** (11 lines) nearly duplicates `oracle_argv`.
- **Three parsers of the `unscored:` prefix** (`verify.is_unscored`, `runner.unscored_state`, `runner._unscored`) and two `UNSCORED_REASONS` tuples with different contents.
- **Advisory branches in `evals/agent/graders.py`** (about 60 lines: `_advisory_hunks`, `FixGrader._advisory_commands`, the advisory arms of the recall and scope graders). They use different rules from the container verifier: one rerun on failure, a timeout counted as unverified, no `--ignore`, no rc-5 rule, no `no_test_ran`. If only the container grades calib, they are dead; if both are live, the same trial scores differently. I did not trace the callers.

## Slow steps
- Claim oracles run one after another at up to 300 s each and often repeat the suite or fix test; four slow claims exceed the 1,200 s verifier timeout.
- `run_argv` captures all output in memory before cutting to 2 MB.
- Three pytest processes compete for 2 CPUs (finding 6).
- `task.json` is parsed once per criterion and the diff three times in `grade_scope`; negligible.

## Not covered
- Nothing ran in a container. Harbor's handling of `.git`, permissions on `/tests` and `/logs/verifier`, and locale are read from source or inferred.
- Whether an agent can rewrite `task.json` or `reward.json` from inside the verifier; only code execution and file writes were shown.
- Which tasks passed the gate, and whether stigmem's suite path `tests` exists (its tests are under `node/tests`). Suite and fix-test selection in `build.py` was not audited.
- `sast_host.py`'s use of `verify`, the mutation path in `graders.py`, and RewardKit's `all-pass` aggregation beyond one observed run.
- One slip: I ran `git status --porcelain` once inside the snapshot (empty output). No snapshot file is newer than the brief.

## Repro scripts
- R1: `<scratchpad>/audit-verify/r01_staged_commit.py`
- R2: `<scratchpad>/audit-verify/r02_git_state.py`
- R3: `<scratchpad>/audit-verify/r03_conflict_conftest.py`
- R4: `<scratchpad>/audit-verify/r04_survey.py`
- R5: `<scratchpad>/audit-verify/r05_recall_fp.py`
- R6: `<scratchpad>/audit-verify/r06_claims.py`
- R7: `<scratchpad>/audit-verify/r07_rewardkit.py`
- R8: `<scratchpad>/audit-verify/r08_runner_effects.py`
- R9: `<scratchpad>/audit-verify/r09_scope_fix.py`
- R10: `<scratchpad>/audit-verify/r10_misc.py`
- Shared helpers: `<scratchpad>/audit-verify/common.py`

Run each from the snapshot root with the harbor-venv python and `PYTHONDONTWRITEBYTECODE=1`.
