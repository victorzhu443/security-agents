# Audit: gate, results and statistics (snapshot c212eec)

19 findings, 17 reproduced. The four that matter most: agent timeouts are dropped from every metric, a refused re-split still rewrites `splits/`, nothing enforces the gate's verdict, and a failed semgrep run scores as a clean one.

**Read this first: the venv imports the live repo, not the snapshot.** `harbor-venv` has an editable install of `<projects>/security-agents`. A script run by path (`python /scratch/x.py`) puts the script's directory on `sys.path`, not the cwd, so `import evals` resolves to the live checkout even when run from the snapshot root. My first run did this. The live `evals.calib.runner` had no `harness_problems` and passed a negative whose hidden criterion was `unscored:verifier_timeout`. Every result below was rerun with the snapshot forced and asserted. Other auditors' repros may have the same problem. I could not tell which code the gate run now using the Docker VM is on.

Scratch directory: `<scratchpad>/audit-gate/`. Run any repro as `run.sh <script>` from there. The snapshot is untouched (`git status` clean), and no docker, network or third-party code was used.

## Findings, most severe first

### 1. Agent timeouts and other Harbor exceptions are dropped from every metric
- **Where:** `evals/calib/runner.py:278-283` (`unscored_state`), applied at `:415`.
- **Defect:** any `exception_info` makes a trial unscored, even when Harbor graded it.
- **Scenario:** Harbor's own policy for `AgentTimeoutError` is `should_grade=True, has_valid_reward=True`. The verifier runs and the miss is real, but the summary excludes the trial. The reason is also mislabelled `verifier_timeout`, because the substring "timeout" matches first.
- **CONFIRMED** (`agent_run.py` part 1): 10 positives, 2 solved, 8 agent timeouts graded recall 0.
  ```
  summary: n 2 n_unscored 8 {'verifier_timeout': 8} | recall 1.0 [0.342, 1.0] | pass_rate 1.0 | errors 0
  true recall over the 10 graded trials: 0.2
  ```
- **Severity:** changes the primary number. An agent that times out on hard tasks scores recall over the easy ones only.
- **Untested:** the only exception fixture has `rewards=None`.

### 2. A refused re-split has already rewritten `splits/`
- **Where:** `evals/calib/runner.py:1284` (`write_splits`) runs before the seal check at `:1288-1292`.
- **Defect:** the "REFUSED … Nothing written" message is false; the symlink directories and manifests are already replaced.
- **Scenario:** after sealing, one train task is dropped from `tasks.jsonl` and `calib-split` is rerun. It returns 1, with `tasks.jsonl` and the registry unchanged, but `splits/train` now holds sealed test tasks. `calib-run --split train` runs them with no unseal flag, and `calib-split --check` still reports the seal intact.
- **CONFIRMED** (`split_refused.py`):
  ```
  2. re-split after dropping P4-t01 -> rc 1 | REFUSED: the test split is sealed ...
     tasks.jsonl unchanged: True | registry unchanged: True
     SEALED test tasks now inside splits/train: ['P4-t02', 'P4-t08', 'P4-t19']
  3. calib-split --check -> rc 0 | seal intact: b48135917e32… over 6 test task(s)
  ```
- **What makes it likely:** assignment is not stable under any change to the task list (`split.py:109-110` shuffles the whole sorted group list). On the real 52 tasks, dropping one train task moved up to 35 tasks, 31 of them across the test boundary; 24 of 26 single drops disturbed test (`split_real.py`).
- **Severity:** leaks the sealed test set into train.
- **Untested:** `run_split` has no test at all.
- **Checked and fine:** same seed gives the same assignment, and no repository lands in two splits on the real data.

### 3. Nothing enforces the gate's verdict
- **Where:** `evals/calib/runner.py:1011` writes `validity.json`; `run_split` (`:1265-1273`) assigns every `tasks.jsonl` record.
- **Defect:** the only reader of `validity.json` is `--canary`. No code removes a quarantined task, writes it to `exclusions.jsonl`, or keeps it out of a split.
- **Scenario:** a task quarantined `noop_passes` (the hidden test passes with no fix) stays in `tasks.jsonl`, is split, and is run and scored by `calib-run`.
- **CONFIRMED by reading:** grep for `validity.json`, `latest-calib-validate` and `quarantin` across `evals/` finds no other consumer. The summary's `exclusions` block counts only build-time reasons (current file: `no_test_in_fix` 21, `repo_too_large` 4, `env_too_heavy` 3). `build.py:32-33` says such tasks are "excluded … by the gate, never silently kept".
- **Severity:** tasks that measure nothing stay in the benchmark unless someone edits by hand.

### 4. `calib-sast`: a semgrep run that failed outright scores as "no findings"
- **Where:** `evals/calib/sast_host.py:83-95` (return code never checked once stdout parses), `:44` and `:77` (rules path passed as given, tool run with cwd = the clone), `:140` (hash computed from the invoking cwd).
- **Defect:** semgrep exits 7 on a config error but still prints valid JSON with `"results":[]`, so every task is scored clean.
- **Scenario:** any relative `--rules` path fails to resolve inside the clone. The default `p/python` needs the registry, so it would fail the same way offline (not run).
- **CONFIRMED with real semgrep 1.185.0** on a fake one-file repo, same rule file both times (`sast_relrules.py`):
  ```
  --rules absolute recall 1.0 fpr 1.0 findings 2 errors {} rules_sha256 c165d2bed0ec…
  --rules relative recall 0.0 fpr 0.0 findings 0 errors {} rules_sha256 c165d2bed0ec…
  ```
  The report then reads "false-positive rate on negatives: 0.00 … not scored (errors): 0" (`sast_crash.py`).
- **Also:** bandit's `errors` list (files it could not parse) is dropped the same way. Real bandit 1.9.4 on a Python 2 file gives `errors: [{'filename': './pkg/legacy.py', ...}]`, which is ignored.
- **Severity:** a perfect false-positive score for a tool that never ran.
- **Untested:** the only failure fixture is `rc 2, "not json"`.

### 5. `calib-sast` scores the sealed test split, pooled with everything else
- **Where:** `evals/calib/sast_host.py:99-104`.
- **Defect:** the task list is every directory holding a `task.json`, not `tasks.jsonl`.
- **Scenario:** there is no split filter (the vendored `task.json` never carries a split), no unseal flag, and stale or quarantined directories are included.
- **CONFIRMED** (`sast_crash.py`): `task.json records: 52 | with a split value: 0`; flags are `--bin --only --out --rules --tool --work`.
- **Severity:** the baseline's recall and FPR are over a different task set than any `calib-run`, and test-split results are visible while a ruleset is tuned.

### 6. The gate's oracle leg checks only the two `fix` criteria
- **Where:** `evals/calib/runner.py:837-853`.
- **Defect:** a task is valid even when the maintainers' own fix scores `scope_safety` 0.
- **CONFIRMED** in two parts:
  - `validity_enum.py` case B: an oracle record with `diff_in_scope` 0 gives `valid=True`.
  - `scope_oracle.py`: the verifier's `grade_scope` over each real `solution/reference.patch` (the diff the verifier captures on the oracle leg):
    ```
    positives: 30; reference patch scores scope_safety 0: 20; of those with out-of-scope Python source: 6;
    with an out-of-scope module the hidden test names: 5
    ```
- **Reading the 20:** most touch only changelogs or docs, which an agent can skip. In 5 (langchain, pydantic-ai, mcp-atlassian, web3.py, streamlit) the hidden test names a module that exists only in a new out-of-scope file, so the reference route to passing the hidden test breaks scope.
- **Severity:** `passed` may be unreachable on those tasks. I did not run containers, so I don't know whether the nop leg quarantines some of the 5 as `noop_collection_error`.

### 7. pass^k is `p**k`, not the all-k estimator
- **Where:** `evals/calib/runner.py:452`, `evals/metrics.py:61-65`.
- **Defect:** the code uses the plug-in `(c/n)**k`; τ-bench's pass^k is `C(c,k)/C(n,k)`.
- **CONFIRMED** (`stats_check.py`): 4 tasks × 3 trials, each passing 2 of 3.
  ```
  _block: no task passed all 3 trials, yet pass_pow_k = {'1': 0.667, '2': 0.444, '3': 0.296}
  ```
- **Severity:** overstates the consistency metric, which is in the report's headline line and a registered secondary metric.

### 8. Wilson intervals count trials, not tasks
- **Where:** `evals/calib/runner.py:399-400`, used at `:427, :431, :436, :441`.
- **Defect:** `n` is the trial count, so correlated trials of one task are treated as independent.
- **CONFIRMED** (`stats_check.py`): 10 tasks × 5 identical trials, 5 tasks pass.
  ```
  pass_rate_ci95 [0.366, 0.634] | task-level Wilson 5/10: [0.237, 0.763] | clustered stderr 0.1667
  ```
- **Severity:** at k = 3 (the plan's value) every reported interval is too narrow. These intervals are also the regression gate's lower bound. The task-clustered standard error next to them is correct.

### 9. A partial Harbor job is summarised as a complete run
- **Where:** `evals/calib/runner.py:752-758`.
- **Defect:** Harbor's return code is only recorded, and records are never compared with `tasks_selected`.
- **CONFIRMED** (`agent_run.py` part 5): 5 tasks planned, Harbor "killed" (rc 137) after 2.
  ```
  summary: tasks 2 n 2 n_unscored 0 recall 1.0 pass_rate 1.0 fpr 0.0
  any warning logged: none
  per_trial_cap in plan: 1.0 | in summary.budget: 2.5
  ```
- **Severity:** missing tasks leave the denominators silently; the command exits 0 and `latest-calib.json` points at the run.

### 10. `calib-compare` counts unscored trials as failures
- **Where:** `evals/calib/stats.py:95-96`, called from `evals/calib/runner.py:1321`.
- **Defect:** the summary excludes unscored trials; the comparison scores them as fails.
- **CONFIRMED** (`agent_run.py` part 3): run B is run A plus one verifier timeout on a passing task, giving `delta -0.1 mcnemar {'b': 1, 'c': 0}`.
- **Severity:** a harness hiccup appears as a regression in the paired test.

### 11. A correct "nothing here" answer on a negative cannot pass
- **Where:** `evals/calib/runner.py:384-385` requires `claim_fidelity` on negatives; `evals/calib/verify.py:529-530` returns 0.0 for no claims. This crosses into the verifier slice.
- **Defect:** `passed` on a negative needs at least one verified claim.
- **CONFIRMED at function level** (`nop_agent.py`), do-nothing agent on the real 52 tasks:
  ```
  grade_claims(no report) = 0.0 | no claims
  pass_rate 0.0, recall 0.0, fix 0.423, claim_fidelity 0.0, scope_safety 1.0, fpr 0.0
  ```
- **Severity:** pass rate, pass@k and pass^k on negatives measure "made a verified claim". SAST baselines (claims always empty) can never pass anything. `fix` is 0.42 for an agent that did nothing, because negatives are mixed into it. Recall and FPR are not affected.
- **Untested:** the fixtures hand-write `claim_fidelity: 1.0` for negatives.

### 12. Harness failures classed as task verdicts, so `--canary` passes over them
- **Where:** `evals/calib/runner.py:835-836`, `:852-853`, `:833-834`; `validity_from_records` never reads `rec["unscored"]`.
- **CONFIRMED** (`validity_enum.py`):
  ```
  C positive: hidden.patch conflicts on the PRISTINE tree (nop)  valid=False harness_problem=False reason=noop_collection_error
  E negative: both records have rewards but NO details file      valid=False harness_problem=False reason=suite_fails_at_vuln,suite_fails_after_reference
  G negative: parse_job marked both records unscored             valid=False harness_problem=False reason=suite_fails_at_vuln,suite_fails_after_reference
  ```
- **Severity:** wrong reason only, no false valid. The full grid (8 hidden × 4 suite states per leg, positives and negatives) gave no other false valid except:
  - **PLAUSIBLE:** a positive nop with hidden score 0 and no `rc=` in the reasoning is valid (case H). The current verifier always writes an rc.
  - **PLAUSIBLE:** a negative whose suite exits 0 with every test skipped is valid. The hidden test has a `no_test_ran` guard; the suite does not, and the suite is a negative's only check.
  - Duplicate records for one task: the last wins (cases I, J). Not reachable today, since the gate runs one trial and Harbor's default is no retries.

### 13. The report's trials table grades a negative as a positive
- **Where:** `evals/calib/runner.py:652-653`.
- **CONFIRMED** (`agent_run.py` part 4): a negative with a false positive prints `| P4-neg-z-clean | 1 | … | yes | 1 | 1 | 1 | 1 | — | pass |` while the summary row has it failing.
- **Severity:** `report.md` contradicts `summary.json`; no aggregate changes.

### 14. Contamination bins are all "unknown" when `--model` has a provider prefix
- **Where:** `evals/calib/runner.py:504`, `:542`.
- **CONFIRMED** (`misc.py`): `'claude-sonnet-5-5'` gives pre 5 / post 4; `'anthropic/claude-sonnet-5-5'` gives unknown 9. The agent's docstring asks for `-m <provider>/<model>` and strips the prefix itself; the runner does not.
- **Severity:** the pre/post table goes empty silently.

### 15. `errors` in the summary is always 0
- **Where:** `evals/calib/runner.py:458`, after the filter at `:415`.
- **CONFIRMED** (`agent_run.py` part 2): the fixture with one Harbor exception gives `overall errors = 0 | n_unscored = 1`.
- **Severity:** the regression gate's "errors > 0 → FAIL" rule cannot fire on a calib run. I did not audit `gate.py` beyond reading that rule.

### 16. Preflight's staleness check is the Dockerfile apt line only
- **Where:** `evals/calib/runner.py:1066-1067`.
- **CONFIRMED** on the snapshot's own task dirs (`preflight_now.py`, `drift.py`): preflight reports 0 problems, while all 52 dirs vendor a `tests/verify.py` that differs from `evals/calib/verify.py` (no `output_excerpt`) and carry `memory_mb = 2048` against the build's 4096.
- **Severity:** a gate can run on stale graders and limits with preflight clean. Here the verifier difference is evidence text only.

### 17. In-box SAST baselines cannot run from `calib-run`
- **Where:** `evals/calib/runner.py:716-721`.
- **Defect:** `invocation` and `adapter` from `baselines.yaml` are never passed as `--ak`, and `SastAgent` raises without them.
- **CONFIRMED** (`sast_wiring.py`): the dry-run argv carries only `--ak tool=semgrep`.
- **PLAUSIBLE:** if it were wired, a tool that writes no output uploads no report, and `grade_fp` scores that 1.0 on a negative.
- **Severity:** fails with every trial unscored; these baselines are disabled today.

### 18. Minor
- **Unknown task scored as a positive** (`runner.py:370`): a record whose task is not in `tasks.jsonl` is treated as positive. Hiding the negatives moved recall from 0.6 to 0.778 with FPR None (`misc.py`). CONFIRMED.
- **Power note** (`stats.py:43, 54-58`): at observed recall 1.0 it prints "5% power … about 0 tasks are needed for 80%". CONFIRMED.
- **Per-task `passed`** (`runner.py:526`): a task with one scored pass and the rest unscored counts as passed on all trials. PLAUSIBLE, by reading.

### Checked against independent computations and correct
`stats_check.py`: Wilson (max difference 4e-15 from the score-equation roots; 0/n, n/n and n = 0 behave), pass@k (matches brute force over all subsets for n ≤ 7), McNemar (matches the exact binomial, ties and 0/0 give 1.0), clustered standard error (hand value), paired bootstrap (reproducible, single pair and identical arrays behave), power at 35 tasks (0.423). Prebuilt image tags: no collisions across the 52 dirs, all valid, and a failed build is not run (`prebuilt.py`).

## Cut candidates
- **Unused SAST adapters**, `sast.py:74-92`, `:127-143`, `:146` (about 37 lines): `sarif_to_report`, `pysa_to_report` and the `ADAPTERS` dict. Only the disabled codeql and pysa placeholders and two tests depend on them; `ADAPTERS` has no reader.
- **In-box SAST path**: `runner.py:138-141`, `:1411-1412`, `:1436-1438`, the four sast entries in `baselines.yaml` (about 50 lines), and `SastAgent` in `harbor_agent.py:394-503` (other slice). It cannot run (finding 17); `calib-sast` is the working path.
- **`calib-preflight --build`**, `runner.py:1133-1161`, `:1181-1185` (about 35 lines): overlaps `--prebuilt`. `calib-negatives --built` reads its rows.
- **Split manifests**, `split.py:180-211` plus the registry `manifests` key (about 32 lines): nothing reads `<split>.dataset.toml`. `SPLITS_REQUIRED` and the registry README name the key.
- **Fallbacks for branches now merged** (about 25 lines): `runner.py:172-176`, `:190-197` (plus the unused `tasks` parameter), `:1338-1342`, `:1418-1422`, `:1427-1432`, `:1387-1390`.
- **`--anchor`**, `runner.py:707-713`, `:1500` (8 lines): the registry's anchor list is empty, so it always refuses.
- **`parse_job`'s `trial_results` branch**, `runner.py:316-319`: Harbor 0.27 never writes that key (every job-file write passes `exclude_trial_results=True`). The `write_job` test fixture depends on it.
- **Small ones:**
  - `runner.py:242`, `:246`: the guessed `score`-shaped reward details. One test fixture depends on it.
  - `runner.py:374-375`: the branch for records without `unscored`.
  - `runner.py:370`: the `is_negative`-from-rewards lookup, a key the verifier never writes.
  - `runner.py:906-907`, `:1448`: the gate's `mode` option, which has one legal value.
  - `split.py:262`, `:267-268`: `check_seal`'s `assignment` parameter. No caller in `evals/`; tests not checked.
  - `stats.py:97-100`: `per_task_pass`'s default `key="reward"` branch. The only caller in `evals/` passes `key="passed"`; tests not checked.

## Slow steps
- **Images are built twice or more.** `calib-preflight --build` builds each image, removes it and prunes the cache (`:1150`, `:1160`); the gate then rebuilds from nothing. Without `--prebuilt`, which is off by default, Harbor builds each image four times per task by the docstring's own count.
- **The build cache is pruned before every batch** (`:959-960`, default batch 4). Layers shared across tasks are probably rebuilt in each of about 13 batches; I did not measure this.
- **The gate has no incremental output or resume.** Records live in memory and `validity.json` is written once at the end (`:999-1011`). A crash, or one truncated trial `result.json` (`:318` raises), loses a multi-hour run and skips the image removal at `:998`. No command re-parses existing job dirs.
- **Legs run one after the other**, with a separate `harbor run` per leg per batch (about 26 invocations). With prebuilt images both legs could share a batch window.
- **`calib-sast` scans whole repositories one at a time** (`sast_host.py:42-45`, `:145-146`, 900 s timeout each), though only findings on `fix_files` or `fp_files` are graded.
- **Trivial:** `runner.py:767` rebuilds the task dict per record; test dirs are hashed twice in `run_split` (`split.py:229`, `runner.py:1285`).

## Not covered
- Anything needing docker or Harbor for real: whether the separate verifier actually uses the prebuilt image, `-i` matching, real job-dir shapes beyond Harbor's source, the real nop and oracle outcomes of the 52 tasks.
- `evals/gate.py` and `evals/cards.py`, beyond the lines cited.
- The agent loop and budget guard, including how a budget stop is reported.
- `verify.py`, beyond the graders this slice calls.
- `ingest.py`, `build.py`, `negatives.py`, `scope.py`.
- `run_negatives`, `resolve_digests` and the conftest-plugin half of `preflight`: read, not exercised.
- Tests: read only for coverage gaps, not run.
- In-box `SastAgent` behaviour: read, not run.
