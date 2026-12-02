Eleven of the thirteen contracts are feasible as drafted; K8 and K4 need a different mechanism, and the plan is missing five contracts and leaves about ten files unowned. Everything below is from reading code; nothing was run.

Paths are relative to `<scratchpad>/sa-fast`. `<H>` is `<scratchpad>/harbor-venv/lib/python3.12/site-packages`.

## Harbor 0.27 facts the contracts rest on

- **Verifier container:** it is a fresh instance of the task's own image (`<H>/harbor/models/task/verifier_mode.py:127-134`). Only two things cross from the agent container: the declared artifact `/app` and the convention dir `/logs/artifacts`.
- **`/app` is emptied, then re-uploaded** (`<H>/harbor/trial/artifact_handler.py:178-241`, `empty_dirs` then `upload_dir`). So `/app/.git` in the verifier is entirely the agent's, and deleted files do not come back. The `verify.py:30-31` docstring says the opposite.
- **Upload filter:** the tar `data` filter drops symlinks that leave the artifact and clears setuid bits.
- **Agent timeout:** `asyncio.wait_for(run(...))` raises `AgentTimeoutError` (`<H>/harbor/trial/trial.py:784-795`). Harbor's policy table marks it grade-and-valid-reward (`<H>/harbor/models/trial/error_policy.py`).
- **Other exception names:** an unknown name such as `RuntimeError` is also graded and valid. `AuthenticationError`, `NotFoundError` and `PermissionDeniedError` are not graded. `RateLimitError` and `APIConnectionError` are graded but flagged invalid.
- **Docker exec timeout** raises `RuntimeError` (`<H>/harbor/environments/docker/docker.py:834`), which confirms A2.
- **Agent metadata:** `context.metadata` lands in each trial's `result.json` under `agent_result.metadata`. `runner.parse_job` (`evals/calib/runner.py:303-360`) never reads it.

## 1. Contract feasibility

| K | Lands in | Interface to fix | What makes the draft wrong or harder |
|---|---|---|---|
| K1 | `loop.py:223-290` (tool schema), `loop.py:344-388` (`validate_report`), `prompts.py:108`, `agents/generic.md:21-23`, `agents/report.schema.json`, `build.py:993-1001` (`_INSTRUCTION`), `verify.py:256-307`, `sast.py:48-58` | `findings[i].property`, pattern `^P[0-9]$`; a missing or invalid value counts. Task class is `task["property"]`. | The schema lives in seven places across all four workers, and `agents/report.schema.json` has no owner. SAST adapters emit no per-finding class and stamp the report `P4` (`sast.py:48`), so "no class counts" makes every semgrep or bandit hit a P4 finding. The adapters need a rule-to-class map. |
| K2 | `harbor_agent.py:346-389`, `verify.py:263,295-307`, `criteria.py:84-92,146-152`, `runner.py:269-286,365-396,414-458` | See "K2 design" below. | The status artifact is not needed for the no-answer decision. |
| K3 | `verify.py:295-307`; `negatives.py:193` stops mattering | `grade_fp(report, task, workdir=None)` keeps its signature (`sast_host.py:92` calls it). | With B3 unresolved, a true finding in a fixed twin counts as a false positive. Report two numbers: any class finding (upper bound), and a finding on the twin's fixed site. The second needs new-side ranges, which K5 forbids; add a separate `twin_site_hunks` field. |
| K4 | `build.py:882-886` (Dockerfile tail), `test.sh:20-29` | See "K4 design" below. | Recording only a commit id is insufficient. |
| K5 | `build.py:306-333` | `task.json` `fix_hunks: {old_path: [[start, end]]}`, 1-based inclusive, vulnerable tree; a pure insertion `-a,0` is `[max(a,1), max(a,1)]`; new files have no entry. | The verifier never parses hunks at run time (`verify.py:338` reads `task.json`). `verify.parse_hunks` (`verify.py:223`) is test-only, so delete it; the "shared parser" is just `build.parse_hunks`. K13's no-rename diff must not feed hunks: a renamed file becomes a whole-file deletion, so any line in it would hit. Use rename detection for hunks and no-renames for patches. "Fix's own commits only" is hard when the span interleaves unrelated commits touching the same file; file-level filtering is the cheap version. |
| K6 | `test.sh` pre-step, `verify.py:475-489`, `scope.py:130` | Governor constant `TEST_INFRA_NAMES`; order is restore to base, apply hidden patch, run. | `scope_files` already contains `conftest.py` files (see the example `task.json`). The reference fix may itself touch `pyproject.toml` or `setup.cfg`, so restoring them breaks the oracle leg; exempt `fix_files`. The list also needs `pytest.py`, a `pytest/` dir and `sitecustomize.py` at the repo root, which shadow under `python -m pytest`. The `rc 5` pass at `verify.py:485-488` must become a failure, and the gate needs a new reason. |
| K7 | `verify.py:394-432,522-548`, `criteria.py:119-126`, `runner.py:269-286` | See the reasoning grammar in section 3. | The verifier cannot tell a gate leg from an agent trial. A fix-test timeout is a harness outcome in the gate and agent-caused in a run, so the verifier should report the fact and the runner should decide. A criterion that raises crashes all of RewardKit (`<H>/rewardkit/reward.py:295`), so every criterion needs a catch-all. |
| K8 | `test.sh:40` or a pre-step | See "K8 design" below. | The one-line flag serializes in the wrong order. |
| K9 | `split.py:60,88-127`, `runner.py:1448-1497`, `negatives.py:114` | `project_key(repo_url) -> str` in a governor file, used by both split and negatives. | Hash assignment drops stratification, and with about 30 groups the split sizes will be noisy. It invalidates the current seal once. If split is a pure function, stop storing it in `tasks.jsonl`. |
| K10 | `runner.py:414-458`, `evals/metrics.py:61` | Add a new function; do not change `pass_pow_k(p, k)`. | `evals/run.py:172` and `evals/agent/runner.py:464` call `pass_pow_k`, and neither file has an owner. |
| K11 | `build.py:1030-1046,1081`, `runner.py:679-778,904,987` | A governor-owned `vendor_verifier(tests_dir) -> hash` and `verifier_hash()`. | `run_calib` has no run copy today: it passes `splits/<split>` symlinks straight to Harbor. A task dir without `test.sh` is unrunnable, so every Harbor call needs staging. The seal hash (`split.py:152`) currently covers vendored verifier files; K11 must land before the reseal. |
| K12 | `sast_host.py:59-121` | Task list from `tasks.jsonl`; the split filter is a required argument. | `fix_hunks` exists only in each task dir's `task.json`, not in `tasks.jsonl`, so the SAST runner must join the two. Semgrep can exit non-zero or list errors while still printing valid JSON; `sast_host.py:83-88` only fails on unparseable output. |
| K13 | `build.py:136-170,203-243`, `ingest.py` | None across workers, except new entries in `EXCLUSION_REASONS`. | This is a W-Build spec, not a cross-cutting contract. See the K5 row on renames. |

### K2 design

- **Route:** the only route into the verifier is `/logs/artifacts/`. `report.json` travels that way today (`harbor_agent.py:277-289,361`): host temp file, `environment.upload_file`, Harbor download to `<trial>/artifacts/logs/artifacts/`, re-upload to the verifier.
- **Who decides no-answer:** the verifier, from the report alone (absent or fails validation). Recall and fp criteria return score 0 with reasoning `no_answer:<why>`.
- **Who knows why:** the runner, from `agent_result.metadata` and `exception_info` in `result.json`. That metadata is set even on cancellation, because `_fill_context` runs in the `finally` (`harbor_agent.py:363-368`).
- **Status artifact:** make `/logs/artifacts/agent_status.json` optional enrichment, never a gate. It can be missing (dead container, the oracle and nop agents), and the upload on timeout is the fragile part.
- **One validator:** today `loop.validate_report` and `verify.load_report` disagree. Put the canonical `report_problem(report) -> Optional[str]` in `verify.py` (stdlib-only) and have `loop.py` import it.
- **Runner rule for G1:** follow Harbor's table. A trial with rewards and a valid-reward exception stays scored; today `unscored_state` drops every exception (`runner.py:278-283`).
- **Gate:** nop and oracle legs write no report, so `no_answer` must not be `unscored`, or `evidence_reusable` (`runner.py:917`) rejects all gate evidence.

### K4 design

- **Where the base lives:** nothing in the agent's container is safe from the agent (`run_tests` runs model-written tests as root). But anything in the image outside `/app` and `/logs/artifacts` is pristine in the verifier.
- **Dockerfile change:** after the commit line (`build.py:884-885`), copy the git dir to `/opt/calib/base.git` and write a contract version file.
- **`test.sh` change:** use that git dir explicitly, with `/app` as the work tree and a temporary index, and never read `/app/.git`. This removes the agent's staging, commits, `.git/config` and `.git/info/exclude` in one step.
- **Hidden patch:** "applies when it applies cleanly" still fails when the agent and the maintainers both append to one test file. Reset every file the hidden patch names to base (delete if new), then apply. A conflict is then always a harness error (G12).
- **Git portability:** use `HOME=/nonexistent` and `GIT_CONFIG_NOSYSTEM=1`, not `GIT_CONFIG_GLOBAL`, which older base images' git may lack. I did not check which git versions the images carry.

### K8 design

- **How RewardKit schedules:** `--max-concurrent-programmatic` puts one semaphore over every criterion (`<H>/rewardkit/__main__.py:30`, `<H>/rewardkit/runner.py:568-590`, `<H>/rewardkit/reward.py:339-347`). Setting it to 1 at `test.sh:40` is the simplest serialization.
- **Why the flag alone is wrong:** dimensions are discovered in sorted order, so `claim_fidelity` runs first. Oracles are agent-supplied commands; `python -c ...` passes `oracle_argv` (`verify.py:176-196`). They would run in `/app` before the fix test, after K6's restore.
- **Recommended:** a pre-step in `test.sh` runs fix test, suite, then oracles in order and writes the results to `/logs/verifier`; criteria only read them.
- **Time budget:** serial worst case is 600 + 600 + N × 300 s (`verify.py:69-70`), against a verifier timeout of 1200 s (`build.py:987`). Overrun is `VerifierTimeoutError` and no reward. Cap the number of claims and total oracle time, and raise the timeout.

## 2. Tier 1 file ownership

| Finding | Files that must change | Workers |
|---|---|---|
| A1 | `harbor_agent.py:346-389`, `loop.py:655`; `verify.py:263,295`; `runner.py:269-458` | Agent, Verify, Gate |
| A2 | `harbor_agent.py:161-172` | Agent |
| A4 | `harbor_agent.py:357`, `loop.py:619-743` | Agent |
| A5 = V2 | `prompts.py:121-122`, `agents/generic.md:12`; `build.py:993-996`; `test.sh:28` | Agent, Build, Verify |
| A6 | all K1 sites | all four |
| A9 | `loop.py:701-708`; new stop constant in `types.py` | Agent, governor |
| B2 | `build.py:306-333`; delete `verify.py:223-240` | Build, Verify |
| B3 | `negatives.py:114-157` | Build, governor (`project_key`) |
| B4 | `verify.py:295-307` | Verify (Build only retires `fp_files`) |
| B5 | `build.py:350-364`, `negatives.py:197-203`; `verify.py:475-489`; gate reason in `runner.py:800-865` | Build, Verify, Gate |
| B6 | `build.py:136-243`, `ingest.py` | Build |
| B8 | `build.py:263,339`; new exclusion reason | Build, governor |
| B9 | `split.py:60`; alias data | Gate, Build |
| V3 | `test.sh`, `verify.py:475-489`; `scope.py:130` | Verify, Build |
| V4 | `verify.py:321,394-432,540-543`, `criteria.py:119`; `runner.py:269-286,415` | Verify, Gate |
| V6 | `test.sh:40`; `build.py:987` | Verify, Build |
| V8 | `verify.py:124-148,271-286` | Verify |
| V9 | `verify.py:295-307`, `criteria.py:146`; `runner.py:381-386` | Verify, Gate |
| V11 | `runner.py:435-439` | Gate (not Verify) |
| V12 | `criteria.py:106`, `verify.py:394-419` | Verify |
| G1 | `runner.py:265-286` | Gate |
| G2 | `runner.py:1448-1497`, `split.py:88` | Gate |
| G3 | `runner.py:704,1448` | Gate |
| G4, G5 | `sast_host.py:59-121` | Gate |
| G9 | `runner.py:757-760` | Gate |

How to split the two-worker findings:

- **A1, V9 (K2):**
- Verify emits `no_answer:`.
- Gate reports those trials separately and reads agent metadata.
- Agent sets an accurate stop reason, including on cancellation.
- **A5/V2 (K4):**
- Verify does the reset-then-apply; this is the real fix.
- Build and Agent only align wording ("new tests go in new files"); the governor fixes the sentence.
- The model receives both texts today: `harbor_agent.py:343` concatenates the instruction and `user_text`, which give contradictory report instructions (write a file versus call `write_report`).
- **A6 (K1):**
- Agent owns the tool schema and prompt.
- Build owns the instruction text.
- Verify owns the filter.
- Gate owns the SAST rule-to-class map.
- The governor owns the field name and `agents/report.schema.json`.
- **B4 (K3):**
- Verify does all of it.
- Build keeps `fp_files` as information only.
- **B5, V3 (K6):**
- Build fixes the suite directory and drops test-infra files from `scope_files`.
- Verify restores and enforces at least one test.
- Gate adds the new reason.
- **V4 (K7):**
- Verify reports facts and never crashes.
- Gate maps them to scored or unscored.
- **V6 (K8):**
- Verify serializes and enforces deadlines.
- Build writes the timeout from a governor constant.
- **B9 (K9):**
- Both call the governor's `project_key`.
- Build owns the alias data.

Files no worker owns but the fixes touch:

- `agents/report.schema.json`
- `evals/agent/graders.py`: `tests/test_calib_verify.py:119-248` pins `verify.grade_recall`, `grade_fp`, `secret_shaped`, `oracle_argv` and `changed_files` to it, so K1, K3 and V8 break those tests unless it changes or the pins go.
- `evals/cards.py`: imports `split.check_balance`, `stratum`, `stats.power_note` and `calib.runner`.
- `evals/run.py`, `evals/agent/runner.py`, `evals/gate.py`: callers of `evals/metrics.py`.
- `evals/calib/baselines.yaml`, `evals/registry/calib/egress.yaml`
- The 52 generated task dirs, `tasks.jsonl` and `splits/`.
- `tests/test_calib_contracts.py`

`SastAgent` sits in W-Agent's `harbor_agent.py:426-503` but is W-Gate's concern (G17).

## 3. Ordering and missing contracts

**Governor first:**
- constants and stop reasons in `types.py`
- `project_key`
- the vendoring function
- `report_problem` signature
- the reasoning grammar
- an owner for each orphan file

**Merge order:** Verify, then Build, then Gate, then Agent. Gate and Agent import `verify.py` functions; Gate reads Build's `task.json` fields.

**Within the wave:**
- Build may stop vendoring only once Gate's staging exists in both `run_calib` and `run_validate`.
- Verify's `test.sh` cannot be proven until Build's Dockerfile change is in rebuilt images.

**After the merge, serially:**
1. Rebuild all task dirs.
2. Run the full gate; the Dockerfile and instruction changes change every `task_key`.
3. Split with one deliberate reseal; K9 and K11 must both be in before it.
4. Canary run.
5. Paid run.

**Contracts I think are missing:**
- **Criterion reasoning grammar.** The runner and gate parse reasoning strings: `rc=<n>`, `unscored:<reason>`, `no_test_ran`, `not-applicable`, `conflict` (`runner.py:262,277,394,855`). K2, K6 and K7 all add to it. Define the prefixes and reason lists once in `evals/calib/__init__.py`.
- **Verifier time budget.** One constant set for fix, suite and oracle-total timeouts and the `task.toml` verifier timeout.
- **Image contract version.** K11 runs the newest `test.sh` against whatever image exists. `test.sh` must fail as a harness error on an image without `/opt/calib`, and preflight (G16) should compare this marker.
- **Oracle allow-list and empty claims (A7, V7, G11).** `ORACLE_PROGRAMS` (`verify.py:75`) must be the text the prompt and instruction show. "No claims" (`verify.py:529-530`) and the runner's pass rule for negatives must agree.
- **`tasks.jsonl` has two writers.** `build.write_tasks_jsonl` and `negatives.merge_tasks_jsonl` on one side, `runner._write_tasks_jsonl` on the other (B15). Say which fields each owns.

**Decision for you:** under class-blind prompting, an agent that fixes a real non-P4 bug on a negative fails `scope_safety` (negatives allow tests only, `verify.py:510-511`). K1 fixes fp but not `passed`; that needs an explicit rule.

## 4. Changes most likely to break real containers

1. **K4 diff rewrite.** The oracle leg has never exercised scope (G6), so there is no container evidence for any diff. I did not test:
 - whether the tar round trip changes file modes (every file would show as touched unless file-mode comparison is off);
 - dropped absolute symlinks, which now show as deletions;
 - ownership checks with an explicit git dir.

 Make the gate assert that the nop leg's `agent.diff` is empty and the oracle leg's `scope_safety` is 1.0 on every task.
2. **K8 serialization against the 1200 s verifier timeout.** A slow suite plus a few oracles ends in no reward at all, which unit tests with short fake commands will not show.
3. **K6 restore.** Restoring `conftest.py`, `pyproject.toml` or `setup.cfg` can break the oracle leg on tasks whose reference fix or hidden patch touches them. Only a full gate rerun shows which.
4. **K2/A4 cancellation.** After the timeout the loop thread is still inside a blocking model stream and can still submit `exec` calls to the event loop while Harbor tars `/app`. A status upload in `finally` runs against a container that may be stopping. Fakes will not reproduce Harbor's cancellation.

## Not checked

- Nothing was executed: no tests, Docker, Harbor or git commands.
- Not read: `ingest.py`, the bodies of `scope.py` and `stats.py`, `CONTRACTS.md`, the four audit repro directories, and the report, compare and preflight parts of `runner.py`.
- Tier 2 and Tier 3 findings are not mapped to files.
- RewardKit's criterion order under the flag is inferred from source.
- `harbor regrade` (`<H>/harbor/trial/regrade.py`) may let verifier fixes re-score old trials without new model spend; I saw the module but did not read it.

### Critical Files for Implementation
- <scratchpad>/sa-fast/evals/calib/verifier_assets/test.sh
- <scratchpad>/sa-fast/evals/calib/verify.py
- <scratchpad>/sa-fast/evals/calib/build.py
- <scratchpad>/sa-fast/evals/calib/runner.py
- <scratchpad>/sa-fast/evals/agent/harbor_agent.py
