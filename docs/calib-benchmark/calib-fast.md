# Spec: a faster, resumable benchmark pipeline (calib-build, calib-validate)

Repository `security-agents`. Base commit `c212eec`. Modules: `evals/calib/build.py`,
`evals/calib/negatives.py`, `evals/calib/runner.py`, `evals/calib/verifier_assets/test.sh`,
`evals/calib/__init__.py`, `evals/__main__.py`, `evals/calib/CONTRACTS.md`.

## Goal

Creating and re-checking the benchmark costs time in proportion to what changed, a stopped
gate run keeps the work it finished, and no step waits on work that can't succeed.

## Measured facts (real runs, 2026-11-28 to 11-30)

- `calib-build` deletes and re-clones every repository on every run: 10–14 min for 99.
- Each image build takes 230–801 s. The apt, uv and RewardKit layers come after the per-task
  clone, so no two tasks share them. `UV_NO_CACHE=1` downloads every wheel again. The project is
  fetched with a full `git clone`, and its history is deleted a few lines later.
- The gate clears the Docker build cache before every batch.
- Every verifier run spends about 90 s in LiteLLM, which retries a download three times with no
  network (`test-stdout.txt` timestamps: verifier start 05:01:10, final failure 05:02:41).
  LiteLLM skips the download when `LITELLM_LOCAL_MODEL_COST_MAP=True`.
- A negative's `solve.sh` changes nothing, so its oracle leg repeats its nop leg.
- `validity.json` is written once, at the end. A run stopped after 3 hours leaves no verdicts.
- Changing only the judging rules still needs a full rerun; the saved job dirs already hold
  every fact the rules read.

## Behaviours

### F1. The verifier doesn't wait for the network
`test.sh` exports `LITELLM_LOCAL_MODEL_COST_MAP=True` before RewardKit starts.

### F2. Re-judge a finished run
`run_rejudge(run_dir, tasks_path=...)` and `calib-validate --rejudge RUN_DIR`: read every job dir
under `RUN_DIR/jobs` (a job whose name contains `-nop` is the nop leg, `-oracle` the oracle
leg), apply `validity_from_records` to the recorded tasks that appear in any job, and rewrite
`RUN_DIR/validity.json` and `report.md`. Nothing is built or run. The previous `images`,
`prebuilt` and per-task `build_error` facts are kept. A task the run reused (its result has
`details.reused_from`) has no job dir: it is re-judged from the `evidence.jsonl` line of the run
it was reused from, and a reused task with no such line raises `CalibError`. A run dir with no
job dirs and no reused task raises `CalibError`. `--canary` works with it.

### F3. Negatives run one leg
The oracle job names only positive tasks. A negative is judged on its nop record alone: suite
passes → valid. A negative with no nop record is `no_nop_result`; it never gets
`no_oracle_result`. A batch with only negatives runs no oracle job.

### F4. Clones are reused
`clone_candidate(url, commit, dest, name=...)` reuses `dest` when `dest/.git` exists and its
`origin` URL equals `url`: it fetches `commit` only if the clone lacks it, and never deletes.
Otherwise (absent, not a repository, another URL) it clones fresh as before. `fresh=True`
(CLI `calib-build --fresh`, `calib-negatives --fresh`) forces the old behaviour.

### F5. Evidence is kept per task, and reused
- `task_key(task_dir)`: sha256 over the task dir's files (sorted relative paths, each path and
  its bytes), ignoring `__pycache__` and `*.pyc`. Any change to the Dockerfile, a patch, a
  verifier file or `task.toml` changes the key.
- After each batch the gate appends one JSON line per task to `<out_dir>/evidence.jsonl`:
  `{task_id, key, run_id, at, nop, oracle, image}` where `nop` and `oracle` are the parsed leg
  records (`oracle` null for a negative) and `image` the build facts.
- Only clean evidence is reusable: the image built, the legs the task needs have records, no
  record has an `error`, and no criterion is `unscored`. Other evidence is still appended (for
  the record) with `"reusable": false`.
- `run_validate(reuse=True)` (the CLI default; `--no-reuse` turns it off): a task whose current
  key has reusable evidence is not built and not run. Its records come from the newest such
  line. Verdicts are always computed by `validity_from_records` from records, never stored.
- `validity.json` gains per result `details.reused_from` (the run id) for reused tasks, and a
  top-level `"reused": [task ids]`. It is rewritten after every batch, so a stopped run leaves
  the verdicts it reached.
- If every task is reused, nothing is built or run and the run still writes `validity.json`.

### F6. Image builds share work
1. Dockerfile order: base image, ENV, apt line, uv bootstrap, RewardKit venv (and the SAST venv
   when present), **then** the project fetch and the project's install lines. Two tasks on the
   same base image have identical lines up to the project fetch.
2. The project is fetched without file contents: `git clone --filter=blob:none --no-checkout`,
   then the commit is checked out (fetched by id first when the clone lacks it); a server that
   refuses a partial clone gets the full clone. Not a one-commit fetch: that has no tags, and a
   project versioned from git tags would install under a wrong version. The Dockerfile still
   names only the vulnerable commit.
3. Local prebuilt builds (not the tracked Dockerfile) use a uv cache: `_docker_build` builds from
   a rewritten Dockerfile in which `UV_NO_CACHE=1` is removed and every `RUN` line that calls
   `uv` gets `--mount=type=cache,id=<id>,target=/root/.cache/uv`. `<id>` is
   `calib-uv-<first 12 hex of a sha256 over the FROM line and every line containing
   `apt-get install`>`, so builds share a cache only when their system packages are identical. The tracked Dockerfile stays
   portable (no `--mount`).
4. The gate clears the build cache only when it is larger than `BUILD_CACHE_LIMIT_GB` (10),
   read from `docker system df`. If the size can't be read, it clears (the old behaviour).

### F7. Build logs are kept
Each prebuilt build's full output is written to `<run_dir>/builds/<task_id>.log`.

A real Harbor 0.27 job dir (paths scrubbed) is in `specs/gate-fixtures/job/`: the job's
`result.json` holds only stats; each trial writes `<job>/<trial>/result.json` and
`<job>/<trial>/verifier/reward-details.json`.

## Constraints

No network, docker or harbor in tests (inject `runner`). `validity_from_records` rc rules are
unchanged except F3. Keep `verify.tail` identical to `evals/agent/graders.py`'s.

## Acceptance

Both suites green from the repo root (`<harbor-venv>` and `<rra-venv>`,
`python -m pytest tests/ -q -p no:cacheprovider`). Real check, by the author: the same five
canary tasks before and after, and a second run with nothing changed.
