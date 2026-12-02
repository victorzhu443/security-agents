# Spec: calib-validate (prebuilt images, Harbor 0.27 results, the task list)

Repository: `security-agents`, module `evals/calib/runner.py`. Base commit `97c988b`.

## Goal

`run_validate` gates exactly the tasks recorded in `tasks.jsonl`. With `prebuilt=True` it builds
each task's Docker image once and runs both Harbor legs on it. It reads Harbor 0.27's real
output, so every task that ran gets a verdict.

## Background (true at the base commit)

- `run_validate(...)` runs two Harbor jobs per batch, `-a nop` (no change) and `-a oracle`
  (reference fix), via `harbor run -p <tasks_dir> -a <leg> ... -e docker [-i <task_id>]...`.
  It then calls `parse_job(<jobs_dir>/<job_name>)` per job and
  `validity_from_records(nop_records, oracle_records, tasks)`, and writes `validity.json` into
  the run dir. Leave `validity_from_records` and the rc rules unchanged.
- Each task dir is `<tasks_dir>/<task_id>/` with `task.toml` (TOML; has an `[environment]`
  table) and `environment/Dockerfile`. Records are loaded from `tasks_path` (JSONL, `task_id`
  key) by `_load_tasks`.
- Harbor 0.27 runs a separate verifier sandbox. Without a prebuilt image it builds the image
  for the agent environment and again for the verifier, on each leg: four builds per task.
  Harbor uses a prebuilt image when `task.toml` has `[environment] docker_image = "<tag>"`, and
  the verifier inherits it.
- `PRUNE_BUILD_CACHE` is the argv that clears the docker build cache. `_build_error(log)`
  extracts the error lines from a build log.

## Behaviours

### B1. The task list is tasks.jsonl
1. The tasks gated are the `tasks.jsonl` records whose dir exists in `tasks_dir`, sorted by id.
2. A dir in `tasks_dir` with no record is never built, run or judged. Log one line naming
   how many were ignored and up to 10 of their ids.
3. Every `harbor run` argv names its tasks explicitly with one `-i <task_id>` per task,
   whether batched (`batch=N>0`, N per job) or unbatched (`batch=0`, one job per leg with all
   ids).
   Example: dirs t0..t4 on disk, records t0 and t1 → each harbor argv has `-i t0 -i t1` and
   nothing else after `-i`.

### B2. parse_job reads Harbor 0.27 output
1. If `<job>/result.json` has a `trial_results` list, use it (older format; existing tests).
2. Otherwise read each `<job>/<trial_dir>/result.json` (sorted) as one trial. The record shape
   is unchanged. `task_id` is `task_name` with any `org/` prefix removed
   (`security-agents/P4-x` → `P4-x`). Details still come from
   `<job>/<trial_name>/verifier/reward-details.json`.
   Real fixture: `specs/gate-fixtures/job/` (a real 0.27 job; paths scrubbed). Parsing it
   gives one record with task_id `P4-x`, rewards `fp 1.0`, `recall 0.0`, `fix 0.0`, and rc
   `{"hidden_test_passes": 1, "suite_passes": 0}`.

### B3. `prebuilt=True` (`build_jobs=4` default)
1. Docker backend only. Any other `env` raises `CalibError` mentioning docker, before
   anything runs.
2. Per batch: clear the build cache (`PRUNE_BUILD_CACHE`) first, then build each task's image
   once with `docker build --progress=plain -t <tag> <task_dir>/environment`, at most
   `build_jobs` at a time, each under its `[environment] build_timeout_sec` (default 1800).
3. Tag: `calib-task:<task_id lowercased>-<first 12 hex of sha256(Dockerfile bytes)>`. A changed
   Dockerfile gives a new tag.
4. Copy each task dir to `<run_dir>/tasks/<task_id>/`. In the copy's `task.toml`, set
   `[environment] docker_image = "<tag>"`, replacing any existing `docker_image` line; the result
   must parse as TOML. Never modify the original task dirs.
5. Both legs of the batch run with `-p <run_dir>/tasks` and `-i` only for tasks whose image
   built. If none built, skip the batch's legs.
6. After both legs: `docker rmi -f <every tag of the batch>`.
7. A failed or timed-out build gives that task `valid: false`,
   `reason: "image_build_failed"`, and `details.build_error` (the last 2000 characters of the
   extracted error). Its task is not run.
8. `validity.json` gains `"prebuilt": true|false` and `"images": {task_id: {"tag", "ok",
   "seconds"}}`.
9. CLI: `calib-validate --prebuilt --build-jobs N`.

## Constraints

- No network and no real docker in tests: inject `runner` (a callable with `subprocess.run`'s
  signature), as the existing tests do.
- Edit only `evals/calib/runner.py` and tests under `tests/`.

## Acceptance

Run both, from the repo root:

```
<harbor-venv>/bin/python -m pytest tests/ -q -p no:cacheprovider
<rra-venv>/bin/python -m pytest tests/ -q -p no:cacheprovider
```
