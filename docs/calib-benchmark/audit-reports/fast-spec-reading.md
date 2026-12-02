## Status: not implemented. Plan mode switched on mid-task, so I stopped before editing anything.

There is no commit, no new test file and no change to the worktree. The branch `evals/resolve-calib-fast` is still at `c212eec` with only the untracked `specs/` directory.

What I did do, all read-only:
- Read the spec in full, the fixture job dir, and every module it names (`build.py`, `negatives.py`, `runner.py`, `test.sh`, `__init__.py`, `__main__.py`, `CONTRACTS.md`), plus `evals/agent/repos.py` and the existing calib tests.
- Confirmed `import evals` resolves to the worktree under both interpreters.
- Ran both suites at the base commit, before any change:
  - harbor-venv: `729 passed, 4 skipped in 94.66s`
  - rra-venv: `732 passed, 1 skipped in 91.79s`
- Wrote the implementation plan to `<claude-home>`.

No docker, colima, network, install or model call was made.

## Per behaviour

None of F1 to F7 is implemented and no tests exist yet. The plan file gives the design and the planned tests for each.

One existing test will have to change once this is built: `tests/test_calib_runner.py::test_run_validate_batches_tasks_and_clears_the_build_cache_before_each_batch`. It asserts the prune is the first runner call, but F6.4 puts a `docker system df` read before each prune.

## Where the spec is ambiguous, incomplete, or at odds with the code

These come from reading the spec against the code, not from running anything. Each line ends with the assumption I would build on.

**Risks to real behaviour**
1. **F6.2, depth-1 fetch has no tags.** The installs run between the fetch and the history wipe. Projects versioned by setuptools_scm, hatch-vcs, versioneer or pbr would install under a fallback version, which the full clone did not do. Built as specified, but this is the change most likely to alter a real image.
2. **F4, a reused clone is never refreshed.** A candidate with only a pull-URL ref passes commit `HEAD`, which a clone never lacks. Separately, `resolve_fix_span` silently skips any listed ref missing from the clone, and only the first ref is ever fetched. Either can give a different fix span from a fresh clone; `--fresh` is the only remedy.
3. **F4, "is a git repository".** A plain directory under `.cache/calib/` sits inside the toolkit repo, so asking git for its origin returns the enclosing repo's. Assumed: require `dest/.git` to exist.
4. **F5, "no criterion is unscored" is too narrow.** A record with missing rewards and no exception passes all four listed conditions, so a harness outcome would be reused indefinitely. Assumed: the record's own `unscored` flag also blocks reuse.
5. **F5, an all-reused run.** `_batches([], n)` returns one empty batch, and a harbor job with no `-i` runs every task dir. Assumed: no batch at all when nothing is left to run.

**F2 (re-judge)**
6. "Tasks that appear in any job" conflicts with "per-task `build_error` facts are kept", because a failed build appears in no job. Assumed: previous results for tasks in no job are carried over unchanged.
7. That carry-over includes reused tasks, so `--rejudge` does not re-judge them; their records are in `evidence.jsonl`, not under `RUN_DIR/jobs`. A normal reuse run re-judges them at no build cost.
8. A fully reused run has no job dirs, so `--rejudge` on it raises `CalibError` by the spec's own rule.
9. No previous `validity.json` (a pre-F5 stopped run, the case re-judge exists for): assumed `images` `{}` and `prebuilt` false.
10. Job dirs present but no recorded task in them: assumed `CalibError`, matching the module's fail-closed rule.
11. A job dir with no `result.json`: assumed skipped with a log line. `parse_job` raises on it today, and I could not check whether Harbor writes that file progressively.
12. `--only` or `--dry-run` with `--rejudge`: assumed refused. `latest-calib-validate.json`: assumed untouched.

**F5 (evidence)**
13. The byte layout of `task_key` is not given. Two implementations will produce different keys, so their `evidence.jsonl` files are not interchangeable. The existing `split.dir_hash` uses a different recipe and does not skip bytecode.
14. "Newest" line: assumed last matching line in file order, not by `at`.
15. Clean lines: assumed exactly the seven listed keys, with no `"reusable": true`.
16. "The image built" without `--prebuilt`, where `image` is null: assumed satisfied when the needed legs have clean records.
17. Partial `validity.json`: assumed it holds only tasks reached so far, plus a `"pending"` list so it cannot be mistaken for a finished run.
18. `--no-reuse`: assumed evidence is still appended. Dry run: assumed reuse applies to the printed plan and nothing is written.

**F6 and F7 (builds)**
19. F6.1 does not place the project-specific apt line or the `pypi-timemachine` install. Assumed after the fetch, since that is the only way the prefix stays identical per base image.
20. F6.1 does not say whether `image_recipe`'s return order changes. An existing test pins the project apt line at `lines[0]`, so I would reorder inside `dockerfile()` only.
21. F6.3 does not say how the rewritten Dockerfile reaches docker. Assumed stdin (`-f -`), so nothing is written into the tracked task dir. It needs BuildKit; no fallback to the tracked file.
22. F6.3 cache id: the bytes hashed are not given. Assumed the FROM line and each `apt-get install` line, joined by newlines.
23. F6.3 and F7 for `calib-preflight --build`: assumed it gets the uv cache (same `_docker_build`) but no log files, as it has no run dir.
24. F6.4: invocation and units are not given. Assumed plain `docker system df`, the `Build Cache` row, decimal GB, strictly greater than 10. Note that `builder prune` also empties the uv cache mounts.
25. F6.4: `build_images` prunes unconditionally at its end. Assumed unchanged, since the spec says "the gate".

**Other**
26. `evals/calib/__init__.py` is listed as a module, but no behaviour names a change in it. Assumed none.
27. F1: the 52 committed task dirs each vendor a copy of `test.sh`, all identical to the asset today. Assumed only the asset changes; the copies update at the next `calib-build`, which also changes every `task_key`.
28. F3: a dry run over an empty batch. Assumed both argvs are still printed, as the existing dry-run test expects.
29. F4: URL comparison. Assumed exact string equality, with no `.git` or trailing-slash normalisation.

## Possible bugs in the existing code, outside the spec

- `resolve_fix_span` drops a fix ref that does not resolve without recording it, unless it is a pull ref with no merge commit. A partly resolved advisory builds from a shorter span with no trace.
- `run_validate` reuses the name `ids` as the loop variable in its plan loop, shadowing the full task list. It is harmless today because nothing reads `ids` afterwards, but F5 will.
- `run_validate` selects a batch's jobs with `job.endswith("-bNN")`, which would mis-select above 99 batches.
- `build.py` has both `_fix_ref` and `fix_refs_of`; `_fix_ref` appears unused.

## To proceed

Take me out of plan mode and I will build to the plan file. If any assumption above is wrong, items 6, 13, 15 and 21 are the ones most likely to make the two implementations disagree under cross-testing.
