# Spec: fixes from the 4-task pilot (negatives, recipe, evidence, fail-closed gate, canary)

Repository `security-agents`. Base commit `94560b7`. Modules: `evals/calib/build.py`,
`evals/calib/negatives.py`, `evals/calib/verify.py`, `evals/calib/runner.py`,
`evals/calib/__init__.py`. Real artifacts: `specs/pilot-fixtures/`.

## Background (true at the base commit)

- A task dir's `solution/solve.sh` is run by Harbor's `oracle` agent: it applies
  `solution/reference.patch` (the maintainers' fix) to `/app`. Negative controls (fixed twins and
  clean projects, `is_negative: true`) are written by the same writer, with an empty
  `reference.patch`.
- `build.image_recipe(repo, commit, cutoff_date, ...)` returns `(base_image, RUN lines)`. In the
  default mode every install line uses `uv pip install --system --exclude-newer=<cutoff_date>`
  (`cutoff_date` is ISO 8601, like `2022-01-24T22:30:00Z` or `2025-03-14T10:22:33+01:00`).
  Requirement files are chosen by `_installable_req(path)`.
- `negatives.build_negative(task, kind=..., ...)` builds a negative. Its suite command is
  `build.suite_test_argv(repo, commit)` (`["python", "-m", "pytest", <dir>, "-q", "-x", "-p",
  "no:cacheprovider"]`), stored as `suite_test`/`hidden_test` (shlex-joined) and
  `container_test` (list). `build_negatives(selection, ...)` reads the selection's `clean` list
  (dicts with `project`, `repo_url`, `commit`, ...).
- `verify.py` is vendored into every task's verifier. Its `tail(text, n=TAIL_LINES)` must stay
  source-identical to `evals/agent/graders.py`'s copy (a test checks this). Command evidence is
  currently `tail(...)` of the output in `verify.py`'s command runner.
- `runner.run_validate(...)` and `validity.json`: as at the base. `evals.calib.EXCLUSION_REASONS`
  is the tuple of categorical reasons.

## Behaviours

### C1. A negative's reference leg changes nothing
When `reference.patch` is empty (whitespace only), `solve.sh` must not run `git apply`, which
exits 128 on an empty patch. It prints a line containing "negative control" and exits 0.
Positives keep `cd /app && git apply /solution/reference.patch` as the last line.

### C2. Build tools get a floor date
setuptools gained the PEP 660 `build_editable` hook in 64.0 (2022-08-11). Under an older
`--exclude-newer`, `uv pip install -e .` fails with "module 'setuptools.build_meta' has no
attribute 'build_editable'" (real log: `specs/pilot-fixtures/gcv9-build.log`).
- Module constants: `BUILD_TOOLS_FLOOR = "2022-09-01T00:00:00Z"` and
  `BUILD_TOOLS = ("setuptools", "wheel")`.
- When the cutoff date (its first 10 characters) is before the floor's, every uv install line
  also carries `--exclude-newer-package setuptools=<floor> --exclude-newer-package wheel=<floor>`.
  Otherwise there is no `--exclude-newer-package`.
- The `--exclude-newer=<cutoff>` part is unchanged either way.

### C3. Test requirement files under test/ and tests/
`test/requirements.txt`, `tests/requirements.txt` and `testing/requirements.txt` are installable
requirement files, installed like the others (`-r <path>`). Gradio keeps its test deps there.
The existing rules stay.

### C4. Deselecting tests measured to need the network
`build_negative(..., suite_deselect=[node ids])` appends `--deselect <id>` per id to the suite
command (in `suite_test`, `hidden_test` and `container_test`). `build_negatives` passes a clean
entry's `suite_deselect` list (absent means none). Example: httpx's 3 proxy tests resolve a real
hostname (real run: `specs/pilot-fixtures/httpx-offline-pytest.log`).

### C5. Command evidence keeps the first failure
New `verify.output_excerpt(text, n=TAIL_LINES)`:
- If no line starts with `E `, `FAILED ` or `ERROR `, or the first such line is among the last
  `n` lines, return exactly `tail(text, n)`.
- Otherwise return the first failure block (2 lines before through 5 after it, at most
  `MAX_EVIDENCE_CHARS // 3` characters), then `"\n...\n"`, then the last `n` lines. The total is
  at most `MAX_EVIDENCE_CHARS`, and the block is kept whole.

The verifier's command runner uses `output_excerpt` where it used `tail`; `tail` itself is
unchanged. On the httpx fixture, the excerpt contains "Temporary failure in name resolution" and
"3 failed".

### C6. The gate fails closed
1. `run_validate(..., only=[ids])` gates only those recorded tasks. An id with no `tasks.jsonl`
   record raises `CalibError` naming it, before anything runs.
2. If no recorded task (after `only`) has a task dir, a non-dry run raises `CalibError`
   containing "judge nothing" before anything runs. Empty never means "all".
3. A recorded task without a dir gets `valid: false`, `reason: "no_task_dir"` in
   `validity.json`, not `no_nop_result`.
4. `prebuilt=True` with a non-docker `env` raises before anything runs or is logged.
5. CLI: `--build-jobs` must be an integer of at least 1 (argparse error otherwise); new `--only
   ID...`.
6. `EXCLUSION_REASONS` also contains every reason the gate can emit: `no_nop_result`,
   `no_oracle_result`, `nop_run_error`, `noop_fix_unscored`, `oracle_run_error`,
   `image_build_failed`, `no_task_dir`, `suite_fails_after_reference`.

### C7. Canary verdict
- `runner.TASK_REASONS`, a frozenset: the reasons that are verdicts about the task itself, namely
  `noop_passes`, `reference_fails`, `suite_fails_at_vuln`, `noop_collection_error`,
  `no_test_ran`, `test_needs_network`, `suite_fails_after_reference`.
- `runner.harness_problems(results)` returns, in order, the results that are not valid and whose
  comma-separated reasons are empty or not all in `TASK_REASONS`.
  Example: valid → ok; `noop_passes` → ok; `suite_fails_at_vuln,oracle_run_error` → problem;
  `image_build_failed` → problem; an unknown reason → problem; an empty reason with valid false
  → problem.
- CLI `calib-validate --canary`: after the run, print one line per task and a PASS/FAIL line.
  Exit 1 if `harness_problems` is non-empty, else 0.

## Constraints
No network, docker or harbor in tests (inject `runner`). Edit only the five modules above and
`tests/`. Keep `tail` identical to `evals/agent/graders.py`'s.

## Acceptance
Both suites green from the repo root:
`<harbor-venv>/bin/python -m pytest tests/ -q -p no:cacheprovider` and the same with `<rra-venv>`.
