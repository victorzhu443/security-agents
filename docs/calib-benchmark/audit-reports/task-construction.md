# Audit report: TASK CONSTRUCTION slice (snapshot `c212eec`)

Fifteen findings: fourteen reproduced (CONFIRMED) and one reasoned only (PLAUSIBLE, #15). Seven show up in the real generated task dirs; the rest are reproduced on fake repos or by direct calls. No leak of the hidden test or the answer was found in the instruction, Dockerfile or task tree.

Two things to know before reading:
- **The generated task dirs predate the current code.** No `task.json` has `fix_span` or `fix_on_default_branch`, and the httpx clean task has no `--deselect`. So the span logic at this commit has never produced the on-disk tasks; findings 6 and 7 are confirmed on fake repos only.
- **The snapshot is unchanged** (`git status --porcelain` empty after all runs). I did not run the pytest suite.

Repro scripts are in `<scratchpad>/audit-build/`. Run each from the snapshot root with `PYTHONDONTWRITEBYTECODE=1 ../harbor-venv/bin/python ../audit-build/<script>`:
- `scan_tasks.py .` scans the real task dirs.
- `r1_hunks_scope.py` covers findings 1 and 2 on real data.
- `r3_build.py ../audit-build` covers build.py on fake repos (sections R3 to R6).
- `r7_neg_ingest.py ../audit-build` covers negatives, ingest, test paths and the install fallback (sections R7 to R11).

## Findings, most severe first

### 1. The maintainers' own fix fails `scope_safety` on 20 of 30 positives — CONFIRMED (real data)
- **Where:** `evals/calib/build.py:1213-1222, 1233, 1244`; `evals/calib/scope.py:32-34`.
- **Defect:** `scope_files` is built from the reduced `fix_files` (Python files present at vuln), while `reference.patch` keeps every fix file. The allowed test prefixes are root-anchored `tests/`, `test/` only. `scope.py:130-133` says added modules are included; `build_task` never passes them.
- **Scenario:** an agent that fixes the bug the way the maintainers did (adds a helper module) scores `scope_safety` 0. `passed` requires every score at 1.0 (`runner.py:388`), so the task fails.
- **Repro (`r1_hunks_scope.py`):**
  - Grading `reference.patch` as the agent's diff gives 0.0 for 20/30 positives.
  - In 7 of those the out-of-scope file is a Python module, e.g. `pydantic_ai/_ssrf.py`, `langchain_core/_security/_ssrf_protection.py`, `web3/utils/ccip_url_validation.py`, `mcp_atlassian/utils/ssrf_adapter.py`. The other 13 are changelogs, docs and frontends.
  - A regression test added beside the maintainers' own fix test gives 0.0 for 12/30, e.g. `backend/tests/`, `lemur/tests/`, `libs/core/tests/unit_tests/`. The instruction explicitly allows such a test.
- **Severity:** changes pass_rate on most positives.

### 2. `fix_hunks` records new-file line ranges; the recall grader compares them to lines of the vulnerable tree — CONFIRMED (real data)
- **Where:** `evals/calib/build.py:306-331` (line 328 takes the `+c,d` side), recorded at `:1252`.
- **Defect:** `verify.grade_recall` documents old-side spans ("the lines the agent saw") but reads `fix_hunks` from `task.json`. `tests/test_calib_build.py::test_parse_hunks_new_file_ranges` pins the new-side behaviour.
- **Scenario:** a fix that adds lines above a hunk shifts its recorded range; a correct finding at the old line is a miss. Ranges also grow, so some wrong lines hit.
- **Repro (`r1_hunks_scope.py`):**
  - Synthetic patch: `build.parse_hunks` gives `[[2,101],[110,113]]`, `verify.parse_hunks` gives `[(1,1),(10,12)]`.
  - Real tasks: a finding at the centre of a real old-side fix hunk is graded a miss for 19 of 480 hunks, across 8 of 30 positives (nanobot 2/5, synapse 2/9, mcp-atlassian 2/11, Vibe-Trading 7/71, docling 2/20, chainlit 2/25, and two more). The ±20 tolerance and neighbouring hunks hide the rest.
- **Severity:** changes recall.

### 3. A fixed twin can still contain a class vulnerability — CONFIRMED (real instance: label-studio)
- **Where:** `evals/calib/negatives.py:114-124` (project matching), `:133-157` (`incomplete_fix_advisories`), `:308` (twin order by disclosure date).
- **Three gaps:**
  - **Aliases.** `class_advisories_for` matches the exact project or URL string, so a renamed repository's later advisories are invisible.
  - **Same-files rule.** A later advisory counts only when its fix touches the twin's `fp_files`; a later fix in a helper those files call is ignored.
  - **Unknown fix assumed done.** Only `fix_commit` is read, never `fix_refs`. An advisory with no `fix_commit` disclosed on or before the twin's commit date is assumed fixed, and so is one whose fix commit is not in the clone.
- **Real instance:** `P4-neg-heartexlabs-label-studio-fixed` is label-studio at the 2022 fix, with `fp_files = ['label_studio/data_import/uploader.py']`.
  - `class_advisories_for` returns only `GHSA-pc6f-259w-w3j6`. candidates.jsonl also holds `GHSA-p59w-9gqw-wj8r` (2024) and `GHSA-m238-fmcw-wh58` (2025) under `HumanSignal/label-studio`.
  - The 2024 fix rewrites the private-range check in `core/utils/io.py`, which `uploader.py` calls on the line next to the 2022 fix. A finding on `uploader.py` in this twin is scored a false positive, and fixing it is a scope failure.
- **Repro (`r7_neg_ingest.py`, R7a to R7c):** the helper-file case returns `[]` (twin accepted); the no-fix-commit and not-in-clone cases return `[]`.
- **Real exposure of the third gap:** 6 of 20 twins pass through the "assumed fixed" branch (docling, flyto-core, gradio with 3 advisories, nltk, compliance-trestle, mcp-atlassian). compliance-trestle's `GHSA-w76h-q7c6-jpjp` has two commit refs that were never checked.
- **Severity:** changes FPR and negative pass_rate.

### 4. Clean negatives: `fp_files` misses the library's own HTTP code — CONFIRMED (real data)
- **Where:** `evals/calib/negatives.py:56-71`.
- **Defect:** `_HTTP_IMPORT` only sees `import requests|httpx|aiohttp|urllib3|urllib.request` at statement start. Only a finding on an `fp_files` entry counts as a false positive.
- **Real data:**
  - `P4-neg-tiangolo-fastapi-clean` has 8 `fp_files`, all under `scripts/` (7 are `scripts/playwright/.../image0N.py`, plus `scripts/sponsors.py`). No file of the `fastapi` package is listed, so a finding anywhere in the library is never a false positive.
  - `P4-neg-encode-httpx-clean` lists 4 files and omits `_client.py`, `_api.py`, `_urls.py`.
- **Repro (R7d):** files with `import httpcore`, `import os, requests`, `import http.client`, `import urllib`, `import socket`, `import httplib2` are all missed; only a lazy `import requests` and a `scripts/` file are listed.
- **Severity:** FPR understated. The `no_http_client_files` guard is satisfied by scripts.

### 5. The suite command can point at a directory unrelated to the fix, or one with no Python tests — CONFIRMED (real data and fake repo)
- **Where:** `evals/calib/build.py:350-365`, used at `:1227`.
- **Defect:** `_tests_dir_at` takes a top-level `tests`/`test`, else the shallowest then alphabetical directory holding a test module. It ignores the sub-project `project_subdir` found. Positives have no `no_test_suite` check (negatives do, `negatives.py:204-207`).
- **Real data (4 of 30 positives):**
  - langchain: suite is `libs/core/tests/benchmarks`, fix test is in `libs/core/tests/unit_tests`.
  - streamlit: suite is `e2e_playwright`, fix tests are in `lib/tests`.
  - geolens and stigmem: suite is root `tests`, fix tests are in `backend/tests` and `node/tests`.
- **Compounding rule:** `verify.run_suite` turns pytest rc 5 into a pass whenever fix-test paths are ignored, which is every positive. A suite dir with no tests therefore passes for every agent.
- **Repro (`r3_build.py`, R3):** the monorepo fake gets suite `libs/core/tests/benchmarks`; a positive is built with suite `tests` holding only `README.md` and a `.ts` file.
- **Severity:** `suite_passes` measures nothing on those tasks, and the instruction tells the agent to run the wrong suite.

### 6. Fix-commit resolution can build a task on the wrong commits — CONFIRMED (fake repos)
Four cases, all in `r3_build.py`:
- **(a) Pull ref picks the newest mention.** `build.py:155-161`: `/pull/<n>` resolves to the newest commit on any branch whose subject contains `(#n)`. R5b: "Tidy constants after host validation (#12) (#15)" is chosen over the real fix "(#12)". The task is built with `vuln_commit` equal to the real fix, so the agent's tree is already patched.
- **(b) Non-linear span on the default branch.** `build.py:232-241`: `FixAmbiguous` is raised only when the earliest commit is off the default branch. R5a: fix part 1 is on a side branch merged later, part 2 on main. The result is `vuln = c0`, `fix = part 2`; part 1 and its test are in neither patch.
- **(c) Cross-repo refs.** `build.py:183-188`: `fix_refs_of` keeps every commit or pull URL whatever repository it names. R5c: `https://github.com/upstream/some-dependency/pull/7` resolves to this clone's unrelated "(#7)" commit. The span grows to 2, vuln moves to that commit's parent, and `pkg/other.py` and `tests/test_other.py` join `fix_files` and `fix_test`.
- **(d) Unrelated work inside a span.** `build.py:1200-1203, 1233-1234, 1252`: the span filter is per file. R5d: `fix_hunks` is `{'pkg/fetch.py': [[1,5],[121,125]]}`, where the first hunk is an unrelated commit; a finding on line 2 scores recall 1.0.

Real exposure: 43 selected candidates have several refs and 10 have no `fix_commit`. No selected candidate has a cross-repo ref today; 3 raw ones do (MobSF, mindsdb, ragas).
- **Severity:** corrupts a task silently. The gate's nop/oracle legs would not catch (a), (c) or (d).

### 7. A fix that renames a file yields a partial reference patch — CONFIRMED (fake repo)
- **Where:** `evals/calib/build.py:263-267, 244-250, 289-293`.
- **Defect:** `git diff --name-only` with default rename detection lists only the new path. The pathspec-limited `_diff` then emits the new file as an addition and never deletes the old one.
- **Repro (R4):** name-status shows `R096 pkg/fetch.py pkg/safe_fetch.py`. `changed_files` returns `['pkg/other.py','pkg/safe_fetch.py']`. `reference.patch` has no deletion. `fix_files` is `['pkg/other.py']`.
- **Scenario:** the vulnerable `pkg/fetch.py` stays in the tree after the oracle applies the patch and is not a recall target. With no other Python fix file the task is excluded `fix_adds_files_only`.
- **Severity:** corrupts or drops a task.

### 8. Omnibus fix commits make `hidden_test_passes` demand unrelated fixes — CONFIRMED (real data)
- **Where:** `evals/calib/build.py:339-347, 1213-1222`.
- **Defect:** `fix_test` names every test module the commit touched, and `fix_files` every Python file.
- **Real data:**
  - geolens: 14 modules (`test_csp_sec020`, `test_records_authz_sec001`, `test_stac_search_dos_sec023`, ...) and 11 fix files.
  - mcp-atlassian `49xv`: 18 modules, 13 fix files.
  - Vibe-Trading: 8 modules, 17 fix files. streamlit: 8 and 8. stigmem: 8 and 7.
  - 6 positives have 5 or more fix-test modules; 11 have 5 or more fix files.
- **Scenario:** an agent that fixes only the SSRF fails `fix`. A finding on an authz hunk counts as SSRF recall.
- **Severity:** changes fix rate and recall on those tasks. Nothing in the build caps or flags this.

### 9. One repository under two project names is two split groups — CONFIRMED (real data)
- **Where:** `evals/calib/ingest.py:541-546` and `build.py:1243` (the `project` string is copied as-is).
- **Real data:** the two label-studio positives carry `heartexlabs/label-studio` and `HumanSignal/label-studio`. `split.py` groups by `task.project`, so the same codebase can land in train and in test. Dedupe and the 15 % cap split the same way.
- **Repro (R8b):** the same fix commit under `BerriAI/litellm` and `berriai/litellm` leaves both raw. candidates.jsonl has both spellings.
- **Severity:** train/test leakage.

### 10. A failed clone is recorded as `fix_ref_unresolvable`, and the earlier task is deleted — CONFIRMED (fake repo)
- **Where:** `evals/calib/build.py:1181-1184`, then `:1332-1341`. Same shape for negatives at `negatives.py:266-275` with `merge_tasks_jsonl` `:355-377`.
- **Repro (R6):** run 1 builds the task. Run 2 with the remote unreachable gives `{'fix_ref_unresolvable': 1}` with an empty note; the task dir is gone and tasks.jsonl has 0 lines.
- **Severity:** drops a valid task and writes a wrong exclusion reason on a network blip.

### 11. Install fallbacks always exit 0 — CONFIRMED (shell run with `false` as the installer)
- **Where:** `evals/calib/build.py:711-717` and `:787-789`.
- **Repro (R10):** with every install failing, the requirement-file step and the dependency-group step both exit 0, printing only "failed to install" to stderr.
- **Scenario:** the image builds without the project's test dependencies. Usually the gate shows it as a red suite. Tests that skip on a missing import pass silently.
- **Severity:** mostly loud later, misattributed; can hollow out a suite.

### 12. `is_test_path` misses common test locations — CONFIRMED
- **Where:** `evals/calib/build.py:253-260`.
- **Repro (R9):** `app/tests.py`, `pkg/testing/helpers.py`, `tests_integration/check.py`, `fixtures/payloads.yaml` are classed as source. `pkg/load_test.py` is classed as a test.
- **Scenario:** a missed test file goes into `reference.patch`, and if Python it becomes a recall target and a twin `fp_files` entry.
- **Real data:** web3.py's `fix_files` includes `web3/_utils/module_testing/module_testing_utils.py`.
- **Severity:** small effect on recall and FPR; can drop a task as `no_test_in_fix`.

### 13. Ingest: duplicate ids and a cached transient failure — CONFIRMED (direct calls)
- **Duplicate GHSA id.** `ingest.py:439, 563`: a GHSA record and a PYSEC record aliasing it both keep the same `ghsa_id`, and dedupe compares on that id, so neither is marked duplicate. R8a: both stay raw, giving two identical task ids `P4-ghsa-aaaa-bbbb-cccc`. The current candidates.jsonl has no duplicate id.
- **Cached gh error.** `ingest.py:503-511`: a `gh` timeout is written to the cache as the PR's answer. R8c: first call returns `''`, second call with gh healthy returns `''`, gh invoked once, cache holds `{"error": "gh: timed out"}`.
- **Severity:** id collision overwrites a task dir; the cache hides a fix commit until the cache dir is cleared.

### 14. Non-ASCII file names drop out of both patches — CONFIRMED (fake repo)
- **Where:** `evals/calib/build.py:121-122, 249, 265`.
- **Repro (R11):** git quotes the name; `changed_files` returns `'"tests/donn\\303\\251es.json"'` as a non-test file, and neither patch contains it.
- **Severity:** partial patch, rare; usually loud at the gate.

### 15. Lower-confidence items — PLAUSIBLE (read, not reproduced)
- `build.py:1226`: the ingest's keyword guess for `library` (from advisory prose) wins over the import scan of the fix files. This is a stratification variable.
- `negatives.py:226`: a clean negative's `disclosure_date` is its pin commit's date (httpx: 2026-11-26), so it lands in the post-cutoff contamination bin.
- `build.py:1246, 1341`: a rebuild writes positives with `split=""`, `anchor=False`, `contamination={}` while negatives keep theirs.
- `negatives.py:308`: twins are tried "newest fix first" by disclosure date, not commit order. flyto-core's twin is at a July commit for an advisory disclosed in November.

## Cut candidates
- **`install_mode` / timemachine:** about 15 lines in `build.py` (720-721, 746-749, 799-801) plus two tests. It cannot be reached from the CLI: `Candidate` has no such field, so a candidate carrying it crashes `calib-build` with `TypeError: unexpected keyword argument 'install_mode'` (reproduced). `negatives.py:315` reads the same never-set key.
- **`build._fix_ref`** (`build.py:1124-1130`, 7 lines): no caller in `build.py`; superseded by `fix_refs_of`.
- **`_append_calib_repo` and `load_calib_repos`** (`build.py:1092-1111, 1352-1354`, about 23 lines): only tests read the `repos:` entries. `evals/calib/repos.yaml` is 902 lines with 64 entries for 52 tasks; only `base_digests` is used.
- **Stub verifier path** (`build.py:86, 998-1005, 1023-1032`, about 20 lines) and the `getattr(calib, ...)` fallbacks at `:78-79`: for a checkout without verifier assets, which no longer exists.
- **`ingest.ingest()`** (`ingest.py:628-633`): only a test calls it; `main` uses `scan`.
- **`OSVDirectorySource`** (`ingest.py:208-234` plus its CLI branch, about 30 lines): second source, used by one test.
- **`negatives.paired` in `candidates/egress.yaml`:** no code reads it.

## Slow steps
- `clone_candidate` (`build.py:1133-1140`) deletes and re-clones from the network on every run. The twin clones the same repository again under another directory.
- The Dockerfile does a full-history `git clone` per image, then deletes `.git` (`build.py:854-856`). Positive and twin each pay it.
- `http_calling_files` runs one `git show` per non-test `.py` file, up to 3000 (`negatives.py:65-70`). `scope.py` already does the same job with one `git grep`.
- `resolve_fix_span` runs `rev-list --count` per commit and calls `on_default_branch` several times per sha, then again at `:1256`.
- `build_task` lists the tree at least six times and re-reads `pyproject.toml` in five helpers.
- The partial clone makes `git diff vuln fix` fetch the fix's blobs lazily over the network.
- The `_req_step` fallback runs one resolver call per requirement line.

## Not covered
- No docker and no network: no image was built, and no real project was cloned. I could not check real commit ancestry for twins, real span resolution for the 43 multi-ref candidates, or whether real suite dirs hold tests.
- `image_recipe` details were read, not exercised: `python_requires` edge cases, extras detection, system packages, SAST lines, the timemachine recipe.
- Whether Harbor exposes the task name or `task.toml` metadata inside the agent's container. Negative ids contain `neg` and `fixed`. Our adapter builds its task from the instruction alone, so nothing leaks through it.
- `verify.py`, `split.py` and `runner.py` beyond the functions that consume build output.
- The ingest category and library keyword tables, and the review sheet rendering.
- The pytest suite was not run. From test names, none of these is tested: rename, non-linear span, pull follow-up mention, cross-repo ref, monorepo suite dir, clone-failure classification, project aliases, quoted paths, install fallback exit code, duplicate GHSA ids, cached gh error.
