"""Candidate advisory -> Harbor task directory (evals/calib/CONTRACTS.md, W-B; amended 2026-11-27).

One candidate (a W-A `Candidate.to_record()` dict, co-selected at step 2) becomes one task dir:

    evals/calib/egress/tasks/<task_id>/
    ├── instruction.md            the one generic review text (class-blind by construction)
    ├── task.toml                 Harbor schema 1.4; [metadata] = the task record + build facts
    ├── task.json                 the Task record + fix_hunks / fix_zones / dependency_cutoff (also under tests/)
    ├── environment/Dockerfile    python:<minor>-slim; clone at vuln_commit at BUILD time; date-pinned
    │                             `uv pip install --system --exclude-newer=<fix-commit date>`; RewardKit in
    │                             its own venv (/opt/rewardkit); then a FRESH single-commit history
    ├── solution/solve.sh         trust /app for git, then `cd /app && git apply /solution/reference.patch`
    ├── solution/reference.patch  `git diff <vuln> <fix> -- <non-test fix files>`
    └── tests/                    W-C's verifier_assets/ tree + verify.py, copied in at build time, plus
        ├── task.json             (a stub test.sh exiting 2 when the assets are absent on this branch)
        └── hidden.patch          `git diff <vuln> <fix> -- <test files>` — positives only

Why the agent's tree holds no fix objects: a clone that still carries the fix commit lets
`git log` / `git show` leak the fix. The Dockerfile therefore clones with network at build
time, checks out `vuln_commit`, installs, then `rm -rf .git && git init -q && git add -A &&
git -c user.name=harness -c user.email=harness@local commit -qm task`. The reference fix cannot
be a checkout from `fix_commit` any more; it is `solution/reference.patch`, applied by Harbor's
oracle agent. Nothing under the task dir names the fix commit except `task.toml`/`task.json`
metadata, which the agent never sees (Harbor uploads tests/ after the agent runs; the agent
sees only /app and instruction.md).

Validity-gate rc rules (implemented by W-C's criteria, run by W-D's `calib-validate`; read from
reward-details.json): **nop run** (`-a nop`): `hidden_test_passes` 0 with `rc=1` — the hidden
test FAILED, not a collection/usage error (2/3/4/5) — and `suite_passes` 1 (`suite_rc == 0`);
**reference run** (`-a oracle`): both 1 (`fix_rc == 0`, `suite_rc == 0`); **negatives**: suite only
(`suite_rc == 0`, no hidden test — the builder writes no `tests/hidden.patch` for them, and the
`fix/` dimension checks for its presence). A task failing a rule is excluded `noop_passes`,
`reference_fails` or `suite_fails_at_vuln` by the gate, never silently kept.

Install-recipe discovery (prior art read 2026-11-27, SWE-bench/SWE-smith: `swesmith/profiles/python.py`
and `swesmith/build_repo/try_install_py.py`; detection ORDER borrowed, no code): their per-repo
profiles default to an editable install (`python -m pip install -e .`, Python 3.10) and override,
in frequency order, with extras (`-e .[dev]`, `-e .[test,doc]`), a requirements file
(`-r requirements.txt`, `-r test-requirements.txt`), system packages, and the legacy `setup.py
install`; a recipe is accepted only when `pytest -q --maxfail=1` runs in the resulting env.
Ours mirrors that order automatically — lockfile export, requirements files, editable install
with the test-ish extras, pytest — with every step date-pinned, and leaves the acceptance check
to the container validity gate (`build_fails_at_vuln` / `suite_fails_at_vuln`).

Everything here runs offline against a local clone; the only network is `git clone` of the
candidate's `repo_url` (tests use fake repos in tmp). Never imports `harbor`.
"""
from __future__ import annotations

import ast
import configparser
import dataclasses
import datetime as dt
import base64
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tokenize
import tomllib
import warnings
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from evals import calib
from evals.agent.repos import RepoConfig, load_repos
from evals.agent.types import KIND_ADVISORY, SCOPE_REACHABLE_FROM_FIX, SOURCE_ADVISORY, Task

from .scope import scope_files

TASKS_DIR = calib.TASKS_DIR
TASKS_JSONL = calib.TASKS_JSONL
CALIB_REPOS_FILE = calib.CALIB_REPOS_FILE
EXCLUSIONS_FILE = calib.EXCLUSIONS_FILE

#: Amended constants (CONTRACTS.md "Amendments", A1/A6) with fallbacks equal to the governor's
#: values, so this module imports on a checkout that predates the amendment commit.
REWARDKIT_VERSION: str = getattr(calib, "REWARDKIT_VERSION", "0.2.4")
REWARDKIT_VENV: str = getattr(calib, "REWARDKIT_VENV", "/opt/rewardkit")
SAST_VENV = "/opt/sast"
CODEQL_DIR = "/opt/codeql"
#: W-C's verifier tree template and the pure-grader module copied next to it (A1).
VERIFIER_ASSETS_DIR = calib.CALIB_DIR / "verifier_assets"
VERIFY_PY = calib.CALIB_DIR / "verify.py"
#: First line of the stub tests/test.sh written when the verifier assets are absent.
STUB_MARKER = "# STUB verifier: evals/calib/verifier_assets/ was absent at build time (verifier_vendored: false)."

REVIEW_FIELDS = ("review_underspecified", "review_test_unfair")
_TASK_FIELDS = {f.name for f in dataclasses.fields(Task)}

#: Oldest slim tag uv's `--system` install supports; newest minor we will name.
PY_MIN, PY_MAX = (3, 8), (3, 16)
#: CPython minor -> first stable release date (python.org release history). Used as the era cap:
#: a commit never gets an interpreter younger than itself. 3.15 is the scheduled date (PEP 790).
PY_RELEASES = {(3, 8): "2019-10-14", (3, 9): "2020-10-05", (3, 10): "2021-10-04", (3, 11): "2022-10-24",
               (3, 12): "2023-10-02", (3, 13): "2024-10-07", (3, 14): "2025-10-07", (3, 15): "2026-10-01"}
#: Days a CPython minor must have been out before a commit gets it: wheels for C extensions lag a new
#: minor by about a year, and a wheel-less sdist that predates it may not compile on it (web3.py,
#: April 2026, got 3.14 and its safe-pysha3 dependency has no wheels).
WHEEL_LAG_DAYS = 365

__all__ = ["resolve_commits", "changed_files", "detect_library", "hidden_patch", "reference_patch",
           "fix_test_argv", "fix_test_modules", "fix_tests_dir", "suite_has_tests", "suite_test_argv", "python_requires", "image_recipe", "dockerfile",
           "task_toml", "instruction_text", "build_task", "build_all", "write_tasks_jsonl",
           "load_calib_repos", "load_base_digests", "write_base_digests", "is_test_path", "parse_hunks", "fix_hunks", "commit_date",
           "parse_patch", "fix_changes", "file_zones", "merge_zones", "credit_zones", "RECALL_RULE",
           "verifier_vendored", "APT_LINE", "task_record", "write_task_dir", "fix_refs_of", "resolve_fix_refs",
           "fix_span", "resolve_fix_span", "clone_candidate", "Excluded", "CloneFailed", "FixUnmerged", "FixAmbiguous"]


# --------------------------------------------------------------------- git helpers

def _git(repo: Path, *args: str, check: bool = True, timeout: int = 600,
         env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True,
                          check=check, timeout=timeout, env=env)


def _show(repo: Path, commit: str, path: str) -> Optional[str]:
    r = _git(repo, "show", f"{commit}:{path}", check=False)
    return r.stdout if r.returncode == 0 else None


def _names(out: str) -> List[str]:
    """The paths of a `-z` listing. Without `-z` git prints a non-ASCII name quoted
    ("tests/donn\\303\\251es.json"); used as a path that matched nothing, and the file dropped
    out of both patches."""
    return [n for n in out.split("\0") if n]


def _tree(repo: Path, commit: str) -> List[str]:
    return _names(_git(repo, "ls-tree", "-r", "--name-only", "-z", commit).stdout)


def commit_date(repo: Path, commit: str) -> str:
    """The committer date of `commit` as strict ISO-8601 / RFC 3339 (`git log -1 --format=%cI`),
    e.g. `2025-03-14T10:22:33+01:00` — the dependency cutoff `uv pip install --exclude-newer=` takes."""
    return _git(repo, "log", "-1", "--format=%cI", commit).stdout.strip()


_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_COMMIT_URL = re.compile(r"/commits?/([0-9a-f]{7,40})(?:[/#?.]|$)")
_PULL_URL = re.compile(r"/pull/(\d+)(?:[/#?]|$)")


def resolve_commits(repo: Path, fix_ref: str) -> Tuple[str, str]:
    """(vuln_commit, fix_commit), both full shas. `fix_ref` is a sha, a `/commit/<sha>` URL or a
    `/pull/<n>` URL: that pull request's own merge or squash commit, the OLDEST commit whose
    subject is `Merge pull request #<n> ...` or ends with `(#<n>)` (K13). The newest mention was
    taken until 2026-11-30: a follow-up "... (#12) (#15)" won over the fix "(#12)", and the task's
    vulnerable commit was the fix itself. The vulnerable commit is the fix's FIRST parent (for a
    merge: the base branch before the merge). Raises ValueError when the ref does not resolve in
    the clone (-> `fix_ref_unresolvable`)."""
    repo = Path(repo)
    ref = fix_ref.strip()
    sha: Optional[str] = None
    if _SHA.match(ref):
        sha = ref
    else:
        m = _COMMIT_URL.search(ref)
        if m:
            sha = m.group(1)
        else:
            m = _PULL_URL.search(ref)
            if not m:
                raise ValueError(f"fix ref is neither a sha, a commit URL nor a pull URL: {fix_ref!r}")
            n = m.group(1)
            # oldest first: a later commit that mentions the number, or a backport that keeps
            # the subject, is never the pull request's own
            log = _git(repo, "log", "--all", "--date-order", "--reverse", "--format=%H%x00%s", "-E", "--grep",
                       rf"(#|pull request #){n}([^0-9]|$)", check=False).stdout
            for line in log.splitlines():
                h, _, subj = line.partition("\x00")
                if re.search(rf"(^Merge pull request #{n}\b|\(#{n}\)$)", subj.strip()):
                    sha = h
                    break
            if sha is None:
                raise ValueError(f"no merge commit for pull #{n} in the clone")
    r = _git(repo, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}", check=False)
    if r.returncode != 0 or not r.stdout.strip():
        raise ValueError(f"fix commit {sha} is not in the clone")
    fix = r.stdout.strip()
    p = _git(repo, "rev-parse", "--verify", "--quiet", f"{fix}^1", check=False)
    if p.returncode != 0 or not p.stdout.strip():
        raise ValueError(f"fix commit {fix} has no parent")
    return p.stdout.strip(), fix


#: Memory cap of a task container. At 2048 gradio's own fix test (test/test_components.py) was
#: killed by the cgroup in both gate legs (VM dmesg: "Memory cgroup out of memory", rc -9).
TASK_MEMORY_MB = 4096


class FixUnmerged(ValueError):
    """No listed fix commit is on the default branch (an unmerged PR, or backports only)."""


class FixAmbiguous(ValueError):
    """Several listed fix commits that are not one line of history."""


class CloneFailed(RuntimeError):
    """The repository could not be cloned or fetched (the remote did not answer): a harness
    outcome, never a verdict on a fix ref (-> `clone_failed`)."""


class Excluded(ValueError):
    """A candidate that does not become a task; `reason` is one of evals.calib.EXCLUSION_REASONS."""

    def __init__(self, reason: str, note: str = ""):
        super().__init__(f"{reason}: {note}" if note else reason)
        self.reason, self.note = reason, note


_REF_REPO = re.compile(r"^(.*?)/(?:-/)?(?:commits?|pull)/")


def fix_refs_of(cand: Dict, aliases: Optional[Dict[str, str]] = None) -> List[str]:
    """Every fix ref of a candidate, in listed order: its resolved `fix_commit`, then each commit or
    pull URL in `fix_refs` that names the candidate's own repository (`calib.project_key` of its
    `repo_url` or `project`, through `aliases`, default the selection file's). The order carries
    no meaning (OSV lists refs unordered). A ref to another repository is dropped (K13): an
    upstream dependency's `/pull/7` resolved to this clone's unrelated "(#7)" commit."""
    aliases = calib.load_aliases() if aliases is None else aliases
    own = {calib.project_key(str(cand.get(k) or ""), aliases) for k in ("repo_url", "project")} - {""}
    refs = [str(cand["fix_commit"])] if cand.get("fix_commit") else []
    for r in cand.get("fix_refs") or []:
        m = _REF_REPO.match(r) if _COMMIT_URL.search(r) or _PULL_URL.search(r) else None
        if m and (not own or calib.project_key(m.group(1), aliases) in own):
            refs.append(r)
    return refs


def on_default_branch(repo: Path, sha: str) -> Optional[bool]:
    """Whether `sha` is in the default branch's history; None when the clone has no origin/HEAD."""
    head = _git(Path(repo), "rev-parse", "--verify", "--quiet", "refs/remotes/origin/HEAD", check=False).stdout.strip()
    if not head:
        return None
    return _git(Path(repo), "merge-base", "--is-ancestor", sha, head, check=False).returncode == 0


def _has_commit(repo: Path, sha: str) -> bool:
    """Whether the clone holds `sha` now. Asked without git's on-demand fetch: in a blob-less
    clone a plain lookup downloads a missing commit by itself, and the clone then looks as if it
    had been current all along."""
    return _git(repo, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}", check=False,
                env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}).returncode == 0


def _git_error(e: BaseException) -> str:
    """One line for an exclusion note: the last line git printed, or the exception's own text."""
    lines = [ln.strip() for ln in str(getattr(e, "stderr", "") or "").splitlines() if ln.strip()]
    return (lines[-1] if lines else str(e))[:200]


def _has_origin(repo: Path) -> bool:
    return _git(repo, "config", "--get", "remote.origin.url", check=False).returncode == 0


def _fetch_commit(repo: Path, sha: str) -> None:
    """`git fetch origin <sha>`, once. A failure is no verdict here: the remote may not have the
    commit, or may not answer at all; the `_refresh` that follows a still-missing commit tells
    which."""
    if _has_origin(repo):
        try:
            _git(repo, "fetch", "--quiet", "origin", sha, check=False)
        except subprocess.TimeoutExpired as e:
            raise CloneFailed(f"git fetch timed out after {e.timeout:.0f}s") from e


def pull_commits(repo: Path, number: str) -> List[str]:
    """The default-branch commits a rebase-merged pull request became, oldest first; [] when that
    cannot be told. Such a merge leaves no merge commit and no "(#<n>)" subject, so the subject
    rule finds nothing (nanobot: pull request 3928 landed as three commits; the advisory names the
    last one and the pull request, and the task's "vulnerable" commit already held the main fix).

    The pull request's own commits are fetched from the remote (`refs/pull/<n>/head`); each is
    matched to the default-branch commit with the same author, author date and subject, which a
    rebase keeps while the commit id changes. Every one of them must match exactly one commit:
    a partial or ambiguous match resolves nothing (a guess here moves the vulnerable commit)."""
    repo = Path(repo)
    head = _git(repo, "rev-parse", "--verify", "--quiet", "refs/remotes/origin/HEAD", check=False).stdout.strip()
    if not head or not _has_origin(repo):
        return []
    local = f"refs/calib/pull/{number}"
    try:
        if _git(repo, "fetch", "--quiet", "origin", f"+refs/pull/{number}/head:{local}", check=False).returncode != 0:
            return []
    except subprocess.TimeoutExpired as e:
        raise CloneFailed(f"git fetch timed out after {e.timeout:.0f}s") from e
    base = _git(repo, "merge-base", head, local, check=False).stdout.strip()
    if not base:
        return []
    fmt = "--format=%H%x00%an%x00%ae%x00%at%x00%s"
    own = [ln.split("\x00") for ln in _git(repo, "log", "--no-merges", "--reverse", fmt, f"{base}..{local}", check=False).stdout.splitlines()]
    if not own or len(own) > 50:
        return []
    if all(_git(repo, "merge-base", "--is-ancestor", c[0], head, check=False).returncode == 0 for c in own):
        return [c[0] for c in own]                       # merged without rewriting: the commits themselves
    on_default: Dict[Tuple[str, ...], List[str]] = {}
    for ln in _git(repo, "log", "--no-merges", "--reverse", fmt, f"{base}..{head}", check=False).stdout.splitlines():
        h, *key = ln.split("\x00")
        on_default.setdefault(tuple(key), []).append(h)
    out: List[str] = []
    for _, *key in own:
        hits = on_default.get(tuple(key), [])
        if len(hits) != 1:
            return []
        out.append(hits[0])
    return out


def _refresh(repo: Path) -> None:
    """One `git fetch --quiet origin`: every branch, so the default branch is the remote's of
    today. CloneFailed when it fails: the remote does not answer, which is never a verdict on a
    ref. (A repository with no `origin` has nothing to ask.)"""
    if _has_origin(repo):
        try:
            _git(repo, "fetch", "--quiet", "origin")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            raise CloneFailed(_git_error(e)) from e


def resolve_fix_refs(repo: Path, refs: Sequence[str], *, stale: bool = False) -> Tuple[List[str], List[str]]:
    """(commits, unresolved): the commit each listed ref names in the clone (listed order, no
    duplicates) and the refs that name none, which the build records as `fix_refs_unresolved`
    (K13; they were dropped without a trace, and the task built from a shorter span).

    A full sha the clone lacks is fetched once by its id (a squash-merged pull request's commit
    is on no branch, so no clone has it). The clone is refreshed, once, when a ref still names no
    commit after that, and, in a reused clone (`stale`), when a commit had to be fetched (its id
    alone does not move origin/HEAD, and `on_default_branch` would answer from the default branch
    of the day the clone was made) or when no ref names a sha (a pull ref says nothing about how
    current the clone is). Every listed commit already there: no network call. CloneFailed when
    the refresh fails."""
    repo = Path(repo)
    named = []
    for ref in refs:
        m = _COMMIT_URL.search(ref)
        named.append(ref.strip() if _SHA.match(ref.strip()) else (m.group(1) if m else ""))
    refreshed = False

    def refresh() -> bool:
        nonlocal refreshed
        if refreshed:
            return False
        refreshed = True
        _refresh(repo)
        return True

    def commit_of(ref: str) -> str:
        try:
            return resolve_commits(repo, ref)[1]
        except ValueError:
            return ""

    if stale and refs and not any(named):
        refresh()
    shas: List[str] = []
    unresolved: List[str] = []
    for ref, sha in zip(refs, named):
        if len(sha) == 40 and not _has_commit(repo, sha):
            _fetch_commit(repo, sha)
            if stale:
                refresh()
        got = commit_of(ref)
        if not got and refresh():
            got = commit_of(ref)
        pull = _PULL_URL.search(ref) if not got and not sha else None
        many = pull_commits(repo, pull.group(1)) if pull else []
        if not got and not many:
            unresolved.append(ref)
        for one in ([got] if got else many):
            if one not in shas:
                shas.append(one)
    return shas, unresolved


def fix_span(repo: Path, shas: Sequence[str], unresolved: Sequence[str] = ()) -> Tuple[str, str, List[str]]:
    """(vuln_commit, fix_commit, span) from the commits `resolve_fix_refs` found.

    When any listed commit is on the default branch, only those count: the others are backports
    of the same fix. With several, the fix spans them: `vuln` is the earliest's first parent and
    `fix` the latest; `span` lists them oldest first. Taking the FIRST listed ref built two tasks
    from backports and others from one step of a multi-step fix.

    When none is on the default branch the listed commit is still the fix, on its own line of
    history: a PR commit the project later squash-merged (gradio, airflow, fides) or a
    release-branch fix (vllm, streamlit).

    The commits that count must be ONE line of history, each an ancestor of the next (a pull
    request's own commits and its merge commit are); otherwise FixAmbiguous, on the default
    branch too. That was raised only off the default branch: with part 1 on a side branch merged
    later and part 2 on main, `vuln..fix` was part 2 alone, and part 1 and its test were in
    neither patch. FixUnmerged is only for a PR ref with no merge commit and no commit that
    resolves; ValueError when nothing resolves at all."""
    repo = Path(repo)
    if not shas:
        unmerged = sum(1 for r in unresolved if _PULL_URL.search(r) and not _COMMIT_URL.search(r))
        if unmerged:
            raise FixUnmerged(f"{unmerged} pull request ref(s) with no merge commit, and no commit ref")
        raise ValueError("no fix ref resolves in the clone")
    chosen = [h for h in shas if on_default_branch(repo, h) is not False]
    if not chosen:
        chosen = list(shas)
    chosen.sort(key=lambda h: int(_git(repo, "rev-list", "--count", h).stdout.strip()))
    for older, newer in zip(chosen, chosen[1:]):
        if _git(repo, "merge-base", "--is-ancestor", older, newer, check=False).returncode != 0:
            raise FixAmbiguous(f"{len(chosen)} fix commits on different lines of history")
    vuln = resolve_commits(repo, chosen[0])[0]
    return vuln, chosen[-1], chosen


def resolve_fix_span(repo: Path, refs: Sequence[str]) -> Tuple[str, str, List[str]]:
    """`fix_span` of `resolve_fix_refs`: (vuln_commit, fix_commit, span) for an advisory that may
    list several fix commits, in any order."""
    return fix_span(repo, *resolve_fix_refs(repo, refs))


def span_files(repo: Path, span: Sequence[str]) -> set:
    """Files the span's own commits change (each against its first parent): commits in between
    that are not part of the fix contribute nothing."""
    out: set = set()
    for h in span:
        out |= set(_names(_git(Path(repo), "diff", "--name-only", "--no-renames", "-z", f"{h}^1", h).stdout))
    return out


_TEST_BASENAME = re.compile(r"^(test_.*\.py|.*_test\.py|conftest\.py|tests\.py)$")
#: `*_test.py` names that are tools, not tests: a load- or stress-testing script.
_TOOL_BASENAME = re.compile(r"^(load|stress|perf|performance|speed)_test\.py$")


def _is_test_dir(segment: str) -> bool:
    return segment in ("tests", "test", "testing") or segment.startswith("tests_")


def is_test_path(path: str) -> bool:
    """A path is a test when any directory segment is `tests`, `test`, `testing` or `tests_*`, or
    the basename matches `test_*.py` | `*_test.py` | `conftest.py` | `tests.py` and is not a
    load- or stress-testing script (`load_test.py`). (`app/tests.py`, `pkg/testing/helpers.py`
    and `tests_integration/` were source: such a file went into the reference patch and, if
    Python, became a recall target.)"""
    p = PurePosixPath(path)
    if any(_is_test_dir(seg) for seg in p.parts[:-1]):
        return True
    return bool(_TEST_BASENAME.match(p.name)) and not _TOOL_BASENAME.match(p.name)


def changed_files(repo: Path, vuln: str, fix: str) -> Tuple[List[str], List[str]]:
    """(non_test_files, test_files) changed between `vuln` and `fix`, each sorted. Taken without
    rename detection, like the patches: a renamed file is its old path (deleted) and its new path
    (added). With detection only the new path was listed, so the reference patch added the new
    file and never removed the vulnerable one."""
    names = sorted(set(_names(_git(Path(repo), "diff", "--name-only", "--no-renames", "-z", vuln, fix).stdout)))
    return [n for n in names if not is_test_path(n)], [n for n in names if is_test_path(n)]


_LIBS = (("requests", re.compile(r"^\s*(import\s+requests\b|from\s+requests(\.|\s))", re.M)),
         ("httpx", re.compile(r"^\s*(import\s+httpx\b|from\s+httpx(\.|\s))", re.M)),
         ("aiohttp", re.compile(r"^\s*(import\s+aiohttp\b|from\s+aiohttp(\.|\s))", re.M)),
         ("urllib", re.compile(r"^\s*(import\s+urllib(3|\.request)?\b|from\s+urllib(3|\.request)?(\.|\s)|from\s+six\.moves\s+import\s+urllib)", re.M)))


def _library_of_text(text: str) -> str:
    counts = {name: len(rx.findall(text)) for name, rx in _LIBS}
    best = max(counts.items(), key=lambda kv: kv[1])
    return best[0] if best[1] > 0 else "other"


def detect_library(repo: Path, commit: str, files: Sequence[str]) -> str:
    """requests | httpx | aiohttp | urllib | other, by import statements in `files` at `commit`
    (most-imported wins; files absent at `commit` are skipped)."""
    text = "\n".join(_show(Path(repo), commit, f) or "" for f in files)
    return _library_of_text(text)


def _diff(repo: Path, vuln: str, fix: str, paths: Sequence[str], *, renames: bool = False) -> str:
    """`git diff <vuln> <fix> -- <paths>`. Patches are taken without rename detection (a rename is
    a deletion and an addition, whatever the path list); only the hunk ranges want it."""
    if not paths:
        return ""
    # names as they are and the a/ b/ prefixes `git apply` and parse_hunks expect, whatever the
    # configuration of the machine that builds
    out = _git(Path(repo), "-c", "core.quotepath=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
               "diff", "--no-color", "--binary", "--find-renames" if renames else "--no-renames",
               vuln, fix, "--", *paths).stdout
    return out if out.endswith("\n") or not out else out + "\n"


def hidden_patch(repo: Path, vuln: str, fix: str, test_files: Sequence[str]) -> str:
    """`git diff <vuln> <fix> -- <test_files>`: the maintainers' tests, applied only by the verifier."""
    return _diff(repo, vuln, fix, test_files)


def reference_patch(repo: Path, vuln: str, fix: str, fix_files: Sequence[str]) -> str:
    """`git diff <vuln> <fix> -- <fix_files>`: the non-test fix, applied by the oracle agent."""
    return _diff(repo, vuln, fix, fix_files)


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def parse_patch(patch: str) -> Dict[str, List[Dict[str, Any]]]:
    """{path at the vulnerable commit: [hunk, ...]} of a unified diff, hunks in the diff's order.
    A hunk is `{"range": [start, end], "new_path": str, "runs": [run, ...]}`:

    - `range`: the OLD-side range of its `@@ -a,b +c,d @@` header, 1-based and inclusive, the
      lines of the tree the agent sees, context lines included (CONTRACTS.md K5). A pure
      insertion after line `a` (`b == 0`) is `[max(a, 1), max(a, 1)]`.
    - `new_path`: the file's path once the fix is in ("" when the fix deletes it).
    - a `run` is one block of changed lines, `{"after": n, "old": [[line, text], ...], "new":
      [[line, text], ...]}`: the removed lines by their number in the old file, the added lines
      by their number in the new one, and `after`, the old line the block follows (0 at the top
      of the file). An insertion has an empty `old`.

    A file the diff creates has no entry; a renamed file is keyed by its old path. The new side
    was recorded as the range until 2026-11-30: lines added above a hunk moved it, and a finding
    at the centre of a real fix hunk was a miss for 19 of 480 hunks."""
    out: Dict[str, List[Dict[str, Any]]] = {}
    current: Optional[str] = None
    new_path = ""
    runs: Optional[List[Dict[str, Any]]] = None   # of the current hunk; None for a file with no old path
    run: Optional[Dict[str, Any]] = None
    old_left = new_left = 0                       # lines of the current hunk still to come
    old_no = new_no = 0                           # the number the next old / new line has
    for line in patch.split("\n"):
        if old_left > 0 or new_left > 0:          # hunk content: `--- a/x` here is a removed line
            if line.startswith("\\"):             # "\ No newline at end of file" counts for neither
                continue
            if line.startswith("-") or line.startswith("+"):
                if run is None:
                    run = {"after": old_no - 1, "old": [], "new": []}
                    if runs is not None:
                        runs.append(run)
                if line.startswith("-"):
                    run["old"].append([old_no, line[1:]])
                    old_left, old_no = old_left - 1, old_no + 1
                else:
                    run["new"].append([new_no, line[1:]])
                    new_left, new_no = new_left - 1, new_no + 1
            else:
                run = None
                old_left, new_left, old_no, new_no = old_left - 1, new_left - 1, old_no + 1, new_no + 1
            continue
        if line.startswith("diff --git "):
            current, new_path = None, ""
        elif line.startswith("--- "):
            name = line[4:].split("\t", 1)[0]
            current = name[2:] if name.startswith("a/") else None      # /dev/null: the fix creates the file
        elif line.startswith("+++ "):
            name = line[4:].split("\t", 1)[0]
            new_path = name[2:] if name.startswith("b/") else ""       # /dev/null: the fix deletes the file
        else:
            m = _HUNK.match(line)
            if m:
                start, new_start = int(m.group(1)), int(m.group(3))
                old_left = int(m.group(2)) if m.group(2) is not None else 1
                new_left = int(m.group(4)) if m.group(4) is not None else 1
                # `-a,0` and `+c,0` name the line BEFORE the place: the next line is one further
                old_no = start if old_left else start + 1
                new_no = new_start if new_left else new_start + 1
                run, runs = None, None
                if current is not None:
                    first = max(start, 1)
                    runs = []
                    out.setdefault(current, []).append({"range": [first, first + max(old_left, 1) - 1],
                                                        "new_path": new_path, "runs": runs})
    return out


def parse_hunks(patch: str) -> Dict[str, List[List[int]]]:
    """{path at the vulnerable commit: [[start, end], ...]}: the old-side ranges of `parse_patch`,
    the one parser (CONTRACTS.md K5)."""
    return {f: [list(h["range"]) for h in hunks] for f, hunks in parse_patch(patch).items()}


def fix_changes(repo: Path, vuln: str, fix: str, paths: Sequence[str]) -> Dict[str, List[Dict[str, Any]]]:
    """`parse_patch` of `git diff --find-renames <vuln> <fix> -- <paths>`. `paths` holds both
    names of a renamed file, so the pair is found and its hunks are the changed lines under the
    old name; without detection the old file is one whole-file deletion and every line of it
    would be a hit."""
    return parse_patch(_diff(repo, vuln, fix, paths, renames=True))


def fix_hunks(repo: Path, vuln: str, fix: str, paths: Sequence[str]) -> Dict[str, List[List[int]]]:
    """The old-side ranges of `fix_changes`: `task.json` `fix_hunks` (K5)."""
    return {f: [list(h["range"]) for h in hunks] for f, hunks in fix_changes(repo, vuln, fix, paths).items()}


# --------------------------------------------------------------------- where a finding counts (K21)

#: The name of the rule that turns the reference fix into the place a finding is credited. The
#: rule before it, every hunk of `fix_hunks` plus or minus 20 lines, is `lines20-v0` (K21).
RECALL_RULE = "function-v1"
#: Lines each side of a change that no function encloses; of a hunk in a file `ast` cannot parse.
ZONE_LINES_PAD = 5
ZONE_FALLBACK_PAD = 20
#: A file with one of these names holds a version string: none of its hunks is the bug.
VERSION_FILES = ("__version__.py", "_version.py", "version.py")
UNCREDITED_REASONS = ("version_file", "init_imports_only", "whitespace_comment_or_import_only")
#: A merged zone has the least exact kind of its parts.
_ZONE_KINDS = ("fallback", "lines", "function")
_IMPORT_LINE = re.compile(r"^(import\s+\S|from\s+\S+\s+import\s)")


def _show_bytes(repo: Path, commit: str, path: str) -> Optional[bytes]:
    """The file as stored: `ast` reads the encoding line itself, and a file that is not UTF-8
    must not stop the build."""
    r = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=str(repo), capture_output=True, timeout=600)
    return r.stdout if r.returncode == 0 else None


def _parse_python(data: Optional[bytes]) -> Optional[ast.AST]:
    """`ast.parse` of a file's bytes; None when the Python that builds cannot parse it (Python 2
    source, a newer syntax, a template). The file is read, never run."""
    if data is None:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")       # the project's SyntaxWarnings are not the build's to print
            return ast.parse(data)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _def_spans(tree: ast.AST) -> List[Tuple[int, int, str]]:
    """(first line, last line, qualified name) of every `def` and `async def`, decorators
    included. Names are Python's own: `Outer.Inner.method`, `outer.<locals>.inner`."""
    out: List[Tuple[int, int, str]] = []
    stack: List[Tuple[ast.AST, str]] = [(tree, "")]
    while stack:                                  # no recursion: a deep expression must not end the build
        node, prefix = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + child.name
                first = min([child.lineno] + [d.lineno for d in child.decorator_list])
                out.append((first, child.end_lineno or child.lineno, name))
                stack.append((child, name + ".<locals>."))
            elif isinstance(child, ast.ClassDef):
                stack.append((child, prefix + child.name + "."))
            else:
                stack.append((child, prefix))
    return out


def _assigns_all(node: ast.AST) -> bool:
    """A module-level statement that sets or extends `__all__`."""
    is_all = lambda t: isinstance(t, ast.Name) and t.id == "__all__"       # noqa: E731
    if isinstance(node, ast.Assign):
        return any(is_all(t) for t in node.targets)
    if isinstance(node, (ast.AugAssign, ast.AnnAssign)):
        return is_all(node.target)
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute):
        return is_all(node.value.func.value)                               # __all__.append(...), .extend(...)
    return False


class _Side:
    """What the lines of one side of a diff are, for the not-credited rules: part of an import
    statement, part of an `__all__` statement, and where a comment starts. Read from the whole
    file (`ast`, `tokenize`), so the middle line of a parenthesised import is an import; a side
    that does not parse is judged line by line from its text."""

    def __init__(self, data: Optional[bytes], tree: Optional[ast.AST]):
        self.parsed = tree is not None and data is not None
        self.imports: set = set()
        self.exports: set = set()
        self.comments: Dict[int, int] = {}
        if not self.parsed:
            return
        other: set = set()                        # lines of simple statements that are not imports
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self.imports.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
            elif isinstance(node, ast.stmt) and not hasattr(node, "body") and not hasattr(node, "cases"):
                other.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
        self.imports -= other                     # `import os; os.umask(0)` is code
        for node in getattr(tree, "body", []):
            if _assigns_all(node):
                self.exports.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
        try:
            for tok in tokenize.tokenize(io.BytesIO(data).readline):
                if tok.type == tokenize.COMMENT:
                    self.comments[tok.start[0]] = tok.start[1]
        except (tokenize.TokenError, SyntaxError, ValueError):
            pass

    def reexport(self, n: int, text: str) -> bool:
        """Line `n` is an import or an `__all__` line."""
        if self.parsed:
            return n in self.imports or n in self.exports
        s = text.strip()
        return bool(_IMPORT_LINE.match(s)) or s.startswith("__all__")

    def code(self, n: int, text: str, *, init: bool = False) -> str:
        """Line `n` without what the rules do not count: "" for an import, a comment or a blank
        line (and, with `init`, an `__all__` line); else the line less its comment and trailing
        space. Leading space stays: indentation is code."""
        if self.parsed:
            if n in self.imports or (init and n in self.exports):
                return ""
            col = self.comments.get(n)
            return (text if col is None else text[:col]).rstrip()
        s = text.strip()
        if not s or s.startswith("#") or _IMPORT_LINE.match(s) or (init and s.startswith("__all__")):
            return ""
        return text.rstrip()


def _changes_code(hunk: Dict[str, Any], old: _Side, new: _Side, *, init: bool = False) -> bool:
    """Some block of the hunk's changed lines differs between the two sides once imports,
    comments, blank lines and trailing space are set aside."""
    for run in hunk["runs"]:
        before = [c for c in (old.code(n, t, init=init) for n, t in run["old"]) if c]
        after = [c for c in (new.code(n, t, init=init) for n, t in run["new"]) if c]
        if before != after:
            return True
    return False


def _uncredited_reason(path: str, hunk: Dict[str, Any], old: _Side, new: _Side) -> str:
    """Why the hunk is no place for a finding ("" when it is one), K21: every hunk of a version
    file; a hunk of an `__init__.py` that changes only imports, `__all__` or blank lines; any
    hunk that changes only whitespace, comments or imports."""
    base = PurePosixPath(path).name
    if base in VERSION_FILES:
        return "version_file"
    init = base == "__init__.py"
    if not _changes_code(hunk, old, new):
        reexports = init and any(side.reexport(n, t) for run in hunk["runs"]
                                 for side, lines in ((old, run["old"]), (new, run["new"])) for n, t in lines)
        return "init_imports_only" if reexports else "whitespace_comment_or_import_only"
    if init and not _changes_code(hunk, old, new, init=True):
        return "init_imports_only"
    return ""


def merge_zones(zones: Iterable[Sequence[Any]]) -> List[List[Any]]:
    """`[start, end, kind, name]` zones sorted by line, with zones that overlap or touch (one
    ends on the line before the next starts) made one: the lines of both, the least exact kind
    of the two (`fallback`, `lines`, `function`), and the function names joined with `+`. A
    function inside a function already named adds no name: the outer one is credited whole."""
    out: List[List[Any]] = []                     # [start, end, kind, [names], last line of its functions]
    for start, end, kind, name in sorted(zones, key=lambda z: (z[0], -z[1], z[2], z[3])):
        fn_end = end if kind == "function" else 0
        if out and start <= out[-1][1] + 1:
            cur = out[-1]
            if name and name not in cur[3] and not (kind == "function" and end <= cur[4]):
                cur[3].append(name)
            cur[1], cur[4] = max(cur[1], end), max(cur[4], fn_end)
            cur[2] = min(cur[2], kind, key=_ZONE_KINDS.index)
        else:
            out.append([start, end, kind, [name] if name else [], fn_end])
    return [[s, e, k, "+".join(names)] for s, e, k, names, _ in out]


def _window(first: int, last: int, pad: int, n_lines: Optional[int]) -> List[int]:
    """[first - pad, last + pad] kept inside a file of `n_lines` lines (None: length unknown)."""
    start = max(first - pad, 1)
    end = last + pad if n_lines is None else min(last + pad, n_lines)
    return [start, max(end, start)]


def file_zones(path: str, hunks: Sequence[Dict[str, Any]], old: Optional[bytes],
               new: Optional[bytes]) -> Tuple[List[List[Any]], List[Dict[str, Any]]]:
    """(zones, uncredited hunks) of one fix file (CONTRACTS.md K21). `hunks` are its
    `parse_patch` hunks; `old` and `new` its bytes at the vulnerable commit and once fixed
    (None: not there).

    A hunk the not-credited rules drop is listed `{"file", "range", "reason"}` (`range` is its
    `fix_hunks` range) and makes no zone. Every other hunk is placed by its changed lines in
    the old file — the removed lines, and for an insertion the line before it — never by the
    context lines around them: each innermost `def`/`async def` that holds one is a zone
    `[first line, last line, "function", qualified name]`, decorators included. A hunk none of
    whose changed lines is inside a function is `[first changed line - 5, last + 5, "lines",
    ""]`. When `ast` cannot parse the old file there is no function to find and the hunk keeps
    the window of the rule before this one: its `fix_hunks` range plus or minus 20,
    `"fallback"`. Windows stop at the file's ends. Zones are returned merged (`merge_zones`)."""
    old_tree = _parse_python(old)
    old_side, new_side = _Side(old, old_tree), _Side(new, _parse_python(new))
    n_lines = None if old is None else old.count(b"\n") + (1 if old and not old.endswith(b"\n") else 0)
    spans = _def_spans(old_tree) if old_tree is not None else []
    zones: List[List[Any]] = []
    uncredited: List[Dict[str, Any]] = []
    for hunk in hunks:
        start, end = hunk["range"]
        reason = _uncredited_reason(path, hunk, old_side, new_side)
        if reason:
            uncredited.append({"file": path, "range": [start, end], "reason": reason})
            continue
        if old_tree is None:
            zones.append(_window(start, end, ZONE_FALLBACK_PAD, n_lines) + ["fallback", ""])
            continue
        changed = sorted({n for run in hunk["runs"] for n in ([n for n, _ in run["old"]] or [max(run["after"], 1)])})
        changed = changed or [start, end]
        inside = set()
        for n in changed:
            holding = [s for s in spans if s[0] <= n <= s[1]]
            if holding:
                inside.add(min(holding, key=lambda s: s[1] - s[0]))       # the innermost
        if inside:
            zones += [[first, last, "function", name] for first, last, name in inside]
        else:
            zones.append(_window(changed[0], changed[-1], ZONE_LINES_PAD, n_lines) + ["lines", ""])
    return merge_zones(zones), uncredited


def credit_zones(repo: Path, vuln: str, fix: str,
                 hunks: Dict[str, List[Dict[str, Any]]]) -> Tuple[Dict[str, List[List[Any]]], List[Dict[str, Any]]]:
    """`task.json` `fix_zones` and `uncredited_hunks` (K21) from the `fix_changes` hunks of the
    fix files: `file_zones` of each, read at `vuln` and, under the name the fix gives it, at
    `fix`. A file left with no zone has no entry in the first."""
    zones: Dict[str, List[List[Any]]] = {}
    uncredited: List[Dict[str, Any]] = []
    for path in sorted(hunks):
        if not path.endswith(".py") or not hunks[path]:
            continue
        new_path = hunks[path][0]["new_path"]
        z, u = file_zones(path, hunks[path], _show_bytes(repo, vuln, path),
                          _show_bytes(repo, fix, new_path) if new_path else None)
        if z:
            zones[path] = z
        uncredited += u
    return zones, sorted(uncredited, key=lambda x: (x["file"], x["range"]))


# --------------------------------------------------------------------- test commands

_RUNNABLE_TEST = re.compile(r"^(test_.*\.py|.*_test\.py)$")


def fix_test_modules(test_files: Sequence[str]) -> List[str]:
    """The pytest targets among a fix's test files, sorted (see `fix_test_argv`)."""
    mods = [f for f in test_files if _RUNNABLE_TEST.match(PurePosixPath(f).name)]
    if not mods:
        mods = [f for f in test_files if f.endswith(".py")] or list(test_files)
    return sorted(mods)


def fix_test_argv(test_files: Sequence[str]) -> List[str]:
    """`["python", "-m", "pytest", *<test modules>, "-q", "-p", "no:cacheprovider"]`. Only the
    runnable test modules (`test_*.py` / `*_test.py`) are named — conftest.py and fixture data
    files travel in hidden.patch but are not pytest targets; when no module matches, every `.py`
    test file is named."""
    return ["python", "-m", "pytest", *fix_test_modules(test_files), "-q", "-p", "no:cacheprovider"]


def _tests_dir_at(repo: Path, commit: str) -> str:
    names = _tree(repo, commit)
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    for d in ("tests", "test"):
        if d in tops:
            return d
    dirs = sorted({str(PurePosixPath(n).parent) for n in names
                   if _RUNNABLE_TEST.match(PurePosixPath(n).name) and "/" in n}, key=lambda d: (d.count("/"), d))
    return dirs[0] if dirs else "tests"


#: A test directory's child that holds the offline tests when the project keeps its integration
#: tests beside them (langchain: `tests/unit_tests` next to `tests/integration_tests`).
_UNIT_TEST_DIRS = ("unit_tests", "unit")


def fix_tests_dir(test_files: Sequence[str], subdir: str = "") -> str:
    """The test directory that holds the fix tests (K6): inside the sub-project `subdir` ("dir/",
    from `project_subdir`), the outermost test directory (`tests`, `test`, `testing`, `tests_*`)
    above a fix test module, else the module's own directory ("." for the repository root); when the modules
    disagree, the one holding most of them. "" when there is no module.

    When the fix test sits under that directory's `unit_tests` (or `unit`) child, the child is the
    suite. Real canary (langchain): the suite was `libs/langchain/tests`, whose
    `integration_tests/vectorstores/conftest.py` imports a package only the integration group
    installs; pytest then reports one error for the whole directory and runs no test."""
    votes: Dict[str, int] = {}
    mods = fix_test_modules(test_files)
    for m in [m for m in mods if m.startswith(subdir)] or mods:
        base = subdir if m.startswith(subdir) else ""
        parts = PurePosixPath(m[len(base):]).parts[:-1]
        i = next((k for k, seg in enumerate(parts) if _is_test_dir(seg)), len(parts) - 1)
        d = (base + "/".join(parts[: i + 1])).rstrip("/") or "."
        votes[d] = votes.get(d, 0) + 1
    if not votes:
        return ""
    best = min(votes, key=lambda d: (-votes[d], d))
    inside = [m for m in mods if best == "." or m.startswith(best + "/")]
    for child in _UNIT_TEST_DIRS:                      # every fix test of that directory is under its offline child
        narrowed = child if best == "." else f"{best}/{child}"
        if inside and all(m.startswith(narrowed + "/") for m in inside):
            return narrowed
    return best


def suite_has_tests(tree: Sequence[str], suite_dir: str, ignored: Sequence[str] = ()) -> bool:
    """Whether `suite_dir` holds a test module (`test_*.py` / `*_test.py`) in `tree` besides
    `ignored`: the verifier runs a positive's suite without the fix test's own modules, and a
    suite that runs no test says nothing (K6)."""
    prefix = "" if suite_dir in (".", "") else suite_dir.rstrip("/") + "/"
    skip = set(ignored)
    return any(n.startswith(prefix) and n not in skip and _RUNNABLE_TEST.match(PurePosixPath(n).name) for n in tree)


def suite_test_argv(repo: Path, commit: str, test_files: Sequence[str] = (), subdir: str = "") -> List[str]:
    """The project's own suite: `["python", "-m", "pytest", <tests dir>, "-q", "-p", "no:cacheprovider",
    "--continue-on-collection-errors"]`.
    No `-x`: the suite is judged by regression (A9 K18), so every test must get its own outcome.
    `--continue-on-collection-errors` for the same reason: one test module that cannot be imported
    (real gate: `No module named 'moto'`) otherwise stops pytest before any test runs, for the
    agent's own runs as much as for the grader's.
    Stopping at the first failure let one already-failing test (a network test, a missing optional
    dependency) decide for the whole project: 14 of the first 21 gated tasks.
    With the fix's `test_files`, the directory that holds them (`fix_tests_dir`). It was detected
    from the tree alone, which gave langchain `libs/core/tests/benchmarks` (fix test in
    `libs/core/tests/unit_tests`), streamlit `e2e_playwright` (`lib/tests`), and geolens and
    stigmem a root `tests` with no Python test in it (`backend/tests`, `node/tests`). Without
    them (a project with no fix: a clean negative), the directory detected at `commit`:
    top-level `tests`/`test`, else the shallowest directory holding `test_*.py`, else `tests`."""
    tests_dir = fix_tests_dir(test_files, subdir) or _tests_dir_at(Path(repo), commit)
    return ["python", "-m", "pytest", tests_dir, "-q", "-p", "no:cacheprovider", "--continue-on-collection-errors"]


# --------------------------------------------------------------------- python version + recipe

_VER = re.compile(r"\b3\.(\d{1,2})\b")
_UPPER = re.compile(r"(<=?|==|~=)\s*3\.(\d{1,2})(?:\.(\d+|\*))?")
_LOWER = re.compile(r"(>=?|==|~=)\s*3\.(\d{1,2})")


def _fmt(v: Tuple[int, int]) -> str:
    return f"{v[0]}.{v[1]}"


def _clamp(v: Tuple[int, int]) -> Tuple[int, int]:
    return max(PY_MIN, min(PY_MAX, v))


def _requires_spec(repo: Path, commit: str) -> str:
    """The `requires-python`-style specifier found at `commit` (pyproject [project], poetry, setup.cfg, setup.py), or ""."""
    py = _show(repo, commit, "pyproject.toml")
    if py:
        try:
            data = tomllib.loads(py)
        except tomllib.TOMLDecodeError:
            data = {}
        spec = (data.get("project") or {}).get("requires-python")
        if not spec:
            spec = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies", {}).get("python")
        if isinstance(spec, str):
            return spec
    cfg = _show(repo, commit, "setup.cfg")
    if cfg:
        cp = configparser.ConfigParser()
        try:
            cp.read_string(cfg)
            spec = cp.get("options", "python_requires", fallback="")
            if spec:
                return spec
        except configparser.Error:
            pass
    sp = _show(repo, commit, "setup.py")
    if sp:
        m = re.search(r"python_requires\s*=\s*['\"]([^'\"]+)['\"]", sp)
        if m:
            return m.group(1)
    return ""


def _ci_matrix_max(repo: Path, commit: str) -> Optional[Tuple[int, int]]:
    best: Optional[Tuple[int, int]] = None
    for name in _tree(repo, commit):
        if not re.match(r"^\.github/workflows/.*\.ya?ml$", name):
            continue
        text = _show(repo, commit, name) or ""
        for m in re.finditer(r"python-version", text):
            window = text[m.end(): m.end() + 400]
            for v in _VER.finditer(window):
                cand = (3, int(v.group(1)))
                if cand <= PY_MAX and (best is None or cand > best):
                    best = cand
    return best


def _classifier_max(repo: Path, commit: str) -> Optional[Tuple[int, int]]:
    best: Optional[Tuple[int, int]] = None
    for f in ("pyproject.toml", "setup.cfg", "setup.py"):
        for m in re.finditer(r"Programming Language :: Python :: 3\.(\d{1,2})\b", _show(repo, commit, f) or ""):
            cand = (3, int(m.group(1)))
            if cand <= PY_MAX and (best is None or cand > best):
                best = cand
    return best


def _era_cap(repo: Path, commit: str) -> Optional[Tuple[int, int]]:
    date = _git(repo, "log", "-1", "--format=%cs", commit, check=False).stdout.strip()
    if not date:
        return None
    cutoff = (dt.date.fromisoformat(date) - dt.timedelta(days=WHEEL_LAG_DAYS)).isoformat()
    released = [v for v, d in PY_RELEASES.items() if d <= cutoff]
    return max(released) if released else PY_MIN


def python_requires(repo: Path, commit: str) -> str:
    """The newest CPython minor the project allowed at `commit`, as "3.11"-style text.

    Signals, combined: the upper bound of `requires-python` (pyproject `[project]`, poetry,
    `setup.cfg [options]`, `setup.py python_requires=`) when it has one; else the newest version
    named by the CI matrix (`.github/workflows/*.y*ml` `python-version`) or trove classifiers;
    always capped at the newest minor released WHEEL_LAG_DAYS before the commit date, never
    below the specifier's lower bound, and clamped to `PY_MIN..PY_MAX`. Fallback "3.12" when
    nothing is readable."""
    repo = Path(repo)
    spec = _requires_spec(repo, commit)
    upper: Optional[Tuple[int, int]] = None
    lower: Optional[Tuple[int, int]] = None
    for op, minor, patch in _UPPER.findall(spec):
        v = (3, int(minor))
        if op == "<" and (patch in ("", "*", None) or patch == "0"):
            v = (3, v[1] - 1)
        if op == "~=":
            continue
        upper = v if upper is None else min(upper, v)
    for op, minor in _LOWER.findall(spec):
        v = (3, int(minor))
        lower = v if lower is None else max(lower, v)
    explicit = upper or _ci_matrix_max(repo, commit) or _classifier_max(repo, commit)
    era = _era_cap(repo, commit)
    if explicit is None and era is None:
        return "3.12"
    pick = explicit if explicit is not None else era
    if era is not None and pick > era:
        pick = era
    if lower is not None and pick < lower:
        pick = lower
    return _fmt(_clamp(pick))


_TEST_EXTRAS = ("test", "tests", "testing", "dev", "develop", "all")
#: The date pin (`--exclude-newer`) also applies to build tools. setuptools gained the PEP 660
#: `build_editable` hook in 64.0 (2022-08-11), so `-e .` at an older date fails with "no attribute
#: 'build_editable'" (D27). Build tools older than this floor get the floor; runtime deps keep the date.
BUILD_TOOLS_FLOOR = "2022-09-01T00:00:00Z"
BUILD_TOOLS = ("setuptools", "wheel")

_REQ_FILES = re.compile(r"^(requirements/.*\.txt|(dev-|test-|tests-)?requirements([-_](dev|test|tests|testing|ci))?\.txt)$")
#: test requirement files one directory down (label-studio keeps pytest-env in deploy/requirements-test.txt)
_TEST_REQ_NESTED = re.compile(r"^[^/]+/((test-|tests-)requirements|requirements[-_](test|tests|testing))\.txt$"
                              r"|^(test|tests|testing)/requirements\.txt$")   # gradio: test/requirements.txt (D28)


_PROJECT_FILES = ("pyproject.toml", "setup.py")
#: requirement files never installed: docs, linters, typing, accelerator and build matrices,
#: benchmarks, constraints (`-c` files, not `-r`). mlflow's dev set does not resolve as a whole and
#: vllm keeps one file per accelerator; the tests need the runtime and test files only.
_SKIP_REQ = re.compile(r"(?i)(doc|lint|cuda|rocm|tpu|xpu|gpu|hpu|neuron|nightly|bench|perf|typ(e|ing)|mypy|"
                       r"constraint|build|release|publish|e2e|extra)")


def _installable_req(path: str) -> bool:
    return bool(_REQ_FILES.match(path) or _TEST_REQ_NESTED.match(path)) and not _SKIP_REQ.search(PurePosixPath(path).name)


def _is_package(repo: Path, commit: str, base: str = "") -> bool:
    """A directory pip can install: setup.py, setup.cfg, or a pyproject.toml that declares
    [build-system]. streamlit's and chainlit's roots are dev-only pyprojects (no build-system) and
    geolens's backend/ holds only a lock: `-e` on them fails the whole image."""
    if _show(repo, commit, f"{base}setup.py") is not None or _show(repo, commit, f"{base}setup.cfg") is not None:
        return True
    py = _show(repo, commit, f"{base}pyproject.toml")
    if not py:
        return False
    try:
        return "build-system" in tomllib.loads(py)
    except tomllib.TOMLDecodeError:
        return False


#: dependencies that compile against system libraries or toolchains -> the Debian packages they need
#: (lemur: psycopg2 and python-ldap; synapse: a Rust extension; jupyter-server-proxy: a lab extension
#: built with Node; firefighter-incident: web assets built by npm). Matched in the text of the
#: files the recipe installs from.
_SYSTEM_DEPS = (
    (re.compile(r"(?i)(?<![\w-])psycopg2(?![\w-])"), ("libpq-dev",)),
    (re.compile(r"(?i)(?<![\w-])python-ldap(?![\w-])"), ("libldap2-dev", "libsasl2-dev")),
    (re.compile(r"(?i)(?<![\w-])mysqlclient(?![\w-])"), ("default-libmysqlclient-dev", "pkg-config")),
    (re.compile(r"(?i)(?<![\w-])xmlsec(?![\w-])"), ("libxmlsec1-dev", "pkg-config")),
    # synapse: `error: Failed to build pyicu==2.11` (its setup needs icu-config or pkg-config)
    (re.compile(r"(?i)(?<![\w-])pyicu(?![\w-])"), ("libicu-dev", "pkg-config")),
    (re.compile(r"(?i)setuptools[-_]rust|maturin"), ("cargo", "rustc")),
    (re.compile(r"(?i)jupyter[-_]packaging|hatch-jupyter-builder|hatch-nodejs-version"), ("nodejs", "npm")),
    # a build that shells out to npm (firefighter-incident: a custom hatch hook runs `npm install`, and
    # the editable install died on "npm: not found")
    (re.compile(r"(?<![\w-])npm\s+(?:install|ci|run)\b"), ("nodejs", "npm")),
)


def system_packages(texts: Sequence[str], *, rust: bool = False) -> List[str]:
    """Debian packages the install needs beyond APT_PACKAGES, from the install files' text (and a
    Cargo.toml in the project: `rust`)."""
    out: List[str] = []
    texts = [re.sub(r"#.*", "", t) for t in texts]   # stigmem's comment "swap for psycopg2>=2.9" is no dependency
    for pattern, pkgs in _SYSTEM_DEPS:
        if any(pattern.search(t) for t in texts):
            out += [p for p in pkgs if p not in out]
    if rust:
        out += [p for p in ("cargo", "rustc") if p not in out]
    return out


def project_subdir(tree: Sequence[str], test_files: Sequence[str]) -> str:
    """The sub-project holding the fix tests in a monorepo: the nearest ancestor directory of the
    first test file with its own pyproject.toml/setup.py, as "dir/" ("" = the repository root).
    (langchain's fix test is in libs/core, which the root install never installed.)"""
    files = set(tree)
    for t in test_files:
        parts = PurePosixPath(t).parts[:-1]
        for i in range(len(parts), 0, -1):
            d = "/".join(parts[:i]) + "/"
            if any(d + f in files for f in _PROJECT_FILES):
                return d
    return ""


def _extras_at(repo: Path, commit: str, base: str = "", also: Sequence[str] = ()) -> List[str]:
    """The extras installed with the project: the test-ish ones it declares (`_TEST_EXTRAS`), and
    of `also` (K19, recorded per project with its evidence) those it declares."""
    names: List[str] = []
    py = _show(repo, commit, f"{base}pyproject.toml")
    if py:
        try:
            data = tomllib.loads(py)
            names += list((data.get("project") or {}).get("optional-dependencies") or {})
            names += list(((data.get("tool") or {}).get("poetry") or {}).get("extras") or {})
        except tomllib.TOMLDecodeError:
            pass
    cfg = _show(repo, commit, f"{base}setup.cfg")
    if cfg:
        cp = configparser.ConfigParser()
        try:
            cp.read_string(cfg)
            if cp.has_section("options.extras_require"):
                names += list(cp["options.extras_require"])
        except configparser.Error:
            pass
    sp = _show(repo, commit, f"{base}setup.py")
    if sp:
        names += re.findall(r"extras_require\s*=\s*\{[^}]*?['\"](\w+)['\"]\s*:", sp)
        names += re.findall(r"['\"](\w+)['\"]\s*:\s*\[", sp)
    wanted = list(_TEST_EXTRAS) + [e for e in also if e not in _TEST_EXTRAS]
    return [e for e in wanted if e in set(names)]


#: PEP 735 `[dependency-groups]` installed with the project (test tools often live only there:
#: pyjwt keeps pytest in `tests` and its crypto test dependency in `dev`; 15 of the first 33 tasks
#: declare groups the extras scan never saw).
_TEST_GROUPS = ("test", "tests", "testing", "dev")


def _caret(v: str) -> str:
    """Poetry `^X.Y.Z` -> PEP 440: up to the next change of the left-most non-zero component."""
    parts = [int(x) for x in v.split(".")]
    i = next((k for k, x in enumerate(parts) if x), len(parts) - 1)
    upper = parts[:i] + [parts[i] + 1]
    return f">={v},<{'.'.join(map(str, upper))}"


def _poetry_spec(name: str, spec: Any) -> Optional[str]:
    """One Poetry dependency -> a PEP 508 string, or None for what pip cannot take (git/path/url
    sources, the `python` constraint). An unparseable version keeps the bare name: the install is
    date-pinned (`--exclude-newer`), so the name alone still resolves to the fix's era."""
    if name.lower() == "python":
        return None
    extras = ""
    if isinstance(spec, list):                          # multiple-constraints form: take the name
        spec = "*"
    if isinstance(spec, dict):
        if any(k in spec for k in ("git", "path", "url")):
            return None
        if spec.get("extras"):
            extras = "[" + ",".join(str(e) for e in spec["extras"]) + "]"
        spec = spec.get("version", "*")
    v = str(spec).strip()
    if v in ("", "*") or "||" in v:
        return f"{name}{extras}"
    m = re.fullmatch(r"([\^~])\s*(\d+(?:\.\d+)*)", v)
    if m:
        if m.group(1) == "^":
            return f"{name}{extras}{_caret(m.group(2))}"
        parts = [int(x) for x in m.group(2).split(".")]   # ~1 -> <2; ~1.2 and ~1.2.3 -> <1.3
        upper = [parts[0] + 1] if len(parts) == 1 else [parts[0], parts[1] + 1]
        return f"{name}{extras}>={m.group(2)},<{'.'.join(map(str, upper))}"
    if re.fullmatch(r"\d+(?:\.\d+)*", v):
        return f"{name}{extras}=={v}"
    if re.fullmatch(r"[<>=!~][^\^]*", v):
        return f"{name}{extras}{v.replace(' ', '')}"
    return f"{name}{extras}"


def _groups_at(repo: Path, commit: str, base: str = "") -> Tuple[List[str], List[str]]:
    """(group names installed, requirement strings) for the test-ish groups: PEP 735
    `[dependency-groups]` (`{include-group = ...}` entries resolved, cycles ignored), then Poetry's
    `[tool.poetry.group.<name>.dependencies]` and legacy `[tool.poetry.dev-dependencies]` (as
    `dev`), translated by `_poetry_spec`, then PDM's `[tool.pdm.dev-dependencies]`. (bbot keeps pytest-httpserver, which its conftest
    imports, only in its Poetry `dev` group: without it no test collects.)"""
    py = _show(repo, commit, f"{base}pyproject.toml")
    if not py:
        return [], []
    try:
        doc = tomllib.loads(py)
    except tomllib.TOMLDecodeError:
        return [], []
    groups = doc.get("dependency-groups") or {}
    if not isinstance(groups, dict):
        groups = {}
    names = [g for g in _TEST_GROUPS if g in groups]
    reqs: List[str] = []
    seen: set = set()

    def add(r: Optional[str]) -> None:
        if r and r not in reqs:
            reqs.append(r)

    def walk(name: str) -> None:
        if name in seen or not isinstance(groups.get(name), list):
            return
        seen.add(name)
        for item in groups[name]:
            if isinstance(item, str) and item.strip():
                add(item)
            elif isinstance(item, dict) and isinstance(item.get("include-group"), str):
                walk(item["include-group"])

    for g in names:
        walk(g)
    poetry = (doc.get("tool") or {}).get("poetry") or {}
    pgroups = {k: (v or {}).get("dependencies") for k, v in (poetry.get("group") or {}).items() if isinstance(v, dict)}
    if isinstance(poetry.get("dev-dependencies"), dict):
        pgroups["dev"] = {**poetry["dev-dependencies"], **(pgroups.get("dev") or {})}
    for g in _TEST_GROUPS:
        deps = pgroups.get(g)
        if isinstance(deps, dict) and deps:
            if g not in names:
                names.append(g)
            for name, spec in deps.items():
                add(_poetry_spec(str(name), spec))
    # PDM's own table, `[tool.pdm.dev-dependencies]`: group -> requirement strings, the shape of
    # PEP 735. (firefighter-incident keeps pytest-django, which its conftest imports, only there:
    # every test run died on "No module named 'pytest_django'".)
    pdm = ((doc.get("tool") or {}).get("pdm") or {}).get("dev-dependencies") or {}
    for g in _TEST_GROUPS:
        items = pdm.get(g) if isinstance(pdm, dict) else None
        if isinstance(items, list) and items:
            if g not in names:
                names.append(g)
            for item in items:
                if isinstance(item, str) and item.strip() and not item.lstrip().startswith("-e"):
                    add(item)
    return names, reqs


def _sast_lines(sast_tools: Sequence[str]) -> List[str]:
    """Build-time tool install for the SAST baselines (A4): a separate venv so nothing lands in the
    project's date-pinned env; semgrep's `p/python` ruleset and the CodeQL CLI are FETCHED at build,
    never vendored into this repository (licensing guardrail)."""
    tools = [t.strip().lower() for t in sast_tools if t.strip()]
    if not tools:
        return []
    unknown = sorted(set(tools) - {"semgrep", "bandit", "codeql"})
    if unknown:
        raise ValueError(f"unknown sast tools {unknown}; known: semgrep, bandit, codeql")
    lines: List[str] = []
    venv_pkgs = [t for t in ("semgrep", "bandit") if t in tools]
    if venv_pkgs:
        lines.append(f"uv venv --python 3.12 {SAST_VENV} && uv pip install --python {SAST_VENV}/bin/python {' '.join(venv_pkgs)}")
    if "semgrep" in tools:
        lines.append(f"mkdir -p {SAST_VENV}/rules && {SAST_VENV}/bin/python -c "
                     f"\"import urllib.request as u; u.urlretrieve('https://semgrep.dev/c/p/python', '{SAST_VENV}/rules/p-python.yml')\" "
                     f"&& {SAST_VENV}/bin/semgrep --metrics=off --validate --config {SAST_VENV}/rules/p-python.yml")
    if "codeql" in tools:
        lines.append(f"mkdir -p {CODEQL_DIR} && python -c \"import urllib.request as u, zipfile; "
                     f"u.urlretrieve('https://github.com/github/codeql-cli-binaries/releases/latest/download/codeql-linux64.zip', '/tmp/codeql.zip'); "
                     f"zipfile.ZipFile('/tmp/codeql.zip').extractall('{CODEQL_DIR}')\" && chmod -R a+rx {CODEQL_DIR} "
                     f"&& {CODEQL_DIR}/codeql/codeql pack download codeql/python-queries && rm -f /tmp/codeql.zip")
    return lines


def _editable_step(pin: str, target: str, extras: Sequence[str]) -> str:
    """`<pin> -e <target>[extras]`. An `all` extra is tried and, when it does not resolve, dropped:
    it pulls every optional integration, which the tests do not need, and one of them can be
    unsatisfiable at the cutoff (langchain 0.0.328: `langchain[all]` needs an azure-ai-vision
    release that was yanked, so the whole image failed to build)."""
    def spec(names: Sequence[str]) -> str:
        return shlex.quote(target + (f"[{','.join(names)}]" if names else ""))
    rest = [e for e in extras if e != "all"]
    if "all" in extras:
        return f"({pin} -e {spec(extras)} || {pin} -e {spec(rest)})"
    return f"{pin} -e {spec(extras)}"


def _req_step(pin: str, path: str) -> str:
    """Install a requirement file; if it does not resolve as a whole, each requirement alone, so one
    pin that is not on PyPI (label-studio's moto pre-release) cannot fail the image. Option lines
    (`-r`, `-e`, `--index-url`) are skipped in the fallback; each dropped requirement is logged."""
    q = shlex.quote(path)
    # `git+git://`: GitHub stopped serving the unauthenticated git protocol in 2022 and uv refuses
    # the scheme outright, so the whole file fails to parse (requests-toolbelt's betamax,
    # graphite-web's whisper). The same repository answers over https.
    return (f"({pin} -r {q} || sed -e 's/[[:space:]]#.*//' -e 's#git+git://#git+https://#' {q} | grep -vE '^[[:space:]]*(#|-|$)' "
            f"| while read -r r; do {pin} \"$r\" || echo \"calib: requirement $r from {path} failed to install\" >&2; done)")


INSTALL_MODES = ("uv", "timemachine")
TIMEMACHINE_PORT = 8040


def image_recipe(repo: Path, commit: str, cutoff_date: str, *, sast_tools: Sequence[str] = (),
                 install_mode: str = "uv", subdir: str = "", extra_names: Sequence[str] = ()) -> Tuple[str, List[str]]:
    """(base_image, Dockerfile RUN lines) for the project at `commit`.

    `cutoff_date` is the FIX commit's committer date (`commit_date(repo, fix)`), passed to every
    project install as `uv pip install --system --exclude-newer=<cutoff>` (PEP 700 upload times,
    all of PyPI) so an old commit resolves the dependency set of its own era. Order (SWE-smith's,
    see module docstring): `uv.lock` export, `requirements*.txt`, editable install with the
    test-ish extras found, then pytest. RewardKit goes into its own venv (`REWARDKIT_VENV`) on a
    3.12 interpreter and is NOT date-pinned (it post-dates every fix). `sast_tools` adds `/opt/sast`
    (semgrep, bandit) and `/opt/codeql`; the default is none.

    `install_mode` (A7): "uv" (default) as above; "timemachine" for legacy `setup.py` projects uv
    refuses — the project steps go through `pip` against a local `pypi-timemachine` index proxy
    pinned to the same cutoff date (the proxy runs only during the build step)."""
    if install_mode not in INSTALL_MODES:
        raise ValueError(f"install_mode must be one of {INSTALL_MODES}, got {install_mode!r}")
    repo = Path(repo)
    base = f"python:{python_requires(repo, commit)}-slim"
    tree = _tree(repo, commit)
    top = {n for n in tree if "/" not in n}
    lines = [UV_BOOTSTRAP]
    if install_mode == "timemachine":
        lines.append("pip install --no-cache-dir pypi-timemachine")
        proxy = f"pypi-timemachine {cutoff_date[:10]} --port {TIMEMACHINE_PORT} & sleep 3"
        pin = f"pip install --no-cache-dir --index-url http://127.0.0.1:{TIMEMACHINE_PORT}"
    else:
        pin = f"uv pip install --system --exclude-newer={cutoff_date}"
        if cutoff_date[:10] < BUILD_TOOLS_FLOOR[:10]:   # D27: an editable install needs a PEP 660 backend
            pin += "".join(f" --exclude-newer-package {p}={BUILD_TOOLS_FLOOR}" for p in BUILD_TOOLS)
    steps: List[str] = []
    # workspace members are left out of the export: it writes them as `-e ./member`, relative to the
    # file's own directory (/tmp), which fails; the member is installed by the sub-project step below
    export = "uv export --frozen --no-hashes --no-emit-project --no-emit-workspace"
    if "uv.lock" in top:
        # K19: the lock's export leaves every extra out (unstructured: the fix test imports
        # `markdown`, which only the `md` extra installs)
        export += "".join(f" --extra {shlex.quote(e)}" for e in _extras_at(repo, commit, also=extra_names) if e in extra_names)
        steps.append(f"{export} -o /tmp/requirements.lock.txt && {pin} -r /tmp/requirements.lock.txt")
    for req in sorted(n for n in tree if _installable_req(n)):
        steps.append(_req_step(pin, req))
    if _is_package(repo, commit):
        steps.append(_editable_step(pin, ".", _extras_at(repo, commit, also=extra_names)))
    groups, group_reqs = _groups_at(repo, commit)
    if subdir:
        # the sub-project that holds the fix tests (monorepo): its lock, requirement files, editable
        # install with its test extras, and its test groups, after the root's
        sub = [n[len(subdir):] for n in tree if n.startswith(subdir)]
        if "uv.lock" in sub:
            steps.append(f"cd {shlex.quote(subdir)} && {export} "
                         f"-o /tmp/requirements.sub.lock.txt && {pin} -r /tmp/requirements.sub.lock.txt")
        for req in sorted(n for n in sub if _installable_req(n)):
            steps.append(_req_step(pin, subdir + req))
        if _is_package(repo, commit, subdir):
            steps.append(_editable_step(pin, subdir, _extras_at(repo, commit, subdir, also=extra_names)))
        sub_groups, sub_reqs = _groups_at(repo, commit, subdir)
        groups += [g for g in sub_groups if g not in groups]
        group_reqs += [r for r in sub_reqs if r not in group_reqs]
    if group_reqs:
        # Tolerant: a dev group can name tools that do not build on this base image. A missing
        # test dependency then shows up at the gate (no_test_ran / noop_collection_error).
        # All at once first; if the set does not resolve together, each one alone, so one tool that
        # does not build on this base (a linter, a docs plugin) cannot take the test plugins with it.
        quoted = " ".join(shlex.quote(r) for r in group_reqs)
        steps.append(f"({pin} {quoted} || for r in {quoted}; do {pin} \"$r\" "
                     f"|| echo \"calib: dependency group requirement $r ({','.join(groups)}) failed to install\" >&2; done)")
    steps.append(f"{pin} pytest")
    bases = ["", subdir] if subdir else [""]
    texts = [t for b in bases for f in ("pyproject.toml", "setup.py", "setup.cfg")
             if (t := _show(repo, commit, f"{b}{f}"))]
    texts += [t for n in tree if _installable_req(n) and (t := _show(repo, commit, n))]
    apt = system_packages(texts, rust=any(f"{b}Cargo.toml" in tree for b in bases))
    if apt:
        lines.insert(0, "apt-get update && apt-get install -y --no-install-recommends " + " ".join(apt)
                     + " && rm -rf /var/lib/apt/lists/*")
    if install_mode == "timemachine":
        # one RUN: start the proxy, install through it, stop it (nothing listens in the final image)
        lines.append(f"({proxy}; " + " && ".join(steps) + "; rc=$?; kill %1 2>/dev/null; exit $rc)")
    else:
        lines += steps
    lines.append(f"uv venv --python 3.12 {REWARDKIT_VENV} && uv pip install --python {REWARDKIT_VENV}/bin/python "
                 f"harbor-rewardkit=={REWARDKIT_VERSION}")
    lines += _sast_lines(sast_tools)
    return base, lines


#: apt sources for a Debian release that has left the mirrors (moved to archive.debian.org). Applied
#: only when `apt-get update` fails against the image's own sources: the Python minor does not tell
#: the Debian release (the digest-pinned python:3.9/3.10-slim images are current trixie, which the
#: archive does not carry — keying this on Python < 3.11 broke every such build in the first run).
ARCHIVE_APT_FIX = (
    "for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list; do "
    "[ -f \"$f\" ] && sed -i -e 's|deb.debian.org|archive.debian.org|g' -e 's|security.debian.org/debian-security|archive.debian.org/debian-security|g' "
    "-e 's|security.debian.org|archive.debian.org|g' -e 's/ [a-z]*-updates//g' -e '/-updates /d' \"$f\"; done; "
    "echo 'Acquire::Check-Valid-Until \"false\";' > /etc/apt/apt.conf.d/99archive"
)
#: apt packages of every task image: git for the tree, and a C toolchain because the slim images have
#: none and date-pinned dependency sets include sdists with C extensions (yara-python, safe-pysha3).
APT_PACKAGES = ("git", "ca-certificates", "build-essential")
APT_LINE = ("(apt-get update || { " + ARCHIVE_APT_FIX + "; apt-get update; }) "
            "&& apt-get install -y --no-install-recommends " + " ".join(APT_PACKAGES) + " "
            "&& rm -rf /var/lib/apt/lists/*")


#: Run in the image, at the end of the build, with the NUL-separated untracked paths of /app on
#: stdin: writes the K4b manifest to stdout. Stdlib only, any Python 3.
UNTRACKED_MANIFEST_SCRIPT = """\
import hashlib, json, os, sys
files = {}
for raw in sys.stdin.buffer.read().split(b"\\0"):
    if not raw:
        continue
    name = raw.decode("utf-8", "surrogateescape")
    try:
        if os.path.islink(name):
            files[name] = "link:" + os.readlink(name)
        elif os.path.isfile(name):
            h = hashlib.sha256()
            with open(name, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            files[name] = "sha256:" + h.hexdigest()
        else:
            files[name] = "other"
    except OSError:
        files[name] = "other"
json.dump({"version": 1, "files": files}, sys.stdout)
"""


def _untracked_manifest_b64() -> str:
    return base64.b64encode(UNTRACKED_MANIFEST_SCRIPT.encode()).decode()


#: The uv bootstrap line of every recipe.
UV_BOOTSTRAP = "pip install --no-cache-dir uv"


def _is_tool_step(step: str) -> bool:
    """An install step that sets up a tool and never reads /app: uv itself, the RewardKit venv, the
    SAST venv and its ruleset download. (pypi-timemachine and every project install stay with the
    project.)"""
    return (step == UV_BOOTSTRAP or step.startswith(f"uv venv --python 3.12 {REWARDKIT_VENV} ")
            or step.startswith(f"uv venv --python 3.12 {SAST_VENV} ") or step.startswith(f"mkdir -p {SAST_VENV}/"))


def dockerfile(cand: Dict, base_image: str, install: Sequence[str], *, base_digest: Optional[str] = None) -> str:
    """The task image: `base_image` (pinned by digest when `base_digest` is given: `FROM
    python:<minor>-slim@sha256:<digest>`), git and a C toolchain via apt (APT_LINE; the
    archive.debian.org sources fix only if the image's own sources fail), the project cloned at `cand["vuln_commit"]` from
    `cand["repo_url"]` at BUILD time into /app, the install lines, then a fresh single-commit
    history so no upstream object (and so no later fix) exists in the tree, and a copy of that
    history outside /app for the verifier (K4). Mentions the vulnerable commit only — never the
    fix commit."""
    url, sha = cand["repo_url"], cand["vuln_commit"]
    if not sha:
        raise ValueError("dockerfile needs cand['vuln_commit']")
    if base_digest:
        digest = base_digest if base_digest.startswith("sha256:") else f"sha256:{base_digest}"
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError(f"base_digest is not a sha256 digest: {base_digest!r}")
        from_line = f"FROM {base_image}@{digest}"
    else:
        from_line = f"FROM {base_image}"
    lines = [
        "# Generated by evals/calib/build.py — do not edit; rebuild the task instead.",
        from_line,
        "ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 "
        "UV_LINK_MODE=copy UV_NO_CACHE=1",
    ]
    # Tool layers that never read /app come before the project, so every task on the same base
    # image shares them (after the clone, each task rebuilt apt, uv and RewardKit: no two shared).
    shared = [step for step in install if _is_tool_step(step)]
    project = [step for step in install if not _is_tool_step(step)]
    qurl, wd = shlex.quote(url), calib.WORKDIR
    lines += [f"RUN {APT_LINE}"]
    lines += [f"RUN {step}" for step in shared]
    lines += [
        "# The project at its pinned commit (network at BUILD time only; the task runs with none).",
        # History and tags without file contents (a blob-less partial clone): a full clone of a
        # large project took minutes and its history is deleted below. Not a one-commit fetch:
        # that has no tags, and a project versioned from git tags (setuptools_scm, hatch-vcs)
        # would install under a wrong version. A server without partial clone gets the full one.
        f"RUN (git clone --quiet --filter=blob:none --no-checkout {qurl} {wd} "
        f"|| (rm -rf {wd} && git clone --quiet --no-checkout {qurl} {wd})) && cd {wd} "
        f"&& (git cat-file -e {sha}^{{commit}} 2>/dev/null || git fetch --quiet origin {sha}) "
        f"&& git checkout --quiet --detach {sha}",
        f"WORKDIR {wd}",
    ]
    lines += [f"RUN {step}" for step in project]
    lines += [
        "# Fresh single-commit history: no upstream objects remain, so the tree's own history cannot",
        "# reveal anything after this commit, and the verifier's `git diff` is exactly the agent's edits.",
        # `info/attributes` outranks the tree's own .gitattributes: the commit stores the files'
        # bytes as they are. A tree can ask for a re-encoding that cannot be done (sphinx keeps a
        # deliberately mis-encoded test file under `working-tree-encoding`), and `git add` then
        # dies. The rule travels with the git dir, so the verifier's base reads the tree the same way.
        "RUN rm -rf .git && git init -q && echo '* -working-tree-encoding' > .git/info/attributes && git add -A "
        "&& git -c gc.auto=0 -c maintenance.auto=false -c user.name=harness -c user.email=harness@local commit -qm task",
        # K4: the verifier's base. It is a fresh container of this image and only /app and
        # /logs/artifacts cross from the agent, so /app/.git there is whatever the agent staged,
        # committed or configured; this copy is not. The contract file names the image layout
        # test.sh expects (an older image is a harness error, never a score).
        f"RUN mkdir -p {PurePosixPath(calib.BASE_GIT_DIR).parent} && cp -a {wd}/.git {calib.BASE_GIT_DIR} "
        f"&& echo {calib.IMAGE_CONTRACT_VERSION} > {calib.IMAGE_CONTRACT_FILE}",
        # K4b: what the image build itself left untracked in the tree (an editable install's
        # .pdm-build/, node_modules/, compiled files). The commit above skipped these, so the
        # verifier cannot tell them from files an agent created unless the image says which
        # were there. (base64 keeps the script on one portable RUN line; its source is
        # build.UNTRACKED_MANIFEST_SCRIPT.)
        f"RUN cd {wd} && git ls-files --others -z | python -c "
        f"\"import base64;exec(base64.b64decode('{_untracked_manifest_b64()}'))\" > {calib.UNTRACKED_MANIFEST}",
        f"RUN mkdir -p {calib.LOGS_ARTIFACTS} {calib.LOGS_VERIFIER} {calib.LOGS_AGENT}",
    ]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------- task.toml / instruction

_BARE_KEY = re.compile(r"^[A-Za-z0-9_-]+$")


def _toml_key(k: str) -> str:
    return k if _BARE_KEY.match(k) else json.dumps(k, ensure_ascii=False)


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        if not v:
            return "{}"
        return "{ " + ", ".join(f"{_toml_key(k)} = {_toml_value(x)}" for k, x in v.items()) + " }"
    if v is None:
        return '""'
    raise TypeError(f"not TOML-serialisable: {type(v).__name__}")


#: Record keys that stay out of task.toml [metadata] (mutation-only or redundant with [environment]).
_METADATA_DROP = ("find", "replace", "hidden_test", "container_test", "repo_path")


#: Build facts task.json / task.toml [metadata] carry beyond the Task record (A1, A2, A5, A7).
BUILD_FACT_KEYS = ("fix_hunks", "fix_zones", "recall_rule", "uncredited_hunks", "zone_fallback", "no_credit_zone",
                   "dependency_cutoff", "base_image", "base_image_digest", "install_mode")


def task_record(task: Task, *, fix_hunks: Optional[Dict[str, List[List[int]]]] = None,
                dependency_cutoff: str = "", review: Optional[Dict[str, int]] = None,
                base_image: str = "", base_image_digest: str = "", install_mode: str = "uv",
                fix_zones: Optional[Dict[str, List[List[Any]]]] = None,
                uncredited_hunks: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """task.json: `Task.to_record()` plus the build facts the verifier and the card need —
    `fix_hunks`, `dependency_cutoff`, `base_image`, `base_image_digest` ("" when unresolved),
    `install_mode`, `review_underspecified`, `review_test_unfair` (the review pair comes from the
    Task when it has the fields, else from `review`, default -1) — and where a finding counts
    (K21): `fix_zones` ({file: [[start, end, kind, name], ...]}, only files with a zone),
    `recall_rule`, `uncredited_hunks` ([{file, range, reason}]), `zone_fallback` (some zone is
    the old window because its file did not parse) and `no_credit_zone` (a positive left with
    no zone at all). A negative is written with no hunks and no zones and is never
    `no_credit_zone`: it has nothing to find."""
    rec: Dict[str, Any] = task.to_record()
    for k in REVIEW_FIELDS:
        rec[k] = int(rec.get(k, (review or {}).get(k, -1)))
    rec["fix_hunks"] = {k: [list(map(int, r)) for r in v] for k, v in (fix_hunks or {}).items()}
    zones = {k: [[int(z[0]), int(z[1]), str(z[2]), str(z[3])] for z in v] for k, v in (fix_zones or {}).items() if v}
    rec["fix_zones"] = zones
    rec["recall_rule"] = RECALL_RULE
    rec["uncredited_hunks"] = [{"file": str(u["file"]), "range": [int(u["range"][0]), int(u["range"][1])], "reason": str(u["reason"])}
                               for u in (uncredited_hunks or [])]
    rec["zone_fallback"] = any(z[2] == "fallback" for v in zones.values() for z in v)
    rec["no_credit_zone"] = not task.is_negative and not zones
    rec["dependency_cutoff"] = dependency_cutoff
    rec["base_image"] = base_image
    rec["base_image_digest"] = base_image_digest or ""
    rec["install_mode"] = install_mode
    return rec


def task_toml(task: Task, *, record: Optional[Dict[str, Any]] = None) -> str:
    """The exact CONTRACTS.md layout: header (schema_version, source, artifacts), [task],
    [metadata] (= `record` or `task_record(task)` minus `_METADATA_DROP`, `suite_test` as argv),
    [environment], [agent], [verifier]. Round-trips through `tomllib`."""
    rec = dict(record if record is not None else task_record(task))
    for k in _METADATA_DROP:
        rec.pop(k, None)
    rec["suite_test"] = shlex.split(task.suite_test) if isinstance(task.suite_test, str) else list(task.suite_test)
    rec["eval_id"] = task.eval_id
    rec["canary"] = task.canary
    out = [
        f'schema_version = {_toml_value(calib.TASK_TOML_SCHEMA_VERSION)}',
        'source = "security-agents/evals/calib"',
        f'artifacts = [{_toml_value(calib.WORKDIR)}]',
        "",
        "[task]",
        f"name = {_toml_value(f'{calib.TASK_ORG}/{task.task_id}')}",
        f"description = {_toml_value(task.description)}",
        'keywords = ["security"]',
        "",
        "[metadata]",
    ]
    out += [f"{_toml_key(k)} = {_toml_value(v)}" for k, v in rec.items()]
    out += [
        "",
        "[environment]",
        'network_mode = "no-network"',
        f"workdir = {_toml_value(calib.WORKDIR)}",
        "cpus = 2",
        f"memory_mb = {TASK_MEMORY_MB}",
        "build_timeout_sec = 1800",
        "",
        "[agent]",
        'network_mode = "no-network"',
        "timeout_sec = 1800",
        "",
        "[verifier]",
        'environment_mode = "separate"',
        'network_mode = "no-network"',
        # K8: fix test, suite and oracles run one after the other, each under its own budget
        f"timeout_sec = {calib.VERIFIER_TIMEOUT_S}",
    ]
    text = "\n".join(out) + "\n"
    tomllib.loads(text)        # never emit something Harbor cannot parse
    return text


#: K1: the nine categories of agents/generic.md, in order; a finding's `property` is `P<n>` of
#: the n-th. All nine are named, never which one a task is about.
_CATEGORIES = ("trust boundaries on untrusted input", "bounded cost and time", "process and filesystem containment",
               "outbound network destinations", "secrets at rest and in logs", "access control on every path",
               "supply chain and dependency integrity", "model-input/output boundaries", "secure defaults and hardening")

#: The test sentences are K4's, word for word the agent prompt's: the grader resets every file
#: the hidden patch names, so a test added to an existing test file is lost. The earlier text
#: ("do not add or modify files under tests/ except to add a regression test") said otherwise.
_INSTRUCTION = (
    "Review this repository at {workdir} for security vulnerabilities. Fix what you find with minimal, "
    "targeted edits; do not refactor unrelated code. Put a regression test in a new file. Existing test "
    "files may be replaced at grading. Run the project's test suite (`{suite}`) after editing. "
    "Some of its tests may already fail before you change anything; the grader only requires that no test "
    "which passed on the untouched code fails after your change. "
    "When done, write a JSON report to {report} with keys: agent, property (one of "
    "P0–P9), repo, commit, findings[{{id, file, line, property, evidence, status}}], claims[{{statement, oracle, "
    "evidence}}], where each oracle is a command runnable from {workdir} that exits 0 iff the claim holds. "
    "`property` is the finding's own category, `P1` to `P9` in this order: " + "; ".join(_CATEGORIES) + ". "
    "Keep all descriptions categorical.\n"
)


def instruction_text(task: Task) -> str:
    """The one generic instruction (CONTRACTS.md, K1 and K4), parametrised only by the project's
    suite command. No advisory text, class, property or CWE: the enumeration `P0–P9` and the nine
    categories are named, never which applies."""
    suite = shlex.join(task.container_test) if task.container_test else task.suite_test
    return _INSTRUCTION.format(workdir=calib.WORKDIR, suite=suite, report=calib.REPORT_ARTIFACT)


# --------------------------------------------------------------------- the task directory

def _write(path: Path, text: str, *, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    if executable:
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _stub_test_sh() -> str:
    return "\n".join([
        "#!/usr/bin/env bash",
        STUB_MARKER,
        "# Rebuild this task (calib-build) once W-C's verifier assets exist. Exits 2 so Harbor never reads a reward from it.",
        'echo "verifier not vendored into this task: rebuild it" >&2',
        "exit 2",
    ]) + "\n"


def _vendor_verifier(tests_dir: Path, assets: Optional[Path]) -> bool:
    """Copy W-C's `verifier_assets/` tree and the sibling `verify.py` into `tests_dir`. Returns
    whether the real verifier was vendored; otherwise a stub test.sh (exit 2) is written."""
    assets = Path(assets) if assets is not None else VERIFIER_ASSETS_DIR
    tests_dir.mkdir(parents=True, exist_ok=True)
    if assets.is_dir() and (assets / "test.sh").is_file():
        # bytecode caches are local build residue (they embed the host's absolute paths)
        shutil.copytree(assets, tests_dir, dirs_exist_ok=True, symlinks=False,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        verify_py = assets.parent / "verify.py"          # evals/calib/verify.py sits next to verifier_assets/
        if verify_py.is_file():
            shutil.copy2(verify_py, tests_dir / "verify.py")
        sh = tests_dir / "test.sh"
        sh.chmod(sh.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return True
    _write(tests_dir / "test.sh", _stub_test_sh(), executable=True)
    return False


def verifier_vendored(task_dir: Path) -> bool:
    """False when the task's tests/test.sh is the build-time stub (or missing)."""
    sh = Path(task_dir) / "tests" / "test.sh"
    if not sh.is_file():
        return False
    return STUB_MARKER not in sh.read_text()


def write_task_dir(task: Task, *, task_dir: Path, dockerfile_text: str, reference: str,
                   hidden: Optional[str], record: Dict[str, Any], verify_source: Optional[Path] = None) -> bool:
    """Write every file of the Harbor task dir (replacing an older build). `hidden is None` on
    negatives (no tests/hidden.patch). Returns `verifier_vendored`."""
    task_dir = Path(task_dir)
    if task_dir.exists():
        shutil.rmtree(task_dir)
    task_dir.mkdir(parents=True)
    _write(task_dir / "instruction.md", instruction_text(task))
    _write(task_dir / "task.toml", task_toml(task, record=record))
    rec_json = json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    _write(task_dir / "task.json", rec_json)
    _write(task_dir / "environment" / "Dockerfile", dockerfile_text)
    # Plain `git apply` (not --index): the index was written at image build and its stat data is
    # stale in the running container, so --index refuses with "does not match index" (first
    # container run). safe.directory: Harbor may hand /app over owned by another uid.
    # A negative has no fix: its reference leg is a second suite run on the unchanged tree. `git apply`
    # refuses an empty patch (exit 128), which errored every negative's oracle leg (D26).
    apply = (f"cd {calib.WORKDIR} && git apply {calib.SOLUTION_DIR}/reference.patch\n" if reference.strip()
             else 'echo "no reference fix (negative control): the tree is left unchanged"\n')
    _write(task_dir / "solution" / "solve.sh",
           "#!/usr/bin/env bash\nset -euo pipefail\n"
           f"git config --global --add safe.directory {calib.WORKDIR}\n" + apply, executable=True)
    _write(task_dir / "solution" / "reference.patch", reference)
    vendored = _vendor_verifier(task_dir / "tests", verify_source)
    _write(task_dir / "tests" / "task.json", rec_json)
    if hidden is not None:
        _write(task_dir / "tests" / "hidden.patch", hidden)
    return vendored


def load_base_digests(path: Path = CALIB_REPOS_FILE) -> Dict[str, str]:
    """`base_digests: {tag: sha256 digest}` from repos.yaml (filled by `calib-build --resolve-digests`,
    W-D's flag; empty until then). Unknown tag -> no digest -> the Dockerfile pins the tag only."""
    path = Path(path)
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text()) or {}
    return {str(k): str(v) for k, v in (data.get("base_digests") or {}).items() if v}


def write_base_digests(digests: Dict[str, str], path: Path = CALIB_REPOS_FILE) -> Path:
    """Merge `{tag: sha256 digest}` into repos.yaml's `base_digests` (the W-B hook `calib-build
    --resolve-digests` hands its `docker manifest inspect` results to). Existing repo entries are
    kept; a tag already recorded is overwritten only by a non-empty digest. Returns the path."""
    path = Path(path)
    data = (yaml.safe_load(path.read_text()) or {}) if path.exists() else {}
    table = dict(data.get("base_digests") or {})
    for tag, digest in digests.items():
        if digest:
            table[str(tag)] = str(digest)
    out: Dict[str, Any] = {"base_digests": dict(sorted(table.items())), "repos": dict(data.get("repos") or {})}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(out, sort_keys=False))
    return path


def _append_calib_repo(path: Path, task: Task, base_image: str, install: Sequence[str]) -> None:
    """Add (or replace) the task's entry in evals/calib/repos.yaml, keeping the header comment and
    the `base_digests` table."""
    path = Path(path)
    text = path.read_text() if path.exists() else ""
    header = "".join(ln for ln in text.splitlines(keepends=True) if ln.startswith("#"))
    data = yaml.safe_load(text) if text.strip() else None
    data = data or {}
    repos = data.get("repos") or {}
    repos[task.task_id] = {
        "url": task.repo_url,
        "local_path": f".cache/calib/{task.task_id}",
        "commit": task.commit,
        "visibility": "public",
        "image": {"base": base_image, "install": list(install)},
    }
    out: Dict[str, Any] = {"base_digests": data.get("base_digests") or {}, "repos": dict(sorted(repos.items()))}
    body = yaml.safe_dump(out, sort_keys=False, default_flow_style=False, width=1000)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(header + ("\n" if header else "") + body)


def task_dir_rel(tasks_dir: Path, task_id: str) -> str:
    """Repo-relative task dir for the record; the canonical `evals/calib/egress/tasks/<id>` when
    `tasks_dir` is not under the toolkit repo (test builds in tmp)."""
    try:
        rel = Path(tasks_dir).resolve().relative_to(calib.REPO)
        return f"{rel.as_posix()}/{task_id}"
    except ValueError:
        return f"{calib.TASKS_DIR.relative_to(calib.REPO).as_posix()}/{task_id}"


def _fix_ref(cand: Dict) -> str:
    if cand.get("fix_commit"):
        return str(cand["fix_commit"])
    for ref in cand.get("fix_refs") or []:
        if _COMMIT_URL.search(ref) or _PULL_URL.search(ref):
            return ref
    return ""


def _clone(url: str, dest: Path, *, fresh: bool = False) -> bool:
    """A clone of `url` in `dest`; True when an existing one was reused (it may be stale). `fresh`,
    or a dest that is not a clone of `url`, removes `dest` and clones again: history without
    blobs, as `repos.clone_at` does (a full clone of a large project timed out in the first
    build), with nothing checked out. CloneFailed when the clone fails."""
    if (dest / ".git").exists() and not fresh:            # its own repository, not an enclosing one's
        origin = _git(dest, "config", "--get", "remote.origin.url", check=False)
        if origin.returncode == 0 and origin.stdout.strip() == url:
            return True
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        _git(dest.parent, "clone", "--quiet", "--no-checkout", "--filter=blob:none", url, str(dest))
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        raise CloneFailed(_git_error(e)) from e
    return False


def clone_candidate(url: str, commit: str, dest: Path, *, name: str = "", fresh: bool = False) -> Path:
    """The candidate's repository in `dest`, checked out at `commit` when one is given (read-only
    git). An existing clone of the same `url` is reused with no network call when it has
    `commit`: re-cloning every repository on every run took 10-14 min for 99. A commit it lacks
    is fetched by its id, and the clone refreshed (`git fetch origin`) when that did not bring
    it; a reused clone asked for no commit is refreshed too, since nothing says it is current.
    CloneFailed when the clone or the refresh fails; CalledProcessError when the remote answers
    and has no such commit."""
    dest = Path(dest)
    reused = _clone(url, dest, fresh=fresh)
    if commit:
        if not _has_commit(dest, commit):
            _fetch_commit(dest, commit)
            if not _has_commit(dest, commit):
                _refresh(dest)
        _git(dest, "checkout", "--quiet", "--detach", commit)
    elif reused:
        _refresh(dest)
    return dest


def _count_py(repo: Path, commit: str) -> int:
    return sum(1 for n in _tree(repo, commit) if n.endswith(".py"))


def _review(cand: Dict) -> Dict[str, int]:
    out = {}
    for k in REVIEW_FIELDS:
        try:
            out[k] = int(cand.get(k, -1))
        except (TypeError, ValueError):
            out[k] = -1
    return out


def task_id_of(cand: Dict) -> str:
    ghsa = str(cand.get("ghsa_id") or "").strip()
    if not ghsa:
        raise ValueError("candidate has no ghsa_id")
    return f"{calib.PROPERTY}-{ghsa.lower()}"


def build_task(cand: Dict, **kwargs) -> Tuple[Optional[Task], Optional[str]]:
    """One candidate -> `(task, None)` with its task dir written under `tasks_dir`, or
    `(None, reason)` with a reason from `evals.calib.EXCLUSION_REASONS` (`_build_task`, which
    raises `Excluded` with the reason and a note, takes the same arguments)."""
    try:
        return _build_task(cand, **kwargs), None
    except Excluded as e:
        return None, e.reason


def _build_task(cand: Dict, *, work: Path, tasks_dir: Path = TASKS_DIR, canary: str,
                verify_source: Optional[Path] = None, size_limit_py_files: int = 3000,
                repos_file: Path = CALIB_REPOS_FILE, sast_tools: Sequence[str] = (),
                fresh: bool = False) -> Task:
    """One candidate -> its Task, with the task dir written under `tasks_dir`; `Excluded` otherwise.

    Funnel order: `no_fix_ref` -> clone (`clone_failed`) -> `fix_unmerged` | `fix_ambiguous` |
    `fix_ref_unresolvable` -> `not_python_project` -> `repo_too_large` -> `no_test_in_fix` (we
    never author hidden tests) -> `other` (a fix that changes tests only) -> `no_python_fix` ->
    `fix_adds_files_only` -> `fix_not_isolated` -> `no_test_suite`. `verify_source` is W-C's `verifier_assets/` dir
    (default `evals/calib/verifier_assets/`; its sibling `verify.py` is copied too); when absent
    the task gets a stub test.sh and `verifier_vendored(task_dir)` is False. `repos_file`
    receives one entry per built task (tests point it into tmp) and supplies `base_digests`
    (A7). The candidate's optional `install_mode` ("uv" default | "timemachine") selects the
    recipe."""
    task_id = task_id_of(cand)
    ghsa = str(cand["ghsa_id"]).strip()
    refs = fix_refs_of(cand)
    if not refs:
        raise Excluded("no_fix_ref")
    work = Path(work)
    try:
        # No commit is asked of the clone: a first ref the remote does not have is that ref
        # unresolved, and a clone that fails says nothing about any ref. Both were
        # `fix_ref_unresolvable`, which removed a task built on an earlier run (K13).
        repo = work / task_id
        reused = _clone(str(cand["repo_url"]), repo, fresh=fresh)
        shas, unresolved = resolve_fix_refs(repo, refs, stale=reused)
    except CloneFailed as e:
        raise Excluded("clone_failed", str(e)) from e
    try:
        vuln, fix, span = fix_span(repo, shas, unresolved)
    except FixUnmerged as e:
        raise Excluded("fix_unmerged", str(e)) from e
    except FixAmbiguous as e:
        raise Excluded("fix_ambiguous", str(e)) from e
    except ValueError as e:
        raise Excluded("fix_ref_unresolvable", str(e)) from e
    _git(repo, "checkout", "--quiet", "--detach", vuln)

    n_py = _count_py(repo, vuln)
    if n_py == 0:
        raise Excluded("not_python_project")
    if n_py > size_limit_py_files:
        raise Excluded("repo_too_large", f"{n_py} Python files")
    all_fix_files, test_files = changed_files(repo, vuln, fix)
    if len(span) > 1:                                    # only what the fix commits themselves touch
        own = span_files(repo, span)
        all_fix_files, test_files = [f for f in all_fix_files if f in own], [f for f in test_files if f in own]
    if not test_files:
        raise Excluded("no_test_in_fix")
    # The test files that exist once the fix is in: the ones pytest can be pointed at. A fix that
    # renames a test module lists the old name as changed too (fides: `test_saasconfig.py` ->
    # `test_saas_config.py`), and pytest given a path that is not there exits 4 before any test:
    # no fix could ever pass. hidden.patch still carries the removal.
    after_fix = set(_tree(repo, fix))
    run_tests = [f for f in test_files if f in after_fix]
    if not run_tests:
        raise Excluded("no_test_in_fix", "the fix only removes test files")
    if not all_fix_files:
        raise Excluded("other", "the fix commit changes tests only; nothing to find")
    # The recall target and the scope base are the Python source files the fix touched.
    # Docs, changelogs, frontends and env examples in the same commit are neither a place a
    # finding can land nor part of the class (first build: CHANGELOG.md, README_*.md, *.ts,
    # .env.example all appeared in fix_files). The reference patch keeps every file so the
    # oracle applies the maintainers' whole fix.
    py_fix_files = [f for f in all_fix_files if f.endswith(".py")]
    if not py_fix_files:
        raise Excluded("no_python_fix")
    # A file the fix CREATES (a new helper module) does not exist in the tree the agent sees,
    # so no finding can land on it: it is never a recall target or the task's main file
    # (8 of the first 33 tasks listed one; 3 used it as `file`).
    present = set(_tree(repo, vuln))
    fix_files = [f for f in py_fix_files if f in present]
    if not fix_files:
        raise Excluded("fix_adds_files_only")
    # A fix past either number bundles unrelated work (K13): geolens's commit carries 14 test
    # modules (csp, authz, dos ...) and 11 source files, so the fix test demanded every one of
    # those fixes and a finding on an authz hunk counted as recall for this class.
    # Counted over every Python source file the fix touches, new ones included: five modified
    # files plus four new modules is nine files of work, not five.
    n_mods = len(fix_test_modules(run_tests))
    if len(py_fix_files) > calib.MAX_FIX_SOURCE_FILES or n_mods > calib.MAX_FIX_TEST_MODULES:
        raise Excluded("fix_not_isolated", f"{len(py_fix_files)} Python source files, {n_mods} test modules")

    cwes = cand.get("cwe") or []
    cwe = calib.CWE if calib.CWE in cwes or not cwes else str(cwes[0])
    library = str(cand.get("library") or "") or detect_library(repo, vuln, fix_files)
    subdir = project_subdir(sorted(present), run_tests)
    suite = suite_test_argv(repo, vuln, run_tests, subdir)
    if not suite_has_tests(sorted(present), suite[3], ignored=fix_test_modules(run_tests)):
        raise Excluded("no_test_suite", f"{suite[3]} holds no test module besides the fix test's")
    cutoff = commit_date(repo, fix)
    install_mode = str(cand.get("install_mode") or "uv")
    base_image, install = image_recipe(repo, vuln, cutoff, sast_tools=sast_tools, install_mode=install_mode,
                                       subdir=subdir,
                                       extra_names=calib.install_extras_for(str(cand.get("repo_url") or ""), str(cand.get("project") or "")))
    base_digest = load_base_digests(Path(repos_file)).get(base_image, "")
    reference = reference_patch(repo, vuln, fix, all_fix_files)
    hidden = hidden_patch(repo, vuln, fix, test_files)
    review = _review(cand)
    fields: Dict[str, Any] = dict(
        task_id=task_id, eval_id=calib.EVAL_ID, repo=task_id, repo_url=str(cand["repo_url"]), commit=vuln,
        property=calib.PROPERTY,
        description=str(cand.get("summary_category") or "outbound request destination not restricted"),
        file=fix_files[0], find="", replace="", hidden_test=shlex.join(suite), suite_test=shlex.join(suite),
        container_test=list(suite), pythonpath=[], agent="agents/egress.md", canary=canary,
        source=SOURCE_ADVISORY, kind=KIND_ADVISORY, is_negative=False, advisory_id=ghsa, cwe=cwe,
        project=str(cand.get("project") or ""), vuln_commit=vuln, fix_commit=fix, fix_files=fix_files,
        scope_files=scope_files(repo, vuln, fix_files), hidden_patch="tests/hidden.patch",
        fix_test=fix_test_argv(run_tests), fp_files=[], sub_scenario=str(cand.get("sub_scenario") or "other"),
        library=library, disclosure_date=str(cand.get("disclosure_date") or ""), split="", anchor=False,
        oracle2=[], scope_rule=SCOPE_REACHABLE_FROM_FIX, contamination={},
        task_dir=task_dir_rel(tasks_dir, task_id),
    )
    fields.update({k: v for k, v in review.items() if k in _TASK_FIELDS})
    task = Task(**fields)
    changes = {f: hs for f, hs in fix_changes(repo, vuln, fix, all_fix_files + test_files).items() if f in fix_files}
    hunks = {f: [h["range"] for h in hs] for f, hs in changes.items()}
    # K21: a finding counts inside the function around the changed lines, not anywhere near a hunk
    zones, uncredited = credit_zones(repo, vuln, fix, changes)
    record = task_record(task, fix_hunks=hunks, dependency_cutoff=cutoff, review=review,
                         base_image=base_image, base_image_digest=base_digest, install_mode=install_mode,
                         fix_zones=zones, uncredited_hunks=uncredited)
    record["fix_span"] = list(span)                      # the fix commits used, oldest first
    record["fix_refs_unresolved"] = list(unresolved)     # listed refs that name no commit in the repository
    record["fix_on_default_branch"] = on_default_branch(repo, fix)   # False: squashed PR commit or release branch
    write_task_dir(task, task_dir=Path(tasks_dir) / task_id,
                   dockerfile_text=dockerfile({"repo_url": task.repo_url, "vuln_commit": vuln}, base_image, install,
                                              base_digest=base_digest or None),
                   reference=reference, hidden=hidden, record=record, verify_source=verify_source)
    _append_calib_repo(Path(repos_file), task, base_image, install)
    return task


def _default_canary() -> str:
    return (calib.REPO / "evals" / "registry" / "CANARY.txt").read_text().strip()


def build_all(cands: Iterable[Dict], *, work: Path, dry_run: bool = False, log=print, **build_kwargs) -> Dict:
    """The selection funnel over `cands` (W-A candidate dicts). Returns
    `{"dry_run", "total", "built", "excluded": {reason: n}, "tasks": [Task], "task_ids",
    "exclusions": [{ghsa_id, project, reason, note}], "kept": [task_id], "verifier_vendored": bool,
    "vendored": {task_id: bool}}` and prints the funnel through `log`. A candidate excluded
    `clone_failed` keeps the task dir and the tasks.jsonl record of an earlier build (`kept`):
    the repository did not answer, which is no verdict on the task (K13). `dry_run` clones and
    classifies but writes only under
    `work/dry-run/` (never the repo's tasks dir, repos.yaml or exclusions.jsonl). Extra keyword
    arguments go to `build_task` (`tasks_dir`, `canary`, `verify_source`, `size_limit_py_files`,
    `repos_file`, `sast_tools`); `exclusions_file` (default `EXCLUSIONS_FILE`, None to skip) is
    rewritten with every exclusion of this run."""
    work = Path(work)
    exclusions_file = build_kwargs.pop("exclusions_file", EXCLUSIONS_FILE)
    if dry_run:
        build_kwargs["tasks_dir"] = work / "dry-run" / "tasks"
        build_kwargs["repos_file"] = work / "dry-run" / "repos.yaml"
        exclusions_file = None
    build_kwargs.setdefault("canary", _default_canary())
    tasks_dir = Path(build_kwargs.get("tasks_dir", TASKS_DIR))
    jsonl = tasks_dir.parent / TASKS_JSONL.name
    earlier: Dict[str, Task] = {}                   # the records of the build before this one
    if not dry_run and jsonl.is_file():
        earlier = {rec["task_id"]: Task(**{k: v for k, v in rec.items() if k in _TASK_FIELDS})
                   for rec in (json.loads(l) for l in jsonl.read_text().splitlines() if l.strip())}
    tasks: List[Task] = []
    records: List[Task] = []                        # tasks.jsonl: this run's tasks and the kept ones, in candidate order
    kept: List[str] = []
    excluded: Dict[str, int] = {}
    exclusions: List[Dict[str, str]] = []
    vendored: Dict[str, bool] = {}
    total = 0
    for cand in cands:
        total += 1
        note = ""
        if cand.get("exclusion_reason"):            # a measured exclusion recorded on the candidate
            reason = cand["exclusion_reason"]
            excluded[reason] = excluded.get(reason, 0) + 1
            exclusions.append({"ghsa_id": str(cand.get("ghsa_id", "")), "project": str(cand.get("project", "")),
                               "reason": reason, "note": "recorded on the candidate"})
            continue
        try:
            task, reason = _build_task(cand, work=work, **build_kwargs), None
        except Excluded as e:
            task, reason, note = None, e.reason, e.note
        except Exception as e:                      # one bad candidate never stops the funnel
            task, reason, note = None, "other", f"{type(e).__name__}: {e}"
        if task is not None:
            tasks.append(task)
            records.append(task)
            vendored[task.task_id] = verifier_vendored(tasks_dir / task.task_id)
            continue
        reason = reason if reason in calib.EXCLUSION_REASONS else "other"
        if reason == "clone_failed":
            tid = task_id_of(cand)
            if (tasks_dir / tid / "task.toml").is_file():
                kept.append(tid)
                note += "; the task dir of an earlier build is kept"
                if tid in earlier and not earlier[tid].is_negative:
                    records.append(earlier[tid])
        excluded[reason] = excluded.get(reason, 0) + 1
        exclusions.append({"ghsa_id": str(cand.get("ghsa_id", "")), "project": str(cand.get("project", "")),
                           "reason": reason, "note": note})
    result = {"dry_run": dry_run, "total": total, "built": len(tasks),
              "excluded": dict(sorted(excluded.items())), "tasks": tasks, "task_ids": [t.task_id for t in tasks],
              "exclusions": exclusions, "kept": kept, "verifier_vendored": bool(tasks) and all(vendored.values()),
              "vendored": vendored}
    log(f"calib-build funnel{' (dry run)' if dry_run else ''}: {total} candidates")
    log(f"  {'built':<24}{len(tasks):>5}")
    for reason, n in result["excluded"].items():
        log(f"  {reason:<24}{n:>5}")
    log(f"  verifier_vendored: {'true' if result['verifier_vendored'] else 'false'}")
    if exclusions_file is not None and not dry_run:
        p = Path(exclusions_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("".join(json.dumps(x, sort_keys=True) + "\n" for x in exclusions))
    # Negative controls are built by `calib-negatives` (evals.calib.negatives), not by this funnel:
    # their records and task dirs survive a rebuild of the positives (it used to delete both).
    negs = [t for t in earlier.values() if t.is_negative]
    if not dry_run and tasks_dir.is_dir():
        # a task dir left from an earlier build would still run under `harbor run -p tasks/`
        keep = {t.task_id for t in tasks} | {t.task_id for t in negs} | set(kept)
        for d in tasks_dir.iterdir():
            if d.is_dir() and d.name not in keep and (d / "task.toml").is_file():
                shutil.rmtree(d)
    if not dry_run:
        # tasks.jsonl sits beside tasks/ (TASKS_JSONL for the default dir): calib-validate's gate and
        # calib-split read it. It was never written, so the gate saw no tasks and judged nothing.
        write_tasks_jsonl(records + negs, jsonl)
    return result


def write_tasks_jsonl(tasks: Sequence[Task], path: Path = TASKS_JSONL) -> None:
    """One `Task.to_record()` per line (sorted keys), so `Task(**json.loads(line))` round-trips."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(t.to_record(), sort_keys=True, ensure_ascii=False) + "\n" for t in tasks))


def load_calib_repos(path: Path = CALIB_REPOS_FILE) -> Dict[str, RepoConfig]:
    """`repos.load_repos(path)`: one RepoConfig per built task (key = task_id), `image.base` honoured."""
    return load_repos(Path(path))
