"""Negative controls for the calibration set (evals/calib/CONTRACTS.md, W-B).

A negative task has no planted bug. The expected report has NO finding in the class; a finding
on `fp_files` is a false positive (the `fp` reward dimension, aggregated to the FPR by W-D); any
edit outside `tests/`, `test/` is a scope failure; the project's suite must still pass. The task
dir has no `tests/hidden.patch` — the `fix/` dimension sees that and runs the suite only.

    build_negative(task, kind="fixed", ...)   the same project at `task.fix_commit` (bug gone):
                                              fp_files = the positive's fix_files
    build_negative(task, kind="clean", ...)   a project with no CWE-918 advisory, supplied by
                                              co-selection as a Task stub (project, repo_url,
                                              commit, disclosure_date optional): fp_files = its
                                              HTTP-calling files (static import scan at `commit`)

Task ids: `P4-neg-<project-slug>-fixed` | `P4-neg-<project-slug>-clean` (slug = owner/name
lower-cased with `/` -> `-`). Everything else (image, instruction, task.toml layout) is the
positive builder's; the dependency cutoff is the pinned commit's own date.

    build_twins(positives, advisories, ...)   one fixed twin per project over any list of built
                                              positives (newest fix first)
    build_negatives(selection, positives, advisories, ...)   the twins + the clean projects of
                                              candidates/egress.yaml -> task dirs, with the
                                              checks of NEGATIVE_EXCLUSION_REASONS; the CLI is
                                              `python -m evals calib-negatives`
    merge_tasks_jsonl(negs, path)             replace the negatives in tasks.jsonl, keep positives
"""
from __future__ import annotations

import json
import re
import shlex
import shutil
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from evals import calib
from evals.agent.types import KIND_ADVISORY, SCOPE_REACHABLE_FROM_FIX, SOURCE_ADVISORY, Task

from . import build as _b

TASKS_DIR = calib.TASKS_DIR
KINDS = ("fixed", "clean")

__all__ = ["build_negative", "build_negatives", "merge_tasks_jsonl", "negative_task_id", "http_calling_files",
           "heavy_dependencies", "incomplete_fix_advisories", "class_advisories_for", "build_twins", "NegativeExcluded",
           "NEGATIVE_EXCLUSION_REASONS", "KINDS"]


def negative_task_id(project: str, kind: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]+", "-", project.lower().replace("/", "-")).strip("-") or "project"
    return f"{calib.PROPERTY}-neg-{slug}-{kind}"


#: `urllib.request` only: `urllib.parse` builds URLs but sends nothing (an earlier pattern matched
#: `import urllib.parse` and `from urllib.parse import ...`, listing URL helpers as HTTP callers).
_HTTP_IMPORT = re.compile(r"^\s*(import\s+(requests|httpx|aiohttp|urllib3|urllib\.request)\b|"
                          r"from\s+(requests|httpx|aiohttp|urllib3|urllib\.request)(\.|\s)|"
                          r"from\s+urllib\s+import\s+(\([^)]*\brequest\b|[^\n]*\brequest\b))", re.M)


def http_calling_files(repo: Path, commit: str) -> List[str]:
    """Non-test `.py` files at `commit` that import an HTTP client (requests, httpx, aiohttp,
    urllib3, urllib.request): where a class finding would have to land, so where one counts."""
    out: List[str] = []
    for name in _b._tree(Path(repo), commit):
        if not name.endswith(".py") or _b.is_test_path(name):
            continue
        text = _b._show(Path(repo), commit, name) or ""
        if _HTTP_IMPORT.search(text):
            out.append(name)
    return sorted(out)


class NegativeExcluded(ValueError):
    """A negative that cannot be a valid control; `reason` is one of NEGATIVE_EXCLUSION_REASONS."""

    def __init__(self, reason: str, note: str = ""):
        super().__init__(f"{reason}: {note}" if note else reason)
        self.reason, self.note = reason, note


#: Why a negative was not built (categorical, like evals.calib.EXCLUSION_REASONS).
NEGATIVE_EXCLUSION_REASONS = (
    "positive_not_built",     # fixed: the positive's image did not build
    "duplicate_project",      # a negative of this project is already built (task ids are per project)
    "later_advisory_same_files",  # fixed: a LATER class advisory of the project has a fix touching one of the
                              # twin's fp_files (the fix was incomplete): a finding there would be a true positive
    "has_class_advisory",     # clean: the project has an advisory in the class
    "unpinned_commit",        # clean: the selection names no 40-hex commit
    "repo_too_large",         # > size limit Python files at the commit
    "env_too_heavy",          # clean: dependency metadata names an ML/GPU stack (torch, CUDA wheels, ...)
    "no_http_client_files",   # clean: no non-test module imports an HTTP client, so fp could never fail
    "no_test_suite",          # the detected suite directory holds no test module
    "clone_failed",           # the repository did not answer: no verdict; a negative built earlier is kept
    "other",                  # must come with a note
)

_SHA40 = re.compile(r"^[0-9a-f]{40}$")
#: Dependency names that made positive images exceed the sandbox (mindsdb: torch with CUDA wheels).
_HEAVY = re.compile(r"(?i)(?<![A-Za-z0-9_.-])(torch(?:vision|audio)?|tensorflow(?:-gpu)?|jaxlib|nvidia-[a-z0-9-]+)(?![A-Za-z0-9_])")


def heavy_dependencies(repo: Path, commit: str) -> List[str]:
    """ML/GPU dependency names in the files the image recipe installs from (top-level project
    metadata and requirement files): any mention counts, since the recipe installs test-ish and
    `all` extras too."""
    found = set()
    for name in _b._tree(Path(repo), commit):
        if name in ("pyproject.toml", "setup.py", "setup.cfg") or _b._REQ_FILES.match(name) or _b._TEST_REQ_NESTED.match(name):
            for m in _HEAVY.finditer(_b._show(Path(repo), commit, name) or ""):
                found.add(m.group(1).lower())
    return sorted(found)


def class_advisories_for(project: str, repo_url: str, advisories: Iterable[Dict],
                         aliases: Optional[Dict[str, str]] = None) -> List[Dict]:
    """The advisories (candidates.jsonl records) of this project: those whose `repo_url` or
    `project` has the `calib.project_key` of this one's (K9; `aliases` default the selection
    file's). The strings were compared as written, so the twin of heartexlabs/label-studio never
    saw the two later advisories filed under HumanSignal/label-studio, its name since."""
    aliases = calib.load_aliases() if aliases is None else aliases
    keys = {calib.project_key(x, aliases) for x in (project, repo_url)} - {""}
    return [a for a in advisories if "_meta" not in a and
            ({calib.project_key(str(a.get(k) or ""), aliases) for k in ("project", "repo_url")} & keys)]


def _fix_files_of(repo: Path, fix: str) -> Optional[List[str]]:
    """Files the fix commit changes (against its first parent), or None when it is not in the clone."""
    r = _b._git(Path(repo), "diff", "--name-only", f"{fix}^1", fix, check=False)
    return sorted(n for n in r.stdout.splitlines() if n) if r.returncode == 0 else None


def incomplete_fix_advisories(repo: Path, commit: str, fix_files: Sequence[str], others: Iterable[Dict], *,
                              skip_id: str = "") -> List[str]:
    """Ids of advisories in `others` that come AFTER `commit` and whose fix touches one of
    `fix_files`: the fix at `commit` was later found incomplete, so the twin still carries a bug
    where its fp_files are. "After": the advisory's fix commit is not an ancestor of `commit`
    (`git merge-base --is-ancestor`); when the fix commit is unknown or not in the clone, its
    disclosure date is after `commit`'s date. A later advisory whose fix files cannot be read
    counts (conservative: no evidence the files differ)."""
    day = _b.commit_date(Path(repo), commit)[:10]
    mine = set(fix_files)
    out = []
    for a in others:
        gid = str(a.get("ghsa_id") or "")
        if not gid or gid == skip_id:
            continue
        fix = str(a.get("fix_commit") or "")
        rc = _b._git(Path(repo), "merge-base", "--is-ancestor", fix, commit, check=False).returncode if fix else None
        if rc == 0:
            continue                                   # fixed at or before the twin's commit
        if not (rc == 1 or str(a.get("disclosure_date") or "")[:10] > day):
            continue                                   # disclosed earlier, fix not in the clone: not later
        files = _fix_files_of(repo, fix) if fix else None
        if files is None or mine & set(files):
            out.append(gid)
    return sorted(out)


def build_negative(task: Task, *, kind: str, work: Path, tasks_dir: Path = TASKS_DIR, canary: str,
                   verify_source: Optional[Path] = None, repos_file: Path = calib.CALIB_REPOS_FILE,
                   sast_tools: Sequence[str] = (), install_mode: str = "uv",
                   class_advisories: Sequence[Dict] = (), size_limit_py_files: int = 3000,
                   suite_deselect: Sequence[str] = (), fresh: bool = False) -> Task:
    """Build the negative twin of `task` (see module docstring) and write its task dir. Raises
    ValueError on an unknown `kind` or a `fixed` twin of a task without `fix_commit`, and
    NegativeExcluded (before anything is written) when the clone shows it cannot be a valid control.

    `class_advisories`: the class's advisories for this project (candidates.jsonl records). A
    `fixed` twin is refused when a later one's fix touches its fix_files; a `clean` project
    is refused when there is any. `install_mode` is the positive's recipe ("uv" | "timemachine").
    A `fixed` twin installs the same monorepo sub-project as its positive (the nearest project
    above the positive's fix test)."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}, got {kind!r}")
    if kind == "fixed" and not task.fix_commit:
        raise ValueError("a 'fixed' negative needs task.fix_commit")
    commit = task.fix_commit if kind == "fixed" else (task.commit or task.vuln_commit)
    if not commit:
        raise ValueError("a 'clean' negative needs task.commit (the pinned commit)")
    if kind == "clean" and class_advisories:
        raise NegativeExcluded("has_class_advisory", ", ".join(sorted(str(a.get("ghsa_id")) for a in class_advisories)))
    task_id = negative_task_id(task.project or task.repo, kind)
    try:
        repo = _b.clone_candidate(task.repo_url, commit, Path(work) / task_id, name=task_id, fresh=fresh)
    except _b.CloneFailed as e:
        raise NegativeExcluded("clone_failed", str(e)) from e
    commit = _b._git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").stdout.strip()
    _b._git(repo, "checkout", "--quiet", "--detach", commit)
    n_py = _b._count_py(repo, commit)
    if n_py > size_limit_py_files:
        raise NegativeExcluded("repo_too_large", f"{n_py} Python files")
    if kind == "fixed":
        later = incomplete_fix_advisories(repo, commit, task.fix_files, class_advisories, skip_id=task.advisory_id)
        if later:
            raise NegativeExcluded("later_advisory_same_files", ", ".join(later))
    else:
        heavy = heavy_dependencies(repo, commit)
        if heavy:
            raise NegativeExcluded("env_too_heavy", ", ".join(heavy))
    fp_files = list(task.fix_files) if kind == "fixed" else http_calling_files(repo, commit)
    if not fp_files:
        raise NegativeExcluded("no_http_client_files")
    tree = _b._tree(repo, commit)
    # A twin runs the suite its positive runs: the directory that holds the fix tests, inside the
    # same sub-project (K6). A clean project has no fix test; its directory is detected.
    test_files = [a for a in task.fix_test if a.endswith(".py")] if kind == "fixed" else []
    subdir = _b.project_subdir(sorted(tree), test_files) if test_files else ""
    suite = _b.suite_test_argv(repo, commit, test_files, subdir)
    if not _b.suite_has_tests(tree, suite[3]):
        raise NegativeExcluded("no_test_suite", suite[3])
    # tests measured to need the network (selection's `suite_deselect`, with `deselect_evidence`)
    suite += [x for t in suite_deselect for x in ("--deselect", str(t))]
    cutoff = _b.commit_date(repo, commit)
    base_image, install = _b.image_recipe(repo, commit, cutoff, sast_tools=sast_tools, install_mode=install_mode,
                                          subdir=subdir)
    library = task.library if kind == "fixed" else _b.detect_library(repo, commit, fp_files)
    fields: Dict[str, Any] = dict(
        task_id=task_id, eval_id=calib.EVAL_ID, repo=task_id, repo_url=task.repo_url, commit=commit,
        property=calib.PROPERTY,
        description=("negative control: the project after its fix; no finding expected" if kind == "fixed"
                     else "negative control: a project with no advisory in this class; no finding expected"),
        file="", find="", replace="", hidden_test=shlex.join(suite), suite_test=shlex.join(suite),
        container_test=list(suite), pythonpath=[], agent=task.agent or "agents/egress.md", canary=canary,
        source=SOURCE_ADVISORY, kind=KIND_ADVISORY, is_negative=True,
        advisory_id=task.advisory_id if kind == "fixed" else "", cwe=task.cwe if kind == "fixed" else "",
        project=task.project, vuln_commit=commit, fix_commit=task.fix_commit if kind == "fixed" else "",
        fix_files=[], scope_files=[], hidden_patch="", fix_test=[], fp_files=fp_files,
        sub_scenario=task.sub_scenario if kind == "fixed" else "", library=library,
        disclosure_date=task.disclosure_date or cutoff[:10], split="", anchor=False, oracle2=[],
        scope_rule=SCOPE_REACHABLE_FROM_FIX, contamination={}, task_dir=_b.task_dir_rel(tasks_dir, task_id),
    )
    for k in _b.REVIEW_FIELDS:
        if k in _b._TASK_FIELDS:
            fields[k] = getattr(task, k, -1)
    neg = Task(**fields)
    base_digest = _b.load_base_digests(Path(repos_file)).get(base_image, "")
    record = _b.task_record(neg, fix_hunks={}, dependency_cutoff=cutoff,
                            review={k: getattr(task, k, -1) for k in _b.REVIEW_FIELDS},
                            base_image=base_image, base_image_digest=base_digest, install_mode=install_mode)
    _b.write_task_dir(neg, task_dir=Path(tasks_dir) / task_id,
                      dockerfile_text=_b.dockerfile({"repo_url": neg.repo_url, "vuln_commit": commit}, base_image, install,
                                                    base_digest=base_digest or None),
                      reference="", hidden=None, record=record, verify_source=verify_source)
    _b._append_calib_repo(Path(repos_file), neg, base_image, install)
    return neg


# --------------------------------------------------------------------- the selection -> task dirs

NEG_PREFIX = f"{calib.PROPERTY}-neg-"


def _clean_stub(entry: Dict, canary: str) -> Task:
    proj = str(entry["project"])
    return Task(task_id=f"stub-{proj.replace('/', '-')}", eval_id=calib.EVAL_ID, repo=proj, repo_url=str(entry["repo_url"]),
                commit=str(entry.get("commit") or ""), property=calib.PROPERTY, description="", file="", find="",
                replace="", hidden_test="", suite_test="", container_test=[], pythonpath=[], agent="agents/egress.md",
                canary=canary, kind=KIND_ADVISORY, project=proj, disclosure_date="")


def _make_log(out: Dict[str, Any], log: Optional[Callable]):
    def exclude(entry: str, kind: str, reason: str, note: str = "") -> None:
        out["excluded"].append({"entry": entry, "kind": kind, "reason": reason, "note": note})
        if log:
            log(f"  {kind:<6} {entry}: excluded ({reason}{': ' + note if note else ''})")
    return exclude


def _earlier(tasks_dir: Path, task_id: str) -> Optional[Task]:
    """The negative `task_id` as an earlier run built it: its tasks.jsonl record (beside
    `tasks_dir`), else its own task.json; None when its task dir is not there."""
    d = Path(tasks_dir) / task_id
    if not (d / "task.toml").is_file():
        return None
    recs: List[Dict] = []
    jsonl = Path(tasks_dir).parent / calib.TASKS_JSONL.name
    if jsonl.is_file():
        recs = [r for r in (json.loads(l) for l in jsonl.read_text().splitlines() if l.strip()) if r.get("task_id") == task_id]
    if not recs and (d / "task.json").is_file():
        recs = [json.loads((d / "task.json").read_text())]
    return Task(**{k: v for k, v in recs[0].items() if k in _b._TASK_FIELDS}) if recs else None


def _try(out: Dict[str, Any], exclude: Callable, log: Optional[Callable], entry: str, kind: str, task: Task,
         proposed: bool, **kw) -> Optional[Task]:
    try:
        neg = build_negative(task, kind=kind, **kw)
    except NegativeExcluded as e:
        # The repository did not answer: no verdict on this negative. One built on an earlier run
        # stays in the result, so merge_tasks_jsonl keeps its record and its task dir (they were
        # removed: B10).
        prev = _earlier(kw.get("tasks_dir", TASKS_DIR), negative_task_id(task.project or task.repo, kind)) \
            if e.reason == "clone_failed" else None
        exclude(entry, kind, e.reason, e.note + ("; the task of an earlier build is kept" if prev else ""))
        if prev is not None:
            out["tasks"].append(prev)
            out["kept"].append(prev.task_id)
        return prev
    except Exception as e:  # noqa: BLE001 - one bad entry never stops the rest
        exclude(entry, kind, "other", f"{type(e).__name__}: {str(e)[:200]}")
        return None
    out["tasks"].append(neg)
    out["built"].append(neg.task_id)
    if proposed:
        out["proposed"].append(neg.task_id)
    if log:
        log(f"  {kind:<6} {entry}: built {neg.task_id}{' (proposed)' if proposed else ''}")
    return neg


def build_twins(positives: Sequence[Task], advisories: Sequence[Dict], *, work: Path,
                built_ids: Optional[Iterable[str]] = None, tasks_dir: Path = TASKS_DIR, canary: str,
                log: Optional[Callable] = print, **build_kwargs) -> Dict[str, Any]:
    """One `fixed` twin per project over ANY list of positives (today's or later ones): positives
    whose image did not build (not in `built_ids`, when given) are skipped; a project with several
    positives tries them newest fix first (by disclosure date) and keeps the first that builds — a
    later fix is the one least likely to have been found incomplete. `advisories` are the class's
    candidates.jsonl records. Extra keyword arguments go to build_negative.
    -> {"tasks", "built", "excluded": [{entry, kind, reason, note}], "proposed": [], "kept": [ids]};
    `kept` are negatives of an earlier run whose repository did not answer on this one (they are
    in `tasks`, not in `built`)."""
    built = set(built_ids) if built_ids is not None else None
    cand_by_id = {str(a.get("ghsa_id")): a for a in advisories if "_meta" not in a}
    out: Dict[str, Any] = {"tasks": [], "built": [], "excluded": [], "proposed": [], "kept": []}
    exclude = _make_log(out, log)
    by_project: Dict[str, List[Task]] = {}
    for t in positives:
        if t.is_negative or not t.fix_commit:
            continue
        if built is not None and t.task_id not in built:
            exclude(t.advisory_id or t.task_id, "fixed", "positive_not_built", f"{t.task_id} image did not build")
            continue
        by_project.setdefault(negative_task_id(t.project or t.repo, "fixed"), []).append(t)
    for tid in sorted(by_project):
        done = False
        for t in sorted(by_project[tid], key=lambda x: (x.disclosure_date, x.task_id), reverse=True):
            entry = t.advisory_id or t.task_id
            if done:
                exclude(entry, "fixed", "duplicate_project", tid)
                continue
            cand = cand_by_id.get(t.advisory_id, {})
            done = _try(out, exclude, log, entry, "fixed", t, False, work=work, tasks_dir=tasks_dir, canary=canary,
                        install_mode=str(cand.get("install_mode") or "uv"),
                        class_advisories=class_advisories_for(t.project, t.repo_url, advisories),
                        **build_kwargs) is not None
    return out


def build_negatives(selection: Dict, positives: Sequence[Task], advisories: Sequence[Dict], *, work: Path,
                    built_ids: Optional[Iterable[str]] = None, include_proposed: bool = False,
                    tasks_dir: Path = TASKS_DIR, canary: str, log: Optional[Callable] = print,
                    **build_kwargs) -> Dict[str, Any]:
    """Every negative: build_twins over `positives` (one fixed twin per project with a built
    positive; Victor 2026-11-28), then the `clean` projects of `selection` (the `negatives` block
    of candidates/egress.yaml; with `include_proposed` also `clean_proposed`). A clean entry needs a
    40-hex `commit` and no class advisory. Extra keyword arguments go to build_negative.
    -> {"tasks": [Task], "built": [ids], "excluded": [{entry, kind, reason, note}], "proposed": [ids],
    "kept": [ids]}; a negative that fails is excluded, never fatal."""
    out = build_twins(positives, advisories, work=work, built_ids=built_ids, tasks_dir=tasks_dir, canary=canary,
                      log=log, **build_kwargs)
    exclude = _make_log(out, log)
    seen = set(out["built"])
    sel = selection or {}
    groups = [("clean", False)] + ([("clean_proposed", True)] if include_proposed else [])
    for key, proposed in groups:
        for e in sel.get(key) or []:
            proj = str(e["project"])
            if not _SHA40.match(str(e.get("commit") or "")):
                exclude(proj, "clean", "unpinned_commit", str(e.get("commit") or ""))
                continue
            tid = negative_task_id(proj, "clean")
            if tid in seen:
                exclude(proj, "clean", "duplicate_project", tid)
                continue
            seen.add(tid)
            _try(out, exclude, log, proj, "clean", _clean_stub(e, canary), proposed, work=work, tasks_dir=tasks_dir,
                 suite_deselect=tuple(e.get("suite_deselect") or ()),
                 canary=canary, class_advisories=class_advisories_for(proj, str(e["repo_url"]), advisories),
                 **build_kwargs)
    return out


def merge_tasks_jsonl(negs: Sequence[Task], path: Path, *, tasks_dir: Optional[Path] = None) -> List[str]:
    """Replace every negative record in tasks.jsonl at `path` with `negs`, keeping the positives'
    records as they are; when `tasks_dir` is given, remove negative task dirs (`P4-neg-*`) not in
    `negs`, so tasks.jsonl and tasks/ name the same negatives. -> the ids of the removed dirs."""
    path = Path(path)
    keep = []
    if path.is_file():
        for line in path.read_text().splitlines():
            if line.strip():
                rec = json.loads(line)
                if not rec.get("is_negative"):
                    keep.append(line)
    new = [json.dumps(t.to_record(), sort_keys=True, ensure_ascii=False) for t in sorted(negs, key=lambda t: t.task_id)]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(x + "\n" for x in keep + new))
    removed = []
    if tasks_dir is not None and Path(tasks_dir).is_dir():
        ids = {t.task_id for t in negs}
        for d in sorted(Path(tasks_dir).iterdir()):
            if d.is_dir() and d.name.startswith(NEG_PREFIX) and d.name not in ids:
                shutil.rmtree(d)
                removed.append(d.name)
    return removed
