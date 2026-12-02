"""Negative controls for the calibration set (evals/calib/CONTRACTS.md, W-B).

A negative task has no planted bug. The expected report has NO finding in the class; any class
finding, on whatever file, is a false positive (K3; the `fp` reward dimension, aggregated to the
FPR by W-D); any edit outside `tests/`, `test/` is a scope failure; the project's suite must
still pass. The task dir has no `tests/hidden.patch` — the `fix/` dimension sees that and runs
the suite only. `fp_files` is information for the grader's reasoning and the card, never the
gate: a negative may have none.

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
                                              positives, at the project's newest class fix by
                                              commit order; refused when another class advisory
                                              of the project is not verifiably fixed there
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
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from evals import calib
from evals.agent.types import KIND_ADVISORY, SCOPE_REACHABLE_FROM_FIX, SOURCE_ADVISORY, Task

from . import build as _b

TASKS_DIR = calib.TASKS_DIR
KINDS = ("fixed", "clean")

__all__ = ["build_negative", "build_negatives", "merge_tasks_jsonl", "negative_task_id", "http_calling_files",
           "heavy_dependencies", "unfixed_class_advisories", "class_advisories_for", "build_twins", "NegativeExcluded",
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
    urllib3, urllib.request): a clean negative's `fp_files`. Information only (K3): a class
    finding counts on any file. The scan is a hint, not a list of where the class can occur: it
    gave fastapi nothing but scripts/ and missed httpx's own _client.py."""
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
    "later_class_advisory",   # fixed: another class advisory of the project (by project_key) is not verifiably
                              # fixed at the twin's commit: a finding on its hole would be a true positive
    "has_class_advisory",     # clean: the project has an advisory in the class
    "unpinned_commit",        # clean: the selection names no 40-hex commit
    "repo_too_large",         # > size limit Python files at the commit
    "env_too_heavy",          # clean: dependency metadata names an ML/GPU stack (torch, CUDA wheels, ...)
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


def unfixed_class_advisories(repo: Path, commit: str, others: Iterable[Dict], *, skip_id: str = "",
                             aliases: Optional[Dict[str, str]] = None) -> List[str]:
    """Ids of the advisories in `others` (the project's class advisories) that are NOT verifiably
    fixed at `commit`: a twin there may still carry that advisory's hole, so a finding on it would
    be a true positive scored as a false one.

    An advisory is fixed at `commit` when its fix commits (`fix_commit` and every commit or pull
    ref in `fix_refs`, resolved as the positives' are: `build.resolve_fix_refs`, `build.fix_span`)
    are known, all in the repository, one line of history, and the newest of them is `commit` or
    an ancestor of it. No fix commit known, a listed commit the repository does not have, and
    commits on several lines are all "not fixed", whatever the disclosure dates.

    Until 2026-11-30 only `fix_commit` was read, an advisory with no fix commit or one missing
    from the clone was assumed fixed (6 of 20 recorded twins went through that branch), and a
    later fix counted only when it touched the twin's own files: label-studio's 2022 twin kept
    the hole its 2024 advisory fixed in a helper the twin's file calls. CloneFailed when the
    repository does not answer a fetch."""
    repo = Path(repo)
    out = []
    for a in others:
        gid = str(a.get("ghsa_id") or "")
        if not gid or gid == skip_id:
            continue
        shas, unresolved = _b.resolve_fix_refs(repo, _b.fix_refs_of(a, aliases))
        fixed = bool(shas) and not any(_b._SHA.match(r.strip()) or _b._COMMIT_URL.search(r) for r in unresolved)
        if fixed:
            try:
                newest = _b.fix_span(repo, shas)[1]
                fixed = _b._git(repo, "merge-base", "--is-ancestor", newest, commit, check=False).returncode == 0
            except ValueError:                         # FixAmbiguous: no single newest commit to ask about
                fixed = False
        if not fixed:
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
    `fixed` twin is refused when any other of them is not verifiably fixed at its commit
    (`unfixed_class_advisories`); a `clean` project is refused when there is any. `install_mode` is the positive's recipe ("uv" | "timemachine").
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
        try:
            later = unfixed_class_advisories(repo, commit, class_advisories, skip_id=task.advisory_id)
        except _b.CloneFailed as e:
            raise NegativeExcluded("clone_failed", str(e)) from e
        if later:
            raise NegativeExcluded("later_class_advisory", ", ".join(later))
    else:
        heavy = heavy_dependencies(repo, commit)
        if heavy:
            raise NegativeExcluded("env_too_heavy", ", ".join(heavy))
    # information only (K3): a class finding is a false positive on any file, so none is no reason to refuse
    fp_files = list(task.fix_files) if kind == "fixed" else http_calling_files(repo, commit)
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
                                          subdir=subdir, extra_names=calib.install_extras_for(task.repo_url, task.project))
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


def _newest_fix_first(group: Sequence[Task], url: str, dest: Path, *, fresh: bool = False) -> List[Task]:
    """A project's positives, newest fix first by COMMIT order (the number of commits behind each
    fix; disclosure date only breaks a tie). Read from the project's clone in `dest`; when it
    does not answer, disclosure order stands in and the build that follows reports the failure."""
    def by_date(t: Task):
        return (t.disclosure_date, t.task_id)
    if len(group) < 2:
        return list(group)
    try:
        repo = _b.clone_candidate(url, max(group, key=by_date).fix_commit, dest, fresh=fresh)
        _b.resolve_fix_refs(repo, [t.fix_commit for t in group])         # fetches a fix commit the clone lacks
    except (_b.CloneFailed, subprocess.CalledProcessError):
        return sorted(group, key=by_date, reverse=True)

    def behind(t: Task) -> int:
        r = _b._git(repo, "rev-list", "--count", t.fix_commit, check=False)
        return int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else -1
    return sorted(group, key=lambda t: (behind(t),) + by_date(t), reverse=True)


def build_twins(positives: Sequence[Task], advisories: Sequence[Dict], *, work: Path,
                built_ids: Optional[Iterable[str]] = None, tasks_dir: Path = TASKS_DIR, canary: str,
                log: Optional[Callable] = print, aliases: Optional[Dict[str, str]] = None,
                **build_kwargs) -> Dict[str, Any]:
    """One `fixed` twin per project over ANY list of positives (today's or later ones): positives
    whose image did not build (not in `built_ids`, when given) are skipped. A project is a
    `calib.project_key` (`aliases` default the selection file's), so a repository under two names
    gets one twin, named as its newest positive names it.

    The twin sits at the NEWEST class fix of the project by commit order: every other fix of the
    project then lies behind it, which is the only commit where `unfixed_class_advisories` can
    come back empty. Twins were tried newest DISCLOSURE first: flyto-core's sat at a July commit
    for an advisory disclosed in November. When that twin is refused the older fixes are still
    tried; each is refused `later_class_advisory` unless the project's history is not one line.
    `advisories` are the class's candidates.jsonl records. Extra keyword arguments go to
    build_negative.
    -> {"tasks", "built", "excluded": [{entry, kind, reason, note}], "proposed": [], "kept": [ids]};
    `kept` are negatives of an earlier run whose repository did not answer on this one (they are
    in `tasks`, not in `built`)."""
    built = set(built_ids) if built_ids is not None else None
    aliases = calib.load_aliases() if aliases is None else aliases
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
        by_project.setdefault(calib.project_key(t.project or t.repo_url, aliases) or t.task_id, []).append(t)
    for key in sorted(by_project):
        group = by_project[key]
        lead = max(group, key=lambda x: (x.disclosure_date, x.task_id))      # the project's name and URL of today
        tid = negative_task_id(lead.project or lead.repo, "fixed")
        kw = dict(build_kwargs)
        ordered = _newest_fix_first(group, lead.repo_url, Path(work) / tid, fresh=bool(kw.get("fresh")))
        if len(group) > 1:
            kw["fresh"] = False                                              # cloned just now, for the order
        done = False
        for t in ordered:
            entry = t.advisory_id or t.task_id
            if done:
                exclude(entry, "fixed", "duplicate_project", tid)
                continue
            cand = cand_by_id.get(t.advisory_id, {})
            twin_of = Task(**{**t.to_record(), "project": lead.project, "repo_url": lead.repo_url})
            done = _try(out, exclude, log, entry, "fixed", twin_of, False, work=work, tasks_dir=tasks_dir, canary=canary,
                        install_mode=str(cand.get("install_mode") or "uv"),
                        class_advisories=class_advisories_for(lead.project, lead.repo_url, advisories, aliases),
                        **kw) is not None
    return out


def build_negatives(selection: Dict, positives: Sequence[Task], advisories: Sequence[Dict], *, work: Path,
                    built_ids: Optional[Iterable[str]] = None, include_proposed: bool = False,
                    tasks_dir: Path = TASKS_DIR, canary: str, log: Optional[Callable] = print,
                    aliases: Optional[Dict[str, str]] = None, **build_kwargs) -> Dict[str, Any]:
    """Every negative: build_twins over `positives` (one fixed twin per project with a built
    positive; Victor 2026-11-28), then the `clean` projects of `selection` (the `negatives` block
    of candidates/egress.yaml; with `include_proposed` also `clean_proposed`). A clean entry needs a
    40-hex `commit` and no class advisory. Extra keyword arguments go to build_negative.
    -> {"tasks": [Task], "built": [ids], "excluded": [{entry, kind, reason, note}], "proposed": [ids],
    "kept": [ids]}; a negative that fails is excluded, never fatal."""
    aliases = calib.load_aliases() if aliases is None else aliases
    out = build_twins(positives, advisories, work=work, built_ids=built_ids, tasks_dir=tasks_dir, canary=canary,
                      log=log, aliases=aliases, **build_kwargs)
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
                 canary=canary, class_advisories=class_advisories_for(proj, str(e["repo_url"]), advisories, aliases),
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
