"""Splits, seal and contamination bins for the calibration tasks (Phase 1, W-D).

    stratum(task)                 "sub_scenario|library" — the key the balance is reported by
    assign(tasks, seed=...)       task_id -> train | validation | test: one draw per project
                                  (`calib.split_of(calib.project_key(repo_url, aliases), seed)`)
    balance(tasks, assignment)    {stratum: {split: tasks}} — reported, never enforced
    check_balance(tasks)          warnings: a project above 15 % of the positives (A3 cap)
    derive(tasks, seed=...)       the tasks with `split`, `anchor` and `contamination` filled in
    content_hash(task_dir)        sha256 over the four files that are a task's content (SEAL_FILES)
    seal_for(tasks_dir, ids)      the registry's `splits.test_hash` (the seal)
    dir_hash(task_dir)            "sa-dirtree-sha256-v1" hash of a whole task dir (manifest digests)
    write_splits(...)             splits/<split>/<task_id> relative symlinks + <split>.dataset.toml
    manifest_toml(...)            the Harbor-shaped dataset manifest (a record, not what
                                  `harbor run -p` reads — see CONTRACTS.md "Harbor facts")
    check_seal(registry, ...)     recompute test_hash and compare with the registry entry
    load_cutoffs() / contamination_bin(...)   pre | post | unknown at month granularity

Assignment (CONTRACTS.md A9, K9): every task of a project gets `split_of(project key, seed)`,
a draw against `calib.SPLIT_SHARES` that depends on nothing but the key and the seed. Adding or
dropping a task therefore moves no other task. The earlier algorithm shuffled the sorted group
list and filled the largest deficit: on the real 52 tasks, dropping one train task moved up to
35 others, 31 of them across the test boundary, so any change to the task list broke the seal.
What the draw gives up is balance: with about 30 projects the split sizes and the strata are as
uneven as chance makes them, and `balance` reports that instead of hiding it.

`split`, `anchor` and `contamination` are not stored (K17): tasks.jsonl is the build's file, and
`derive` computes the three from the registry's seed and anchor list and the cutoffs file
whenever tasks are read.

`splits/<split>/` (symlinks) and `<split>.dataset.toml` are the published record of an
assignment, with our own digest algorithm (`[metadata] digest_algorithm`) so nobody mistakes a
digest for a Hub digest. `calib-run` does not read them: it names its tasks to Harbor itself.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import yaml

from ..agent.types import SPLITS, Task
from . import (CLASS_DIR, CLASS_NAME, CUTOFFS_FILE, REPO, SPLIT_SHARES, SPLITS_DIR, TASK_ORG, TASKS_DIR, load_aliases,
               project_key, split_of)

DIGEST_ALGORITHM = "sa-dirtree-sha256-v1"
#: The files that are a task's content, relative to its dir (K9). The seal covers these and the
#: task ids, nothing else: the ten vendored verifier files are the same in every task dir, and a
#: verifier fix must not break the seal of a test set nobody touched.
SEAL_FILES = ("environment/Dockerfile", "solution/reference.patch", "tests/hidden.patch", "task.json")
#: A3: co-selection caps any project at this share of the positives; `assign` warns past it.
PROJECT_CAP = 0.15
_MONTH_RE = re.compile(r"^(\d{4})-(\d{2})")


# ----------------------------------------------------------------- strata and assignment

def stratum(task: Task) -> str:
    return f"{task.sub_scenario}|{task.library}"


def shares() -> List[float]:
    """`calib.SPLIT_SHARES` in SPLITS order (train, validation, test): the registry's
    `splits.fractions`, kept in step with the constant the draw really uses."""
    by = dict(SPLIT_SHARES)
    return [float(by[s]) for s in SPLITS]


def group_key(task: Task, aliases: Optional[Mapping[str, str]] = None) -> str:
    """The project a task belongs to (K9): `calib.project_key` of its repository URL, so one
    repository under two names (a renamed organisation) is one project."""
    return project_key(task.repo_url, load_aliases() if aliases is None else aliases)


def check_balance(tasks: Sequence[Task], *, cap: float = PROJECT_CAP,
                  aliases: Optional[Mapping[str, str]] = None) -> List[str]:
    """Warnings for projects holding more than `cap` of the positive tasks (A3 monoculture
    cap). Returns sentences; empty when balanced."""
    positives = [t for t in tasks if not t.is_negative]
    if not positives:
        return []
    aliases = load_aliases() if aliases is None else aliases
    counts = Counter(group_key(t, aliases) for t in positives)
    out = []
    for proj, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        share = n / len(positives)
        if share > cap:
            out.append(f"project {proj} holds {n}/{len(positives)} positives ({share:.0%}), "
                       f"above the {cap:.0%} cap; it cannot straddle splits, so one split carries it all")
    return out


def assign(tasks: Sequence[Task], *, seed: int, aliases: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """task_id -> split (K9): `split_of(project key, seed)` for every task, positives and
    negatives alike. No shuffle and no quota, so the split of a task depends on its project and
    the seed only. `aliases` None reads the selection file's `aliases:` block."""
    ids = [t.task_id for t in tasks]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate task ids")
    aliases = load_aliases() if aliases is None else aliases
    return {t.task_id: split_of(group_key(t, aliases), int(seed)) for t in tasks}


def balance(tasks: Sequence[Task], assignment: Mapping[str, str]) -> Dict[str, Dict[str, int]]:
    """{stratum: {split: tasks}} for an assignment. Reported by `calib-split` and the card; the
    draw does not balance strata, so an empty cell is a fact to read, not an error."""
    out: Dict[str, Dict[str, int]] = {}
    for t in tasks:
        row = out.setdefault(stratum(t), {s: 0 for s in SPLITS})
        if assignment.get(t.task_id) in row:
            row[assignment[t.task_id]] += 1
    return dict(sorted(out.items()))


def derive(tasks: Sequence[Task], *, seed: int, aliases: Optional[Mapping[str, str]] = None,
           anchor: Iterable[str] = (), cutoffs: Optional[Mapping[str, str]] = None) -> List[Task]:
    """The tasks with `split`, `anchor` and `contamination` computed (K17), whatever the file
    stored for them: the split from the seed, the anchor flag from the registry's list, the
    contamination bin per model from the cutoffs."""
    assignment = assign(tasks, seed=seed, aliases=aliases)
    anchor, cutoffs = set(anchor), dict(cutoffs or {})
    return [dataclasses.replace(t, split=assignment[t.task_id], anchor=t.task_id in anchor,
                                contamination={m: contamination_bin(t.disclosure_date, m, cutoffs) for m in sorted(cutoffs)})
            for t in tasks]


def counts(tasks: Sequence[Task], assignment: Dict[str, str]) -> Dict[str, int]:
    """{train, validation, test, negatives} — the registry's `splits.counts`."""
    c = {s: 0 for s in SPLITS}
    c["negatives"] = 0
    for t in tasks:
        s = assignment.get(t.task_id)
        if s in c:
            c[s] += 1
        if t.is_negative:
            c["negatives"] += 1
    return c


# ----------------------------------------------------------------- hashes

def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def dir_hash(task_dir: Path) -> str:
    """`sa-dirtree-sha256-v1`: sha256 over the sorted lines "relpath\\0sha256(bytes)\\n" of
    every regular file under `task_dir` (relpath POSIX-style, relative to task_dir). File
    modes and timestamps are ignored; an empty directory hashes the empty string."""
    task_dir = Path(task_dir)
    if not task_dir.is_dir():
        raise FileNotFoundError(f"task dir {task_dir} does not exist")
    lines = []
    for p in sorted(task_dir.rglob("*")):
        if p.is_file():
            rel = p.relative_to(task_dir).as_posix()
            lines.append(f"{rel}\0{_sha256_file(p)}\n")
    lines.sort()
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def content_hash(task_dir: Path) -> str:
    """sha256 over the lines "relpath\\0sha256(bytes)\\n" of SEAL_FILES, in that order. A file the
    task does not have (a negative carries no hidden patch) is the line "relpath\\0absent\\n", so
    adding it later is a change."""
    task_dir = Path(task_dir)
    if not task_dir.is_dir():
        raise FileNotFoundError(f"task dir {task_dir} does not exist")
    lines = []
    for rel in SEAL_FILES:
        p = task_dir / rel
        lines.append(f"{rel}\0{_sha256_file(p) if p.is_file() else 'absent'}\n")
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def file_hashes(tasks_dir: Path, test_ids: Iterable[str]) -> Dict[str, Dict[str, str]]:
    """K9a: {task id: {seal file: sha256 | "absent"}} for the test tasks. Recorded beside the seal
    so a re-seal can say which files changed; ids and file names only, never content."""
    return {tid: {rel: (_sha256_file(Path(tasks_dir) / tid / rel) if (Path(tasks_dir) / tid / rel).is_file() else "absent")
                  for rel in SEAL_FILES} for tid in sorted(test_ids)}


def seal_hash(test_tasks: Sequence[Tuple[str, str]]) -> str:
    """sha256 over the sorted lines "task_id:hash\\n" of (task id, content hash) pairs."""
    lines = sorted(f"{tid}:{h}\n" for tid, h in test_tasks)
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def seal_for(tasks_dir: Path, test_ids: Iterable[str]) -> str:
    """The registry's `splits.test_hash` (K9): the sorted test task ids and, per task, the bytes
    of its four content files. Raises FileNotFoundError for a test task with no dir."""
    return seal_hash([(tid, content_hash(Path(tasks_dir) / tid)) for tid in sorted(set(test_ids))])


# ----------------------------------------------------------------- manifests and symlinks

def _toml_str(s: str) -> str:
    return json.dumps(str(s), ensure_ascii=True)


def manifest_toml(split: str, tasks: Sequence[Task], hashes: Dict[str, str], *,
                  seed: Optional[int] = None, version: str = "1") -> str:
    """The Harbor-shaped dataset manifest for one split. `hashes` maps task_id -> dir_hash.
    Parses with tomllib; `[metadata] digest_algorithm` names our algorithm so the digests are
    never mistaken for Hub (dirhash) digests."""
    if split not in SPLITS:
        raise ValueError(f"unknown split {split!r}")
    ts = sorted(tasks, key=lambda t: t.task_id)
    negatives = sum(1 for t in ts if t.is_negative)
    L = [f"# security-agents calib-{CLASS_NAME} {split} split — sealed record written by `python -m evals calib-split`.",
         "# `harbor run -p` reads the symlink directory next to this file, not this manifest.",
         'schema_version = "1.0"', "",
         "[dataset]",
         f"name = {_toml_str(f'{TASK_ORG}/calib-{CLASS_NAME}-{split}')}",
         f"version = {_toml_str(version)}",
         f"description = {_toml_str(f'{split} split of the {CLASS_NAME} calibration tasks (advisory-derived, see evals/calib/CONTRACTS.md)')}",
         'keywords = ["security"]', "",
         "[metadata]",
         f"digest_algorithm = {_toml_str(DIGEST_ALGORITHM)}",
         f"split = {_toml_str(split)}",
         f"seed = {int(seed) if seed is not None else -1}",
         f"counts = {{ tasks = {len(ts)}, positives = {len(ts) - negatives}, negatives = {negatives} }}", ""]
    for t in ts:
        h = hashes.get(t.task_id)
        if not h or not re.fullmatch(r"[0-9a-f]{64}", h):
            raise ValueError(f"no sha256 dir_hash for task {t.task_id}")
        L += ["[[tasks]]", f"name = {_toml_str(f'{TASK_ORG}/{t.task_id}')}", f'digest = "sha256:{h}"', ""]
    return "\n".join(L)


def manifest_path(split: str, splits_dir: Path = SPLITS_DIR) -> Path:
    return Path(splits_dir) / f"{split}.dataset.toml"


def write_splits(tasks: Sequence[Task], assignment: Dict[str, str], *, splits_dir: Path = SPLITS_DIR,
                 class_dir: Path = CLASS_DIR, seed: Optional[int] = None) -> Dict[str, Path]:
    """Write `splits/<split>/<task_id>` RELATIVE symlinks to `../../tasks/<task_id>` and one
    `<split>.dataset.toml` per split. Stale symlinks from a previous assignment are removed.
    Returns {split: split_dir}. Every task dir must exist (its hash goes in the manifest)."""
    splits_dir, class_dir = Path(splits_dir), Path(class_dir)
    tasks_dir = class_dir / "tasks"
    by_split: Dict[str, List[Task]] = {s: [] for s in SPLITS}
    for t in tasks:
        s = assignment.get(t.task_id)
        if s is None:
            raise ValueError(f"task {t.task_id} has no split assignment")
        if s not in by_split:
            raise ValueError(f"task {t.task_id}: unknown split {s!r}")
        by_split[s].append(t)
    hashes = {t.task_id: dir_hash(tasks_dir / t.task_id) for t in tasks}
    out: Dict[str, Path] = {}
    for s, ts in by_split.items():
        d = splits_dir / s
        d.mkdir(parents=True, exist_ok=True)
        for old in d.iterdir():
            if old.is_symlink():
                old.unlink()
        for t in ts:
            link = d / t.task_id
            target = os.path.relpath(tasks_dir / t.task_id, d)
            os.symlink(target, link)
        manifest_path(s, splits_dir).write_text(manifest_toml(s, ts, hashes, seed=seed))
        out[s] = d
    return out


# ----------------------------------------------------------------- the seal

def load_tasks_jsonl(path: Path) -> List[Task]:
    out = []
    for line in Path(path).read_text().splitlines():
        if line.strip():
            out.append(Task(**json.loads(line)))
    return out


def _registry_path(value: str) -> Path:
    p = Path(value)
    return p if p.is_absolute() else REPO / p


def check_seal(registry: Dict, tasks_dir: Path = TASKS_DIR,
               assignment: Optional[Dict[str, str]] = None) -> Tuple[bool, str]:
    """Recompute `splits.test_hash` over the current test task dirs and compare. The test ids
    come from `assignment` when given, else from the draw (the registry's seed) over the
    registry's tasks.jsonl; never from a `split` field stored in that file. -> (ok, message)."""
    want = str((registry.get("splits") or {}).get("test_hash") or "")
    if assignment is None:
        tasks_file = _registry_path(str(registry.get("tasks") or ""))
        if not tasks_file.is_file():
            return False, f"cannot check the seal: {tasks_file} does not exist"
        assignment = assign(load_tasks_jsonl(tasks_file), seed=int((registry.get("splits") or {}).get("seed") or 0))
    test_ids = sorted(tid for tid, s in assignment.items() if s == "test")
    if not want:
        return False, f"the test split is not sealed yet (test_hash empty; {len(test_ids)} test task(s))"
    for tid in test_ids:
        if not (Path(tasks_dir) / tid).is_dir():
            return False, f"seal broken: test task dir {Path(tasks_dir) / tid} is missing"
    got = seal_for(tasks_dir, test_ids)
    if got != want:
        return False, f"seal broken: test_hash {want[:12]}… recorded, {got[:12]}… recomputed over {len(test_ids)} task(s)"
    return True, f"seal intact: {want[:12]}… over {len(test_ids)} test task(s)"


# ----------------------------------------------------------------- contamination

def load_cutoffs(path: Path = CUTOFFS_FILE) -> Dict[str, str]:
    data = yaml.safe_load(Path(path).read_text()) or {}
    return {str(k): str(v) for k, v in (data.get("cutoffs") or {}).items()}


def contamination_bin(disclosure_date: str, model: str, cutoffs: Dict[str, str]) -> str:
    """pre | post | unknown at month granularity: a disclosure on or before the last day of
    the model's cutoff month is `pre` (the fix may be in its training data)."""
    cutoff = str(cutoffs.get(model, "unknown"))
    m_cut = _MONTH_RE.match(cutoff)
    m_dis = _MONTH_RE.match(str(disclosure_date or ""))
    if not m_cut or not m_dis:
        return "unknown"
    return "pre" if (int(m_dis.group(1)), int(m_dis.group(2))) <= (int(m_cut.group(1)), int(m_cut.group(2))) else "post"
