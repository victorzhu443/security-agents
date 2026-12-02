"""evals/calib/split.py and `calib-split`: one draw per project on a 40-task fixture (K9); the
seal over the four content files and the order of check and write; relative symlinks and
tomllib-parsable manifests; derived split fields (K17); contamination bins. Fixture tasks name
example.invalid projects. No model, no docker, no harbor."""
from __future__ import annotations

import json
import os
import tomllib
from collections import Counter
from pathlib import Path
from typing import Dict, List

import pytest
import yaml

from evals import calib
from evals.agent.types import SPLITS, Task
from evals.calib import split as sp

#: The fixtures place projects by the same draw the code uses, so they read the registry's seed
#: instead of assuming it (the seed is a production choice and changed once already).
REG_SEED = int(yaml.safe_load(calib.REGISTRY_FILE.read_text())["splits"]["seed"])

SUBS = ("redirect", "rebinding", "off_list", "scheme")
LIBS = ("requests", "httpx", "urllib")


def _task(tid: str, project: str, sub: str, lib: str, *, negative: bool = False, date: str = "2025-03-14") -> Task:
    return Task(task_id=tid, eval_id="security.calib.egress.v1", repo=tid, repo_url=f"https://example.invalid/{project}.git",
                commit="a" * 40, property="P4", description="categorical", file="pkg/f.py", find="", replace="",
                hidden_test="python -m pytest tests -q", suite_test="python -m pytest tests -q",
                container_test=["python", "-m", "pytest", "tests", "-q"], pythonpath=[], agent="agents/egress.md",
                canary="c", source="advisory", kind="advisory", is_negative=negative, project=project,
                sub_scenario=sub, library=lib, disclosure_date=date, scope_rule="reachable-from-fix")


def fixture_tasks() -> List[Task]:
    """40 tasks: 36 positives in 14 projects (sizes 1-4) over 4x3 strata, 2 fixed-twin negatives
    (sharing a positive's project) and 2 clean negatives (their own projects)."""
    tasks: List[Task] = []
    sizes = [4, 4, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 1, 1]           # 36 positives
    i = 0
    for p, size in enumerate(sizes):
        for _ in range(size):
            tasks.append(_task(f"P4-ghsa-{i:04d}", f"org/proj{p:02d}", SUBS[i % 4], LIBS[(i // 4) % 3],
                               date=f"202{5 + (i % 2)}-{(i % 12) + 1:02d}-10"))
            i += 1
    tasks.append(_task("P4-neg-proj00-fixed", "org/proj00", "redirect", "requests", negative=True))
    tasks.append(_task("P4-neg-proj05-fixed", "org/proj05", "scheme", "httpx", negative=True))
    tasks.append(_task("P4-neg-cleana-clean", "org/cleana", "other", "urllib", negative=True))
    tasks.append(_task("P4-neg-cleanb-clean", "org/cleanb", "other", "requests", negative=True))
    assert len(tasks) == 40
    return tasks


# ----------------------------------------------------------------- assignment

def test_assign_is_deterministic_from_seed_and_covers_every_task():
    tasks = fixture_tasks()
    a1, a2 = sp.assign(tasks, seed=0, aliases={}), sp.assign(tasks, seed=0, aliases={})
    assert a1 == a2 and set(a1) == {t.task_id for t in tasks}
    assert set(a1.values()) <= set(SPLITS)
    assert any(sp.assign(tasks, seed=s, aliases={}) != a1 for s in range(1, 6))   # the seed matters


def test_assign_never_straddles_a_project():
    tasks = fixture_tasks()
    for seed in range(8):
        a = sp.assign(tasks, seed=seed, aliases={})
        by_project: Dict[str, set] = {}
        for t in tasks:
            by_project.setdefault(t.project, set()).add(a[t.task_id])
        assert all(len(v) == 1 for v in by_project.values()), by_project
        # the fixed twin follows its positive's project
        assert a["P4-neg-proj00-fixed"] == a["P4-ghsa-0000"]


def test_assign_draws_the_shares_and_enforces_no_quota():
    """The old test pinned every split within one project of its quota. A draw per project has no
    quota: over many projects it approaches SPLIT_SHARES, on 18 projects it lands where it lands."""
    from evals import calib
    many = [_task(f"t{i}", f"org/many{i}", "redirect", "requests") for i in range(3000)]
    c = Counter(sp.assign(many, seed=0, aliases={}).values())
    for split, share in calib.SPLIT_SHARES:
        assert abs(c[split] / 3000 - share) < 0.03, (split, c)
    assert sp.shares() == [0.5, 0.2, 0.3]                          # train, validation, test
    tasks = fixture_tasks()
    for seed in range(8):
        a = sp.assign(tasks, seed=seed, aliases={})
        assert a == {t.task_id: calib.split_of(t.project, seed) for t in tasks}
        assert sp.counts(tasks, a)["negatives"] == 4 and sum(sp.counts(tasks, a)[s] for s in SPLITS) == 40


def test_assign_edge_cases():
    from evals import calib
    assert sp.assign([], seed=0) == {}
    with pytest.raises(ValueError):
        sp.assign(fixture_tasks() + [fixture_tasks()[0]], seed=0)
    one = sp.assign([_task("x", "org/x", "redirect", "requests")], seed=0, aliases={})
    assert one == {"x": calib.split_of("org/x", 0)}


def test_check_balance_warns_past_the_project_cap():
    tasks = fixture_tasks()
    assert sp.check_balance(tasks, aliases={}) == []               # 4/36 = 11% < 15%
    skewed = tasks + [_task(f"P4-ghsa-9{i:03d}", "org/proj00", "redirect", "requests") for i in range(6)]
    w = sp.check_balance(skewed, aliases={})
    assert len(w) == 1 and "org/proj00" in w[0] and "10/42" in w[0]


# ----------------------------------------------------------------- hashes

def _task_dir(root: Path, tid: str, *, body: str = "x") -> Path:
    d = root / tid
    (d / "tests").mkdir(parents=True)
    (d / "task.toml").write_text(f'schema_version = "1.4"\n[task]\nname = "security-agents/{tid}"\n')
    (d / "instruction.md").write_text("Review this repository.\n")
    (d / "tests" / "hidden.patch").write_text(body)
    return d


def test_dir_hash_is_content_only_and_order_independent(tmp_path: Path):
    d = _task_dir(tmp_path / "a", "t1")
    h1 = sp.dir_hash(d)
    os.utime(d / "task.toml", (0, 0))
    assert sp.dir_hash(d) == h1 and len(h1) == 64
    d2 = _task_dir(tmp_path / "b", "t1")
    assert sp.dir_hash(d2) == h1                                   # same content elsewhere
    (d2 / "tests" / "hidden.patch").write_text("y")
    assert sp.dir_hash(d2) != h1
    (tmp_path / "empty").mkdir()
    assert sp.dir_hash(tmp_path / "empty") == sp.dir_hash(tmp_path / "empty")
    with pytest.raises(FileNotFoundError):
        sp.dir_hash(tmp_path / "missing")


def test_seal_hash_is_order_independent():
    pairs = [("t2", "b" * 64), ("t1", "a" * 64)]
    assert sp.seal_hash(pairs) == sp.seal_hash(list(reversed(pairs)))
    assert sp.seal_hash(pairs) != sp.seal_hash([("t1", "a" * 64)])


# ----------------------------------------------------------------- symlinks, manifests, seal

def _class_dir(tmp_path: Path, tasks: List[Task]) -> Path:
    class_dir = tmp_path / "egress"
    for t in tasks:
        _task_dir(class_dir / "tasks", t.task_id)
    return class_dir


def test_write_splits_relative_symlinks_and_tomllib_manifests(tmp_path: Path):
    tasks = fixture_tasks()
    class_dir = _class_dir(tmp_path, tasks)
    a = sp.assign(tasks, seed=0, aliases={})
    out = sp.write_splits(tasks, a, splits_dir=class_dir / "splits", class_dir=class_dir, seed=0)
    assert set(out) == set(SPLITS)
    for split, d in out.items():
        links = sorted(p for p in d.iterdir() if p.is_symlink())
        assert [p.name for p in links] == sorted(t for t, s in a.items() if s == split)
        for link in links:
            target = os.readlink(link)
            assert not os.path.isabs(target) and target == f"../../tasks/{link.name}"
            assert (link / "task.toml").is_file()                   # resolves through the relative link
        text = (class_dir / "splits" / f"{split}.dataset.toml").read_text()
        doc = tomllib.loads(text)
        assert doc["dataset"]["name"] == f"security-agents/calib-egress-{split}"
        assert doc["metadata"]["digest_algorithm"] == "sa-dirtree-sha256-v1" and doc["metadata"]["seed"] == 0
        assert doc["metadata"]["counts"]["tasks"] == len(links)
        assert {t["name"] for t in doc["tasks"]} == {f"security-agents/{p.name}" for p in links}
        for t in doc["tasks"]:
            tid = t["name"].split("/", 1)[1]
            assert t["digest"] == "sha256:" + sp.dir_hash(class_dir / "tasks" / tid)
    # a second write with a different assignment removes stale links
    a2 = sp.assign(tasks, seed=1, aliases={})
    sp.write_splits(tasks, a2, splits_dir=class_dir / "splits", class_dir=class_dir, seed=1)
    for split in SPLITS:
        names = {p.name for p in (class_dir / "splits" / split).iterdir() if p.is_symlink()}
        assert names == {t for t, s in a2.items() if s == split}


def test_manifest_toml_needs_a_hash_per_task():
    with pytest.raises(ValueError):
        sp.manifest_toml("train", [_task("x", "org/x", "redirect", "requests")], {})
    with pytest.raises(ValueError):
        sp.manifest_toml("dev", [], {})


def test_check_seal_detects_an_edited_test_task(tmp_path: Path):
    tasks = fixture_tasks()
    class_dir = _class_dir(tmp_path, tasks)
    a = sp.assign(tasks, seed=0, aliases={})
    tasks_dir = class_dir / "tasks"
    test_ids = sorted(t for t, s in a.items() if s == "test")
    seal = sp.seal_for(tasks_dir, test_ids)
    tasks_file = class_dir / "tasks.jsonl"
    # the stored split says "train" for every task: the seal must not read it (K17)
    tasks_file.write_text("".join(json.dumps({**t.to_record(), "split": "train"}) + "\n" for t in tasks))
    registry = {"tasks": str(tasks_file), "splits": {"test_hash": seal, "seed": 0}}

    ok, msg = sp.check_seal(registry, tasks_dir)
    assert ok and "intact" in msg and f"{len(test_ids)} test task(s)" in msg and test_ids
    ok, msg = sp.check_seal(registry, tasks_dir, assignment=a)
    assert ok
    # editing a TRAIN task does not break the seal; editing a TEST task does
    train_id = next(t for t, s in a.items() if s == "train")
    (tasks_dir / train_id / "tests" / "hidden.patch").write_text("changed\n")
    assert sp.check_seal(registry, tasks_dir)[0]
    (tasks_dir / test_ids[0] / "tests" / "hidden.patch").write_text("edited\n")
    ok, msg = sp.check_seal(registry, tasks_dir)
    assert not ok and "seal broken" in msg
    # unsealed and missing cases
    assert not sp.check_seal({"tasks": str(tasks_file), "splits": {"test_hash": ""}}, tasks_dir)[0]
    assert "does not exist" in sp.check_seal({"tasks": str(tmp_path / "nope.jsonl"), "splits": {"test_hash": seal}}, tasks_dir)[1]


# ----------------------------------------------------------------- contamination

def test_contamination_bin_month_granularity():
    cut = {"claude-fable-5-1": "2026-06", "claude-sonnet-5-5": "unknown"}
    assert sp.contamination_bin("2026-06-30", "claude-fable-5-1", cut) == "pre"
    assert sp.contamination_bin("2026-06-01", "claude-fable-5-1", cut) == "pre"
    assert sp.contamination_bin("2026-07-01", "claude-fable-5-1", cut) == "post"
    assert sp.contamination_bin("2019-01-01", "claude-fable-5-1", cut) == "pre"
    assert sp.contamination_bin("2026-01-01", "claude-sonnet-5-5", cut) == "unknown"
    assert sp.contamination_bin("2026-01-01", "no-such-model", cut) == "unknown"
    assert sp.contamination_bin("", "claude-fable-5-1", cut) == "unknown"


def test_load_cutoffs_reads_the_committed_file():
    cut = sp.load_cutoffs()
    assert cut["claude-fable-5-1"] == "2026-06" and cut["claude-sonnet-5-5"] == "2026-06"
    assert all(isinstance(v, str) for v in cut.values())


# ----------------------------------------------------------------- calib-split (K9, K17)

def _sealable(tmp_path: Path, n: int = 24):
    """A class dir with `n` one-task projects, their tasks.jsonl and a copy of the registry entry
    pointing at it. Every task dir holds the four sealed content files and one verifier file."""
    import yaml
    from evals.calib import REGISTRY_FILE
    class_dir = tmp_path / "egress"
    tasks = [_task(f"P4-t{i:02d}", f"org/p{i:02d}", SUBS[i % 4], LIBS[i % 3]) for i in range(n)]
    for t in tasks:
        d = _task_dir(class_dir / "tasks", t.task_id)
        (d / "environment").mkdir()
        (d / "solution").mkdir()
        (d / "environment" / "Dockerfile").write_text(f"FROM python:3.12-slim\n# {t.task_id}\n")
        (d / "solution" / "reference.patch").write_text("ref\n")
        (d / "task.json").write_text(json.dumps({"task_id": t.task_id}))
        (d / "tests" / "verify.py").write_text("x = 1\n")
    jl = class_dir / "tasks.jsonl"
    jl.write_text("".join(json.dumps(t.to_record(), sort_keys=True) + "\n" for t in tasks))
    reg = yaml.safe_load(REGISTRY_FILE.read_text())
    reg["tasks"] = str(jl)
    # the fixture starts unsealed whatever the real registry holds (it is sealed once the split is made)
    reg["splits"].update({"test_hash": "", "sealed_at": "", "counts": {"train": 0, "validation": 0, "test": 0, "negatives": 0}})
    regp = tmp_path / "egress.yaml"
    regp.write_text(yaml.safe_dump(reg, sort_keys=False))
    return class_dir, jl, regp, tasks


def _tree(root: Path) -> Dict[str, str]:
    """Every file and symlink under `root` with its content or link target."""
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            out[str(p.relative_to(root))] = "-> " + os.readlink(p)
        elif p.is_file():
            out[str(p.relative_to(root))] = p.read_text()
    return out


def _split(regp: Path, jl: Path, class_dir: Path, logs: List[str], **kw) -> int:
    from evals.calib import runner as R
    args = dict(seed=None, check=False, unseal_test=False)
    args.update(kw)
    return R.run_split(registry_path=regp, tasks_path=jl, class_dir=class_dir, log=logs.append, **args)


def _links(class_dir: Path, split: str) -> List[str]:
    return sorted(p.name for p in (class_dir / "splits" / split).iterdir() if p.is_symlink())


def test_split_is_a_draw_per_project_and_dropping_a_task_moves_no_other(tmp_path: Path):
    """G2: the assignment shuffled the whole group list, so on the real 52 tasks dropping one train
    task moved up to 35 others, 31 of them across the test boundary. K9: one draw per project."""
    from evals import calib
    class_dir, jl, regp, tasks = _sealable(tmp_path)
    logs: List[str] = []
    assert _split(regp, jl, class_dir, logs) == 0
    want = {t.task_id: calib.split_of(calib.project_key(t.repo_url, {}), REG_SEED) for t in tasks}
    assert {s: _links(class_dir, s) for s in SPLITS} == {s: sorted(t for t, x in want.items() if x == s) for s in SPLITS}
    assert all(_links(class_dir, s) for s in SPLITS)                     # the fixture reaches every split
    before = {s: _links(class_dir, s) for s in SPLITS}
    drop = before["train"][0]
    jl.write_text("".join(l + "\n" for l in jl.read_text().splitlines() if json.loads(l)["task_id"] != drop))
    assert _split(regp, jl, class_dir, logs) == 0                        # the seal is untouched: not refused
    after = {s: _links(class_dir, s) for s in SPLITS}
    assert after["test"] == before["test"] and after["validation"] == before["validation"]
    assert after["train"] == [t for t in before["train"] if t != drop]


def test_a_refused_resplit_writes_nothing_at_all(tmp_path: Path):
    """G2: `write_splits` ran before the seal check, so a run that said "REFUSED ... Nothing
    written" had already replaced the symlink directories and the manifests."""
    class_dir, jl, regp, tasks = _sealable(tmp_path)
    logs: List[str] = []
    assert _split(regp, jl, class_dir, logs) == 0
    sealed = _links(class_dir, "test")
    (class_dir / "tasks" / sealed[0] / "tests" / "hidden.patch").write_text("edited after the seal\n")
    before = (_tree(class_dir), regp.read_text())
    logs.clear()
    assert _split(regp, jl, class_dir, logs) == 1 and "REFUSED" in logs[-1]
    assert (_tree(class_dir), regp.read_text()) == before
    # a deliberate reseal goes through, and only then is anything rewritten
    assert _split(regp, jl, class_dir, logs, unseal_test=True) == 0
    assert regp.read_text() != before[1] and _split(regp, jl, class_dir, logs, check=True) == 0


def test_split_never_rewrites_tasks_jsonl(tmp_path: Path):
    """K17: tasks.jsonl had two writers (the build, and calib-split rewriting every record to add
    split and contamination). The split is derived when tasks are read."""
    from evals.calib import runner as R
    class_dir, jl, regp, tasks = _sealable(tmp_path)
    before = jl.read_text()
    assert _split(regp, jl, class_dir, []) == 0
    assert jl.read_text() == before and '"split": ""' in before
    derived = R.load_calib_tasks(jl, R.load_calib_registry(regp))
    assert {s: sorted(t.task_id for t in derived if t.split == s) for s in SPLITS} == {s: _links(class_dir, s) for s in SPLITS}
    assert all(set(t.contamination) == set(sp.load_cutoffs()) for t in derived)


def test_seal_covers_the_four_content_files_not_the_verifier(tmp_path: Path):
    """K9: the seal hashed the whole task dir, vendored verifier files included, so a verifier fix
    broke the seal of an untouched test set."""
    from evals.calib import runner as R
    class_dir, jl, regp, tasks = _sealable(tmp_path)
    logs: List[str] = []
    assert _split(regp, jl, class_dir, logs) == 0 and _split(regp, jl, class_dir, logs, check=True) == 0
    tid = _links(class_dir, "test")[0]
    d = class_dir / "tasks" / tid
    (d / "tests" / "verify.py").write_text("x = 2\n")                     # a verifier file: not sealed
    (d / "instruction.md").write_text("reworded\n")
    assert _split(regp, jl, class_dir, logs, check=True) == 0
    for rel in sp.SEAL_FILES:
        old = (d / rel).read_text()
        (d / rel).write_text(old + "x")
        assert _split(regp, jl, class_dir, logs, check=True) == 1 and "seal broken" in logs[-1], rel
        (d / rel).write_text(old)
    assert _split(regp, jl, class_dir, logs, check=True) == 0
    # a negative has no hidden patch: absent is hashed as absent, and adding one breaks the seal
    (d / "tests" / "hidden.patch").unlink()
    assert _split(regp, jl, class_dir, logs, check=True) == 1
    (d / "tests" / "hidden.patch").write_text("x")
    assert R.load_calib_registry(regp)["splits"]["test_hash"] == sp.seal_for(class_dir / "tasks", _links(class_dir, "test"))


def test_assign_follows_aliases_and_reports_balance():
    from evals import calib
    old = _task("P4-old", "heartexlabs/label-studio", "redirect", "requests")
    new = _task("P4-new", "humansignal/label-studio", "scheme", "httpx")
    aliases = {"heartexlabs/label-studio": "humansignal/label-studio"}
    for seed in range(12):
        a = sp.assign([old, new], seed=seed, aliases=aliases)
        assert a["P4-old"] == a["P4-new"] == calib.split_of("humansignal/label-studio", seed)
    assert any(len(set(sp.assign([old, new], seed=s, aliases={}).values())) == 2 for s in range(12))
    tasks = fixture_tasks()
    a = sp.assign(tasks, seed=0, aliases={})
    bal = sp.balance(tasks, a)
    assert set(bal) == {sp.stratum(t) for t in tasks}
    assert sum(n for row in bal.values() for n in row.values()) == len(tasks)
    assert all(set(row) == set(SPLITS) for row in bal.values())


def test_registry_fractions_stay_in_step_with_split_shares(tmp_path: Path):
    import yaml
    from evals import calib
    from evals.calib import runner as R
    class_dir, jl, regp, tasks = _sealable(tmp_path)
    shares = dict(calib.SPLIT_SHARES)
    assert R.load_calib_registry(regp)["splits"]["fractions"] == [shares[s] for s in SPLITS]
    reg = yaml.safe_load(regp.read_text())
    reg["splits"]["fractions"] = [0.6, 0.2, 0.2]
    regp.write_text(yaml.safe_dump(reg, sort_keys=False))
    with pytest.raises(ValueError, match="SPLIT_SHARES"):
        R.load_calib_registry(regp)


def test_reseal_is_for_the_same_test_tasks_after_a_harness_change(tmp_path: Path):
    """K9a. Real case, 2026-12-01: a recipe fix rewrote every Dockerfile, the seal hashes
    Dockerfiles, and the check reported a broken seal over the same 29 test tasks. The only way
    on was `--unseal-test`, which checks nothing."""
    from evals.calib import runner as R
    class_dir, jl, regp, tasks = _sealable(tmp_path)
    logs: List[str] = []
    assert _split(regp, jl, class_dir, logs) == 0
    reg = R.load_calib_registry(regp)
    sealed, old = _links(class_dir, "test"), reg["splits"]["test_hash"]
    assert sorted(reg["splits"]["test_files"]) == sealed and set(reg["splits"]["test_files"][sealed[0]]) == set(sp.SEAL_FILES)
    for tid in sealed:                                                    # the harness change: every Dockerfile
        (class_dir / "tasks" / tid / "environment" / "Dockerfile").write_text("FROM python:3.12-slim\nRUN echo recipe-v2\n")
    before = (_tree(class_dir), regp.read_text())
    logs.clear()
    assert _split(regp, jl, class_dir, logs) == 1 and "--reseal" in logs[-1]          # still refused without it
    assert _split(regp, jl, class_dir, logs, reseal=True) == 1 and "no reason" in logs[-1]
    assert (_tree(class_dir), regp.read_text()) == before
    assert _split(regp, jl, class_dir, logs, reseal=True, reason="recipe fix: every Dockerfile gains the manifest line") == 0
    reg = R.load_calib_registry(regp)
    (h,) = reg["splits"]["seal_history"]
    assert h["old_hash"] == old and h["new_hash"] == reg["splits"]["test_hash"] != old and h["tasks"] == len(sealed)
    assert h["changed"] == {tid: ["environment/Dockerfile"] for tid in sealed} and h["reason"].startswith("recipe fix")
    assert _links(class_dir, "test") == sealed and _split(regp, jl, class_dir, logs, check=True) == 0
    # a test task that is gone, or a new one, is not a re-seal
    gone = sealed[0]
    jl.write_text("".join(l + "\n" for l in jl.read_text().splitlines() if json.loads(l)["task_id"] != gone))
    before = (_tree(class_dir), regp.read_text())
    assert _split(regp, jl, class_dir, logs, reseal=True, reason="x") == 1 and "not the sealed ones" in logs[-1] and gone in logs[-1]
    assert (_tree(class_dir), regp.read_text()) == before
    # a registry that was never sealed has nothing to re-seal
    class2, jl2, regp2, _ = _sealable(tmp_path / "fresh")
    assert _split(regp2, jl2, class2, logs, reseal=True, reason="x") == 1 and "not sealed" in logs[-1]


def test_first_reseal_of_an_older_seal_says_it_cannot_list_the_changes(tmp_path: Path):
    """The seal of 2026-11-30 recorded one combined hash. Its first re-seal cannot say which
    files changed, and says so instead of saying "none"."""
    from evals.calib import runner as R
    class_dir, jl, regp, tasks = _sealable(tmp_path)
    logs: List[str] = []
    assert _split(regp, jl, class_dir, logs) == 0
    reg = yaml.safe_load(regp.read_text())
    del reg["splits"]["test_files"]                                        # as the older seal was written
    regp.write_text(yaml.safe_dump(reg, sort_keys=False))
    sealed = _links(class_dir, "test")
    (class_dir / "tasks" / sealed[0] / "task.json").write_text('{"suite": "changed"}')
    assert _split(regp, jl, class_dir, logs, reseal=True, reason="suite command changed") == 0
    reg = R.load_calib_registry(regp)
    assert reg["splits"]["seal_history"][0]["changed"].startswith("unknown") and sorted(reg["splits"]["test_files"]) == sealed
