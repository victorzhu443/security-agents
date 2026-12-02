"""calib-sast: host-side SAST baselines, graded by the verifier's own graders, over the gate-valid
tasks of one split. A tool failure is an error for the task, never "no findings". No tool, no docker."""
import json
import subprocess as sp
from pathlib import Path

import pytest

from evals import calib
from evals.calib import runner as R
from evals.calib import sast_host as H
import yaml
#: The fixtures place projects by the same draw the code uses, so they read the registry's seed
#: instead of assuming it (the seed is a production choice and changed once already).
REG_SEED = int(yaml.safe_load(calib.REGISTRY_FILE.read_text())["splits"]["seed"])

GOOD = "a" * 40
BASE = json.loads(R.TASKS_JSONL.read_text().splitlines()[0])          # a real record, for every Task field


def _proj(split: str, tag: str) -> str:
    return next(f"org/{tag}{i}" for i in range(300) if calib.split_of(f"org/{tag}{i}", REG_SEED) == split)


def _world(tmp_path: Path, ids, *, split="train", quarantined=(), no_verdict=(), no_clone=(), complete=True, extra=None):
    """tasks.jsonl + task dirs (task.json with the hunks) + clones + a gate run, for `ids`; an id
    starting with N- is a negative. Every task is in `split` unless given as {id: split}. `extra`:
    {id: fields} written into that task's task.json only, as the build's facts are (K21)."""
    tasks, work, rows = tmp_path / "tasks", tmp_path / "work", []
    splits = ids if isinstance(ids, dict) else {tid: split for tid in ids}
    for n, (tid, sp_) in enumerate(splits.items()):
        neg = tid.startswith("N-")
        rec = {**BASE, "task_id": tid, "repo": tid, "repo_url": f"https://example.invalid/{_proj(sp_, f't{n}x')}.git",
               "vuln_commit": GOOD, "commit": GOOD, "is_negative": neg, "property": "P4",
               "fix_files": [] if neg else ["pkg/fetch.py"], "fp_files": ["pkg/fetch.py"] if neg else [],
               "fix_test": ["python", "-m", "pytest", "t.py"], "split": "", "contamination": {}}
        rows.append(rec)
        (tasks / tid).mkdir(parents=True, exist_ok=True)
        (tasks / tid / "task.json").write_text(json.dumps({**rec, "fix_hunks": {} if neg else {"pkg/fetch.py": [[40, 45]]},
                                                           **((extra or {}).get(tid) or {})}))
        if tid not in no_clone:
            (work / tid / ".git").mkdir(parents=True, exist_ok=True)
    jl = tmp_path / "tasks.jsonl"
    jl.write_text("".join(json.dumps(r) + "\n" for r in rows))
    gate = tmp_path / "gate"
    gate.mkdir(exist_ok=True)
    (gate / "validity.json").write_text(json.dumps({"run_id": "gate", "complete": complete, "results": [
        {"task_id": tid, "valid": tid not in quarantined, "reason": "noop_passes" if tid in quarantined else "", "details": {}}
        for tid in splits if tid not in no_verdict]}))
    return dict(work=work, tasks_dir=tasks, tasks_path=jl, validity=str(gate), out=tmp_path / "out", log=None, split=split)


def _fake(outputs, calls, heads=None, version="bandit 1.9.4"):
    """outputs: tid -> (rc, stdout) or 'timeout'; heads: tid -> HEAD sha (default: the task's commit)."""
    def run(argv, **kw):
        calls.append((list(argv), kw.get("cwd")))
        if argv[:2] == ["git", "-C"]:
            return sp.CompletedProcess(argv, 0, (heads or {}).get(Path(argv[2]).name, GOOD) + "\n", "")
        if argv[-1] == "--version":
            return sp.CompletedProcess(argv, 0, version + "\n", "")
        out = outputs[Path(kw["cwd"]).name]
        if out == "timeout":
            raise sp.TimeoutExpired(argv, kw["timeout"])
        return sp.CompletedProcess(argv, out[0], out[1], "boom" if out[0] else "")
    return run


def _bandit(*hits, errors=()):
    return json.dumps({"errors": list(errors), "results": [
        {"test_id": "B310", "test_name": "urllib_urlopen", "filename": f"./{f}", "line_number": n, "issue_severity": "MEDIUM"}
        for f, n in hits]})


def _rows(run_dir: Path):
    return {r["task_id"]: r for r in map(json.loads, (run_dir / "samples.jsonl").read_text().splitlines())}


def test_scores_recall_and_fpr_with_the_verifier_graders_and_refuses_wrong_trees(tmp_path: Path):
    ids = ["P4-hit", "P4-miss", "P4-wrongtree", "P4-noclone", "P4-broken", "P4-slow", "N-clean", "N-fp"]
    kw = _world(tmp_path, ids, no_clone=("P4-noclone",))
    outputs = {
        "P4-hit": (0, _bandit(("pkg/fetch.py", 50))),        # 50 is inside 45+20
        "P4-miss": (0, _bandit(("pkg/fetch.py", 200), ("pkg/other.py", 42))),
        "P4-broken": (2, "not json"),
        "P4-slow": "timeout",
        "N-clean": (0, _bandit()),
        "N-fp": (0, _bandit(("pkg/fetch.py", 3))),
    }
    calls = []
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, calls, heads={"P4-wrongtree": "b" * 40}), **kw)
    rows = _rows(run_dir)
    assert rows["P4-hit"]["score"] == 1.0 and "hunk-span" in rows["P4-hit"]["evidence"]
    assert rows["P4-miss"]["score"] == 0.0 and rows["P4-miss"]["n_findings"] == 2
    assert rows["N-clean"]["score"] == 1.0 and rows["N-fp"]["score"] == 0.0
    assert rows["P4-wrongtree"]["score"] is None and rows["P4-wrongtree"]["error"].startswith("clone_at_wrong_commit")
    assert rows["P4-noclone"]["error"] == "clone_missing"
    assert rows["P4-broken"]["error"].startswith("tool_error rc=2") and rows["P4-slow"]["error"].startswith("tool_timeout")
    # the tool never ran on a tree it could not vouch for
    scanned = {Path(c).name for a, c in calls if c and a[0] == "/x/bandit"}
    assert "P4-wrongtree" not in scanned and "P4-noclone" not in scanned

    s = json.loads((run_dir / "summary.json").read_text())
    assert (s["positives"], s["recall"], s["negatives"], s["fpr"]) == (2, 0.5, 2, 0.5)
    assert s["mode"] == "host" and s["version"] == "bandit 1.9.4" and set(s["errors"]) == {
        "P4-wrongtree", "P4-noclone", "P4-broken", "P4-slow"}
    assert s["complete"] is False and s["split"] == "train" and s["validity"]["run_id"] == "gate" and s["tasks_selected"] == sorted(ids)
    # findings exit 0 (--exit-zero), so any other exit is the tool failing
    assert s["argv"][-3:] == ["-t", H.BANDIT_TESTS, "--exit-zero"]
    report = (run_dir / "report.md").read_text()
    assert "recall on positives (n=2): 0.50" in report and "NOT COMPLETE" in report and "split train" in report


SEMGREP_RC7 = ('{"version":"1.185.0","results":[],"errors":[{"code":2,"level":"error","type":"SemgrepError","message":'
               '"WARNING: unable to find a config; path `missing-rules.yml` does not exist"},{"code":7,"level":"error","type":'
               '"SemgrepError","message":"invalid configuration file found (1 configs were invalid)"}],"paths":{"scanned":[]}}')


def test_a_tool_that_failed_is_an_error_for_the_task_never_no_findings(tmp_path: Path):
    """G4: semgrep 1.185.0 exits 7 on a config error and still prints valid JSON with "results": []
    (the text below is its real output). Only unparseable output was an error, so every task scored
    clean: recall 0.0, FPR 0.00, "not scored (errors): 0". bandit's `errors` list (files it could
    not parse) was dropped the same way."""
    ids = ["P4-rc7", "N-rc7", "N-warn", "N-rc1-clean", "N-noresults", "N-list", "N-banditerr", "N-ok"]
    kw = _world(tmp_path, ids)
    clean = '{"version":"1.185.0","results":[],"errors":[]}'
    partial = '{"results":[],"errors":[{"code":3,"level":"warn","type":"PartialParsing","message":"Syntax error at pkg/old.py"}]}'
    outputs = {"P4-rc7": (7, SEMGREP_RC7), "N-rc7": (7, SEMGREP_RC7), "N-warn": (0, partial), "N-rc1-clean": (1, clean),
               "N-noresults": (0, '{"version":"1.185.0"}'), "N-list": (0, "[]"), "N-ok": (0, clean), "N-banditerr": (0, clean)}
    run_dir = H.run_sast(tool="semgrep", binary="/x/semgrep", runner=_fake(outputs, [], version="1.185.0"), **kw)
    rows = _rows(run_dir)
    for tid in ids[:-2]:
        assert rows[tid]["score"] is None and rows[tid]["error"], tid
    assert rows["P4-rc7"]["error"].startswith("tool_error rc=7") and "unable to find a config" in rows["P4-rc7"]["error"]
    assert rows["N-warn"]["error"].startswith("tool_reported_errors (1)") and "PartialParsing" in rows["N-warn"]["error"]
    assert rows["N-rc1-clean"]["error"].startswith("tool_error rc=1")
    assert rows["N-noresults"]["error"].startswith("tool_output_unusable") and rows["N-list"]["error"].startswith("tool_output_unusable")
    assert rows["N-ok"]["score"] == 1.0 and rows["N-ok"]["error"] == ""
    s = json.loads((run_dir / "summary.json").read_text())
    assert (s["negatives"], s["fpr"], s["positives"], s["recall"]) == (2, 0.0, 0, None) and len(s["errors"]) == 6
    assert "not scored (errors): 6" in (run_dir / "report.md").read_text()
    # bandit: a file it could not parse is a scan that did not cover the tree
    legacy = _bandit(("pkg/fetch.py", 3), errors=[{"filename": "./pkg/legacy.py", "reason": "syntax error while parsing AST from file"}])
    row = H.scan_task(json.loads((kw["tasks_dir"] / "N-banditerr" / "task.json").read_text()), tool="bandit", work=kw["work"],
                      binary="/x/bandit", runner=_fake({"N-banditerr": (0, legacy)}, []))
    assert row["score"] is None and row["error"].startswith("tool_reported_errors (1)") and "legacy.py" in row["error"]


def test_rules_are_made_absolute_before_the_tool_runs_in_the_clone(tmp_path: Path, monkeypatch):
    """G4: the tool runs with cwd = the clone, so a relative --rules resolved nowhere (semgrep rc 7,
    scored clean) while rules_sha256 was computed from the invoking directory: the summary pinned
    a ruleset the tool never loaded."""
    kw = _world(tmp_path, ["N-a"])
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "ssrf.yml").write_text("rules: []\n")
    monkeypatch.chdir(tmp_path)
    calls = []
    run_dir = H.run_sast(tool="semgrep", binary="/x/semgrep", rules="rules/ssrf.yml",
                         runner=_fake({"N-a": (0, '{"results":[],"errors":[]}')}, calls, version="1.185.0"), **kw)
    scan = next(a for a, cwd in calls if cwd and a[0] == "/x/semgrep")
    assert scan[scan.index("--config") + 1] == str((tmp_path / "rules" / "ssrf.yml").resolve())
    s = json.loads((run_dir / "summary.json").read_text())
    import hashlib
    assert s["rules_sha256"] == hashlib.sha256(b"rules: []\n").hexdigest() and s["argv"] == scan
    # a --rules path that is not there is refused before any scan (it is a local file by definition)
    with pytest.raises(R.CalibError, match="does not exist"):
        H.run_sast(tool="semgrep", binary="/x/semgrep", rules="rules/missing.yml", runner=_fake({}, []), **kw)
    argv = H.tool_argv("semgrep", "semgrep", str(tmp_path / "rules.yml"))
    assert argv[argv.index("--config") + 1] == str(tmp_path / "rules.yml")
    assert "--metrics" in argv and argv[argv.index("--metrics") + 1] == "off"
    report = H.adapt("semgrep", {"results": [{"check_id": "ssrf", "path": "pkg/fetch.py", "start": {"line": 41},
                                              "extra": {"severity": "ERROR", "message": "m"}}]}, commit=GOOD)
    assert report["findings"][0]["file"] == "pkg/fetch.py" and report["findings"][0]["line"] == 41
    assert report["findings"][0]["property"] == "P4"


def test_the_task_list_is_one_split_of_tasks_jsonl_valid_in_the_gate(tmp_path: Path):
    """G5: the task list was every directory holding a task.json: no split, the sealed test split
    pooled in, stale and quarantined dirs included, so the baseline's numbers were over another
    task set than any calib-run."""
    ids = {"P4-train": "train", "N-train": "train", "P4-quarantined": "train", "P4-val": "validation", "P4-test": "test"}
    kw = _world(tmp_path, ids, quarantined=("P4-quarantined",))
    stale = kw["tasks_dir"] / "P4-stale"                                # a dir with a task.json and no record
    stale.mkdir()
    (stale / "task.json").write_text((kw["tasks_dir"] / "P4-train" / "task.json").read_text().replace("P4-train", "P4-stale"))
    (kw["work"] / "P4-stale" / ".git").mkdir(parents=True)
    outputs = {tid: (0, _bandit()) for tid in list(ids) + ["P4-stale"]}
    calls = []
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, calls), **kw)
    assert sorted(_rows(run_dir)) == ["N-train", "P4-train"]
    assert {Path(c).name for a, c in calls if c and a[0] == "/x/bandit"} == {"N-train", "P4-train"}
    s = json.loads((run_dir / "summary.json").read_text())
    assert s["tasks_quarantined"] == {"P4-quarantined": "noop_passes"} and s["complete"] is True
    # the sealed split: refused without the unseal flag, as in calib-run
    with pytest.raises(R.SealedTestError):
        H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **{**kw, "split": "test"})
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), unseal_test=True, **{**kw, "split": "test"})
    assert sorted(_rows(run_dir)) == ["P4-test"]
    with pytest.raises(R.CalibError, match="--split"):
        H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **{**kw, "split": "all"})
    # validity is enforced as in calib-run: no gate run, an unfinished one, a task with no verdict
    with pytest.raises(R.CalibError, match="no validity.json"):
        H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **{**kw, "validity": str(tmp_path / "nowhere")})
    kw2 = _world(tmp_path / "w2", ["P4-a", "P4-b"], no_verdict=("P4-b",))
    with pytest.raises(R.CalibError, match="no verdict"):
        H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake({}, []), **kw2)
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake({"P4-a": (0, _bandit())}, []),
                         allow_incomplete_validity=True, **kw2)
    assert sorted(_rows(run_dir)) == ["P4-a"] and json.loads((run_dir / "summary.json").read_text())["tasks_no_verdict"] == ["P4-b"]
    # --only narrows the split's valid tasks; it cannot reach outside them
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), only=["N-train", "P4-val"], **kw)
    assert sorted(_rows(run_dir)) == ["N-train"]
    # a recorded task whose dir has no task.json has no hunks to grade against: an error row
    (kw["tasks_dir"] / "P4-train" / "task.json").unlink()
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **kw)
    assert _rows(run_dir)["P4-train"]["error"] == "task_json_missing"


def test_cli_refuses_when_the_tool_is_not_installed_and_needs_a_split(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr(H.shutil, "which", lambda _: None)
    assert H._sast_main(["--tool", "bandit", "--work", str(tmp_path), "--split", "train"]) == 2
    assert "not found" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        H._sast_main(["--tool", "bandit", "--work", str(tmp_path)])       # --split is required
    # run through the dispatcher, a refusal is exit 2; a run with unscored tasks is exit 1
    from evals.__main__ import main as cli
    monkeypatch.setattr(H.shutil, "which", lambda _: "/x/bandit")
    assert cli(["calib-sast", "--tool", "bandit", "--work", str(tmp_path), "--split", "train",
                "--validity", str(tmp_path / "nowhere")]) == 2
    assert "no validity.json" in capsys.readouterr().err


# ----------------------------------------------------------------- K21: the baselines are credited by the rule the task carries

#: the function that encloses the fix hunk [40, 45]; line 60 is outside it and inside the old rule's 45 + 20
ZONES = {"fix_zones": {"pkg/fetch.py": [[38, 47, "function", "fetch"]]}, "recall_rule": "function-v1"}
ZONE_NAMES = ("zones_from_task", "recall_facts")


@pytest.fixture
def zone_verifier(monkeypatch):
    """The verifier's zone functions (K21, W-Verify): `zones_from_task(task)`, `grade_recall(...,
    zones=...)`, `recall_facts(report, task)`. A checkout whose verify.py has them is tested with
    them as they are; one that does not yet gets stand-ins of the same names and shapes, so what
    is tested there is how the scorer uses them."""
    V = H.verify
    if all(hasattr(V, n) for n in ZONE_NAMES):
        return V
    old = V.grade_recall

    def zones_from_task(task):
        raw = task.get("fix_zones")
        return {f: [(int(z[0]), int(z[1])) for z in zs] for f, zs in raw.items()} if isinstance(raw, dict) else None

    def grade_recall(report, task, *, hunks, zones=None, **kw):
        return old(report, task, hunks=hunks, **kw) if zones is None else old(report, task, hunks=zones, span=0, **kw)

    def recall_facts(report, task):
        if V.is_negative(task):
            return None
        zones, hunks = zones_from_task(task), V.hunks_from_task(task)
        one = lambda f, **kw: int(old({**report, "findings": [f]}, task, **kw)[0])  # noqa: E731
        counted = V.class_findings(report, task)
        v0 = [one(f, hunks=hunks) for f in counted]
        new = v0 if zones is None else [one(f, hunks=zones, span=0) for f in counted]
        return {"recall_rule": "lines20-v0" if zones is None else "function-v1", "score": int(any(new)),
                "recall_v0": int(any(v0)), "zone": None, "class_findings": len(counted), "class_findings_hit": sum(new)}

    for name, fn in (("zones_from_task", zones_from_task), ("grade_recall", grade_recall), ("recall_facts", recall_facts)):
        monkeypatch.setattr(V, name, fn, raising=False)
    return V


def _summary_of(run_dir: Path):
    return json.loads((run_dir / "summary.json").read_text())


def test_k21_a_baseline_is_credited_inside_the_tasks_zones_like_the_agent(tmp_path: Path, zone_verifier):
    """Impact row of K21: left alone, the agent is scored by zones and Bandit and Semgrep by plus
    or minus 20 lines, and the comparison the benchmark exists for is between two rules."""
    ids = ["P4-in", "P4-near", "P4-far", "P4-nozone", "N-clean", "N-twin"]
    kw = _world(tmp_path, ids, extra={"P4-in": ZONES, "P4-near": ZONES, "P4-far": ZONES, "N-clean": {"fix_commit": ""},
                                      "P4-nozone": {"recall_rule": "function-v1", "fix_zones": {}, "no_credit_zone": True}})
    outputs = {"P4-in": (0, _bandit(("pkg/fetch.py", 44), ("pkg/fetch.py", 300))),      # one of two findings is in the function
               "P4-near": (0, _bandit(("pkg/fetch.py", 60))),                           # beside it: the old rule's hit
               "P4-far": (0, _bandit(("pkg/fetch.py", 200))),
               "N-clean": (0, _bandit()), "N-twin": (0, _bandit(("pkg/fetch.py", 3)))}   # P4-nozone: scanning it is a KeyError
    calls = []
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, calls), **kw)
    rows = _rows(run_dir)
    got = {tid: (r["score"], r["recall_rule"], r["recall_v0"], r["class_findings"], r["class_findings_hit"]) for tid, r in rows.items()}
    assert got["P4-in"] == (1.0, "function-v1", 1, 2, 1)
    assert got["P4-near"] == (0.0, "function-v1", 1, 1, 0)               # it was 1.0: 60 is within 45 + 20
    assert got["P4-far"] == (0.0, "function-v1", 0, 1, 0)
    assert got["N-clean"] == (1.0, None, None, None, None) and rows["N-clean"]["negative_kind"] == "clean"
    assert rows["N-twin"]["negative_kind"] == "twin" and rows["P4-in"]["negative_kind"] is None
    # no credited zone: not scanned, no score, no error, left out of recall and listed
    nz = rows["P4-nozone"]
    assert (nz["score"], nz["error"], nz["no_credit_zone"]) == (None, "", True) and "no_credit_zone" in nz["evidence"]
    assert "P4-nozone" not in {Path(c).name for a, c in calls if c and a[0] == "/x/bandit"}
    s = _summary_of(run_dir)
    assert (s["positives"], s["recall"], s["recall_rule"], s["rule_versions"]) == (3, 1 / 3, "function-v1", {"recall_rule": ["function-v1"]})
    assert s["recall_v0"] == 2 / 3 and s["recall_v0_ci95"] == list(H.wilson_ci(2, 3))
    assert (s["precision_pos"], s["precision_pos_hits"], s["precision_pos_findings"]) == (0.25, 1, 4)
    assert s["no_credit_zone"] == ["P4-nozone"] and s["complete"] is True and "mixed_rules" not in s
    # false alarms: pooled as before, and over each kind of negative
    assert (s["negatives"], s["fpr"], s["fpr_ci95"]) == (2, 0.5, list(H.wilson_ci(1, 2)))
    assert (s["fpr_clean"], s["fp_clean"], s["fpr_clean_tasks"], s["fpr_clean_ci95"]) == (0.0, 0, 1, list(H.wilson_ci(0, 1)))
    assert (s["fpr_twin"], s["fp_twin"], s["fpr_twin_tasks"]) == (1.0, 1, 1)
    lines = (run_dir / "report.md").read_text().splitlines()
    assert any(l.startswith("- recall rule: function-v1") for l in lines)
    assert any("old rule" in l and "0.67" in l for l in lines) and any("no credited zone" in l and "P4-nozone" in l for l in lines)
    clean, twin, pooled = (next(i for i, l in enumerate(lines) if l.startswith(p)) for p in
                           ("- false alarms on clean projects", "- false alarms on fixed twins", "- false-positive rate on negatives"))
    assert clean < twin < pooled and "n=1" in lines[clean] and "leftover" in lines[twin] and "n=2" in lines[pooled]


def test_k21_a_task_dir_without_zones_is_graded_by_the_old_rule_and_says_so(tmp_path: Path):
    """Whatever verifier this checkout has: a task dir built before K21 carries no zones, is
    credited within 20 lines of a hunk as before, and the result is stamped with that rule."""
    kw = _world(tmp_path, ["P4-near", "P4-far", "N-a"])
    outputs = {"P4-near": (0, _bandit(("pkg/fetch.py", 60))), "P4-far": (0, _bandit(("pkg/fetch.py", 200))), "N-a": (0, _bandit())}
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **kw)
    rows = _rows(run_dir)
    assert (rows["P4-near"]["score"], rows["P4-near"]["recall_rule"], rows["P4-near"]["recall_v0"]) == (1.0, "lines20-v0", 1)
    assert (rows["P4-far"]["score"], rows["P4-far"]["recall_rule"], rows["P4-far"]["recall_v0"]) == (0.0, "lines20-v0", 0)
    s = _summary_of(run_dir)
    assert (s["recall"], s["recall_v0"], s["recall_rule"], s["rule_versions"]) == (0.5, 0.5, "lines20-v0", {"recall_rule": ["lines20-v0"]})
    assert s["no_credit_zone"] == []


def test_k21_one_baseline_run_under_two_recall_rules_is_refused(tmp_path: Path, zone_verifier):
    """Task dirs of both kinds in one split (a rebuild that stopped half way): the run's recall
    would pool two rules. The rows are kept; the run is refused."""
    kw = _world(tmp_path, ["P4-new", "P4-old", "N-a"], extra={"P4-new": ZONES})
    outputs = {"P4-new": (0, _bandit(("pkg/fetch.py", 44))), "P4-old": (0, _bandit(("pkg/fetch.py", 60))), "N-a": (0, _bandit())}
    with pytest.raises(R.CalibError, match="different rules.*recall_rule"):
        H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **kw)
    (run_dir,) = [d for d in kw["out"].iterdir() if d.is_dir()]
    s = _summary_of(run_dir)
    assert s["rule_versions"] == {"recall_rule": ["function-v1", "lines20-v0"]} and s["recall_rule"] is None
    assert s["mixed_rules"] == ["recall_rule: ['function-v1', 'lines20-v0']"] and len(_rows(run_dir)) == 3
    assert "TWO RECALL RULES" in (run_dir / "report.md").read_text()


def test_k21_a_task_with_zones_is_never_graded_by_a_verifier_that_has_none(tmp_path: Path, monkeypatch, zone_verifier):
    """The scorer uses the verifier's zone functions. Where they are missing, or do not agree with
    the task or with each other, the task is an error: falling back to plus or minus 20 lines would
    score the baseline by another rule than the task carries, under the new rule's name."""
    kw = _world(tmp_path, ["P4-zoned", "P4-claims-zones", "P4-old"],
                extra={"P4-zoned": ZONES, "P4-claims-zones": {"recall_rule": "function-v1"}})
    outputs = {tid: (0, _bandit(("pkg/fetch.py", 44))) for tid in ("P4-zoned", "P4-claims-zones", "P4-old")}
    task = lambda tid: json.loads((kw["tasks_dir"] / tid / "task.json").read_text())  # noqa: E731
    scan = lambda tid: H.scan_task(task(tid), tool="bandit", work=kw["work"], binary="/x/bandit", runner=_fake(outputs, []))  # noqa: E731
    assert scan("P4-zoned")["score"] == 1.0
    # the task says function-v1 and has no zones: the verifier grades it by the old rule, which is not the rule it carries
    row = scan("P4-claims-zones")
    assert row["score"] is None and row["error"].startswith("recall_rule_mismatch") and "lines20-v0" in row["error"]
    # the verifier's two accounts of one report disagree
    real = H.verify.recall_facts
    monkeypatch.setattr(H.verify, "recall_facts", lambda report, t: {**real(report, t), "score": 0, "class_findings_hit": 0})
    row = scan("P4-zoned")
    assert row["score"] is None and row["error"].startswith("recall_graders_disagree")
    monkeypatch.setattr(H.verify, "recall_facts", lambda report, t: {"recall_rule": "function-v1"})
    assert scan("P4-zoned")["error"].startswith("recall_facts_unusable")
    # a verifier from before K21
    for name in ZONE_NAMES:
        monkeypatch.delattr(H.verify, name)
    row = scan("P4-zoned")
    assert row["score"] is None and row["error"].startswith("zone_rule_unavailable") and row["recall_rule"] is None
    row = scan("P4-old")
    assert (row["score"], row["recall_rule"], row["recall_v0"], row["error"]) == (1.0, "lines20-v0", 1, "")


def test_k21_an_agent_run_and_a_baseline_run_under_different_recall_rules_are_not_compared(tmp_path: Path):
    """calib-compare reads each run's `rule_versions.recall_rule`, which calib-sast writes too."""
    kw = _world(tmp_path, ["P4-a", "N-a"])
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake({"P4-a": (0, _bandit()), "N-a": (0, _bandit())}, []), **kw)
    assert R.run_recall_rules(run_dir) == ["lines20-v0"]

    def agent_run(name: str, rule: str) -> Path:
        d = tmp_path / name
        d.mkdir()
        (d / "samples.jsonl").write_text(json.dumps({"task_id": "P4-a", "passed": True}) + "\n")
        (d / "summary.json").write_text(json.dumps({"rule_versions": {"fix_rule": ["fail-to-pass-v1"], "recall_rule": [rule]}}))
        return d

    with pytest.raises(R.CalibError, match="different recall rules"):
        R.run_compare(str(agent_run("agent-zones", "function-v1")), str(run_dir), log=None)
    res = R.run_compare(str(agent_run("agent-old", "lines20-v0")), str(run_dir), log=None)
    assert res["n"] == 1 and res["recall_rule"] == "lines20-v0"
