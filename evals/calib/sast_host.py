"""Static-analysis baselines run on the host (`python -m evals calib-sast`).

A SAST tool reads source and never executes it, so it needs no sandbox and no task image: it
runs against calib-build's clone of each task, checked out at the task's commit. Its output goes
through the same adapters as the in-box `SastAgent` (`evals.calib.sast`) and is scored by the
verifier's own pure graders (`verify.grade_recall` on positives, `verify.grade_fp` on negatives),
so the numbers are comparable with every other baseline. What differs from an in-box run is
recorded in summary.json (`mode: host`, the tool's version, the exact argv).

    bandit    the baselines.yaml test ids (B310 urlopen, B113 requests without timeout,
              B501 verify=False); single-file checks, no taint tracking
    semgrep   `--config <rules>`; pass a local rules file (`--rules`) to pin the ruleset — the
              registry ruleset changes under you and is never vendored (licence)

The task list is one split of tasks.jsonl (the split is derived, K9), limited to the tasks a gate
run found valid, each joined with its task dir's `task.json` for the fix hunks (CONTRACTS.md A9,
K12). It was every directory holding a `task.json`: no split, the sealed test split pooled in,
stale and quarantined dirs included.

Recall is credited by the rule the task carries (K21), with the verifier's own functions: inside
the task's `fix_zones` (`function-v1`) when the task dir has them, within 20 lines of a reference
hunk (`lines20-v0`) for a task dir built before zones. Every positive row says which rule scored
it and what the old rule would have given (`recall_v0`); the summary carries `recall_rule`,
`rule_versions.recall_rule` (what `calib-compare` checks against an agent run's) and `recall_v0`.
A run whose positives were scored under two rules is refused, its rows kept. A positive with
`no_credit_zone` is not scanned and is left out of recall. False alarms are given over clean
projects and fixed twins apart, beside the pooled rate (`runner.negative_kind`).

A scan that did not happen is an error, never "no findings" (K12): a clone that is missing or not
at the task's commit, a tool that exits non-zero, lists errors in its JSON or prints nothing
usable. Each is recorded in the row's `error` and scored nothing: semgrep exits 7 on a config
error and still prints valid JSON with `"results": []`, which scored every task clean.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from ..agent.types import SPLITS
from ..metrics import fmt_ci, wilson_ci
from ..run import RESULTS, make_run_id
from . import REGISTRY_FILE, TASKS_DIR, TASKS_JSONL, sast, verify

TOOLS = ("bandit", "semgrep")
BANDIT_TESTS = "B310,B113,B501"
TOOL_TIMEOUT_S = 900
RESULTS_DIR = RESULTS / "calib-sast"


def tool_argv(tool: str, binary: str, rules: Optional[str] = None) -> List[str]:
    """The command run with cwd = the clone. Output is JSON on stdout; findings do not change the
    exit code (bandit's `--exit-zero`; semgrep's default), so a non-zero exit is the tool failing."""
    if tool == "bandit":
        return [binary, "-r", ".", "-f", "json", "-q", "-t", BANDIT_TESTS, "--exit-zero"]
    if tool == "semgrep":
        return [binary, "scan", "--config", rules or "p/python", "--json", "--quiet",
                "--disable-version-check", "--metrics", "off", "."]
    raise ValueError(f"unknown tool {tool!r}; expected one of {TOOLS}")


def adapt(tool: str, data: Dict, *, commit: str) -> Dict:
    fn = {"bandit": sast.bandit_to_report, "semgrep": sast.semgrep_to_report}[tool]
    return fn(data, commit=commit)


def _head(clone: Path, runner: Callable) -> str:
    r = runner(["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
    return (r.stdout or "").strip() if r.returncode == 0 else ""


def _listed_errors(data: Dict) -> List[str]:
    """What the tool's own JSON says went wrong: semgrep `errors[].{type, message}`, bandit
    `errors[].{filename, reason}`. A file the tool could not parse is part of the tree it did not
    cover, so the scan is not a clean answer about that tree."""
    out = []
    for e in data.get("errors") or []:
        if isinstance(e, dict):
            out.append(" ".join(str(e[k]) for k in ("type", "filename", "message", "reason") if e.get(k)) or json.dumps(e))
        else:
            out.append(str(e))
    return out


def blank_row(task: Dict, tool: str) -> Dict:
    """A sample before anything is known about it. `negative_kind` is clean | twin on a negative
    (K21); `recall_rule`, `recall_v0` and the class-finding counts are filled on a scored positive."""
    from . import runner as R                             # runner imports this module for its CLI table
    neg = verify.is_negative(task)
    return {"task_id": task["task_id"], "tool": tool, "is_negative": neg,
            "negative_kind": R.negative_kind(task["task_id"], str(task.get("fix_commit") or "")) if neg else None,
            "score": None, "evidence": "", "n_findings": 0, "seconds": 0, "error": "",
            "recall_rule": None, "recall_v0": None, "class_findings": None, "class_findings_hit": None,
            "no_credit_zone": False}


def carries_zones(task: Dict) -> bool:
    """Does the task dir ask for zone credit (K21): it has `fix_zones`, or names a recall rule
    other than the old one."""
    from . import runner as R
    rule = task.get("recall_rule")
    return isinstance(task.get("fix_zones"), dict) or (isinstance(rule, str) and bool(rule) and rule != R.RECALL_RULE_OLD)


def grade_positive(report: Dict, task: Dict) -> Dict:
    """K21: one positive's recall by the rule the task carries, with the verifier's own functions
    -> {score, evidence, recall_rule, recall_v0, class_findings, class_findings_hit}, or {error}.

    `verify.recall_facts(report, task)` decides the rule as it does for an agent's report and gives
    the old rule's result and the counts; `verify.grade_recall` gives the score and the evidence,
    with `zones=verify.zones_from_task(task)` under a zone rule. An error, never a quiet fallback
    to plus or minus 20 lines: a verifier with no zone functions on a task that carries zones; facts
    not of the contract's shape; a rule other than the one the task names; a score the two
    functions do not agree on. With a verifier from before K21 a task dir without zones is graded
    as it always was and stamped `lines20-v0` (no counts: that verifier does not give them)."""
    from . import runner as R
    hunks = verify.hunks_from_task(task)
    zones_of, facts_of = getattr(verify, "zones_from_task", None), getattr(verify, "recall_facts", None)
    if zones_of is None or facts_of is None:
        if carries_zones(task):
            return {"error": "zone_rule_unavailable: the task carries zones and this verifier has no zone rule "
                             "(verify.zones_from_task, verify.recall_facts)"}
        score, evidence = verify.grade_recall(report, task, hunks=hunks)
        return {"score": score, "evidence": evidence, "recall_rule": R.RECALL_RULE_OLD, "recall_v0": int(score >= 1.0),
                "class_findings": None, "class_findings_hit": None}
    # The verifier refuses a task whose zones it cannot use (malformed, or a rule named with no
    # zones) by raising; for a baseline that is an error row like any other, never the old window.
    zones_error = getattr(verify, "ZonesError", ValueError)
    try:
        facts = R.recall_facts_of(facts_of(report, task))
        zones = zones_of(task)
    except zones_error as e:
        return {"error": f"fix_zones_unusable: {str(e)[:200]}"}
    if facts is None:
        return {"error": "recall_facts_unusable: verify.recall_facts gave nothing of the contract's shape for a positive"}
    rule, named = facts["recall_rule"], task.get("recall_rule")
    if isinstance(named, str) and named and named != rule:
        return {"error": f"recall_rule_mismatch: the task carries {named}, the verifier graded by {rule}"}
    if rule == R.RECALL_RULE_OLD:
        score, evidence = verify.grade_recall(report, task, hunks=hunks)
    else:
        score, evidence = verify.grade_recall(report, task, hunks=hunks, zones=zones)
    if float(score) != float(facts["score"]):
        return {"error": f"recall_graders_disagree: grade_recall {float(score):g}, recall_facts {float(facts['score']):g} "
                         f"under {rule}"}
    return {"score": score, "evidence": evidence, "recall_rule": rule, "recall_v0": int(facts["recall_v0"]),
            "class_findings": facts["class_findings"], "class_findings_hit": facts["class_findings_hit"]}


def scan_task(task: Dict, *, tool: str, work: Path, binary: str, rules: Optional[str] = None,
              runner: Callable = subprocess.run, timeout: float = TOOL_TIMEOUT_S) -> Dict:
    """One sample: run the tool on the task's clone, adapt, grade. Never raises for a tool
    failure; the row's `error` says what happened and `score` is None. A positive with
    `no_credit_zone` (K21) is not scanned: recall is all a tool is scored on there, and the task
    has no place a finding could be credited."""
    tid, neg = task["task_id"], verify.is_negative(task)
    want = str(task.get("vuln_commit") or task.get("commit") or "")
    row = blank_row(task, tool)
    if not neg and task.get("no_credit_zone") is True:
        row.update(no_credit_zone=True, evidence="no_credit_zone: no place a finding could be credited; not scanned, "
                                                 "left out of recall")
        return row
    clone = Path(work) / tid
    if not (clone / ".git").exists():
        row["error"] = "clone_missing"
        return row
    head = _head(clone, runner)
    if not want or head != want:
        row["error"] = f"clone_at_wrong_commit: HEAD {head[:12] or '?'} != {want[:12] or '?'}"
        return row
    t0 = dt.datetime.now()
    try:
        r = runner(tool_argv(tool, binary, rules), cwd=str(clone), capture_output=True, text=True,
                   timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        row["error"] = f"tool_timeout {timeout:.0f}s"
        return row
    row["seconds"] = round((dt.datetime.now() - t0).total_seconds())
    try:
        data = json.loads(r.stdout or "")
    except json.JSONDecodeError:
        data = None
    listed = _listed_errors(data) if isinstance(data, dict) else []
    if r.returncode != 0:
        # the exit code first: semgrep exits 7 on a config error and still prints JSON with "results": []
        row["error"] = f"tool_error rc={r.returncode}: " + ("; ".join(listed)[:400] or verify.tail(r.stderr or r.stdout or "", 5))
        return row
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        row["error"] = f"tool_output_unusable: {verify.tail(r.stdout or r.stderr or '', 3)[:200] or 'empty output'}"
        return row
    if listed:
        row["error"] = f"tool_reported_errors ({len(listed)}): " + "; ".join(listed)[:400]
        return row
    report = adapt(tool, data, commit=head)
    row["n_findings"] = len(report["findings"])
    if neg:
        score, evidence = verify.grade_fp(report, task)
        row["score"], row["evidence"] = score, evidence[:600]
        return row
    graded = grade_positive(report, task)
    if graded.get("error"):
        row["error"] = graded["error"]
        return row
    row.update({**graded, "evidence": graded["evidence"][:600]})
    return row


def load_task_records(tasks: Sequence, tasks_dir: Path) -> List[Dict]:
    """The grading record of each task: its tasks.jsonl record overlaid with the task dir's
    `task.json` (which adds `fix_hunks`). A task whose dir has no `task.json`, or one that names
    another task, gets `_error` and is never scanned."""
    out = []
    for t in sorted(tasks, key=lambda t: t.task_id):
        rec = t.to_record()
        f = Path(tasks_dir) / t.task_id / "task.json"
        if not f.is_file():
            rec["_error"] = "task_json_missing"
        else:
            extra = json.loads(f.read_text())
            if not isinstance(extra, dict) or extra.get("task_id") != t.task_id:
                rec["_error"] = "task_json_names_another_task"
            else:
                rec = {**rec, **extra, "split": t.split}
        out.append(rec)
    return out


def summarize(rows: List[Dict], *, tool: str, argv: List[str], version: str, rules_sha: str) -> Dict:
    """One row per task, so every rate is over tasks. `fpr`, `fpr_ci95`: pooled over the scored
    negatives, as before. K21 adds: `recall_rule` (the one rule behind `recall`, None when there is
    none or more than one), `rule_versions.recall_rule` (every rule, the key calib-compare reads),
    `mixed_rules` when there are two, `recall_v0` (the old rule on the same positives),
    `precision_pos` (class findings inside a credited zone / class findings made, with both counts),
    `no_credit_zone` (positives left out of recall), and `fpr_clean` / `fpr_twin` with `fp_<kind>`,
    `fpr_<kind>_tasks` and an interval, over each kind of negative."""
    from . import runner as R
    pos = [r for r in rows if not r["is_negative"] and r["score"] is not None]
    neg = [r for r in rows if r["is_negative"] and r["score"] is not None]
    hits, fps = sum(r["score"] == 1.0 for r in pos), sum(r["score"] == 0.0 for r in neg)
    errors = {r["task_id"]: r["error"] for r in rows if r["error"]}
    rule_set = sorted({str(r.get("recall_rule") or R.RECALL_RULE_UNSTAMPED) for r in pos})
    v0 = [r for r in pos if r.get("recall_v0") is not None]
    v0_hits = sum(int(r["recall_v0"]) for r in v0)
    counted = [r for r in pos if r.get("class_findings") is not None and r.get("class_findings_hit") is not None]
    p_hits, p_all = sum(int(r["class_findings_hit"]) for r in counted), sum(int(r["class_findings"]) for r in counted)
    s = {
        "tool": tool, "mode": "host", "version": version, "argv": argv, "rules_sha256": rules_sha,
        "positives": len(pos), "recall": hits / len(pos) if pos else None,
        "recall_ci95": list(wilson_ci(hits, len(pos))) if pos else None,
        "recall_rule": rule_set[0] if len(rule_set) == 1 else None, "rule_versions": {"recall_rule": rule_set},
        "recall_v0": v0_hits / len(v0) if v0 else None, "recall_v0_ci95": list(wilson_ci(v0_hits, len(v0))) if v0 else None,
        "precision_pos": p_hits / p_all if p_all else None, "precision_pos_hits": p_hits, "precision_pos_findings": p_all,
        "no_credit_zone": sorted(r["task_id"] for r in rows if r.get("no_credit_zone")),
        "negatives": len(neg), "fp": fps, "fpr": fps / len(neg) if neg else None,
        "fpr_ci95": list(wilson_ci(fps, len(neg))) if neg else None,
        "errors": errors, "complete": not errors,
        "findings_total": sum(r["n_findings"] for r in rows),
    }
    for kind in R.NEGATIVE_KINDS:
        part = [r for r in neg if r.get("negative_kind") == kind]
        k = sum(r["score"] == 0.0 for r in part)
        s.update({f"fp_{kind}": k, f"fpr_{kind}_tasks": len(part), f"fpr_{kind}": k / len(part) if part else None,
                  f"fpr_{kind}_ci95": list(wilson_ci(k, len(part))) if part else None})
    if len(rule_set) > 1:
        s["mixed_rules"] = [f"recall_rule: {rule_set}"]
    return s


def report_md(s: Dict) -> str:
    rec = fmt_ci(s["recall"], tuple(s["recall_ci95"])) if s["positives"] else "n/a (no positives scored)"
    fpr = fmt_ci(s["fpr"], tuple(s["fpr_ci95"])) if s["negatives"] else "n/a (no negatives scored)"
    rate = lambda k: (fmt_ci(s[k], tuple(s[f"{k}_ci95"])) if s.get(k) is not None else "n/a")  # noqa: E731
    rule_set = (s.get("rule_versions") or {}).get("recall_rule") or []
    gate = s.get("validity") or {}
    lines = [f"# calib-sast: {s['tool']} ({s['mode']})" + ("" if s.get("complete", True) else " — NOT COMPLETE")
             + (" — TWO RECALL RULES, NOT ONE MEASUREMENT" if s.get("mixed_rules") else ""), "",
             f"- tasks: split {s.get('split', '?')}, {len(s.get('tasks_selected') or [])} valid in gate run "
             f"{gate.get('run_id', '?')} ({len(s.get('tasks_quarantined') or {})} quarantined, "
             f"{len(s.get('tasks_no_verdict') or [])} with no verdict left out)",
             f"- version: {s['version'] or 'unknown'}", f"- recall on positives (n={s['positives']}): {rec}",
             f"- recall rule: {', '.join(rule_set) or 'none (no positive scored)'}",
             f"- recall under the old rule (lines20-v0), same positives: {rate('recall_v0')}; never pooled with the line above",
             "- precision on positives: " + (f"{s['precision_pos']:.2f} ({s['precision_pos_hits']} of {s['precision_pos_findings']} "
                                             "class finding(s) inside a credited zone)" if s.get("precision_pos") is not None
                                             else "n/a (no class finding counted)"),
             f"- positives with no credited zone, not scanned and left out of recall: {', '.join(s.get('no_credit_zone') or []) or 'none'}",
             f"- false alarms on clean projects, the headline rate (n={s.get('fpr_clean_tasks', 0)}): {rate('fpr_clean')}",
             f"- false alarms on fixed twins (n={s.get('fpr_twin_tasks', 0)}): {rate('fpr_twin')}; a twin is the project after "
             "one fix and may include real leftover bugs, each still counted a false alarm",
             f"- false-positive rate on negatives, pooled (n={s['negatives']}): {fpr}",
             f"- findings reported: {s['findings_total']}", f"- not scored (errors): {len(s['errors'])}"]
    lines += [f"  - {k}: {v}" for k, v in sorted(s["errors"].items())]
    if s["errors"]:
        lines.append("- the rates above are over the tasks that were scanned, not over the split")
    return "\n".join(lines) + "\n"


def run_sast(*, tool: str, work: Path, binary: str, out: Path, split: str, rules: Optional[str] = None,
             validity: str = "latest", allow_incomplete_validity: bool = False, unseal_test: bool = False,
             tasks_path: Path = TASKS_JSONL, tasks_dir: Path = TASKS_DIR, registry_path: Path = REGISTRY_FILE,
             results_dir: Path = RESULTS, only: Optional[Sequence[str]] = None,
             runner: Callable = subprocess.run, log: Optional[Callable] = print) -> Path:
    """Scan the gate-valid tasks of `split` and write samples.jsonl, summary.json and report.md.
    Refusals are calib-run's: an unknown split, the sealed test split without `unseal_test`, no
    validity source, an unfinished one or a task with no verdict (unless
    `allow_incomplete_validity`), a `rules` path that does not exist. `only` narrows the list."""
    from . import runner as R                             # runner imports this module for its CLI table
    if split not in SPLITS:
        raise R.CalibError(f"--split must be one of {SPLITS}, got {split!r}")
    if split == "test" and not unseal_test:
        raise R.SealedTestError("--split test is sealed: pass --unseal-test to touch it (a baseline's test-split numbers "
                                "are visible while its ruleset is tuned)")
    if rules is not None:
        # the tool runs with cwd = the clone: a relative path resolved nowhere there, while the
        # hash below was taken from here, so the summary pinned a ruleset the tool never loaded
        if not Path(rules).exists():
            raise R.CalibError(f"--rules {rules} does not exist (a local rules file or directory)")
        rules = str(Path(rules).resolve())
    registry = R.load_calib_registry(registry_path)
    in_split = [t for t in R.load_calib_tasks(tasks_path, registry) if t.split == split]
    gate = R.load_validity(validity, results_dir=Path(results_dir))
    selected, quarantined, unjudged = R.gate_valid(in_split, gate, tasks_dir=Path(tasks_dir),
                                                   allow_incomplete=allow_incomplete_validity)
    tasks = load_task_records([t for t in selected if only is None or t.task_id in only], tasks_dir)
    if not tasks:
        raise R.CalibError(f"split {split} has no gate-valid task to scan in gate run {gate['run_id']} "
                           f"({len(in_split)} in the split, {len(quarantined)} quarantined, {len(unjudged)} with no verdict)")
    argv = tool_argv(tool, binary, rules)
    v = runner([binary, "--version"], capture_output=True, text=True, check=False)
    version = " ".join((v.stdout or v.stderr or "").split())[:120]
    rules_sha = hashlib.sha256(Path(rules).read_bytes()).hexdigest() if rules and Path(rules).is_file() else ""
    _, run_dir = R._new_run_dir(Path(out), f"{make_run_id()}-{tool}")
    R._make_run_dir(run_dir)
    rows = []
    with open(run_dir / "samples.jsonl", "w") as fh:
        for i, t in enumerate(tasks, 1):
            if t.get("_error"):
                row = {**blank_row(t, tool), "error": t["_error"]}
            else:
                row = scan_task(t, tool=tool, work=work, binary=binary, rules=rules, runner=runner)
            rows.append(row)
            fh.write(json.dumps(row, sort_keys=True) + "\n")
            fh.flush()
            if log:
                log(f"[{i}/{len(tasks)}] {row['task_id']}: "
                    f"{row['error'] or ('score ' + str(row['score']))} ({row['n_findings']} findings)")
    s = summarize(rows, tool=tool, argv=argv, version=version, rules_sha=rules_sha)
    s.update({"split": split, "tasks_selected": [t["task_id"] for t in tasks], "tasks_quarantined": quarantined,
              "tasks_no_verdict": unjudged,
              "validity": {"run_id": gate["run_id"], "path": gate["path"], "complete": gate["complete"]}})
    (run_dir / "summary.json").write_text(json.dumps(s, indent=1, sort_keys=True))
    (run_dir / "report.md").write_text(report_md(s))
    if s.get("mixed_rules"):                              # K21: never pooled across rules; the rows are kept
        raise R.CalibError(f"tasks of this run were graded under different rules ({'; '.join(s['mixed_rules'])}): its recall "
                           f"is not one measurement. The rows are kept in {R._rel(run_dir)}; rebuild the task dirs so every "
                           "one carries the same rule.")
    return run_dir


def _sast_main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals calib-sast",
                                 description="Run a static-analysis baseline on calib-build's clones (host, no docker).")
    ap.add_argument("--tool", required=True, choices=TOOLS)
    ap.add_argument("--work", required=True, metavar="DIR", help="calib-build's clone dir (one clone per task id)")
    ap.add_argument("--split", required=True, choices=SPLITS, help="the split to scan (test needs --unseal-test)")
    ap.add_argument("--unseal-test", action="store_true", dest="unseal_test")
    ap.add_argument("--validity", default="latest", metavar="latest|RUN_DIR",
                    help="the gate run whose valid tasks are scanned (default: the one latest-calib-validate.json names)")
    ap.add_argument("--allow-incomplete-validity", action="store_true", dest="allow_incomplete_validity",
                    help="accept an unfinished gate run and leave out tasks with no verdict")
    ap.add_argument("--bin", default=None, help="tool binary (default: found on PATH)")
    ap.add_argument("--rules", default=None, help="semgrep: local rules file (pins the ruleset)")
    ap.add_argument("--out", default=str(RESULTS_DIR), metavar="DIR")
    ap.add_argument("--only", nargs="+", default=None, metavar="TASK_ID")
    args = ap.parse_args(argv)
    binary = args.bin or shutil.which(args.tool)
    if not binary:
        print(f"calib-sast: {args.tool} not found; install it (pinned) or pass --bin")
        return 2
    run_dir = run_sast(tool=args.tool, work=Path(args.work), binary=binary, out=Path(args.out), split=args.split,
                       rules=args.rules, validity=args.validity, allow_incomplete_validity=args.allow_incomplete_validity,
                       unseal_test=args.unseal_test, only=args.only)
    print((run_dir / "report.md").read_text() + f"wrote {run_dir}")
    return 0 if json.loads((run_dir / "summary.json").read_text())["complete"] else 1
