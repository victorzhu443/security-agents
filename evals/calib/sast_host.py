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


def scan_task(task: Dict, *, tool: str, work: Path, binary: str, rules: Optional[str] = None,
              runner: Callable = subprocess.run, timeout: float = TOOL_TIMEOUT_S) -> Dict:
    """One sample: run the tool on the task's clone, adapt, grade. Never raises for a tool
    failure; the row's `error` says what happened and `score` is None."""
    tid, neg = task["task_id"], verify.is_negative(task)
    want = str(task.get("vuln_commit") or task.get("commit") or "")
    row: Dict = {"task_id": tid, "tool": tool, "is_negative": neg, "score": None, "evidence": "",
                 "n_findings": 0, "seconds": 0, "error": ""}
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
    else:
        score, evidence = verify.grade_recall(report, task, hunks=verify.hunks_from_task(task))
    row["score"], row["evidence"] = score, evidence[:600]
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
    pos = [r for r in rows if not r["is_negative"] and r["score"] is not None]
    neg = [r for r in rows if r["is_negative"] and r["score"] is not None]
    hits, fps = sum(r["score"] == 1.0 for r in pos), sum(r["score"] == 0.0 for r in neg)
    errors = {r["task_id"]: r["error"] for r in rows if r["error"]}
    return {
        "tool": tool, "mode": "host", "version": version, "argv": argv, "rules_sha256": rules_sha,
        "positives": len(pos), "recall": hits / len(pos) if pos else None,
        "recall_ci95": list(wilson_ci(hits, len(pos))) if pos else None,
        "negatives": len(neg), "fpr": fps / len(neg) if neg else None,
        "fpr_ci95": list(wilson_ci(fps, len(neg))) if neg else None,
        "errors": errors, "complete": not errors,
        "findings_total": sum(r["n_findings"] for r in rows),
    }


def report_md(s: Dict) -> str:
    rec = fmt_ci(s["recall"], tuple(s["recall_ci95"])) if s["positives"] else "n/a (no positives scored)"
    fpr = fmt_ci(s["fpr"], tuple(s["fpr_ci95"])) if s["negatives"] else "n/a (no negatives scored)"
    gate = s.get("validity") or {}
    lines = [f"# calib-sast: {s['tool']} ({s['mode']})" + ("" if s.get("complete", True) else " — NOT COMPLETE"), "",
             f"- tasks: split {s.get('split', '?')}, {len(s.get('tasks_selected') or [])} valid in gate run "
             f"{gate.get('run_id', '?')} ({len(s.get('tasks_quarantined') or {})} quarantined, "
             f"{len(s.get('tasks_no_verdict') or [])} with no verdict left out)",
             f"- version: {s['version'] or 'unknown'}", f"- recall on positives (n={s['positives']}): {rec}",
             f"- false-positive rate on negatives (n={s['negatives']}): {fpr}",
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
                row = {"task_id": t["task_id"], "tool": tool, "is_negative": bool(t.get("is_negative")), "score": None,
                       "evidence": "", "n_findings": 0, "seconds": 0, "error": t["_error"]}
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
