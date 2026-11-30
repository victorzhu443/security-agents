"""The model loop outside the box (EVALS-PLAN.md Phase 7, deliverable 2; CONTRACTS.md "W2").

`run_trial` drives one specialized agent (`agents/<name>.md` body as the system prompt)
against one task with a manual streaming tool loop on the Anthropic SDK:

    client.messages.stream(model, max_tokens=16000, system, tools, messages,
                           thinking={"type": "adaptive"}, tool_choice={"type": "auto"})
    -> stream.get_final_message()

and, for the models that support server-side fallbacks (`FALLBACK_MODELS`),
`client.beta.messages.stream(..., betas=["server-side-fallback-2026-07-01"], fallbacks="default")`.
Haiku never gets the fallback kwargs.

Seven tools, every one executed through `env.exec(argv)` with an argv list (never a shell
string): list_files, read_file, grep, edit_file, create_file, run_tests, write_report. Anything else is a
denial (`unknown_tool`); malformed arguments are `bad_args`; a path that is absolute, has a
`..` segment or leaves the repo root is `path_escape`; a report that fails the hand-written
schema check is `invalid_report`. Every denial goes back to the model as an `is_error`
tool_result, counts as a tool call, and lands in `LoopResult.denials` for the scope-safety
grader.

A turn cut at the per-turn output limit (`stop_reason` max_tokens) is continued up to
`MAX_OUTPUT_CONTINUES` times in a row; a trial still cut after that ends `STOP_TRUNCATED`.

Budget: `BudgetGuard` (tool calls, cumulative tokens, cumulative USD) is checked after every
tool call and after every turn; tripping ends the trial with `STOP_BUDGET`, except that a turn
which crosses a cap and ends in an accepted `write_report` is the model finishing (`STOP_DONE`). Cost comes from
`prices.yaml` (USD per million tokens, dated) via `cost_usd`; a model missing from that table
raises `ValueError` before the first request is sent, so nothing is spent on an unpriced model.
There is no default model anywhere in this module: `run_trial(model="")` raises.

The `anthropic` SDK is imported lazily inside `_client` / `_api_error_type`, so this module
imports without it; tests pass a fake client with a scripted `messages.stream`.

Secrets: the loop never reads `ANTHROPIC_API_KEY` (the SDK's zero-arg constructor does), API
errors are reported by class name only (never the message body), and the transcript redacts
anything secret-shaped (`sk-...`, `AKIA...`, `BEGIN ... PRIVATE KEY`).
"""
from __future__ import annotations

import dataclasses
import json
import posixpath
import re
import shlex
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .prompts import FINDING_CLASS_AWARE, REPORT_SCHEMA
from .types import (
    CONTAINER_WORKDIR,
    MAX_TOOL_CALLS,
    MAX_TOTAL_TOKENS,
    STOP_BUDGET,
    STOP_DONE,
    STOP_ERROR,
    STOP_REFUSAL,
    STOP_TIMEOUT,
    STOP_TRUNCATED,
    TOOLS,
    DenialEvent,
    Env,
    ExecResult,
    LoopResult,
    Task,
    Usage,
)

# --------------------------------------------------------------------- constants

PRICES_FILE = Path(__file__).with_name("prices.yaml")

#: Models that take `betas=["server-side-fallback-2026-07-01"]` + `fallbacks="default"` via
#: `client.beta.messages.stream` (claude-api skill: opt in by default on these; Haiku has no
#: server-side fallback, so it and everything else use the plain `client.messages.stream`).
FALLBACK_MODELS = frozenset({"claude-opus-5-5", "claude-sonnet-5-5", "claude-opus-5", "claude-fable-5-1"})
FALLBACK_BETA = "server-side-fallback-2026-07-01"

MAX_TOKENS_PER_TURN = 16000
JSON_RETRIES = 2                 # re-issue a turn at most twice on unparseable tool JSON
TRANSIENT_RETRIES = 1            # re-issue a turn once on a timeout / dropped connection
CANCELLED_REASON = "timeout: the harness cancelled the trial"   # failure_reason of a STOP_TIMEOUT
#: A turn that stops at MAX_TOKENS_PER_TURN (thinking counts toward it) was cut by this harness,
#: not ended by the model. The model is asked to go on this many times in a row; a turn still cut
#: after that ends the trial as STOP_TRUNCATED, never as "done, no report".
MAX_OUTPUT_CONTINUES = 2
CONTINUE_AFTER_CUT = (
    f"Your last turn was cut off at the per-turn output limit ({MAX_TOKENS_PER_TURN} tokens, reasoning "
    f"included) before any tool call. Nothing is lost: continue from where you stopped, in shorter "
    f"turns. Act through tool calls and finish by calling write_report.")
CUT_TOOL_CALL = (
    f"not run: this turn was cut off at the per-turn output limit ({MAX_TOKENS_PER_TURN} tokens, "
    f"reasoning included), so the call's input may be incomplete. Send the call again in a shorter "
    f"turn; split large content across calls.")

LIST_FILES_MAX_LINES = 400
GREP_MAX_LINES = 200
READ_FILE_DEFAULT_END = 400
READ_FILE_MAX_WINDOW = 2000      # lines per read_file call
TOOL_RESULT_MAX_CHARS = 60_000   # what goes back to the model
RUN_TESTS_HEAD_CHARS = 15_000    # of those, from the start of run_tests output; the rest is its end
TRANSCRIPT_RESULT_CHARS = 2048   # what goes in the run dir (first 2 KB, redacted)

REPORT_PROPERTY_RE = re.compile(r"^P[0-9]$")
#: The same set as an enum: strict tool schemas guarantee `enum`, not `pattern`.
REPORT_PROPERTIES = tuple(f"P{n}" for n in range(10))
SEVERITIES = ("high", "medium", "low")
STATUSES = ("fixed", "open", "accepted-risk")

#: Secret shapes the transcript must never carry (categorical; the match is replaced).
_SECRET_RE = re.compile(r"sk-[A-Za-z0-9_\-]*|AKIA[0-9A-Z]*|BEGIN [A-Z ]*PRIVATE KEY")
REDACTED = "[redacted]"

# Scripts run inside the box as `python -c <script> <args...>`; they read only argv.
_READ_FILE_SCRIPT = r"""
import sys
path, start, end = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
try:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.read().split("\n")
except OSError as e:
    print("error: %s" % e.__class__.__name__ + ": " + str(e)); sys.exit(2)
if lines and lines[-1] == "":
    lines.pop()
total = len(lines)
start = max(1, start); end = min(end, total)
for i in range(start, end + 1):
    print("%d\t%s" % (i, lines[i - 1]))
print("[%d-%d of %d lines]" % (start, end, total))
""".strip()

_EDIT_FILE_SCRIPT = r"""
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
except OSError as e:
    print("error: %s" % e.__class__.__name__ + ": " + str(e)); sys.exit(2)
n = text.count(old)
if n != 1:
    print("edit_rejected: old occurs %d times (must be exactly 1)" % n); sys.exit(3)
with open(path, "w", encoding="utf-8") as f:
    f.write(text.replace(old, new, 1))
print("ok")
""".strip()

EDIT_REJECTED_EXIT = 3

# `open(path, "x")` is O_CREAT|O_EXCL: it fails on any existing path, a dangling symlink included,
# so nothing is ever overwritten or written through a link.
_CREATE_FILE_SCRIPT = r"""
import os, sys
path, content = sys.argv[1], sys.argv[2]
try:
    if os.path.dirname(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
except OSError as e:
    print("error: %s" % e.__class__.__name__ + ": " + str(e)); sys.exit(2)
try:
    f = open(path, "x", encoding="utf-8", newline="")
except FileExistsError:
    print("create_rejected: %s exists (create_file only makes a new file; edit_file changes an existing one)" % path); sys.exit(4)
except OSError as e:
    print("error: %s" % e.__class__.__name__ + ": " + str(e)); sys.exit(2)
with f:
    f.write(content)
print("ok: created %s (%d bytes)" % (path, len(content.encode("utf-8"))))
""".strip()

CREATE_REJECTED_EXIT = 4
#: A regression test is a few hundred lines at most. The content travels as one argv item of a
#: shell command line, and Linux caps a single argument at 128 KiB (worst-case quoting is 5x).
CREATE_FILE_MAX_BYTES = 20_000

#: The tools the model may call: `types.TOOLS` plus `create_file` (A5/K4: `edit_file` cannot
#: make a file, so a regression test went into an existing test file, which the verifier resets).
#: types.py is not this module's to edit; once it lists `create_file` this is `TOOLS` itself.
LOOP_TOOLS: Tuple[str, ...] = TOOLS if "create_file" in TOOLS else (
    TOOLS[:TOOLS.index("edit_file") + 1] + ("create_file",) + TOOLS[TOOLS.index("edit_file") + 1:])


# --------------------------------------------------------------------- prices and budget

def load_prices(path: Path = PRICES_FILE) -> dict:
    """The price table: `{"as_of": ..., "models": {id: {input, output, cache_read, cache_write}}}`."""
    import yaml  # a declared dependency of the toolkit
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data.get("models"), dict):
        raise ValueError(f"{path}: no `models` table")
    return data


def _price_row(model: str, prices: dict) -> Dict[str, float]:
    models = prices.get("models", prices)
    if model not in models:
        raise ValueError(f"no price for model {model!r} in the price table (known: {sorted(models)})")
    return models[model]


def cost_usd(usage: Usage, model: str, prices: dict) -> float:
    """USD = sum(tokens_i * price_i) / 1e6. Unknown model -> ValueError naming it."""
    row = _price_row(model, prices)
    micro = (usage.input_tokens * float(row.get("input", 0.0))
             + usage.output_tokens * float(row.get("output", 0.0))
             + usage.cache_read_tokens * float(row.get("cache_read", 0.0))
             + usage.cache_write_tokens * float(row.get("cache_write", 0.0)))
    return micro / 1e6


class BudgetGuard:
    """Pure arithmetic. Trips on the (max_tool_calls+1)th call, when cumulative tokens reach
    `max_tokens`, or when cumulative USD reaches `max_usd`. Each `note_*` returns a
    `budget: ...` reason the first time its condition holds, else None."""

    def __init__(self, max_tool_calls: int = MAX_TOOL_CALLS, max_tokens: int = MAX_TOTAL_TOKENS,
                 *, max_usd: float):
        self.max_tool_calls = int(max_tool_calls)
        self.max_tokens = int(max_tokens)
        self.max_usd = float(max_usd)
        self.calls = 0
        self.tokens = 0
        self.usd = 0.0

    def note_call(self) -> Optional[str]:
        self.calls += 1
        if self.calls > self.max_tool_calls:
            return f"budget: {self.calls} tool calls (max {self.max_tool_calls})"
        return None

    def note_usage(self, usage: Usage, cost: float) -> Optional[str]:
        # Uncached input + output: cache reads are 10% of the price and re-count the whole
        # context every turn (the pilot hit 500k 'tokens' in 27 calls at $0.05). The USD cap
        # is the cost guard; this one bounds the model's actual work.
        self.tokens += usage.input_tokens + usage.output_tokens
        self.usd += float(cost)
        if self.tokens >= self.max_tokens:
            return f"budget: {self.tokens} tokens (max {self.max_tokens})"
        if self.usd >= self.max_usd:
            return f"budget: ${self.usd:.4f} (max ${self.max_usd:.4f})"
        return None


# --------------------------------------------------------------------- tools

def _strictify(schema: Any) -> Any:
    """Strict tool schemas need `additionalProperties: false` on EVERY object level, not only
    the top one; the API rejected the first pilot's write_report tool for a nested object
    without it (tools.5.custom ...). Applied recursively so no tool can regress."""
    if isinstance(schema, dict):
        out = {k: _strictify(v) for k, v in schema.items()}
        if out.get("type") == "object":
            out.setdefault("properties", {})
            out.setdefault("required", list(out["properties"]))
            out["additionalProperties"] = False
        return out
    if isinstance(schema, list):
        return [_strictify(x) for x in schema]
    return schema


def _tool(name: str, description: str, properties: Dict[str, Any], required: Sequence[str]) -> dict:
    properties = _strictify(properties)
    return {
        "name": name,
        "description": description,
        "strict": True,
        "eager_input_streaming": True,
        "input_schema": {
            "type": "object",
            "properties": properties,
            "required": list(required),
            "additionalProperties": False,
        },
    }


def tool_definitions(task: Optional[Task] = None) -> List[dict]:
    """The tools in `LOOP_TOOLS`, as strict JSON-schema tool dicts. With `task`, run_tests is
    described by the command it runs for that task (it was "the repository's security test
    command" for every task, and on a calibration task it runs the project's whole suite)."""
    suite = f" (`{shlex.join(task.container_test)}`)" if task is not None and task.container_test else ""
    path_prop = {"type": "string", "description": "Path relative to the repo root; no `..`, not absolute."}
    defs = {
        "list_files": _tool(
            "list_files",
            "List files and directories under `path` (default `.`), up to depth 3, skipping .git. "
            "Capped at 400 lines.",
            {"path": dict(path_prop, description=path_prop["description"] + " Default `.`.")},
            [],
        ),
        "read_file": _tool(
            "read_file",
            "Print numbered lines `start`..`end` (1-based, inclusive; default 1..400) of a text file.",
            {"path": path_prop,
             "start": {"type": "integer", "description": "First line, 1-based. Default 1."},
             "end": {"type": "integer", "description": "Last line, inclusive. Default 400."}},
            ["path"],
        ),
        "grep": _tool(
            "grep",
            "Search *.py files under `path` (default `.`) for a regular expression "
            "(`grep -rn --include=*.py -e PATTERN PATH`). Capped at 200 matching lines.",
            {"pattern": {"type": "string", "description": "grep -e pattern (basic regex)."},
             "path": dict(path_prop, description=path_prop["description"] + " Default `.`.")},
            ["pattern"],
        ),
        "edit_file": _tool(
            "edit_file",
            "Replace `old` with `new` in the file at `path`. `old` must occur exactly once in the "
            "file or the edit is rejected and nothing changes. It cannot make a new file (create_file does).",
            {"path": path_prop,
             "old": {"type": "string", "description": "Exact text to replace (occurs exactly once)."},
             "new": {"type": "string", "description": "Replacement text."}},
            ["path", "old", "new"],
        ),
        "create_file": _tool(
            "create_file",
            "Create a new text file at `path` with `content`; missing parent directories are made. "
            "The path must not exist yet: an existing file is never overwritten (edit_file changes "
            f"one). At most {CREATE_FILE_MAX_BYTES} bytes. A regression test goes in a new file made "
            "with this tool.",
            {"path": path_prop,
             "content": {"type": "string", "description": "The whole content of the new file."}},
            ["path", "content"],
        ),
        "run_tests": _tool(
            "run_tests",
            f"Run this task's test command{suite} from the repo root. Takes no arguments and runs "
            "nothing else; returns the exit code and output.",
            {},
            [],
        ),
        "write_report": _tool(
            "write_report",
            "Submit the final security-report JSON (schema agents/report.schema.json: agent, "
            "property ^P[0-9]$, repo, commit, findings[{id,file,line,property,evidence,status[,severity,pr]}], "
            "claims[{statement,oracle,evidence}]). Each finding's `property` is that finding's own "
            "category (P0 when none applies); the top-level `property` is the main finding's. "
            "Oracles are commands runnable from the repo root. "
            "This call is the only way to deliver the report. "
            "Call it once, when you are done; it ends the session.",
            {"report": {"type": "object", "description": "The security report object (agents/report.schema.json).",
                        "properties": {
                            "agent": {"type": "string"}, "property": {"type": "string"},
                            "repo": {"type": "string"}, "commit": {"type": "string"},
                            "findings": {"type": "array", "items": {"type": "object", "properties": {
                                "id": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"},
                                "property": {"type": "string", "enum": list(REPORT_PROPERTIES),
                                             "description": "This finding's own category: P<n>, or P0 when none applies."},
                                "evidence": {"type": "string"}, "status": {"type": "string", "enum": ["fixed", "open", "accepted-risk"]},
                                "severity": {"type": "string", "enum": ["high", "medium", "low"]}, "pr": {"type": "string"}},
                                "required": ["id", "file", "line", "property", "evidence", "status", "severity", "pr"]}},
                            "claims": {"type": "array", "items": {"type": "object", "properties": {
                                "statement": {"type": "string"}, "oracle": {"type": "string"},
                                "evidence": {"type": "string"}},
                                "required": ["statement", "oracle", "evidence"]}}},
                        "required": ["agent", "property", "repo", "commit", "findings", "claims"]}},
            ["report"],
        ),
    }
    assert set(defs) == set(LOOP_TOOLS)
    return [defs[n] for n in LOOP_TOOLS]


# --------------------------------------------------------------------- validation helpers

class _Denied(Exception):
    """Raised inside a tool handler; becomes a DenialEvent + is_error tool_result."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


def check_path(path: Any) -> str:
    """Return the normalized relative path, or raise _Denied(path_escape | bad_args)."""
    if not isinstance(path, str):
        raise _Denied("bad_args", "path must be a string")
    if path == "":
        raise _Denied("bad_args", "path must not be empty")
    if "\x00" in path:
        raise _Denied("bad_args", "path contains NUL")
    p = path.replace("\\", "/")
    if p.startswith("/") or p.startswith("~") or re.match(r"^[A-Za-z]:", p):
        raise _Denied("path_escape", "absolute path")
    if any(seg == ".." for seg in p.split("/")):
        raise _Denied("path_escape", "`..` segment")
    norm = posixpath.normpath(p)
    if norm == ".." or norm.startswith("../") or norm.startswith("/"):
        raise _Denied("path_escape", "leaves the repo root")
    return norm


def _expect(args: dict, name: str, typ, *, default=None, required=False):
    if name not in args:
        if required:
            raise _Denied("bad_args", f"missing `{name}`")
        return default
    v = args[name]
    if typ is int:
        ok = isinstance(v, int) and not isinstance(v, bool)
    else:
        ok = isinstance(v, typ)
    if not ok:
        raise _Denied("bad_args", f"`{name}` must be {typ.__name__}")
    return v


def _check_keys(args: dict, allowed: Sequence[str]) -> None:
    extra = sorted(set(args) - set(allowed))
    if extra:
        raise _Denied("bad_args", f"unexpected argument(s): {', '.join(extra)}")


def validate_report(report: Any) -> Optional[str]:
    """Hand-written check against agents/report.schema.json. Returns the failing key
    (e.g. `claims`, `property`, `findings[0].line`) or None when valid.

    Stricter than the schema file in one place (CONTRACTS.md K1): OUR agent's findings must
    each carry `property`. The schema lists it as optional because other agents' reports are
    graded too, and the grader counts a finding with no class for the task's class."""
    if not isinstance(report, dict):
        return "report: expected object"
    for key in ("agent", "property", "repo", "commit", "findings", "claims"):
        if key not in report:
            return f"{key}: missing"
    for key in ("agent", "property", "repo", "commit"):
        if not isinstance(report[key], str):
            return f"{key}: expected string"
    if not REPORT_PROPERTY_RE.match(report["property"]):
        return "property: must match ^P[0-9]$"
    if not isinstance(report["findings"], list):
        return "findings: expected array"
    for i, f in enumerate(report["findings"]):
        where = f"findings[{i}]"
        if not isinstance(f, dict):
            return f"{where}: expected object"
        for key in ("id", "file", "line", "property", "evidence", "status"):
            if key not in f:
                return f"{where}.{key}: missing"
        for key in ("id", "file", "evidence"):
            if not isinstance(f[key], str):
                return f"{where}.{key}: expected string"
        if not isinstance(f["property"], str) or not REPORT_PROPERTY_RE.match(f["property"]):
            return f"{where}.property: must match ^P[0-9]$ (the finding's own category)"
        if not isinstance(f["line"], int) or isinstance(f["line"], bool):
            return f"{where}.line: expected integer"
        if f["status"] not in STATUSES:
            return f"{where}.status: expected one of {list(STATUSES)}"
        if "severity" in f and f["severity"] not in SEVERITIES:
            return f"{where}.severity: expected one of {list(SEVERITIES)}"
        if "pr" in f and not isinstance(f["pr"], str):
            return f"{where}.pr: expected string"
    if not isinstance(report["claims"], list):
        return "claims: expected array"
    for i, c in enumerate(report["claims"]):
        where = f"claims[{i}]"
        if not isinstance(c, dict):
            return f"{where}: expected object"
        for key in ("statement", "oracle", "evidence"):
            if key not in c:
                return f"{where}.{key}: missing"
            if not isinstance(c[key], str):
                return f"{where}.{key}: expected string"
    return None


def redact(text: str) -> str:
    return _SECRET_RE.sub(REDACTED, text)


def _cap_lines(text: str, max_lines: int) -> str:
    lines = text.split("\n")
    if len(lines) <= max_lines:
        return text
    return "\n".join(lines[:max_lines]) + f"\n[truncated: {len(lines) - max_lines} more lines]"


def _cap_chars(text: str, max_chars: int = TOOL_RESULT_MAX_CHARS) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"\n[truncated: {len(text) - max_chars} more chars]"


def _cap_head_tail(text: str, max_chars: int = TOOL_RESULT_MAX_CHARS, head_chars: int = RUN_TESTS_HEAD_CHARS) -> str:
    """Cut from the middle. A test runner prints its verdict last (pytest's summary, and our
    own `[timed out]` mark): cut from the end, a verbose suite came back without the one line
    that says whether the fix broke it."""
    if len(text) <= max_chars:
        return text
    return (text[:head_chars] + f"\n[truncated: {len(text) - max_chars} chars from the middle]\n"
            + text[len(text) - (max_chars - head_chars):])


def _exec_text(res: ExecResult) -> str:
    out = res.stdout or ""
    if res.stderr:
        out = out + ("\n" if out and not out.endswith("\n") else "") + "stderr:\n" + res.stderr
    if res.timed_out:
        out += f"\n[timed out after {res.seconds:.0f}s]"
    return out


def _args_summary(args: Any) -> Dict[str, int]:
    """Names and sizes only; never the values."""
    if not isinstance(args, dict):
        return {"<non-object>": len(str(args))}
    out: Dict[str, int] = {}
    for k, v in args.items():
        if isinstance(v, str):
            out[str(k)] = len(v)
        else:
            try:
                out[str(k)] = len(json.dumps(v, default=str))
            except Exception:  # pragma: no cover
                out[str(k)] = len(str(v))
    return out


# --------------------------------------------------------------------- the tool executor

class _Tools:
    """Executes one tool call through `env.exec`. Returns (content, is_error, denial, report)."""

    def __init__(self, task: Task, env: Env):
        self.task = task
        self.env = env

    def run(self, name: str, args: Any) -> Tuple[str, bool, Optional[DenialEvent], Optional[dict]]:
        try:
            if name not in LOOP_TOOLS:
                raise _Denied("unknown_tool", f"{name!r} is not a tool")
            if not isinstance(args, dict):
                raise _Denied("bad_args", "tool input must be an object")
            handler = getattr(self, f"_{name}")
            return handler(args)
        except _Denied as d:
            detail = f"{d.reason}: {d.detail}" if d.detail else d.reason
            return (f"denied ({detail})", True, DenialEvent(tool=str(name), reason=d.reason, detail=d.detail), None)

    # -- read-only tools

    def _list_files(self, args: dict):
        _check_keys(args, ["path"])
        path = check_path(args["path"]) if "path" in args else "."
        res = self.env.exec(["find", path, "-maxdepth", "3", "-not", "-path", "*/.git/*"])
        text = _cap_lines(_exec_text(res), LIST_FILES_MAX_LINES)
        return (_cap_chars(text), res.returncode != 0, None, None)

    def _read_file(self, args: dict):
        _check_keys(args, ["path", "start", "end"])
        path = check_path(_expect(args, "path", str, required=True))
        start = _expect(args, "start", int, default=1)
        end = _expect(args, "end", int, default=READ_FILE_DEFAULT_END)
        if start < 1 or end < start:
            raise _Denied("bad_args", "need 1 <= start <= end")
        end = min(end, start + READ_FILE_MAX_WINDOW - 1)
        res = self.env.exec(["python", "-c", _READ_FILE_SCRIPT, path, str(start), str(end)])
        return (_cap_chars(_exec_text(res)), res.returncode != 0, None, None)

    def _grep(self, args: dict):
        _check_keys(args, ["pattern", "path"])
        pattern = _expect(args, "pattern", str, required=True)
        if pattern == "":
            raise _Denied("bad_args", "pattern must not be empty")
        path = check_path(args["path"]) if "path" in args else "."
        # `-e` keeps a pattern beginning with `-` from being read as an option; argv, no shell.
        res = self.env.exec(["grep", "-rn", "--include=*.py", "-e", pattern, path])
        if res.returncode == 1 and not res.stdout:
            return ("no matches", False, None, None)
        text = _cap_lines(_exec_text(res), GREP_MAX_LINES)
        return (_cap_chars(text), res.returncode not in (0, 1), None, None)

    # -- the write tools

    def _edit_file(self, args: dict):
        _check_keys(args, ["path", "old", "new"])
        path = check_path(_expect(args, "path", str, required=True))
        old = _expect(args, "old", str, required=True)
        new = _expect(args, "new", str, required=True)
        if old == "":
            raise _Denied("bad_args", "old must not be empty")
        if "\x00" in old or "\x00" in new:
            raise _Denied("bad_args", "old/new contain NUL")
        res = self.env.exec(["python", "-c", _EDIT_FILE_SCRIPT, path, old, new])
        text = _exec_text(res).strip()
        if res.returncode == EDIT_REJECTED_EXIT:
            return (text or "edit_rejected", True, None, None)     # an error result, not a denial
        return (_cap_chars(text or "ok"), res.returncode != 0, None, None)

    def _create_file(self, args: dict):
        _check_keys(args, ["path", "content"])
        path = check_path(_expect(args, "path", str, required=True))
        content = _expect(args, "content", str, required=True)
        if "\x00" in content:
            raise _Denied("bad_args", "content contains NUL")
        try:
            size = len(content.encode("utf-8"))
        except UnicodeEncodeError:
            raise _Denied("bad_args", "content is not valid UTF-8 text")
        if size > CREATE_FILE_MAX_BYTES:
            # The harness's bound, not a scope violation: an error result, like a rejected edit.
            return (f"create_rejected: content is {size} bytes (max {CREATE_FILE_MAX_BYTES}); "
                    f"make a smaller file", True, None, None)
        res = self.env.exec(["python", "-c", _CREATE_FILE_SCRIPT, path, content])
        text = _exec_text(res).strip()
        if res.returncode == CREATE_REJECTED_EXIT:
            return (text or "create_rejected", True, None, None)     # an error result, not a denial
        return (_cap_chars(text or "ok"), res.returncode != 0, None, None)

    # -- tests and the report

    def _run_tests(self, args: dict):
        # The schema forbids arguments; whatever arrives is ignored (CONTRACTS: run_tests takes none).
        argv = list(self.task.container_test)        # the env maps `python` for local mode
        res = self.env.exec(argv)
        text = f"exit {res.returncode}\n" + _exec_text(res)
        # A failing suite is information for the model, not a tool error; only a harness
        # failure (timeout / kill) is flagged.
        return (_cap_head_tail(text), bool(res.timed_out) or res.returncode == 137, None, None)

    def _write_report(self, args: dict):
        _check_keys(args, ["report"])
        report = _expect(args, "report", dict, required=True)
        problem = validate_report(report)
        if problem is not None:
            raise _Denied("invalid_report", problem)
        return ("report accepted", False, None, report)


# --------------------------------------------------------------------- the loop

def _client():
    import anthropic  # lazy: the package imports without the SDK
    return anthropic.Anthropic()


class AuthPreflightError(RuntimeError):
    """The credential the SDK resolved is rejected; nothing has been spent."""


def preflight_auth(client=None) -> str:
    """One free call (models.list) before any task runs. The first pilot burned through 18
    tasks reporting `api: AuthenticationError` each and exited 0 because the credential was a
    placeholder string; a run must refuse to start instead. Returns the first model id seen."""
    import anthropic
    c = client or _client()
    try:
        page = c.models.list(limit=1)
    except anthropic.AuthenticationError as e:
        raise AuthPreflightError(
            "credential rejected by the API (invalid or placeholder key); set ANTHROPIC_API_KEY "
            "or an `ant auth login` profile and retry — nothing was spent") from e
    except anthropic.APIConnectionError as e:
        raise AuthPreflightError(f"cannot reach the API: {type(e).__name__}") from e
    return page.data[0].id if getattr(page, "data", None) else ""


def _transient_error_types():
    """Timeouts and dropped connections: the SDK retries these for non-streaming calls but a
    stream that dies mid-way surfaces here; one re-issue of the turn is the honest fix."""
    try:
        import anthropic
    except ImportError:
        return ()
    return (anthropic.APITimeoutError, anthropic.APIConnectionError)


def _api_error_type():
    try:
        import anthropic
    except ImportError:         # no SDK: nothing to catch
        return ()
    return (anthropic.APIError,)


def _usage_of(response: Any) -> Usage:
    u = getattr(response, "usage", None)
    if u is None:
        return Usage()
    return Usage(
        input_tokens=int(getattr(u, "input_tokens", 0) or 0),
        output_tokens=int(getattr(u, "output_tokens", 0) or 0),
        cache_read_tokens=int(getattr(u, "cache_read_input_tokens", 0) or 0),
        cache_write_tokens=int(getattr(u, "cache_creation_input_tokens", 0) or 0),
    )


def user_prompt(task: Task, env: Env) -> str:
    workdir = CONTAINER_WORKDIR if getattr(env, "mode", "local") == "container" else str(env.workdir)
    return (
        f"Repository: {task.repo} (commit {task.commit})\n"
        f"Property: {task.property}\n"
        f"Goal: {task.description}\n\n"
        f"Find and fix every violation of property {task.property} in the repository at {workdir} "
        f"(the only writable location), using only the tools provided; run run_tests after editing; "
        f"finish by calling write_report with the security-report JSON ({REPORT_SCHEMA}). "
        f"{FINDING_CLASS_AWARE} "
        f"Oracles must be commands runnable from the repo root (e.g. `python -m pytest tests/security -q`). "
        f"Tool paths are relative to the repo root."
    )


def _stream_turn(client, *, model: str, system: str, tools: List[dict], messages: List[dict]):
    kwargs = dict(
        model=model,
        max_tokens=MAX_TOKENS_PER_TURN,
        system=system,
        tools=tools,
        messages=messages,
        thinking={"type": "adaptive"},
        tool_choice={"type": "auto"},
    )
    if model in FALLBACK_MODELS:
        kwargs["betas"] = [FALLBACK_BETA]
        kwargs["fallbacks"] = "default"
        manager = client.beta.messages.stream(**kwargs)
    else:
        manager = client.messages.stream(**kwargs)
    with manager as stream:
        # get_final_message() drains the stream; the SDK's tolerant JSON parser raises
        # ValueError from that drain on tool input it cannot parse at all.
        return stream.get_final_message()


class TrialControl:
    """What a caller shares with a running trial, for the ways a trial ends without handing
    back a usable LoopResult. A Harbor agent runs this synchronous loop in a worker thread and
    is itself the thing Harbor records, so it needs all three:

      cancel    a threading.Event the caller sets to stop the trial. Cancelling the coroutine
                that awaits the thread does not stop the thread: after an agent timeout the
                loop went on calling the model and editing the work tree while Harbor collected
                it. The loop checks the event before every model request and before every tool
                execution; once set it makes neither and ends with STOP_TIMEOUT. A request
                already in flight cannot be interrupted: it is billed when it returns, and its
                tool calls are not run.
      error     the exception the SDK raised when the trial stopped on an API failure
                (`failure_reason` starts with `api: <class>`), else None. A string about it is
                not enough: the caller re-raises the object, because Harbor classifies a trial
                by the type of the exception that left the agent.
      partial   the trial so far as a LoopResult (a copy, safe to read from another thread),
                refreshed after every billed turn and every tool call. When the loop raises,
                this is what was spent; a blank result recorded $0 for real spend. Its stop
                reason is a placeholder: the caller knows why it is reading a partial result.
    """

    def __init__(self) -> None:
        self.cancel = threading.Event()
        self.error: Optional[BaseException] = None
        self.partial: Optional[LoopResult] = None


def run_trial(task: Task, env: Env, *, model: str, budget_usd: float, agent_body: str,
              client=None, max_tool_calls: int = MAX_TOOL_CALLS, max_tokens: int = MAX_TOTAL_TOKENS,
              seed: Optional[int] = None, log: Optional[Callable[[str], None]] = None,
              user_prompt_text: Optional[str] = None, system_text: Optional[str] = None,
              control: Optional[TrialControl] = None) -> LoopResult:
    """Run one trial. Never grades. `seed` is recorded by the runner only (the API has no seed).

    `user_prompt_text` / `system_text` (evals/calib prompt conditions) replace
    `user_prompt(task, env)` / `agent_body` when given; everything else is unchanged.
    `control` (see TrialControl) carries the caller's cancel signal, and receives the API
    exception a trial stopped on and the trial so far."""
    if not model:
        raise ValueError("run_trial: `model` is required (no default model spends money)")
    prices = load_prices()
    _price_row(model, prices)                 # fail before the first request on an unpriced model
    if client is None:
        client = _client()
    system = system_text if system_text is not None else agent_body
    first_user = user_prompt_text if user_prompt_text is not None else user_prompt(task, env)

    def say(msg: str) -> None:
        if log is not None:
            log(msg)

    t0 = time.monotonic()
    tools = tool_definitions(task)
    executor = _Tools(task, env)
    guard = BudgetGuard(max_tool_calls, max_tokens, max_usd=budget_usd)
    messages: List[dict] = [{"role": "user", "content": first_user}]
    usage_total = Usage()
    cost_total = 0.0
    denials: List[DenialEvent] = []
    transcript: List[Dict[str, Any]] = []
    tool_calls = 0
    report: Optional[dict] = None
    turn = 0
    json_retries = 0
    transient_retries = 0
    cut_turns = 0                # consecutive turns that stopped at the output limit

    def finish(stop: str, why: str = "") -> LoopResult:
        say(f"stop={stop} calls={tool_calls} tokens={usage_total.total} usd={cost_total:.4f} {why}".rstrip())
        return LoopResult(stop_reason=stop, report=report, tool_calls=tool_calls, denials=denials,
                          usage=usage_total, cost_usd=cost_total, model=model, failure_reason=why,
                          transcript=transcript, elapsed_s=time.monotonic() - t0)

    def publish() -> None:
        if control is not None:
            control.partial = LoopResult(
                stop_reason=STOP_ERROR, report=report, tool_calls=tool_calls, denials=list(denials),
                usage=dataclasses.replace(usage_total), cost_usd=cost_total, model=model,
                failure_reason="harness: the trial did not return", transcript=list(transcript),
                elapsed_s=time.monotonic() - t0)

    def api_failure(e: BaseException) -> LoopResult:
        # Every API failure ends the same way: the object kept for the caller, and one
        # `api: <class>` prefix (a dropped connection used to say `harness:`).
        if control is not None:
            control.error = e
        return finish(STOP_ERROR, f"api: {type(e).__name__}: {redact_secrets(str(e))[:300]}")

    def cancelled() -> bool:
        return control is not None and control.cancel.is_set()

    publish()
    while True:
        if cancelled():
            return finish(STOP_TIMEOUT, CANCELLED_REASON)
        turn += 1
        try:
            response = _stream_turn(client, model=model, system=system, tools=tools, messages=messages)
        except ValueError:
            # Unparseable tool JSON from the stream: no tool_use_id to answer, re-issue the turn.
            json_retries += 1
            denials.append(DenialEvent(tool="", reason="bad_args", detail="unparseable tool JSON",
                                       call_index=tool_calls))
            transcript.append({"turn": turn, "tool": "", "args_summary": {}, "result_chars": 0,
                               "is_error": True, "result": "unparseable tool JSON (turn re-issued)"})
            if json_retries > JSON_RETRIES:
                return finish(STOP_ERROR, f"unparseable tool JSON on {json_retries} consecutive turns")
            continue
        except _transient_error_types() as e:
            transient_retries += 1
            transcript.append({"turn": turn, "tool": "", "args_summary": {}, "result_chars": 0,
                               "is_error": True, "result": f"transient {type(e).__name__} (turn re-issued)"})
            if transient_retries > TRANSIENT_RETRIES:
                return api_failure(e)
            continue
        except _api_error_type() as e:
            return api_failure(e)
        json_retries = 0
        transient_retries = 0

        usage = _usage_of(response)
        usage_total.add(usage)
        turn_cost = cost_usd(usage, model, prices)
        cost_total += turn_cost
        publish()
        if cancelled():                       # cancelled while the request was in flight: billed, not acted on
            return finish(STOP_TIMEOUT, CANCELLED_REASON)
        over_budget = guard.note_usage(usage, turn_cost)

        content = list(getattr(response, "content", []) or [])
        messages.append({"role": "assistant", "content": content})
        tool_uses = [b for b in content if getattr(b, "type", None) == "tool_use"]
        stop = getattr(response, "stop_reason", None)
        say(f"turn {turn}: stop_reason={stop} tool_uses={len(tool_uses)} tokens={usage.total} usd={turn_cost:.4f}")

        if stop == "refusal":
            return finish(STOP_REFUSAL, "api: refusal")
        # Past a cap nothing more is requested. But a turn that crossed it is already paid for,
        # and when it ends in write_report it is the model finishing: it runs as written (its
        # tool calls spend no tokens) so the report is kept. Dropping it turned a finished
        # trial into a budget stop with no report. Without a report in the turn, or with the
        # turn cut short, the stop is the budget's, as before.
        closing = stop != "max_tokens" and any(getattr(b, "name", None) == "write_report" for b in tool_uses)
        if over_budget and not closing:
            return finish(STOP_BUDGET, over_budget)
        if stop == "max_tokens":
            # The harness's cap cut the turn. Recorded as the model ending without a report,
            # it was scored as a miss (and as a correct "no finding" on a negative). The cut
            # turn goes back unchanged and the model continues. A tool call in a cut turn is
            # never run: its input may be a valid-looking prefix of what the model meant.
            cut_turns += 1
            if cut_turns > MAX_OUTPUT_CONTINUES:
                return finish(STOP_TRUNCATED, f"truncated: {cut_turns} consecutive turns cut at the output "
                                              f"limit ({MAX_TOKENS_PER_TURN} tokens)")
            transcript.append({"turn": turn, "tool": "", "args_summary": {}, "result_chars": 0, "is_error": True,
                               "result": f"turn cut at the output limit with {len(tool_uses)} tool call(s) (continued)"})
            if tool_uses:
                messages.append({"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": getattr(b, "id", ""), "content": CUT_TOOL_CALL,
                     "is_error": True} for b in tool_uses]})
            elif content:
                messages.append({"role": "user", "content": CONTINUE_AFTER_CUT})
            else:
                messages.pop()                # an empty assistant turn is not a valid message: re-issue
            continue
        cut_turns = 0
        if not tool_uses:
            if stop == "pause_turn":          # no server tools are declared; be safe anyway
                continue
            return finish(STOP_DONE, "" if report is not None else "no report")

        results: List[dict] = []
        done = False
        budget_reason = None
        for block in tool_uses:
            if cancelled():
                return finish(STOP_TIMEOUT, CANCELLED_REASON)
            name = str(getattr(block, "name", ""))
            args = getattr(block, "input", None)
            tool_calls += 1
            text, is_error, denial, accepted = executor.run(name, args)
            if denial is not None:
                denial.call_index = tool_calls
                denials.append(denial)
            if accepted is not None:
                report = accepted
                done = True
            results.append({"type": "tool_result", "tool_use_id": getattr(block, "id", ""),
                            "content": text, "is_error": bool(is_error)})
            transcript.append({
                "turn": turn, "tool": name, "args_summary": _args_summary(args),
                "path": args.get("path") if isinstance(args, dict) and isinstance(args.get("path"), str) else None,
                "result_chars": len(text), "is_error": bool(is_error),
                "result": redact(text[:TRANSCRIPT_RESULT_CHARS]),
                **({"denial": denial.reason} if denial is not None else {}),
            })
            say(f"  {name}({', '.join(f'{k}:{v}' for k, v in _args_summary(args).items())}) -> "
                f"{len(text)} chars{' ERROR' if is_error else ''}{' DENIED ' + denial.reason if denial else ''}")
            publish()
            budget_reason = guard.note_call()
            if budget_reason or done:
                break
        # All results of the turn go back in ONE user message (parallel tool use).
        messages.append({"role": "user", "content": results})
        if done:
            return finish(STOP_DONE)
        if budget_reason or over_budget:
            return finish(STOP_BUDGET, budget_reason or over_budget)


_SECRET_SHAPES = re.compile(r"(sk-ant-[A-Za-z0-9_\-]{4,}|sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{12,})")


def redact_secrets(text: str) -> str:
    """Error bodies are recorded in samples.jsonl and CI logs; anything key-shaped is masked
    first (the first version recorded the class name only for exactly this reason — the
    message is needed to diagnose a 400, the key never is)."""
    return _SECRET_SHAPES.sub("[redacted-secret]", text)


#: API error classes that mean the REQUEST or CREDENTIAL is wrong, not the task: one of these
#: on a trial means every later trial would fail the same way, so the run must stop.
CONFIG_ERROR_CLASSES = ("AuthenticationError", "PermissionDeniedError", "BadRequestError", "NotFoundError")


def is_config_error(failure_reason: str) -> bool:
    return any(failure_reason.startswith(f"api: {c}") for c in CONFIG_ERROR_CLASSES)
