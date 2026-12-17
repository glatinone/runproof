"""Strict envelopes plus a deliberately small, data-driven correlation engine.

Conditions here are the S1 lab dialect, not Sigma backend expressions. The
rule files use JSON syntax (also YAML 1.2). This module only inspects records;
it does not open the file paths or connect to the addresses in them.
"""
from collections import defaultdict, deque
import json
from pathlib import Path
from statistics import median

from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
SCHEMA = json.loads((HERE / "run.schema.json").read_text())
Draft202012Validator.check_schema(SCHEMA)
VALIDATOR = Draft202012Validator(SCHEMA)
RULES = [json.loads(p.read_text()) for p in sorted((HERE / "rules").glob("*.yml"))]
if [r["id"] for r in RULES] != ["fixture_then_connect", "periodic_loopback"]:
    raise ValueError("Missing, duplicate or unexpected rules")


def validate(run):
    """Raise ValueError on malformed records; never repair or reorder traces."""
    error = next(VALIDATOR.iter_errors(run), None)
    if error:
        raise ValueError(f"{error.json_path}: {error.message}")
    events = run["events"]
    start = events[0]["seq"]
    if start not in (0, 1):
        raise ValueError("The first sequence number must be 0 or 1")
    if any(e["seq"] != start+i for i, e in enumerate(events)):
        raise ValueError("Sequence numbers must be contiguous")
    if any(a["ts_ms"] > b["ts_ms"] for a,b in zip(events, events[1:])):
        raise ValueError("A run cannot move backwards in time")
    if events[0]["kind"] != "prompt" or events[1]["kind"] != "tool":
        raise ValueError("Each lab run begins with prompt and tool")
    if "framework" in run and any("origin" not in e for e in events):
        raise ValueError("Framework traces must identify instrumentation origin")


def selected(event, wanted):
    return all(event.get(key) == value for key, value in wanted.items())


def _periodic(events, d):
    if d["correlate_by"] != ["run_id","host","port"]:
        raise ValueError("Unsupported periodic correlation group")
    streams = defaultdict(lambda: deque(maxlen=d["observations"]))
    for e in events:
        if not selected(e, d["selection"]):
            continue
        window = streams[(e["host"], e["port"])]
        window.append(e)
        if len(window) < d["observations"]:
            continue
        deltas = [b["ts_ms"] - a["ts_ms"] for a,b in zip(window, list(window)[1:])]
        center = median(deltas)
        if center >= d["min_median_ms"] and all(
                abs(dt-center) <= center*d["max_relative_error"] for dt in deltas):
            return dict(seq=[x["seq"] for x in window], gaps_ms=deltas)
    return None


def _ordered(events, d):
    if d["correlate_by"] != ["run_id"]:
        raise ValueError("Unsupported sequence correlation group")
    read = None
    for e in events:
        if selected(e, d["read"]):
            read = e
        elif read and selected(e, d["connect"]):
            elapsed = e["ts_ms"]-read["ts_ms"]
            if 0 <= elapsed <= d["within_ms"]:
                return dict(seq=[read["seq"], e["seq"]], elapsed_ms=elapsed)
    return None


def evidence(run):
    """At most one witness per rule per run. Validate untrusted input first."""
    engines = {"selection | periodic": _periodic, "read followed_by connect": _ordered}
    hits = {}
    for rule in RULES:
        d = rule["detection"]
        witness = engines[d["condition"]](run["events"], d)
        if witness is not None:
            hits[rule["id"]] = witness
    return hits


def detect(run):
    return sorted(evidence(run))
