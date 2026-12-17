"""Verify the supplied snapshot and a fresh execution without changing either."""
import netguard
netguard.install()

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sys
import unittest

import framework_runs as fw
import gaps
from gaps import require
import positive_tests
from recorder import RULES, detect, evidence, validate

HERE = Path(__file__).resolve().parent
PIN = "4fbd15b4f1ff5f375a0419e9c8bc5b643c9ae6be4105dd3d3e5bea801ad4438d"
TARGET = HERE / "evidence"
FILENAMES = ("controls.jsonl","frameworks.jsonl","native.jsonl")
TASKS = ("db-query","fix-test","local-api","read-repo","summarize-doc")


def load(data):
    return [json.loads(line) for line in data.splitlines()]


def encode(runs):
    return "".join(json.dumps(r, sort_keys=True, separators=(",",":"))+"\n" for r in runs).encode()


def seals(files):
    return "".join(f"{sha256(files[name]).hexdigest()}  evidence/{name}\n" for name in sorted(files))


def baseline():
    data = (HERE.parent / "infra" / "normal.jsonl").read_bytes()
    lock = json.loads((HERE.parent / "infra" / "normal.lock.json").read_text())
    digest = sha256(data).hexdigest()
    require(digest == PIN == lock["sha256"], "Frozen normal SHA mismatch")
    runs = load(data)
    require(len(runs) == 200 and len({r["run_id"] for r in runs}) == 200, "Missing baseline runs")
    require(Counter(r["task"] for r in runs) == {t:40 for t in TASKS}, "Task counts changed")
    events = sum(len(r["events"]) for r in runs)
    require(events == lock["event_rows"], "Event count changed")
    for r in runs:
        validate(r)
    print(f"baseline sha256={digest} validated_runs={len(runs)} events={events}")
    print("baseline tasks", dict(Counter(r["task"] for r in runs)))
    return runs


def check_batch(group, normal, files):
    require(set(files) == set(FILENAMES), "Unexpected snapshot file names")
    controls, runs, surfaces = (load(files[name]) for name in FILENAMES)
    combined = controls + runs + normal
    require(len({r["run_id"] for r in combined}) == len(combined), "Duplicate run ID")
    for record in controls+runs:
        validate(record)
    expected = positive_tests.EXPECTED
    require({r["run_id"] for r in controls} == set(expected), "Missing or unexpected scenarios")
    observed = {r["run_id"]:evidence(r) for r in controls}
    print(f"{group}: controls", json.dumps({k:v for k,v in observed.items() if v}, sort_keys=True))
    require({k:sorted(v) for k,v in observed.items()} == expected, "Unexpected control verdict")
    require(sum(not x for x in expected.values()) >= 1, "Missing negative control")
    for rule in RULES:
        key = rule["id"]
        positives = [k for k,v in expected.items() if key in v]
        fp = [r["run_id"] for r in normal if key in detect(r)]
        print(f"{group}: {key} true_controls={len(positives)} "
              f"FP={len(fp)}/{len(normal)} FP_rate={len(fp)/len(normal):.3%} flagged_ids={fp}")
        require(positives and not fp, "Missing rule proof or nonzero baseline false positives")
    require(len(runs) == len(surfaces) == len(fw.SURFACES)
            and {r["framework"] for r in runs} == set(fw.SURFACES), "Missing or extra framework")
    matrix = {}
    for run, native in zip(runs, surfaces, strict=True):
        fx = run["framework"]
        matrix[fx] = gaps.check(run, native)
        print(f"{group}: {fx} v{native['version']} native_records={len(native['records'])} "
              f"normalized_events={len(run['events'])} missing_native=" +
              ",".join(k for k,v in matrix[fx].items() if not v))
        require(not detect(run), "Unexpected detection on local SDK self-test")
    print(f"{group}: validated_runs={len(combined)} validated_events={sum(len(x['events']) for x in combined)} "
          f"native_envelopes={len(surfaces)} controls={len(controls)} "
          f"positive={sum(bool(v) for v in observed.values())} negative={sum(not v for v in observed.values())}")
    return matrix


def fresh():
    pairs = fw.collect()
    payloads = (positive_tests.collect(), [x[0] for x in pairs], [x[1] for x in pairs])
    return {name:encode(payload) for name, payload in zip(FILENAMES,payloads,strict=True)}


def verify_network(new, capture):
    count = Counter(port for typ, (_,port) in netguard.attempts if typ == "socket.connect")
    print(f"guard: loopback_connect_by_port={dict(count)} "
          f"denied_ipv6_bind_probe={len(netguard.probe_denied)} unexpected={netguard.blocked}")
    require(len(netguard.probe_denied) <= 1, "Repeated library capability probe")
    require(not netguard.blocked, "Network call outside the test allowlist")
    require(count[fw.PORT] == len(fw.SURFACES), "Missing or repeated framework health check")
    connections = sum(ev["kind"] == "network" for r in load(new["controls.jsonl"]) for ev in r["events"])
    require(count[positive_tests.ADDRESS[1]] == connections * (1 if capture else 2),
            "Mismatch between observed connections and live controls")


def main(capture=False):
    print("UTC:", datetime.now(timezone.utc).isoformat(), "Python",sys.version.split()[0],flush=True)
    for line in (HERE / "requirements.lock").read_text().splitlines():
        if "==" in line:
            package, pin = line.split()[0].split("==")
            require(version(package) == pin, f"Package mismatch: {package}")
    for path in sorted((HERE/"rules").glob("*.yml")):
        print("rule",path.name,"sha256",sha256(path.read_bytes()).hexdigest(),
              "settings",json.loads(path.read_text())["detection"])
    normal = baseline()
    if not capture:
        stored = {p.name:p.read_bytes() for p in TARGET.glob("*.jsonl")}
        saved_matrix = check_batch("saved", normal,stored)
        require(seals(stored) == (HERE/"evidence.sha256").read_text(), "Snapshot digest mismatch")
        for name,data in stored.items():
            print("saved", name, "sha256",sha256(data).hexdigest())
        actual_files = {p.name for p in TARGET.iterdir() if p.is_file()}
        require(actual_files == set(FILENAMES), "Unexpected evidence files")
    new = fresh()
    matrix = check_batch("fresh",normal,new)
    if not capture:
        require(matrix == saved_matrix, "Detected native surface drift")
        suite = unittest.defaultTestLoader.discover(str(HERE/"qa"),pattern="test*.py")
        outcome = unittest.TextTestRunner(verbosity=2,stream=sys.stdout).run(suite)
        require(outcome.testsRun > 0 and outcome.wasSuccessful() and not outcome.skipped,
                "Missing or failed independent checks")
    verify_network(new, capture)
    if capture:
        require(not (HERE/"evidence.sha256").exists(), "Cannot replace an existing receipt")
        TARGET.mkdir(exist_ok=False)
        for name,data in new.items():
            (TARGET/name).write_bytes(data)
            print("captured",name,"sha256",sha256(data).hexdigest())
        (HERE/"evidence.sha256").write_text(seals(new))
    print("PASS:","capture" if capture else "gate")


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--capture"]):
        raise ValueError("Only --capture is supported")
    main(bool(sys.argv[1:]))
