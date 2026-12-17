"""Normalize the locked SECLAB export without running archived programs."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import argparse
import json
from jsonschema import Draft202012Validator
from .proof import canonical, parse, require

ROOT = Path(__file__).resolve().parent / "seclab"
PIN = "4fbd15b4f1ff5f375a0419e9c8bc5b643c9ae6be4105dd3d3e5bea801ad4438d"
FILES = ("infra/normal.jsonl", "infra/normal.lock.json", "infra/normal.py",
         "s1/recorder.py", "s1/run.schema.json", "s1/runcheck.py", "s1/README.md")
TASKS = ("db-query", "fix-test", "local-api", "read-repo", "summarize-doc")
def sha(b):
    return sha256(b).hexdigest()

def cohort(root=ROOT, write=False, archive_sha=None):
    src = {name: (root / "source" / name).read_bytes() for name in FILES}
    raw = src["infra/normal.jsonl"]
    lock = parse(src["infra/normal.lock.json"])
    require(sha(raw) == PIN == lock["sha256"], "SECLAB original export lock mismatch")
    require(sha(src["infra/normal.py"]) == lock["generator_sha256"], "SECLAB generator lock mismatch")
    schema = parse(src["s1/run.schema.json"])
    def local_refs(item):
        if isinstance(item, dict):
            for k,v in item.items():
                if k in ("$ref", "$dynamicRef", "$recursiveRef"):
                    require(isinstance(v,str) and v.startswith("#"), "nonlocal schema reference")
                local_refs(v)
        elif isinstance(item,list):
            for x in item: local_refs(x)
    local_refs(schema)
    validator = Draft202012Validator(schema)
    rows = [parse(line) for line in raw.splitlines()]
    require(len(rows) == lock["runs"] == len({r["run_id"] for r in rows}) == 200, "SECLAB run count mismatch")
    counts = dict(Counter(r["task"] for r in rows))
    require(counts == lock["by_task"] == {t:40 for t in TASKS}, "SECLAB task count mismatch")
    require(sum(len(r["events"]) for r in rows) == lock["event_rows"], "SECLAB event count mismatch")
    groups = {t:[] for t in TASKS}
    for source_line,row in enumerate(rows,1):
        validator.validate(row)
        ev = row["events"]
        require([e["seq"] for e in ev] == list(range(len(ev))), "bad sequence")
        require(all(a["ts_ms"] <= b["ts_ms"] for a,b in zip(ev,ev[1:])), "bad time order")
        require([e["kind"] for e in ev[:2]] == ["prompt","tool"], "bad entry events")
        require(row["planner"] == "scripted-local", "unexpected planner")
        groups[row["task"]].append((source_line,row))
    ordered = [item for wave in zip(*(groups[t] for t in TASKS),strict=True) for item in wave]
    normal=[]
    for i,(source_line,row) in enumerate(ordered):
        label = f"normal/{i:03d}.jsonl"
        content = b"".join(canonical(e)+b"\n" for e in row["events"])
        p = root / label
        if write: p.write_bytes(content)
        else: require(p.read_bytes() == content, "normalized export differs from locked source")
        normal.append({"path":label,"sha256":sha(content),"run_id":row["run_id"],"source_line":source_line})
    if not write:
        archive_sha = parse((root/"index.json").read_bytes())["archive_sha256"]
    index = {"source":"SECLAB-1214/S1","archive_sha256":archive_sha,"baseline_sha256":sha(raw),
             "event_rows":lock["event_rows"],"tasks":counts,"planner":"scripted-local",
             "source_files":{k:sha(v) for k,v in src.items()},
             "recorder":{"path":"source/s1/recorder.py","sha256":sha(src["s1/recorder.py"])},
             "normal":normal}
    if write: (root/"index.json").write_bytes(canonical(index)+b"\n")
    else: require(parse((root/"index.json").read_bytes()) == index, "SECLAB index mismatch")
    return index

def main():
    arg = argparse.ArgumentParser()
    arg.add_argument("archive",type=Path)
    z = arg.parse_args().archive
    require(z.stat().st_size < 20_000_000, "archive exceeds limit")
    with ZipFile(z) as f:
        names = f.namelist()
        require(len(names) == len(set(names)), "duplicate ZIP entries")
        (ROOT/"normal").mkdir(parents=True, exist_ok=False)
        for name in FILES:
            require(f.getinfo(name).file_size < 5_000_000, "archive member exceeds limit")
            p = ROOT/"source"/name
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(f.read(name))
    index = cohort(write=True,archive_sha=sha(z.read_bytes()))
    print(json.dumps({k:v for k,v in index.items() if k != "normal"},sort_keys=True))

if __name__=="__main__":
    main()
