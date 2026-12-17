"""Read a pinned Flight Recorder export, or exercise explicitly separate demo controls."""
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess

from .proof import canonical, lines, parse, verify, loadpub, signer, require
from .demo import sample
from .import_s1 import cohort

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "chain" / "seclab"
INDEX = ARCHIVE / "index.json"


def pinned_corpus():
    """External source provenance is trusted by the reviewer, never inferred from JSON shape."""
    if not INDEX.exists():
        return None
    listing = cohort()
    require(listing["source"] == "SECLAB-1214/S1", "wrong provenance label")
    require(len(listing["normal"]) == 200, "need a pinned cohort of 200 normal exports")

    def checked(item):
        path = (ARCHIVE / item["path"]).resolve()
        require(path.is_relative_to(ARCHIVE.resolve()) and path.is_file(), "invalid source path")
        require(sha256(path.read_bytes()).hexdigest() == item["sha256"], "unmatched corpus digest")
        return path
    checked(listing["recorder"])
    corpus = [checked(item) for item in listing["normal"]]
    require(len(set(corpus)) == 200, "repeated normal source path")
    return corpus


def run(*args):
    cp = subprocess.run([ROOT / "runproof", *args], capture_output=True, text=True, timeout=30)
    require(cp.returncode == 0, f"{args[0]} failed: {cp.stderr[:200]}")
    return cp.returncode


def batch(target, private, corpus):
    total = 200
    sources, bundles = target / "inputs", target / "bundles"
    sources.mkdir(parents=True)
    bundles.mkdir()
    signer(private)
    pub = target / "public.pem"
    shutil.copyfile(private.with_name("public.pem"), pub)
    trusted = loadpub(pub)
    log, event_kinds = [], set()
    for i in range(total):
        source = sources / f"{i:03d}.jsonl"
        if corpus is not None:
            shutil.copyfile(corpus[i], source)
        else:
            source.write_bytes(b"".join(canonical(e)+b"\n" for e in sample(i)))
        rows = list(lines(source))
        for e in rows:
            kind = next((e.get(k) for k in ("type", "event_type", "kind", "event")
                         if isinstance(e.get(k),str)), "unknown")
            kind = kind.lower().replace("-", "_").replace(" ", "_")
            event_kinds.add("tool_call" if kind == "tool" else kind)
        recording = private.parent / f"{i:03d}.record"
        path = bundles / f"{i:03d}.json"
        exits = [run("record", source, "-o", recording),
                 run("seal", recording, "-o", path, "--key", private),
                 run("verify", path, "--pub", pub)]
        checked = verify(path.read_bytes(), trusted)
        normalized = b"".join(canonical(e)+b"\n" for e in rows)
        require(checked["manifest"]["source_sha256"] == sha256(normalized).hexdigest(),
                "normalized source hash mismatch")
        log.append({"name":path.name, "source_sha256":checked["manifest"]["source_sha256"],
                    "file_sha256":sha256(source.read_bytes()).hexdigest(),
                    "bundle_sha256":sha256(path.read_bytes()).hexdigest(),
                    "root":checked["root"],"verified":True,"cli_exits":exits})
    require(len({r["source_sha256"] for r in log}) == total, "duplicate event stream")
    need = {"prompt","tool_call","file","process","network"}
    require(need <= event_kinds, f"missing event classes: {need - event_kinds}")
    if corpus is not None:
        pinned_corpus()
        pins = parse(INDEX.read_bytes())["normal"]
        require(all(r["file_sha256"] == pin["sha256"] for r,pin in zip(log, pins)), "input changed")
        shutil.copyfile(INDEX, target / "source-index.json")
    result = {"source":"standalone loopback controls, NOT SECLAB" if corpus is None else "SECLAB-1214/S1",
              "seclab_count":0 if corpus is None else total,
              "tested":len(log), "verified":sum(r["verified"] for r in log),
              "event_classes":sorted(event_kinds), "rows":log}
    (target / "results.json").write_bytes(canonical(result) + b"\n")
    return result
