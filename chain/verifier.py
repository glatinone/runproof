#!/usr/bin/env python3
"""Independent local RunProof QA. Verify saved copies through the public CLI.

No production module is imported. No signing key is read. This tests post-seal
integrity, not the origin, factual completeness or availability of the records.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

HOME = Path(__file__).resolve().parents[1]
N = 50
MODES = ("change", "remove", "insert", "reorder")


def compact(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha(data: bytes) -> str:
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_independently(obj, trusted):
    """Recompute from raw events, not from hash fields or the CLI's verdict."""
    require(set(obj) == {"version", "root", "events", "manifest", "signature"},
            "unexpected proof envelope")
    require(obj["version"] == 1 and type(obj["version"]) is int, "version")
    parent = "0" * 64
    normalized = sha256()
    leaves = []
    for seq, entry in enumerate(obj["events"]):
        raw = entry["event"]
        normalized.update(compact(raw) + b"\n")
        expected = {"event": raw, "seq": seq, "prev": parent}
        parent = sha(b"runproof/event/v1\0" + compact(expected))
        expected["hash"] = parent
        require(compact(entry) == compact(expected), "chain mismatch")
        leaves.append(sha256(b"\x00" + bytes.fromhex(parent)).digest())
    require(leaves, "empty chain")
    while len(leaves) > 1:
        leaves = [
            sha256(b"\x01" + leaves[i] + leaves[min(i + 1, len(leaves) - 1)]).digest()
            for i in range(0, len(leaves), 2)
        ]
    require(obj["root"] == leaves[0].hex(), "Merkle root mismatch")
    manifest = obj["manifest"]
    body = {"run_id": normalized.hexdigest(), "source_sha256": normalized.hexdigest(),
            "count": len(obj["events"]), "final_hash": parent}
    if "replay" in manifest:
        body["replay"] = manifest["replay"]
    require(compact(manifest) == compact(body), "manifest mismatch")
    signed = {"version": 1, "root": obj["root"], "manifest": manifest}
    trusted.verify(bytes.fromhex(obj["signature"]), b"runproof/seal/v1\0" + compact(signed))


def altered_scalar(value):
    """One alphanumeric byte in a field, not a JSON separator or proof field."""
    if isinstance(value, str):
        for i, current in enumerate(value):
            if current.isascii() and current.isalnum():
                second = "1" if current.isdigit() else ("Z" if current.isupper() else "z")
                replacement = second if current != second else ("2" if second == "1" else "y")
                return value[:i] + replacement + value[i + 1:]
    elif isinstance(value, (dict, list)):
        if isinstance(value, list):
            keys = range(len(value))
        else:
            keys = sorted(value, key=lambda k: k in {
                "type", "kind", "event_type", "run_id", "id", "ts", "timestamp", "seq"
            })
        for k in keys:
            replacement = altered_scalar(value[k])
            if replacement is not None:
                value[k] = replacement
                return value
    return None


def variants(original, slot):
    """Independent copies. Never pass a mutated proof on to the next operation."""
    events = original["events"]
    require(len(events) >= 2, "need at least two events for an order test")
    chosen = slot % len(events)
    changed = deepcopy(original)
    for k in range(len(events)):
        index = (chosen + k) % len(events)
        event = changed["events"][index]["event"]
        if altered_scalar(event) is not None:
            break
    else:
        raise ValueError("no single-byte payload character")
    yield "change", index, changed

    removed = deepcopy(original)
    del removed["events"][chosen]
    yield "remove", chosen, removed

    inserted = deepcopy(original)
    inserted["events"].insert(chosen, deepcopy(events[chosen]))
    yield "insert", chosen, inserted

    reordered = deepcopy(original)
    a = slot % (len(events) - 1)
    parts = reordered["events"]
    parts[a], parts[a + 1] = parts[a + 1], parts[a]
    yield "reorder", a, reordered


def run_cli(data, pub, target):
    target.write_bytes(data)
    cp = subprocess.run(
        [str(HOME / "runproof"), "verify", str(target), "--pub", str(pub)],
        cwd=HOME, capture_output=True, timeout=30, check=False)
    require(target.read_bytes() == data, "verify changed the input")
    return {"sha256": sha(data), "exit": cp.returncode,
            "invalid": cp.stderr.startswith(b"INVALID: "),
            "stdout_sha256": sha(cp.stdout), "stderr_sha256": sha(cp.stderr)}


def rejected(trial, reason):
    # Do not count unrelated failures, such as an unavailable input or key.
    return (trial["exit"] == 1 and trial["invalid"] and
            trial["stderr_sha256"] == sha(("INVALID: " + reason + "\n").encode()))


def qa(args, result):
    selected = sorted(args.bundles.glob("*.json"))[:N]
    require(len(selected) == N, "need at least 50 sealed proof files")
    pin = args.pub.read_bytes()
    trusted = serialization.load_pem_public_key(pin)
    require(isinstance(trusted, Ed25519PublicKey), "not an Ed25519 verification key")
    result["public_pem_sha256"] = sha(pin)
    with TemporaryDirectory(prefix="runproof-qa-") as t:
        d = Path(t)
        pub, wrong, target = d/"trusted.pem", d/"unrelated.pem", d/"case.json"
        pub.write_bytes(pin)
        wrong.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        src_fingerprints = set()
        for slot, path in enumerate(selected):
            baseline = path.read_bytes()
            obj = json.loads(baseline)
            require(compact(obj) + b"\n" == baseline, "noncanonical sealed baseline")
            events_fingerprint = sha(compact([e["event"] for e in obj["events"]]))
            require(events_fingerprint not in src_fingerprints, "repeated event stream")
            src_fingerprints.add(events_fingerprint)
            row = {"source": path.name, "events_sha256": events_fingerprint,
                   "baseline": run_cli(baseline, pub, target), "altered": {}}
            result["rows"].append(row)
            result["tested"] += 1
            require(row["baseline"]["exit"] == 0, "clean CLI control failed")
            check_independently(obj, trusted)
            result["clean"] += 1
            if slot == 0:
                result["wrong_key_control"] = run_cli(baseline, wrong, target)
                result["wrong_key_rejected"] = rejected(
                    result["wrong_key_control"], "Ed25519 signature mismatch")
            rejected_here = 0
            for mode, index, modified in variants(obj, slot):
                payload = compact(modified) + b"\n"
                require(payload != baseline, "mutation did not change bytes")
                trial = run_cli(payload, pub, target)
                row["altered"][mode] = trial
                trial["index"] = index
                result["attempts"] += 1
                if mode == "change":
                    require(len(baseline) == len(payload), "one-byte mutation changed length")
                    delta = [i for i,(b,c) in enumerate(zip(baseline, payload)) if b != c]
                    require(len(delta) == 1, "not a one-byte mutation")
                    trial["byte_offset"] = delta[0]
                # Insertion duplicates a row, so the first divergence is the
                # following row. Removing the last event leaves a valid prefix
                # but no longer matches the signed manifest.
                first = index + (1 if mode == "insert" else 0)
                reason = f"chain mismatch at event {first}"
                if mode == "remove" and index == len(obj["events"]) - 1:
                    reason = "header mismatch"
                if rejected(trial, reason):
                    rejected_here += 1
                    result["rejected"] += 1
                    result["modes"][mode] += 1
                    if mode == "change":
                        result["byte_rejected"] += 1
            if rejected_here == len(MODES):
                result["detected"] += 1
            require(pin == pub.read_bytes() == args.pub.read_bytes(), "trusted key changed")
            require(path.read_bytes() == baseline, "source changed")
    result["success"] = (result["tested"] == result["clean"] == result["detected"]
        == result["byte_rejected"] == N and result["wrong_key_rejected"] and
        result["attempts"] == result["rejected"] == N * len(MODES))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bundles", required=True, type=Path)
    ap.add_argument("--pub", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    result = dict(success=False, tested=0, clean=0, detected=0, attempts=0,
                  rejected=0, byte_rejected=0, wrong_key_rejected=False,
                  modes={mode: 0 for mode in MODES}, rows=[])
    try:
        qa(args, result)
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    result["utc"] = datetime.now(timezone.utc).isoformat()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(compact(result) + b"\n")
    print(json.dumps({k:v for k,v in result.items() if k != "rows"}, sort_keys=True))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
