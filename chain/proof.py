"""Local RunProof v1. Canonicalization here is a Python JSON profile, not JCS."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ZERO = "0" * 64
EVENT = b"runproof/event/v1\0"
SEAL = b"runproof/seal/v1\0"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":"), sort_keys=True).encode("utf-8")


def unique_object(pairs):
    value = dict(pairs)
    require(len(value) == len(pairs), "duplicate JSON key")
    return value


def parse(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    canonical(obj)  # Enforce finite numbers and Unicode scalar values.
    return obj


def lines(path):
    with Path(path).open("rb") as source:
        for raw in source:
            yield parse(raw)


def record(events):
    rows, prev = [], ZERO
    for seq, event in enumerate(events):
        require(isinstance(event, dict) and event, "event must be a nonempty JSON object")
        row = {"seq": seq, "prev": prev, "event": event}
        prev = sha256(EVENT + canonical(row)).hexdigest()
        row["hash"] = prev
        rows.append(row)
    require(rows, "empty stream")
    return rows


def root(rows):
    nodes = [sha256(b"\x00" + bytes.fromhex(row["hash"])).digest() for row in rows]
    while len(nodes) > 1:
        if len(nodes) % 2:
            nodes.append(nodes[-1])
        nodes = [sha256(b"\x01" + nodes[i] + nodes[i+1]).digest()
                 for i in range(0, len(nodes), 2)]
    return nodes[0].hex()


def header(rows):
    require(isinstance(rows, list) and rows, "missing chain")
    require(all(isinstance(r, dict) and "event" in r for r in rows), "bad chain entry")
    rebuilt = record(r["event"] for r in rows)
    for index, (seen, expected) in enumerate(zip(rows, rebuilt)):
        require(canonical(seen) == canonical(expected), f"chain mismatch at event {index}")
    h = sha256()
    for row in rows:
        h.update(canonical(row["event"]) + b"\n")
    manifest = {"run_id": h.hexdigest(), "source_sha256": h.hexdigest(),
                "count": len(rows), "final_hash": rows[-1]["hash"]}
    if "runproof_replay" in rows[0]["event"]:
        spec = rows[0]["event"]["runproof_replay"]
        required = {"model", "weights_sha256", "seed", "decoding"}
        require(isinstance(spec, dict) and set(spec) == required, "bad replay specification")
        require(type(spec["seed"]) is int and spec["decoding"] == "greedy", "bad replay settings")
        require(len(rows) > 1 and "model_weights" in rows[1]["event"], "missing weights")
        weights = canonical(rows[1]["event"]["model_weights"])
        require(sha256(weights).hexdigest() == spec["weights_sha256"], "wrong weight digest")
        manifest["replay"] = spec
    return {"version": 1, "manifest": manifest, "root": root(rows)}


def sign(rows, private):
    meta = header(rows)
    return dict(meta, events=rows, signature=private.sign(SEAL + canonical(meta)).hex())


def verify(raw, public):
    doc = parse(raw)
    require(isinstance(doc, dict) and set(doc) == {"version", "events", "manifest", "root", "signature"},
            "unknown/missing fields")
    require(raw == canonical(doc) + b"\n", "noncanonical envelope")
    sig = doc["signature"]
    require(isinstance(sig, str) and re.fullmatch("[0-9a-f]{128}", sig), "malformed signature")
    meta = header(doc["events"])
    require(canonical({k: doc[k] for k in meta}) == canonical(meta), "header mismatch")
    require(isinstance(public, Ed25519PublicKey), "expected Ed25519 public key")
    public.verify(bytes.fromhex(sig), SEAL + canonical(meta))
    return doc


def loadpub(path):
    key = ser.load_pem_public_key(Path(path).read_bytes())
    require(isinstance(key, Ed25519PublicKey), "expected Ed25519 public key")
    return key


def signer(path):
    private = Path(path)
    public = private.with_name("public.pem")
    require(private != public and not private.is_symlink() and not public.is_symlink(),
            "use a private key file and separate non-symlink public.pem")
    if not private.exists():
        require(not public.exists(), "refusing to replace existing public key")
        private.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        material = Ed25519PrivateKey.generate().private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
        with os.fdopen(os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(material)
    key = ser.load_pem_private_key(private.read_bytes(), password=None)
    require(isinstance(key, Ed25519PrivateKey), "expected Ed25519 private key")
    if not public.exists():
        with public.open("xb") as f:
            f.write(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    require(key.public_key() == loadpub(public), "public.pem mismatch")
    return key


def cli():
    parser = argparse.ArgumentParser(prog="runproof", description="Seal a single JSONL event stream.")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("record", "seal", "verify"):
        p = sub.add_parser(command)
        p.add_argument("source", type=Path)
        if command != "verify":
            p.add_argument("-o", "--output", type=Path, required=True)
        if command == "seal":
            p.add_argument("--key", type=Path, required=True)
        if command == "verify":
            p.add_argument("--pub", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "verify":
            doc = verify(args.source.read_bytes(), loadpub(args.pub))
            print(f"VALID  events={len(doc['events'])}  root={doc['root']}")
            return 0
        require(args.output.resolve() != args.source.resolve(), "output must differ from input")
        if args.command == "record":
            rows = record(lines(args.source))
            data = b"".join(canonical(row) + b"\n" for row in rows)
            msg = f"RECORDED  events={len(rows)}"
        else:
            require(args.output.resolve() not in [args.key.resolve(), args.key.with_name("public.pem").resolve()],
                    "output must differ from keys")
            rows = list(lines(args.source))
            require(b"".join(canonical(r) + b"\n" for r in rows) == args.source.read_bytes(),
                    "noncanonical recording")
            doc = sign(rows, signer(args.key))
            data = canonical(doc) + b"\n"
            msg = f"SEALED  Ed25519  root={doc['root']}"
        with args.output.open("xb") as f:
            f.write(data)
        print(msg)
        return 0
    except InvalidSignature:
        print("INVALID: Ed25519 signature mismatch", file=sys.stderr)
    except (OSError, TypeError, ValueError, RecursionError, OverflowError) as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
    return 1
