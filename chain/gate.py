"""Real local gate; never grant fixture data the provenance of an absent source."""
import cryptography
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from .batch import batch, pinned_corpus, INDEX
from .proof import require
from repro.batch import batch as replay_batch


def now():
    return datetime.now(timezone.utc)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def gateway(originals, target):
    target.mkdir(parents=True)
    host = "127.0.0.1"
    with socket.socket() as s:
        s.bind((host,0))
        port = s.getsockname()[1]
    env = dict(os.environ, RUNPROOF_PORT=str(port))
    cmd = ["node","store/local.cjs"]
    with (target / "gateway.log").open("w") as log:
        process = subprocess.Popen(cmd+["start"], env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            until = monotonic() + 20
            while monotonic() < until and process.poll() is None:
                conn = HTTPConnection(host,port,timeout=2)
                try:
                    conn.request("GET","/info")
                    response = conn.getresponse()
                    if response.status == 200 and json.loads(response.read())["network"] == "arlocal.N.1":
                        break
                except ConnectionRefusedError:
                    sleep(.15)
                finally:
                    conn.close()
            else:
                raise RuntimeError("ArLocal not ready; inspect gateway.log")
            command = cmd+["batch", originals/"bundles", originals/"public.pem",target]
            cp = subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=180)
            require(cp.returncode == 0, "ArLocal roundtrip failed; inspect gateway.log")
            result = json.loads((target / "results.json").read_bytes())
            require(result["gateway"] == f"http://{host}:{port}", "wrong gateway")
            require(len(set(r["tx_id"] for r in result["rows"])) == 20, "repeated transaction")
            return result
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def main():
    begin = now()
    stamp = begin.strftime("%Y%m%dT%H%M%S%fZ")
    chain, store, repro = (Path(name)/"gate"/stamp for name in ("chain","store","repro"))
    chain.mkdir(parents=True)
    log = chain / "RUNLOG.md"
    def note(message):
        print(message, flush=True)
        with log.open("a", encoding="utf-8") as f:
            f.write(message+"\n\n")
    note("# RunProof execution log")
    note(f"Command: `./gate.sh`. Start UTC: {begin.isoformat()}. Run: `{stamp}`.")
    note(f"CPU: {platform.machine()}. Python {platform.python_version()}. Python cryptography "
         f"{cryptography.__version__}. Ed25519 signatures. SHA-256 digests. RunProof v1.")
    note(f"Gate evidence paths relative to project root: `{chain}`, `{store}`, `{repro}`.")
    code = 2
    try:
        with TemporaryDirectory(prefix="runproof-private-") as tmp:
            private = Path(tmp)/"private.pem"
            corpus = pinned_corpus()
            if corpus is None:
                note("Missing input: chain/seclab/index.json. Executing separate non-SECLAB controls only.")
            else:
                idx = json.loads(INDEX.read_bytes())
                note(f"SECLAB-1214/S1 archive SHA-256: `{idx['archive_sha256']}`; "
                     f"archived baseline SHA-256: `{idx['baseline_sha256']}` (matches original lock and S1 source pin); "
                     f"S1 recorder source SHA-256: `{idx['recorder']['sha256']}`; index SHA-256: `{digest(INDEX)}`.")
                note(f"Original ordered archived events: {idx['event_rows']}. "
                     f"Task counts: {idx['tasks']}. Planner: {idx['planner']}, not native LLM or SDK traces. "
                     "Each event was preserved. S1 input schema and sequence invariants were checked without running archived Python.")
            note("## Chain and independent mutation tests")
            a = batch(chain,private,corpus)
            note(f"Source: {a['source']}. Verified SECLAB runs: {a['seclab_count']}/200. "
                 f"Verified {a['verified']}/{a['tested']} selected inputs using record, seal, verify. "
                 f"Classes: {', '.join(a['event_classes'])}. See `{chain}/results.json`.")
            note(f"Public PEM SHA-256: `{digest(chain/'public.pem')}`.")
            q = chain / "mutations.json"
            cp = subprocess.run([sys.executable,"chain/verifier.py","--bundles",chain/"bundles",
                                 "--pub",chain/"public.pem","--out",q], timeout=180)
            qa = json.loads(q.read_bytes())
            note(f"QA CLI exit {cp.returncode}. Intact {qa['clean']}/{qa['tested']}. "
                 f"All modes rejected on {qa['detected']}/{qa['tested']} runs. "
                 f"Rejected {qa['rejected']}/{qa['attempts']} edited copies: {qa['modes']}. "
                 f"One-byte payload rejections: {qa['byte_rejected']}. "
                 f"Wrong public key rejected: {qa['wrong_key_rejected']}. See `{q}`.")
            tamper_ok = (cp.returncode == 0 and qa["success"] and
                         qa["detected"] == qa["clean"] == qa["tested"] == 50 and
                         qa["rejected"] == qa["attempts"] == 200 and qa["wrong_key_rejected"])
            note("## ArLocal")
            packages = json.loads(Path("store/package-lock.json").read_bytes())["packages"]
            note("Node "+subprocess.check_output(["node","--version"],text=True).strip()+". "
                 +", ".join(n+" "+packages["node_modules/"+n]["version"]
                            for n in ("arlocal","arbundles","arweave","sqlite3"))+
                 ". ANS-104 binary Bundle-Version 2.0.0, one signed item per transaction.")
            s = gateway(chain,store)
            note(f"Local gateway `{s['gateway']}`. Matching SHA-256: {s['equal']}/{s['total']}; "
                 f"restored proofs verified: {s['verified']}/{s['total']}; "
                 f"one-byte signature edits rejected: {s['rejected']}/{s['total']}. "
                 f"Transaction IDs, digests and return codes: `{store}/results.json`. "
                 "Temporary local gateway stopped; no public availability or retention was tested.")
            store_ok = s["equal"] == s["verified"] == s["rejected"] == s["total"] == 20
            note("## Replay")
            try:
                r = replay_batch(repro,private)
                note(f"Model: {r['model']}. Pinned weights SHA-256: `{r['weights_sha256']}`. "
                     f"Fixed seed: {r['seed']}. Decoding: {r['decoding']}, autoregressive CPU word sequence. "
                     f"Byte-identical: {r['identical']}/{r['tested']}. See `{repro}/results.json`.")
                note(f"Task-correct outputs: {r['task_correct']}/{r['tested']}. Equality is not correctness.")
                for trial in r["rows"]:
                    if not trial["task_correct"]:
                        note(f"{trial['name']}: {trial['request']!r}: expected {trial['intended']!r}; observed {trial['action']!r}.")
                    if not trial["identical"]:
                        note(f"{trial['name']}: {trial['diagnostic'] or 'different output; cause unresolved'}")
            except Exception as error:
                # The user explicitly allows an unavailable replay, never a fictitious count.
                note(f"Replay unavailable: {type(error).__name__}: {error}. No score assigned.")
            official_ok = a["seclab_count"] == a["tested"] == a["verified"] == 200
            code = 0 if official_ok and tamper_ok and store_ok else 1
            if not official_ok:
                note("BLOCKED: the mandatory S1 cohort was not provided. Standalone controls cannot replace it.")
            if not tamper_ok or not store_ok:
                note("FAIL: required integrity or storage checks did not pass.")
    except Exception as error:
        note(f"ERROR: {type(error).__name__}: {error}")
    note(f"End UTC: {now().isoformat()}. **gate.sh exit {code}**.")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
