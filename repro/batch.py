"""Pin the trained checkpoint, sign each trial, then independently replay it."""
import base64
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from chain.proof import canonical, parse, record, require, sign, signer
from .policy import MODEL, SEED, run


ROOT = Path(__file__).resolve().parents[1]
INPUTS = ("bytes in this receipt", "words here", "give me a checksum",
          "how many bytes", "what is the word count", "receipt digest",
          "receipt byte count", "how many words", "output a hash",
          "measure bytes", "report words", "give me the digest",
          "show byte count", "receipt words", "what is its checksum",
          "show bytes", "how many words are here", "file hash",
          "word count please", "bytes please")


PIN = "0b0a898627b6428098cf909c723028db4220dab963e0fd42d972fbb8a8b5b246"
EXPECTED = ("B","W","C","B","W","C","B","W","C","B","W","C","B","W","C","B","W","C","W","B")


def expected(i, receipt):
    key = EXPECTED[i]
    if key == "B":
        return ("count utf8 bytes" + "\n" + str(len(receipt.encode("utf-8"))) + "\n").encode()
    if key == "W":
        return ("count receipt words" + "\n" + str(len(receipt.split())) + "\n").encode()
    return ("compute sha256 checksum" + "\n" + sha256(receipt.encode()).hexdigest() + "\n").encode()


def batch(target, private):
    target = Path(target)
    target.mkdir(parents=True, exist_ok=True)
    raw = Path(__file__).with_name("weights.json").read_bytes()
    weights = parse(raw)
    require(sha256(raw).hexdigest() == PIN, "published checkpoint hash mismatch")
    spec = {"model":MODEL, "weights_sha256":sha256(raw).hexdigest(),
            "seed":SEED, "decoding":"greedy"}
    key = signer(private)
    pub = target / "public.pem"
    shutil.copyfile(private.with_name("public.pem"), pub)
    results = []
    for index, request in enumerate(INPUTS):
        receipt = f"Café {index:02d} • " + " ".join(["tea"] * (index % 5 + 1))
        action, output = run(request, receipt, weights, SEED)
        events = [
            {"type":"prompt", "request":request, "receipt":receipt, "runproof_replay":spec},
            {"type":"file", "model_weights":weights},
            {"type":"tool_call", "action":action},
            {"type":"output", "data_base64":base64.b64encode(output).decode("ascii")},
        ]
        data = canonical(sign(record(events), key)) + b"\n"
        name = f"{index:03d}.json"
        (target / name).write_bytes(data)
        # Launch a separate interpreter with only the verifier, CPU runtime, key and bundle.
        with TemporaryDirectory(prefix="runproof-isolated-") as td:
            cwd = Path(td)
            for code in ("repro/replay.py", "repro/policy.py", "chain/proof.py"):
                (cwd / code).parent.mkdir(exist_ok=True)
                shutil.copyfile(ROOT / code, cwd / code)
            (cwd / "proof.json").write_bytes(data)
            shutil.copyfile(pub, cwd / "public.pem")
            proc = subprocess.run([sys.executable,"-E","-s","-B","-m","repro.replay",
                                   "proof.json","--pub","public.pem"],
                                  cwd=cwd, capture_output=True, timeout=15)
        equal = proc.returncode == 0 and proc.stdout == output
        results.append({"name":name,"request":request,"action":action,
                        "intended":expected(index,receipt).decode().splitlines()[0],
                        "task_correct":output==expected(index,receipt), "bundle_sha256":sha256(data).hexdigest(),
                        "original_sha256":sha256(output).hexdigest(),
                        "replay_sha256":sha256(proc.stdout).hexdigest(),
                        "identical":equal,"exit":proc.returncode,
                        "diagnostic":proc.stderr.decode(errors="replace")})
    result = {**spec, "tested":len(results),"identical":sum(x["identical"] for x in results),
              "task_correct":sum(x["task_correct"] for x in results),"rows":results}
    (target / "results.json").write_bytes(canonical(result) + b"\n")
    return result


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        print(batch(Path("repro/evidence"), Path(work) / "private.pem")["identical"])
