"""Replay the tiny policy. Only trusted runtime code and a public key live outside the proof."""
import argparse
import base64
from hashlib import sha256
from pathlib import Path
import sys

from chain.proof import canonical, loadpub, require, verify
from .policy import MODEL, run


def reconstruct(blob, public):
    doc = verify(blob, public)
    spec = doc["manifest"]["replay"]
    require(spec["model"] == MODEL and spec["decoding"] == "greedy", "unsupported policy")
    rows = doc["events"]
    require(len(rows) == 4, "expected four replay events")
    prompt, model, tool, output = (r["event"] for r in rows)
    weights = model["model_weights"]
    require(sha256(canonical(weights)).hexdigest() == spec["weights_sha256"], "bad checkpoint")
    token, result = run(prompt["request"], prompt["receipt"], weights, spec["seed"])
    return token, result, tool["action"], base64.b64decode(output["data_base64"], validate=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--pub", type=Path, required=True)
    args = parser.parse_args()
    token, data, action, expected = reconstruct(args.bundle.read_bytes(), loadpub(args.pub))
    sys.stdout.buffer.write(data)
    if (data, token) != (expected, action):
        print("Different action or output bytes", file=sys.stderr)
        raise SystemExit(1)
