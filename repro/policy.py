"""A compact autoregressive language model for receipt commands. Pure Python inference."""
import base64
import math
import random
import re
import struct
from hashlib import sha256

MODEL = "receipt-lm-rnn-v1"
SEED = 1215
WIDTH = 32
COMMANDS = {
    "count utf8 bytes": "BYTES",
    "count receipt words": "WORDS",
    "compute sha256 checksum": "CHECKSUM",
}


def tokens(s):
    return re.findall(r"[a-z0-9]+", s.lower())


def decode(prompt, weights, seed):
    """Generate a sequence autoregressively; there is no hand-coded action scoring."""
    if weights["architecture"] != MODEL or type(seed) != int:
        raise ValueError("unsupported checkpoint")
    vocab = weights["vocab"]
    n = len(vocab)
    if not 4 < n <= 256 or len(set(vocab)) != n:
        raise ValueError("unsupported vocabulary")
    def matrix(key, rows, width):
        data = base64.b64decode(weights["f32le"][key], validate=True)
        if len(data) != 4 * rows * width:
            raise ValueError("bad checkpoint shape")
        return list(struct.iter_unpack("<%df" % width, data))
    d = WIDTH
    emb = matrix("E", n, d)
    rw = matrix("R", d, d)
    out = matrix("W", n, d)
    bias = matrix("b", 1, n)[0]
    rng = random.Random(seed)
    h = [0.] * d
    def step(token):
        nonlocal h
        x = emb[vocab.index(token)]
        h = [math.tanh(e + sum(a*b for a,b in zip(row, h))) for e,row in zip(x,rw)]
    for tok in ["<bos>", *tokens(prompt), "<do>"]:
        step(tok)
    generated = []
    for i in range(10):
        logits = [c + sum(a*b for a,b in zip(row,h)) for c,row in zip(bias,out)]
        best = max(logits)
        tok = rng.choice([vocab[j] for j,v in enumerate(logits) if v == best])
        if tok == "<end>":
            return " ".join(generated)
        generated.append(tok)
        step(tok)
    raise ValueError("language model did not terminate")


def run(request, receipt, weights, seed):
    # Allow-list only these local operations. No command strings go to a shell.
    command = decode(request, weights, seed)
    action = COMMANDS.get(command)
    if action == "WORDS":
        value = str(len(receipt.split()))
    elif action == "BYTES":
        value = str(len(receipt.encode("utf-8")))
    elif action == "CHECKSUM":
        value = sha256(receipt.encode("utf-8")).hexdigest()
    else:
        raise ValueError("unsupported generated command: " + command)
    return command, (command + "\n" + value + "\n").encode("ascii")
