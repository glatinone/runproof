"""Train a small causal RNN language model on local, authored command examples."""
import os
for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS"):
    os.environ[k] = "1"
import base64
from pathlib import Path
import numpy as np
from chain.proof import canonical
from .policy import MODEL, WIDTH, SEED, tokens

# Training strings share an action vocabulary with, but do not equal, evaluation prompts.
def examples():
    starts = ["", "please", "give me", "show", "measure", "report", "what is",
              "how many", "what is the", "give me the"]
    ends = ["", "here", "in this receipt", "please", "are here", "in the file", "in this"]
    for goal, queries in (
        ("count utf8 bytes", ["bytes","byte count","receipt bytes","receipt byte count"]),
        ("count receipt words", ["words","word count","receipt words","receipt word count"]),
        ("compute sha256 checksum", ["a checksum","checksum","digest","receipt digest","a hash","file hash","its checksum","output a hash"]),
    ):
        for start in starts:
            for query in queries:
                for end in ends:
                    words = tokens(f"{start} {query} {end}")
                    if not start and not end:
                        continue
                    yield ["<bos>", "training", *words, "<do>", *tokens(goal), "<end>"]


def train():
    data = list(examples())
    vocab = sorted(set(w for s in data for w in s))
    lut = {w:i for i,w in enumerate(vocab)}
    lens = max(map(len,data))
    xs = np.zeros((lens, len(data)),dtype=int)
    mask = np.zeros_like(xs,dtype=float)
    for i,s in enumerate(data):
        xs[:len(s),i] = [lut[w] for w in s]
        # Standard next-token objective, with extra weight for action generation.
        mask[1:len(s),i] = 1
        mask[s.index("<do>")+1:len(s),i] *= 4
    n, d = len(vocab), WIDTH
    rand = np.random.default_rng(SEED)
    params = {k:rand.normal(scale=0.13,size=shape)
              for k,shape in (("E",(n,d)),("R",(d,d)),("W",(n,d)),("b",(n,)))}
    m,v = [{k:np.zeros_like(x) for k,x in params.items()} for _ in range(2)]
    bs = 64
    for iteration in range(1,601):
        chosen = rand.integers(0, len(data), size=bs)
        inp = xs[:,chosen]
        weight = mask[:,chosen] / mask[:,chosen].sum()
        hist = [np.zeros((bs,d))]
        grad = {k:np.zeros_like(x) for k,x in params.items()}
        back = []
        for j in range(lens-1):
            h = np.tanh(params["E"][inp[j]] + hist[-1] @ params["R"].T)
            hist.append(h)
            scores = h @ params["W"].T + params["b"]
            p = np.exp(scores-scores.max(1,keepdims=True))
            p /= p.sum(1,keepdims=True)
            p[np.arange(bs),inp[j+1]] -= 1
            g = p * weight[j+1,:,None]
            grad["W"] += g.T @ h
            grad["b"] += g.sum(0)
            back.append(g @ params["W"])
        carry = np.zeros_like(hist[0])
        for j in reversed(range(lens-1)):
            delta = (carry + back[j]) * (1 - hist[j+1]**2)
            grad["R"] += delta.T @ hist[j]
            np.add.at(grad["E"],inp[j],delta)
            carry = delta @ params["R"]
        for k, val in params.items():
            m[k] = .9*m[k] + .1*grad[k]
            v[k] = .999*v[k] + .001*(grad[k]**2)
            val -= .009 * (m[k]/(1-.9**iteration)) / (np.sqrt(v[k]/(1-.999**iteration))+1e-8)
    return {"architecture":MODEL,"vocab":vocab, "f32le":{
        k:base64.b64encode(val.astype("<f4").tobytes()).decode("ascii") for k,val in params.items()}}

if __name__ == "__main__":
    Path(__file__).with_name("weights.json").write_bytes(canonical(train()))
