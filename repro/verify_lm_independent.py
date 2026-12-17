"""Independent implementation of CPU-LM inference and scoring with NumPy.
Reads signed evidence only. Does not import policy, batch, train or the original verifier.
Entrypoint: python3 -B verify_lm.py <path to evidence directory> [trusted-pem-path]
"""
import argparse, base64, hashlib, json, re, datetime
from pathlib import Path
import numpy as np
from cryptography.hazmat.primitives.serialization import load_pem_public_key

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canon(v):
    return json.dumps(v, ensure_ascii=False, separators=(",",":"),sort_keys=True,allow_nan=False).encode()

def check(condition, description):
    if not condition:
        raise ValueError(description)

def trust(raw, pub):
    doc = json.loads(raw)
    check(raw == canon(doc)+b"\n","changed envelope")
    core = {k:doc[k] for k in ("manifest","root","version")}
    pub.verify(bytes.fromhex(doc["signature"]),b"runproof/seal/v1\x00"+canon(core))
    events = []
    prev="0"*64
    level=[]
    original=hashlib.sha256()
    for i,row in enumerate(doc["events"]):
        obj={"seq":i,"prev":prev,"event":row["event"]}
        prev=sha(b"runproof/event/v1\x00"+canon(obj))
        check(row=={**obj,"hash":prev},"bad event")
        level.append(hashlib.sha256(b"\x00"+bytes.fromhex(prev)).digest())
        original.update(canon(row["event"])+b"\n")
        events.append(row["event"])
    while len(level)>1:
        left=level[::2]
        right=level[1::2]
        if len(left)>len(right):
            right.append(left[-1])
        level=[hashlib.sha256(b"\x01"+a+b).digest() for a,b in zip(left,right)]
    check(len(events)==4 and level[0].hex()==doc["root"], "unexpected root or chain length")
    spec=events[0]["runproof_replay"]
    check(core["manifest"]==dict(run_id=original.hexdigest(),source_sha256=original.hexdigest(),count=4,final_hash=prev,replay=spec),"bad manifest")
    check(spec==dict(model="receipt-lm-rnn-v1",seed=1215,decoding="greedy",weights_sha256="0b0a898627b6428098cf909c723028db4220dab963e0fd42d972fbb8a8b5b246"),"unrecognized settings")
    check(sha(canon(events[1]["model_weights"]))==spec["weights_sha256"],"bad embedded weights")
    return events

def command(s,checkpoint):
    vocab=checkpoint["vocab"]
    f={k:np.frombuffer(base64.b64decode(v,validate=True),dtype="<f4").astype("float64") for k,v in checkpoint["f32le"].items()}
    E,R,W=(f[k].reshape(-1,32) for k in ("E","R","W"))
    h=np.zeros(32)
    for token in ["<bos>",*re.findall(r"[a-z0-9]+",s.lower()),"<do>"]:
        h=np.tanh(E[vocab.index(token)]+R@h)
    result=[]
    for _ in range(10):
        logits=W@h+f["b"]
        top=int(np.argmax(logits))
        check(np.count_nonzero(logits==logits[top])==1,"tie: consult seeded tie-break")
        if vocab[top]=="<end>":
            return " ".join(result)
        result.append(vocab[top])
        h=np.tanh(E[top]+R@h)
    raise ValueError("no end token")

def audit(path,key):
    results=(path/"results.json").read_bytes()
    report=json.loads(results)
    pem=key.read_bytes()
    public=load_pem_public_key(pem)
    verified=replayed=correct=0
    seen=set()
    errors=[]
    for i,r in enumerate(report["rows"]):
        check(r["name"]==f"{i:03d}.json","unexpected trial number")
        data=(path/r["name"]).read_bytes()
        check(sha(data)==r["bundle_sha256"],"bundle digest mismatch")
        p,f,t,o=trust(data,public)
        q=p["request"]
        check(q not in seen and q==r["request"],"duplicate or wrong prompt")
        seen.add(q)
        generated=command(q,f["model_weights"])
        check(generated==t["action"]==r["action"],"independent RNN disagrees")
        receipt=p["receipt"]
        lengths={"count utf8 bytes":len(receipt.encode()),
                 "count receipt words":len(re.findall(r"\S+",receipt)),
                 "compute sha256 checksum":sha(receipt.encode())}
        expected="count utf8 bytes" if "byte" in q else ("count receipt words" if "word" in q else "compute sha256 checksum")
        out=f"{generated}\n{lengths[generated]}\n".encode()
        check(r["original_sha256"]==sha(out) and base64.b64decode(o["data_base64"],validate=True)==out,"action value or generated string differs")
        ok=(generated==expected)
        exact=(sha(out)==r["replay_sha256"] and r["exit"]==0)
        check(ok==r["task_correct"] and expected==r["intended"] and exact==r["identical"],"mislabelled result")
        if not ok:
            errors.append(f'{r["name"]}: {q!r} generated {generated!r} instead of {expected!r}.')
        verified+=1
        replayed+=exact
        correct+=ok
    check(verified==report["tested"]==20 and replayed==report["identical"] and correct==report["task_correct"],"incorrect aggregate score")
    print(f"Verifier UTC: {datetime.datetime.now(datetime.timezone.utc).isoformat()}.")
    print(f"Input results SHA-256: {sha(results)}. Public PEM SHA-256: {sha(pem)}.")
    print(f"Separate NumPy implementation: {verified}/20 signatures, event chains, roots, model pins, generated commands and output bytes verified. {replayed}/20 replays matched exactly; {correct}/20 performed the intended task.")
    for message in errors: print(message)
if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("evidence",type=Path)
    parser.add_argument("key",nargs="?",type=Path)
    a=parser.parse_args()
    audit(a.evidence,a.key or a.evidence/"public.pem")
