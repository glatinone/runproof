An operator, reviewer or storage provider may try to change the events of a finished agent run after it was sealed. The protected assets are the ordered event values, their signed manifest and the replay inputs. We trust the recorder at capture, the local signing machine and a public key pinned independently by the reviewer. False or omitted observations before sealing, a compromised signer, replacement of an entire valid run without an expected run ID, accurate wall-clock time, secrecy and durable availability are outside this proof.

# RunProof

Seal an AI agent run into a signed proof (hash chain, Merkle root, Ed25519 signature), store it on Arweave, fetch it back by transaction ID and verify it against a public key you already trust. Edited copies fail.

**Status.** `./gate.sh` exited `0` on the locked SECLAB-1214 normal cohort on 2026-12-16 (see [RUNLOG.md](RUNLOG.md) and [gate-r2.stdout](gate-r2.stdout)). The gate itself uses a local ArLocal gateway. Separately, one proof from that gate was uploaded to public Arweave on 2026-12-17 and verified after retrieval (see [Verify the public Arweave copy](#verify-the-public-arweave-copy)).

| Check (from RUNLOG.md) | Result |
|---|---|
| Archived SECLAB runs | 200/200 verified |
| Edited copies (change, insert, remove, reorder) | 200/200 rejected across 50 runs |
| ArLocal round trips | 20/20 matched SHA-256 and verified |
| One-byte storage edits | 20/20 rejected |
| CPU replay | 20/20 byte-identical, 19/20 task-correct |
| Public Arweave round trip (one proof) | SHA-256 match, `VALID`, edited copy and wrong key rejected |

## Install

Linux x64 with Bash, Python 3.12, venv, Node 24 with npm, a GNU C/C++ toolchain, make, tar and wc. Exact versions are in [RUNLOG.md](RUNLOG.md). Run everything from the repo root.

```sh
git clone https://github.com/glatinone/runproof.git
cd runproof
chmod +x runproof gate.sh store/install.sh arweave/verify-arweave.sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install --index-url https://pypi.org/simple -r chain/requirements.txt
bash store/install.sh
```

Python dependencies are pinned in `chain/requirements.txt`. Node dependencies are pinned by `store/package-lock.json` and `arweave/package-lock.json`. The store install skips dependency install hooks and builds the SQLite binding locally against the running Node version's headers. ArLocal uses a pinned npm version of arbundles instead of fetching a transitive Git repository.

## Run the gate

```sh
./gate.sh
echo "exit=$?"
```

The gate returns zero only if the pinned S1 cohort, CLI controls, independent mutation tests and storage tests pass. Replay is a separately reported measurement, not a required perfect score. An infrastructure error is nonzero. The gate uses the loopback interface only; keep the development gateway private. Every invocation creates fresh UTC-named directories under `chain/gate/`, `store/gate/` and `repro/gate/`. The committed run `20261216T034644259082Z` is the one RUNLOG.md describes. The gate does not assess contest eligibility.

## Verify the public Arweave copy

Transaction: [`gL4UbnTDFHzLnwcjcsjZi3odzLikudKjrU3AgUiMcTI`](https://arweave.net/gL4UbnTDFHzLnwcjcsjZi3odzLikudKjrU3AgUiMcTI)

It holds the 1,541-byte proof for run `local-api-01` from the gate above (`store/gate/20261216T034644259082Z/002.json`, root `db9c873f...eea337`). It was uploaded as an ANS-104 data item through ArDrive Turbo's free tier with a throwaway wallet (`DxbNRNTFxXOODVFBQHfBA5nCwKxCwmUbq0VORQiP0pk`). The receipt is in [arweave/turbo-receipt.json](arweave/turbo-receipt.json) and the gateway's GraphQL record in [arweave/graphql-2026-12-17.json](arweave/graphql-2026-12-17.json). The trusted key is the gate's public key, `chain/gate/20261216T034644259082Z/public.pem` (SHA-256 `69ac9fb4...0413`).

```sh
./arweave/verify-arweave.sh                     # defaults: the tx above, https://arweave.net
./arweave/verify-arweave.sh <TX> <GATEWAY_URL>  # any other tx or gateway
```

The script downloads the bytes, prints their SHA-256, verifies them with the pinned key, then checks two controls: a copy with one byte changed and the original bytes against an unrelated key. Both must fail. Recorded output: [arweave/ARWEAVE-VERIFY-OUTPUT.txt](arweave/ARWEAVE-VERIFY-OUTPUT.txt).

The Arweave transaction signature proves who uploaded the bytes. The RunProof signature proves which key sealed the events. They are separate checks, and only the second one tells you the run is unchanged.

To upload your own proof (under 100 KiB, so Turbo's free tier covers it): `cd arweave && npm ci`, create a key with `node genkey.mjs` (it prints the two RSA primes as `p.q`), keep that value out of the repo, put it in the `ARWEAVE_THROWAWAY_PQ` environment variable and run `node upload.mjs <proof.json>`. The script refuses files over 100 KiB and wallets with a balance.

## Walk through one run locally

Use this in the same shell after setup. The local demo measures a receipt, writes and reads a temporary file, calls wc, and echoes the result over TCP loopback. It is a controlled fixture generator, not an interception layer. Only use non-sensitive test events. A bundle contains the actual event data, not just digests.

```sh
work=$(mktemp -d)
python3 chain/demo.py 42 > "$work/input.jsonl"
./runproof record "$work/input.jsonl" -o "$work/record.jsonl"
./runproof seal "$work/record.jsonl" -o "$work/proof.json" --key "$work/keys/private.pem"
./runproof verify "$work/proof.json" --pub "$work/keys/public.pem"
```

The first seal creates a local Ed25519 private key and a separate public.pem in the same directory. Keep the private key private. For real verification, exchange the public key independently and compare its fingerprint and the expected run ID through a trusted channel. An in-package sample key supports reproducibility, not identity. The CLI refuses to overwrite existing output files. Do not reuse a working directory containing unrelated files.

To send the proof to the ephemeral local gateway and fetch it by the outer transaction ID:

```sh
export RUNPROOF_PORT=21985
node store/local.cjs start &
gateway=$!
trap 'kill "$gateway" 2>/dev/null || true' EXIT
# Wait for "arlocal started" before the next command.
until python3 -c 'import os,http.client; c=http.client.HTTPConnection("127.0.0.1",int(os.environ["RUNPROOF_PORT"]),timeout=1); c.request("GET","/info"); assert c.getresponse().status==200' 2>/dev/null; do
  kill -0 "$gateway" || exit 1
  sleep 1
done
tx=$(node store/local.cjs put "$work/proof.json")
printf 'Local transaction: %s\n' "$tx"
node store/local.cjs get "$tx" "$work/fetched.json"
cmp "$work/proof.json" "$work/fetched.json"
./runproof verify "$work/fetched.json" --pub "$work/keys/public.pem"
kill "$gateway"
wait "$gateway"
trap - EXIT
```

The outer transaction holds a real binary [ANS-104](https://github.com/ArweaveTeam/arweave-standards/blob/master/ans/ANS-104.md) bundle with a signed data item. The loader checks the outer transaction signature and ID, data root, binary bundle headers, inner signature and payload digest. The separate RunProof check authenticates the fetched bytes against the trusted key. Local wallet credentials live in memory. IDs apply only to the temporary gateway while it exists. New run artifacts are in the dated `store/gate/` directory named in the run log. No historical network query is necessary.

Change one byte in a copy. The edited JSON still parses but verification must reject it. The original should still pass.

```sh
python3 - "$work" <<'PY'
from pathlib import Path
import sys
d = Path(sys.argv[1])
b = bytearray((d / "fetched.json").read_bytes())
pos = b.index(b'"signature":"') + len(b'"signature":"')
b[pos] = ord("1") if b[pos] == ord("0") else ord("0")
(d / "edited.json").write_bytes(b)
PY
./runproof verify "$work/edited.json" --pub "$work/keys/public.pem"
./runproof verify "$work/fetched.json" --pub "$work/keys/public.pem"
```

## Proof profile

The source is one ordered stream of UTF-8 JSON objects, one event per line. All fields are retained as parsed JSON values. This Python profile serializes sorted object keys, compact separators, finite numbers and unescaped Unicode. It rejects duplicate keys. The source digest and run ID represent normalized JSONL with a final newline, not original whitespace or number spelling. The proof envelope itself is byte-canonical with a single trailing newline. The verifier rejects extra envelope fields.

Each entry hashes a domain prefix, its position, the previous hash and the source event. The first previous hash is all zeroes. Merkle leaves hash the binary entry digests with a leaf prefix; parent nodes use a distinct prefix. An odd final node is paired with itself. The signature covers the version, manifest and root. The manifest includes the event count and final chain hash. See [chain/proof.py](chain/proof.py) for exact byte encodings and [chain/verifier.py](chain/verifier.py) for the independent reconstruction. An edit supplied to the trusted signer *before* sealing is not a post-seal tamper test.

## Original archive and provenance

The intake adapter reads the original `infra/normal.jsonl` and `infra/normal.lock.json` as bytes, checks their digest against the pin in the S1 source, verifies the generator hash, and validates each run against the supplied S1 JSON Schema and its sequence invariants. It does not execute archived Python. The packaged source subset includes the original input bytes, recorder source, and provenance files. `chain/seclab/index.json` records the separately supplied archive digest, the source file digests, and the original line and run ID of each normalized stream.

The archived cohort is made up of real, local scripted baselines used by S1, not native SDK or LLM traces. All event fields and their order inside a run are preserved; `tool` is counted as `tool_call` for class coverage without changing the event. Normalized runs are interleaved by task so the first subsets used by the mutation and storage checks cover every task. The gate rereads the locked cohort and checks each derived stream and index before use. This verifies correspondence to the supplied archive; it does not independently authenticate who originally produced the archive.

## Replay one small agent task

Use the exact dated path from RUNLOG.md:

```sh
dir=$(find repro/gate -mindepth 1 -maxdepth 1 -type d | sort | tail -1)
python3 -m repro.replay "$dir/000.json" --pub "$dir/public.pem"
```

The CPU workload uses a small, locally trained autoregressive word-level recurrent language model. It greedily emits a multi-word command for a receipt. It is not a general-purpose pretrained LLM. The dispatcher accepts only the supported receipt operations and never passes generated text to a shell. The checkpoint and prompt, fixed seed, greedy mode, digest, and observed output are in the signed evidence; the trusted runtime and independently trusted public key are external. Runtime inference uses the Python standard library. NumPy is needed only to train a new checkpoint, not to run the gate.

The replay trial starts a fresh interpreter without the training code or any external checkpoint. It verifies the proof and repeats the inference and output. Byte equality and task correctness are separate: repeating a mistake exactly still counts as byte-identical. The report limits both measurements to the chosen prompts and runtime.
