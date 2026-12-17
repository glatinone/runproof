#!/usr/bin/env bash
# Fetch a RunProof proof from a public Arweave gateway by transaction ID and verify it
# with the public key pinned in the repo. Run from the repo root: ./arweave/verify-arweave.sh [TX] [GATEWAY]
set -u
cd "$(dirname "$0")/.."
TX=${1:-gL4UbnTDFHzLnwcjcsjZi3odzLikudKjrU3AgUiMcTI}
GW=${2:-https://arweave.net}
PY=${PYTHON:-python3}
PUB=chain/gate/20261216T034644259082Z/public.pem
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "\$ curl -fsSL $GW/$TX -o received.json"
curl -fsSL "$GW/$TX" -o "$work/received.json" || { echo "fetch failed"; exit 2; }
echo "\$ sha256sum received.json"
(cd "$work" && sha256sum received.json | tr -d "*")

echo "\$ ./runproof verify received.json --pub $PUB"
"$PY" runproof verify "$work/received.json" --pub "$PUB"; echo "exit=$?"

# One-byte edit of the fetched copy: flip the first hex digit of the signature.
"$PY" - "$work" <<'PY'
from pathlib import Path
import sys
d = Path(sys.argv[1])
b = bytearray((d / "received.json").read_bytes())
pos = b.index(b'"signature":"') + len(b'"signature":"')
b[pos] = ord("1") if b[pos] == ord("0") else ord("0")
(d / "changed.json").write_bytes(b)
PY
echo "\$ ./runproof verify changed.json --pub $PUB"
"$PY" runproof verify "$work/changed.json" --pub "$PUB"; echo "exit=$?"

# Same fetched bytes, unrelated public key.
"$PY" - "$work" <<'PY'
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization as s
key = ed25519.Ed25519PrivateKey.generate().public_key()
Path(sys.argv[1], "wrong-public.pem").write_bytes(key.public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
PY
echo "\$ ./runproof verify received.json --pub wrong-public.pem"
"$PY" runproof verify "$work/received.json" --pub "$work/wrong-public.pem"; echo "exit=$?"
