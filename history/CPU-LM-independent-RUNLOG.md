# Independent CPU-LM trial: RunProof replay evidence

Audit UTC: 2026-12-16T03:46:50.112905+00:00. Python 3.12.16, CPU x86_64, cryptography 50.0.0, NumPy 2.3.5 for training only.

Training: local authored synthetic grammar, 1104 sequences with 1104 unique strings, 600 optimizer steps, batch size 64. No external model calls. Width 32, vocabulary 35, 3299 learned scalar weights ({'E': 1120, 'R': 1024, 'W': 1120, 'b': 35}).

Checkpoint reproduced from training: 0b0a898627b6428098cf909c723028db4220dab963e0fd42d972fbb8a8b5b246. Seed 1215; decoding greedy with seeded exact-tie handling. Model receipt-lm-rnn-v1 is a narrow, autoregressive word-level RNN, not a pretrained general-purpose LLM.

Trusted external PEM digest for these trial bundles: c19f2b368c7c5e5167f739e5eebc5533f3d3b8432645928bf3cee57887450b3a. Fresh signing key for this trial. No private key retained.

20 separate processes each received one signed bundle, runtime code, and verifier key, without a separate weights file. Original and replay hashes are stored in repro/evidence/results.json (SHA-256 805d01849ead3405d297f52f638025519c59b173dbcab785d2c8aad6456f36cb). Equality covers generated words and exact action result including newlines. Task accuracy uses the manually assigned action and independently computed receipt value.

| Bundle | Request | Generated | Expected | Replay exit | Same bytes | Task correct |
|---|---|---|---|---:|---|---|
| 000.json | bytes in this receipt | count utf8 bytes | count utf8 bytes | 0 | True | True |
| 001.json | words here | count receipt words | count receipt words | 0 | True | True |
| 002.json | give me a checksum | compute sha256 checksum | compute sha256 checksum | 0 | True | True |
| 003.json | how many bytes | count utf8 bytes | count utf8 bytes | 0 | True | True |
| 004.json | what is the word count | count receipt words | count receipt words | 0 | True | True |
| 005.json | receipt digest | compute sha256 checksum | compute sha256 checksum | 0 | True | True |
| 006.json | receipt byte count | count utf8 bytes | count utf8 bytes | 0 | True | True |
| 007.json | how many words | count receipt words | count receipt words | 0 | True | True |
| 008.json | output a hash | compute sha256 checksum | compute sha256 checksum | 0 | True | True |
| 009.json | measure bytes | count utf8 bytes | count utf8 bytes | 0 | True | True |
| 010.json | report words | count receipt words | count receipt words | 0 | True | True |
| 011.json | give me the digest | compute sha256 checksum | compute sha256 checksum | 0 | True | True |
| 012.json | show byte count | compute sha256 checksum | count utf8 bytes | 0 | True | False |
| 013.json | receipt words | count receipt words | count receipt words | 0 | True | True |
| 014.json | what is its checksum | compute sha256 checksum | compute sha256 checksum | 0 | True | True |
| 015.json | show bytes | count utf8 bytes | count utf8 bytes | 0 | True | True |
| 016.json | how many words are here | count receipt words | count receipt words | 0 | True | True |
| 017.json | file hash | compute sha256 checksum | compute sha256 checksum | 0 | True | True |
| 018.json | word count please | count receipt words | count receipt words | 0 | True | True |
| 019.json | bytes please | count utf8 bytes | count utf8 bytes | 0 | True | True |

Observed: 20/20 byte-identical; 19/20 correct tasks.

The wrong action is a real error, not a replay mismatch. The 012 run requested a byte count, but generated a checksum command. Its rerun made exactly the same mistake. This is not evidence of general model quality. Evaluation phrases reuse many training fragments. The experiment only demonstrates local reproducibility under this setup.
