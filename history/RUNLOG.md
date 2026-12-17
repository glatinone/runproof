# RunProof execution log

Command: `./gate.sh`. Start UTC: 2026-12-15T13:25:24.382153+00:00. Run: `20261215T132524382153Z`.

CPU: x86_64. Python 3.12.16. Python cryptography 50.0.0. Ed25519 signatures. SHA-256 digests. RunProof v1.

Gate evidence paths relative to project root: `chain/gate/20261215T132524382153Z`, `store/gate/20261215T132524382153Z`, `repro/gate/20261215T132524382153Z`.

Missing input: chain/seclab/index.json. Executing separate non-SECLAB controls only.

## Chain and independent mutation tests

Source: standalone loopback controls, NOT SECLAB. Verified SECLAB runs: 0/200. Verified 200/200 selected inputs using record, seal, verify. Classes: file, network, process, prompt, tool_call. See `chain/gate/20261215T132524382153Z/results.json`.

Public PEM SHA-256: `c3d63bbd7f8a5615c909240e1d38148ba1f578b19358459bfa75405fa78314b9`.

QA CLI exit 0. Intact 50/50. All modes rejected on 50/50 runs. Rejected 200/200 edited copies: {'change': 50, 'insert': 50, 'remove': 50, 'reorder': 50}. One-byte payload rejections: 50. Wrong public key rejected: True. See `chain/gate/20261215T132524382153Z/mutations.json`.

## ArLocal

Node v24.24.0. arlocal 1.1.66, arbundles 0.11.2, arweave 1.15.7, sqlite3 5.1.7. ANS-104 binary Bundle-Version 2.0.0, one signed item per transaction.

Local gateway `http://127.0.0.1:50789`. Matching SHA-256: 20/20; restored proofs verified: 20/20; one-byte signature edits rejected: 20/20. Transaction IDs, digests and return codes: `store/gate/20261215T132524382153Z/results.json`. Temporary local gateway stopped; no public availability or retention was tested.

## Replay

Model: receipt-perceptron-v1. Pinned weights SHA-256: `a40dec338fbd7d86d99fe75177539f3acc90ccfbc3d1dfea58b879f691d3bf77`. Fixed seed: 1215. Decoding: greedy, one CPU action token. Byte-identical: 20/20. See `repro/gate/20261215T132524382153Z/results.json`.

BLOCKED: the mandatory S1 cohort was not provided. Standalone controls cannot replace it.

End UTC: 2026-12-15T13:26:31.621178+00:00. **gate.sh exit 1**.

## Shell witness and setup

The calling shell ran `./gate.sh`, captured `$?`, printed `real shell observed exit=1`, and returned status 1. No test result has been recast as a pass for SECLAB. The gateway originally failed with connection refused when separate sandbox calls did not share the listener. Keeping the gateway and clients in one process tree worked.

Fresh installation check: `bash store/install.sh` on a copy of package.json, package-lock.json and install.sh in a clean temporary directory. Exit 0. npm 11.21.3 installed 536 packages from its official registry, no dependency install hooks. SQLite binding compiled from source; SQLite runtime 3.44.2. This check used the existing npm cache. The separate gate used the installed dependencies, not a clean Python venv.

The README walkthrough below was executed using the installed Python dependency and local Node modules. Fixture index 42. Identity and transaction differ on a new invocation by design. The edited local copy was rejected, followed by successful verification of the original and an isolated replay sample. Captured output:

```text
RECORDED  events=5
SEALED  Ed25519  root=fb1225ccccd660596215f6f1ee162372182e89e011a493b480201600362db1b8
VALID  events=5  root=fb1225ccccd660596215f6f1ee162372182e89e011a493b480201600362db1b8
arlocal started on port 21985
Local transaction: oS5fQ7eFSNnWgTVEAdsCUPBkNK4oW4IpNrS2L71-nt0
RESTORED  SHA-256 a3cdd1bf5cdf5d6cc709082bd28c3d16e784170806d9bd984fae763caffb8d93
VALID  events=5  root=fb1225ccccd660596215f6f1ee162372182e89e011a493b480201600362db1b8
INVALID: Ed25519 signature mismatch
VALID  events=5  root=fb1225ccccd660596215f6f1ee162372182e89e011a493b480201600362db1b8
BYTES 16

```

## Independent QA of retained local controls

These are separate checks on the retained `chain/evidence` and `store/evidence` fixtures, not additional inputs for the formal gate. They contain **0 SECLAB runs**. Times in UTC, 2026-12-15. Commands run from the project root.

| End | Check | Exit | Observed | Evidence |
|---|---|---:|---|---|
| 13:20:46 | Synthetic CLI smoke | 0 | 50/50 clean; 200/200 altered copies rejected. Separate fabricated fixtures, not counted below. | [synthetic.json](chain/qa/synthetic.json) |
| 13:21:15 | Mutation test | 0 | 50/50 distinct intact controls accepted; all 50 rejected in every mode. 50 one-byte payload changes, 50 deletions, 50 insertions and 50 swaps. Unrelated-key control rejected. | [build-run.json](chain/qa/build-run.json) |
| 13:21:31 | Full baseline audit | 0 | 200/200 distinct local receipt streams passed CLI, source comparison, independent chain, Merkle and Ed25519 checks. | [controls.json](chain/qa/controls.json) |
| 13:22:27 | Saved receipt audit | 0 | 20/20 ArLocal transaction and signed item pairs validated against input bytes. 20/20 modified signatures rejected after exactly one changed byte. | [store.json](chain/qa/store.json) |
| 13:23:09 | Independent live repeat | 0 | 20/20 independent HTTP retrievals by transaction ID from a fresh loopback gateway matched the same input set. Not 20 additional unique inputs. | [live.json](chain/qa/live.json) |

Trusted public PEM SHA-256 for retained controls: `56dc07ebb7ea1b1373abd6e8fdac0f6b770ca1db68f8c815082e4c2312446f71`. The first smoke test had a separate disposable identity. The last test allocated a temporary local gateway, re-read the raw transaction data, independently checked both RSA signatures and the Arweave data root, then closed the gateway. No test demonstrates permanence or authenticates what happened before sealing.

To repeat on a working copy (new runs replace QA result files):

```sh
python3 -B chain/qa/synthetic_smoke.py
python3 -B chain/verifier.py --bundles chain/evidence/bundles --pub chain/evidence/public.pem --out chain/qa/build-run.json
python3 -B chain/qa/control_check.py
python3 -B chain/qa/store_check.py
python3 -B chain/qa/store_live.py
```

At 13:24:08 UTC on 2026-12-15, `python3 -B chain/qa/replay_check.py` exited 0. The checker independently recomputed the greedy policy from the signed prompt and embedded weights, then ran the replay CLI in fresh temporary directories with only the runtime, public key and proof. **20/20** matched the archived output bytes and per-run digests. The policy is `receipt-perceptron-v1`, seed `1215`; weights SHA-256 `a40dec338fbd7d86d99fe75177539f3acc90ccfbc3d1dfea58b879f691d3bf77`. This is a small trained action classifier, not an LLM. [Replay QA](chain/qa/replay.json).

## Live demo capture and draft checks

The actual browser screen capture uses a live terminal panel with subprocess output (not a prewritten playback). Capture exited 0 after the local receipt proof was recorded, sealed, put into arlocal, fetched by its local transaction ID, verified, changed in a copy, then verified again. The altered copy exited 1; the intact proof still exited 0. The run recorded 5 events. A one-byte payload edit was observed. See [DEMO-TRANSCRIPT.txt](article/DEMO-TRANSCRIPT.txt) for the actual CLI output, transaction, SHA-256 match, verification error and timing. No public network submission was made.

`ffprobe` reported H.264, 1280x720, 8 frames/sec, 65.000 seconds. The encoded MP4 bytes were read back by FFmpeg without a decoder error. Readable outputs in the upload/fetch and reject panels were visually checked from the encoded video. The file intentionally has no audio.

The English HackerNoon draft has 2,113 words by `wc -w`. The 10 required headings were checked in order, along with the 3 requested tags. The draft has no em dash or specified banned hype terms. The Nosana text is a draft only. Scout counts and dates, where present, are organizer rules and not RunProof measurements.

Original S1 source and exports were not found in the accessible project locations, saved Files or available conversation context. The Windows computer was offline when attachment was attempted. No missing original input was reconstructed or counted as authentic S1.
