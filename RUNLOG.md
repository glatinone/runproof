# RunProof execution log

Command: `./gate.sh`. Start UTC: 2026-12-16T03:46:44.259082+00:00. Run: `20261216T034644259082Z`.

CPU: x86_64. Python 3.12.16. Python cryptography 50.0.0. Ed25519 signatures. SHA-256 digests. RunProof v1.

Gate evidence paths relative to project root: `chain/gate/20261216T034644259082Z`, `store/gate/20261216T034644259082Z`, `repro/gate/20261216T034644259082Z`.

SECLAB-1214/S1 archive SHA-256: `d2946f7582f9390ce6c13717a96150bed08676d4c40ef1176e27a75c2f04f8c8`; archived baseline SHA-256: `4fbd15b4f1ff5f375a0419e9c8bc5b643c9ae6be4105dd3d3e5bea801ad4438d` (matches original lock and S1 source pin); S1 recorder source SHA-256: `b9a3b92b1f6461713f6c388158afe9c98687ce01d996bb85b2e6a8ecf93fa9fe`; index SHA-256: `d6ba696152aee958c6e8ed9821e75f23a4f837ea0dc88fd7441b8141e0c4bdaa`.

Original ordered archived events: 920. Task counts: {'db-query': 40, 'fix-test': 40, 'local-api': 40, 'read-repo': 40, 'summarize-doc': 40}. Planner: scripted-local, not native LLM or SDK traces. Each event was preserved. S1 input schema and sequence invariants were checked without running archived Python.

## Chain and independent mutation tests

Source: SECLAB-1214/S1. Verified SECLAB runs: 200/200. Verified 200/200 selected inputs using record, seal, verify. Classes: db, file, network, process, prompt, result, tool_call. See `chain/gate/20261216T034644259082Z/results.json`.

Public PEM SHA-256: `69ac9fb464733ffcc384546464ae825e84509da94ff8b6bdd142b34c91d60413`.

QA CLI exit 0. Intact 50/50. All modes rejected on 50/50 runs. Rejected 200/200 edited copies: {'change': 50, 'insert': 50, 'remove': 50, 'reorder': 50}. One-byte payload rejections: 50. Wrong public key rejected: True. See `chain/gate/20261216T034644259082Z/mutations.json`.

## ArLocal

Node v24.24.0. arlocal 1.1.66, arbundles 0.11.2, arweave 1.15.7, sqlite3 5.1.7. ANS-104 binary Bundle-Version 2.0.0, one signed item per transaction.

Local gateway `http://127.0.0.1:42709`. Matching SHA-256: 20/20; restored proofs verified: 20/20; one-byte signature edits rejected: 20/20. Transaction IDs, digests and return codes: `store/gate/20261216T034644259082Z/results.json`. Temporary local gateway stopped; no public availability or retention was tested.

## Replay

Model: receipt-lm-rnn-v1. Pinned weights SHA-256: `0b0a898627b6428098cf909c723028db4220dab963e0fd42d972fbb8a8b5b246`. Fixed seed: 1215. Decoding: greedy, autoregressive CPU word sequence. Byte-identical: 20/20. See `repro/gate/20261216T034644259082Z/results.json`.

Task-correct outputs: 19/20. Equality is not correctness.

012.json: 'show byte count': expected 'count utf8 bytes'; observed 'compute sha256 checksum'.

End UTC: 2026-12-16T03:50:10.229812+00:00. **gate.sh exit 0**.


Shell witness: `real shell observed exit=0`. See `gate-r2.stdout`.

Historical note: the archived article video shows an earlier standalone receipt fixture. Its recording and check details are in `history/RUNLOG.md`. It is not video of the new SECLAB gate. The earlier failed gate is preserved there.
