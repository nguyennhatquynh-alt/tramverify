# tramverify

Minimal, standalone Apache-2.0 Ed25519 exact-SHA execution receipt verifier, deterministic test vectors, sample signed receipt, and threat model extracted clean-room from **Gemini Genesis Engine (GGE)** ([ggeai.online](https://ggeai.online)).

## Quickstart

Requires Python 3.10+ and `cryptography`:

```bash
pip install cryptography
python3 tram_receipt_verifier.py \
  --receipt examples/sample_ed25519_receipt.json \
  --trust-roots examples/trust_roots.json \
  --expected-head-sha bd857efa8cc76030cac1c1b70dcebf7e5018dc20
```

Expected output:

```json
{
  "ok": true,
  "reason": "HOP_LE",
  "receipt_id": "sample-vec-0001",
  "head_sha": "bd857efa8cc76030cac1c1b70dcebf7e5018dc20",
  "key_id": "tram-test-root-v1"
}
```

## Run Verification Tests

```bash
pytest -q
```

Tests cover:
- Valid Ed25519 receipt verification (`HOP_LE`)
- Tampered payload rejection (`invalid_ed25519_signature`)
- Stale-SHA drift rejection (`stale_head_sha_mismatch`)
- Untrusted public key rejection (`untrusted_key_id`)
- Stale M7 lease fence replay rejection (`stale_lease_fence_replay`)
- Task ID mismatch rejection (`task_id_mismatch`)

## Scope & Non-Claims

See [`THREAT_MODEL.md`](THREAT_MODEL.md) for the exact cryptographic guarantees and explicit non-claims. In brief: an Ed25519 signature proves provenance and exact-SHA binding of a test execution receipt; it does **not** by itself prove semantic test-oracle adequacy or full software security.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
