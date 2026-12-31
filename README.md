# TramVerify

Minimal standalone **Apache-2.0** verifier for **Ed25519 exact-SHA execution receipts** emitted by independent AI test runners (GGE Trạm).

## Why
When autonomous AI coding agents propose pull requests, self-reported test logs are untrusted. **TramVerify** enforces a fail-closed cryptographic boundary:
- Verifies Ed25519 signature over deterministic canonical JSON against pinned trust roots (`examples/trust_roots.json`).
- Enforces exact 40-char `head_sha`, `repository`, `task_id`, and monotonic `lease_fence` (anti-replay).
- **Fail-closed gate by default (`require_pass=True`):** rejects any receipt where `status != "DAT"`, `tests_failed > 0`, `tests_errors > 0`, `tests_passed <= 0`, or `tests_collected != tests_passed + tests_failed + tests_skipped + tests_errors`.

## Quickstart
```bash
pip install cryptography
python3 tram_receipt_verifier.py \
  --receipt examples/sample_ed25519_receipt.json \
  --trust-roots examples/trust_roots.json \
  --expected-head-sha bd857efa8cc76030cac1c1b70dcebf7e5018dc20 \
  --expected-repository nguyennhatquynh-alt/tramverify \
  --expected-task-id GGE-SAMPLE-VEC-01 \
  --min-lease-fence 1
```
*(Note: `examples/sample_ed25519_receipt.json` is a synthetic self-contained test vector with an illustrative 40-char SHA for offline verification.)*

## Unit Tests (10/10)
Covers valid receipt (`HOP_LE`), tampered payload, stale `head_sha`, untrusted `key_id`, stale `lease_fence`, `task_id` mismatch, `KHONG_DAT` status rejection, nonzero failure rejection, zero-passed rejection, and inconsistent test-count rejection.

```bash
pytest -q
```

## Security Scope
See [`THREAT_MODEL.md`](THREAT_MODEL.md) for explicit trust assumptions and non-claims (Ed25519 proves provenance and integrity, not test-oracle quality).
