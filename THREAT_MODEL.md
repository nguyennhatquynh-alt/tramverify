# Threat Model & Verification Scope (`tramverify`)

## 1. What `tramverify` Proves

When `verify_receipt(...)` returns `ok=True` (`reason="HOP_LE"`), the verifier establishes:

1. **Cryptographic Provenance (Ed25519 / RFC 8410):** The canonical JSON serialization of `payload` was signed by the private key corresponding to a pinned `key_id` present in the verifier's explicit `trust_roots`.
2. **Exact-SHA Binding:** The verified `head_sha` (40-hex Git commit SHA) matches `--expected-head-sha`, preventing stale-commit receipts from being presented for modified code.
3. **Scope & Lease Fence Binding:** `repository`, `task_id`, and monotonic `lease_fence` match caller-enforced bounds, rejecting cross-task or stale-fence replays.

## 2. Explicit Non-Claims (What `tramverify` Does NOT Prove)

To prevent overclaiming in AI oversight and engineering workflows:

- **Not Semantic Oracle Correctness:** A valid signature proves *what* the runner executed and reported, not that the test suite itself is free of weakened assertions or specification gaming.
- **Not Full Security Certification:** Verifying a receipt does not prove the underlying codebase is vulnerability-free.
- **Trust Assumptions:** Security depends on the integrity of the isolated Trạm runner environment, protection of the signing private key, and honest clock/fence enforcement by the lease coordinator.

## 3. Clean-Room Boundary

This repository contains zero secrets, zero PII, and zero private archive code. All keys in `examples/` are deterministic public test vectors generated exclusively for offline verification tests.
