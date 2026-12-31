# TramVerify Threat Model & Explicit Non-Claims

## 1. What TramVerify Proves
When `verify_receipt(...)` returns `ok=True` (`reason="HOP_LE"`) in default fail-closed mode (`require_pass=True`):
1. **Cryptographic Provenance:** The canonical JSON payload was signed by an Ed25519 private key corresponding to a `key_id` pinned in the caller's `trust_roots` map.
2. **Exact-SHA & Scope Binding:** The receipt binds `head_sha`, `repository`, `task_id`, and `lease_fence` to the caller's expected values, blocking stale-commit reuse and lease replay attacks.
3. **Fail-Closed Gate Invariants:** The signed execution result satisfies `status == "DAT"`, `tests_failed == 0`, `tests_errors == 0`, `tests_passed > 0`, and exact count consistency (`tests_collected == tests_passed + tests_failed + tests_skipped + tests_errors`). Pass `--allow-failed-status` (`require_pass=False`) only for forensic inspection of signed `KHONG_DAT` receipts.

## 2. Verifier Runtime Trust Assumptions
- The host executing `tram_receipt_verifier.py` and the pinned `examples/trust_roots.json` (or production trust-root store) are assumed to be uncompromised and outside the control of the untrusted coding agent being evaluated.
- The Tram signing service private key is isolated from the agent sandbox and rotates via explicit `key_id` entries.

## 3. Explicit Non-Claims (What Ed25519 Does NOT Prove)
- **Oracle Correctness:** A valid Ed25519 receipt proves that the Tram runner executed the test suite on the exact commit SHA and produced the signed counts — it does **not** by itself prove that the test assertions are strong, unweakened, or free of semantic bugs. Test-oracle quality still requires independent cross-model / human code review.
- **Sandbox Escape:** Compromising the isolated Tram runner or stealing the signing key is out of scope for the offline verifier; defense-in-depth relies on OS/container isolation and short-lived lease fences.
