"""Standalone Ed25519 exact-SHA receipt verifier for GGE Tram (Apache-2.0).

Verifies cryptographic provenance, exact-SHA binding, and fail-closed test-gate
invariants (status == "DAT", tests_failed == 0, tests_passed > 0, consistent
test counts) for signed execution receipts. See THREAT_MODEL.md for explicit
scope, runtime trust assumptions, and non-claims.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
REQUIRED_PAYLOAD_FIELDS = (
    "schema_version",
    "receipt_id",
    "repository",
    "base_sha",
    "head_sha",
    "task_id",
    "lease_fence",
    "suite",
    "status",
    "tests_collected",
    "tests_passed",
    "tests_failed",
    "tests_skipped",
    "issued_at_utc",
    "key_id",
)


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    reason: str
    receipt_id: str | None = None
    head_sha: str | None = None
    key_id: str | None = None


def canonical_payload_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize receipt payload deterministically (RFC-style sorted compact JSON)."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def load_public_key(key_material: str) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM (RFC 8410) or base64 raw 32-byte format."""
    text = key_material.strip()
    if text.startswith("-----BEGIN PUBLIC KEY-----"):
        key = serialization.load_pem_public_key(text.encode("ascii"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("PEM key is not Ed25519")
        return key
    raw = base64.b64decode(text, validate=True)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte raw Ed25519 key, got {len(raw)} bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def verify_receipt(
    receipt: Mapping[str, Any],
    trusted_keys: Mapping[str, str],
    *,
    expected_head_sha: str | None = None,
    expected_repository: str | None = None,
    expected_task_id: str | None = None,
    min_lease_fence: int | None = None,
    require_pass: bool = True,
) -> VerificationResult:
    """Verify an Ed25519-signed Tram receipt against pinned trust roots and bindings.

    Fail-closed by default (`require_pass=True`): in addition to cryptographic
    signature and exact-SHA checks, enforces `status == "DAT"`, `tests_failed == 0`,
    `tests_errors == 0` (when present), `tests_passed > 0`, and exact count
    consistency (`tests_collected == tests_passed + tests_failed + tests_skipped + tests_errors`).
    """
    if not isinstance(receipt, Mapping):
        return VerificationResult(False, "invalid_receipt_container")

    payload = receipt.get("payload")
    signature_b64 = receipt.get("signature_ed25519_b64")
    if not isinstance(payload, Mapping) or not isinstance(signature_b64, str):
        return VerificationResult(False, "missing_payload_or_signature")

    missing = [f for f in REQUIRED_PAYLOAD_FIELDS if f not in payload]
    if missing:
        return VerificationResult(False, f"missing_fields:{','.join(missing)}")

    if payload.get("schema_version") != "tram.receipt.v1":
        return VerificationResult(False, "unsupported_schema_version")

    for sha_field in ("base_sha", "head_sha"):
        val = payload.get(sha_field)
        if not isinstance(val, str) or not SHA40_RE.match(val):
            return VerificationResult(False, f"invalid_{sha_field}")

    key_id = str(payload["key_id"])
    receipt_id = str(payload["receipt_id"])
    head_sha = str(payload["head_sha"])

    if key_id not in trusted_keys:
        return VerificationResult(
            False,
            "untrusted_key_id",
            receipt_id=receipt_id,
            head_sha=head_sha,
            key_id=key_id,
        )

    try:
        pub = load_public_key(trusted_keys[key_id])
        sig = base64.b64decode(signature_b64, validate=True)
        if len(sig) != 64:
            return VerificationResult(False, "invalid_signature_length", key_id=key_id)
    except Exception as exc:
        return VerificationResult(False, f"malformed_crypto_material:{exc}", key_id=key_id)

    try:
        pub.verify(sig, canonical_payload_bytes(payload))
    except InvalidSignature:
        return VerificationResult(
            False,
            "invalid_ed25519_signature",
            receipt_id=receipt_id,
            head_sha=head_sha,
            key_id=key_id,
        )

    if expected_head_sha is not None and head_sha != expected_head_sha:
        return VerificationResult(
            False,
            "stale_head_sha_mismatch",
            receipt_id=receipt_id,
            head_sha=head_sha,
            key_id=key_id,
        )

    if expected_repository is not None and payload["repository"] != expected_repository:
        return VerificationResult(
            False,
            "repository_mismatch",
            receipt_id=receipt_id,
            head_sha=head_sha,
            key_id=key_id,
        )

    if expected_task_id is not None and payload["task_id"] != expected_task_id:
        return VerificationResult(
            False,
            "task_id_mismatch",
            receipt_id=receipt_id,
            head_sha=head_sha,
            key_id=key_id,
        )

    lease_fence = payload["lease_fence"]
    if not isinstance(lease_fence, int) or isinstance(lease_fence, bool) or lease_fence < 1:
        return VerificationResult(False, "invalid_lease_fence", key_id=key_id)

    if min_lease_fence is not None and lease_fence < min_lease_fence:
        return VerificationResult(
            False,
            "stale_lease_fence_replay",
            receipt_id=receipt_id,
            head_sha=head_sha,
            key_id=key_id,
        )

    collected = payload["tests_collected"]
    passed = payload["tests_passed"]
    failed = payload["tests_failed"]
    skipped = payload["tests_skipped"]
    errors = payload.get("tests_errors", 0)
    if not all(_is_nonneg_int(v) for v in (collected, passed, failed, skipped, errors)):
        return VerificationResult(
            False,
            "invalid_test_counts",
            receipt_id=receipt_id,
            head_sha=head_sha,
            key_id=key_id,
        )
    if collected != passed + failed + skipped + errors:
        return VerificationResult(
            False,
            "inconsistent_test_counts",
            receipt_id=receipt_id,
            head_sha=head_sha,
            key_id=key_id,
        )

    if require_pass:
        if payload.get("status") != "DAT":
            return VerificationResult(
                False,
                "receipt_status_not_dat",
                receipt_id=receipt_id,
                head_sha=head_sha,
                key_id=key_id,
            )
        if failed != 0 or errors != 0:
            return VerificationResult(
                False,
                "nonzero_test_failures",
                receipt_id=receipt_id,
                head_sha=head_sha,
                key_id=key_id,
            )
        if passed <= 0:
            return VerificationResult(
                False,
                "zero_tests_passed",
                receipt_id=receipt_id,
                head_sha=head_sha,
                key_id=key_id,
            )

    return VerificationResult(
        True,
        "HOP_LE",
        receipt_id=receipt_id,
        head_sha=head_sha,
        key_id=key_id,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a GGE Tram Ed25519 exact-SHA execution receipt."
    )
    parser.add_argument("--receipt", required=True, type=Path, help="Path to receipt JSON")
    parser.add_argument("--trust-roots", required=True, type=Path, help="Path to trust roots JSON map")
    parser.add_argument("--expected-head-sha", default=None, help="Require exact 40-char commit SHA")
    parser.add_argument("--expected-repository", default=None, help="Require exact owner/repo")
    parser.add_argument("--expected-task-id", default=None, help="Require exact task_id")
    parser.add_argument("--min-lease-fence", type=int, default=None, help="Reject stale lease fence")
    parser.add_argument(
        "--allow-failed-status",
        action="store_true",
        help="Verify signature/counts only (forensic inspection of KHONG_DAT receipts)",
    )
    args = parser.parse_args(argv)

    receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
    trust_roots = json.loads(args.trust_roots.read_text(encoding="utf-8"))
    res = verify_receipt(
        receipt,
        trust_roots,
        expected_head_sha=args.expected_head_sha,
        expected_repository=args.expected_repository,
        expected_task_id=args.expected_task_id,
        min_lease_fence=args.min_lease_fence,
        require_pass=not args.allow_failed_status,
    )
    print(json.dumps(res.__dict__, indent=2))
    return 0 if res.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
