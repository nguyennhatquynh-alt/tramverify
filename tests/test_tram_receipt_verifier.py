import base64
import copy
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tram_receipt_verifier import canonical_payload_bytes, verify_receipt

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _load():
    receipt = json.loads((EXAMPLES / "sample_ed25519_receipt.json").read_text(encoding="utf-8"))
    trust = json.loads((EXAMPLES / "trust_roots.json").read_text(encoding="utf-8"))
    return receipt, trust


def _sign_synthetic(payload_overrides):
    receipt, _ = _load()
    payload = copy.deepcopy(receipt["payload"])
    payload.update(payload_overrides)
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    sig_b64 = base64.b64encode(priv.sign(canonical_payload_bytes(payload))).decode("ascii")
    return {"payload": payload, "signature_ed25519_b64": sig_b64}, {payload["key_id"]: pub_b64}


def test_valid_signed_receipt_passes():
    receipt, trust = _load()
    res = verify_receipt(
        receipt,
        trust,
        expected_head_sha="bd857efa8cc76030cac1c1b70dcebf7e5018dc20",
        expected_repository="nguyennhatquynh-alt/tramverify",
        expected_task_id="GGE-SAMPLE-VEC-01",
        min_lease_fence=1,
    )
    assert res.ok is True
    assert res.reason == "HOP_LE"


def test_tampered_payload_rejected():
    receipt, trust = _load()
    tampered = copy.deepcopy(receipt)
    tampered["payload"]["tests_passed"] = 999
    res = verify_receipt(tampered, trust)
    assert res.ok is False
    assert res.reason == "invalid_ed25519_signature"


def test_stale_head_sha_rejected():
    receipt, trust = _load()
    res = verify_receipt(
        receipt,
        trust,
        expected_head_sha="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    assert res.ok is False
    assert res.reason == "stale_head_sha_mismatch"


def test_untrusted_key_rejected():
    receipt, _ = _load()
    res = verify_receipt(receipt, {"other-key": "3NQI6rA3WFtKBoSjtoUzuixbC0RYy5qeyP1HmonTOvw="})
    assert res.ok is False
    assert res.reason == "untrusted_key_id"


def test_stale_lease_fence_replay_rejected():
    receipt, trust = _load()
    res = verify_receipt(receipt, trust, min_lease_fence=2)
    assert res.ok is False
    assert res.reason == "stale_lease_fence_replay"


def test_task_id_mismatch_rejected():
    receipt, trust = _load()
    res = verify_receipt(receipt, trust, expected_task_id="GGE-OTHER-TASK")
    assert res.ok is False
    assert res.reason == "task_id_mismatch"


def test_rejects_khong_dat_status_fail_closed():
    receipt, trust = _sign_synthetic(
        {
            "status": "KHONG_DAT",
            "tests_collected": 12,
            "tests_passed": 0,
            "tests_failed": 12,
            "tests_skipped": 0,
        }
    )
    res = verify_receipt(receipt, trust)
    assert res.ok is False
    assert res.reason == "receipt_status_not_dat"
    forensic = verify_receipt(receipt, trust, require_pass=False)
    assert forensic.ok is True


def test_rejects_nonzero_failures_even_if_status_dat():
    receipt, trust = _sign_synthetic(
        {
            "status": "DAT",
            "tests_collected": 12,
            "tests_passed": 11,
            "tests_failed": 1,
            "tests_skipped": 0,
        }
    )
    res = verify_receipt(receipt, trust)
    assert res.ok is False
    assert res.reason == "nonzero_test_failures"


def test_rejects_zero_passed_tests():
    receipt, trust = _sign_synthetic(
        {
            "status": "DAT",
            "tests_collected": 0,
            "tests_passed": 0,
            "tests_failed": 0,
            "tests_skipped": 0,
        }
    )
    res = verify_receipt(receipt, trust)
    assert res.ok is False
    assert res.reason == "zero_tests_passed"


def test_rejects_inconsistent_test_counts():
    receipt, trust = _sign_synthetic(
        {
            "status": "DAT",
            "tests_collected": 100,
            "tests_passed": 50,
            "tests_failed": 0,
            "tests_skipped": 0,
        }
    )
    res = verify_receipt(receipt, trust)
    assert res.ok is False
    assert res.reason == "inconsistent_test_counts"
