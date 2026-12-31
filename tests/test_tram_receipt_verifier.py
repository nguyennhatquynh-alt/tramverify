import copy
import json
from pathlib import Path

from tram_receipt_verifier import verify_receipt

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _load():
    receipt = json.loads((EXAMPLES / "sample_ed25519_receipt.json").read_text(encoding="utf-8"))
    trust = json.loads((EXAMPLES / "trust_roots.json").read_text(encoding="utf-8"))
    return receipt, trust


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
