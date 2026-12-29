from __future__ import annotations

from shared.models import PolicyBundle
from shared.security import (
    compute_audit_hash,
    generate_ed25519_keypair,
    sign_policy_bundle,
    verify_policy_bundle,
)


def test_ed25519_policy_signature_valid() -> None:
    priv, pub = generate_ed25519_keypair()
    bundle = PolicyBundle(version=2, blocked_tools=["wipe_disk"])
    sig = sign_policy_bundle(bundle, priv)
    assert verify_policy_bundle(bundle, sig, pub) is True


def test_ed25519_policy_signature_detects_tampering() -> None:
    priv, pub = generate_ed25519_keypair()
    bundle = PolicyBundle(version=2, human_risk_threshold=70)
    sig = sign_policy_bundle(bundle, priv)
    tampered = bundle.model_copy(update={"human_risk_threshold": 99})
    assert verify_policy_bundle(tampered, sig, pub) is False


def test_audit_hash_chain_detects_modification() -> None:
    rec = {"agent_id": "lab-pc-01", "tool_name": "read_file", "verdict": "ALLOW", "risk_score": 5}
    h1 = compute_audit_hash("0" * 64, rec)
    rec_tampered = dict(rec, verdict="BLOCK")
    h2 = compute_audit_hash("0" * 64, rec_tampered)
    assert h1 != h2
