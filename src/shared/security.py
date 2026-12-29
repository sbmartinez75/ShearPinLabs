from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

from .models import PolicyBundle


def canonical_policy_bytes(bundle: PolicyBundle) -> bytes:
    """Deterministic JSON serialization used for Ed25519 signing and verification."""
    payload = bundle.model_dump(mode="json")
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate a base64-encoded (private_key_b64, public_key_b64) Ed25519 keypair."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(priv_bytes).decode("ascii"),
        base64.b64encode(pub_bytes).decode("ascii"),
    )


def sign_policy_bundle(bundle: PolicyBundle, private_key_b64: str) -> str:
    """Sign canonical PolicyBundle bytes using an Ed25519 private key (base64)."""
    priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))
    sig = priv.sign(canonical_policy_bytes(bundle))
    return base64.b64encode(sig).decode("ascii")


def verify_policy_bundle(
    bundle: PolicyBundle, signature_b64: str, public_key_b64: str
) -> bool:
    """Verify an Ed25519-signed PolicyBundle using the Control Plane public key."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        sig = base64.b64decode(signature_b64)
        pub.verify(sig, canonical_policy_bytes(bundle))
        return True
    except (InvalidSignature, ValueError):
        return False


def compute_audit_hash(prev_hash: str, record: dict[str, Any]) -> str:
    """Compute SHA-256 hash chaining prev_hash + canonical audit record."""
    material = {
        "prev_hash": prev_hash,
        "agent_id": record.get("agent_id", ""),
        "request_id": record.get("request_id"),
        "tool_name": record.get("tool_name", ""),
        "args": record.get("args", {}),
        "layer": record.get("layer", ""),
        "verdict": record.get("verdict", ""),
        "risk_score": record.get("risk_score", 0),
        "reason": record.get("reason", ""),
        "timestamp": record.get("timestamp", ""),
    }
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
