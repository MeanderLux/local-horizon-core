from __future__ import annotations

import dataclasses
import hashlib
import hmac as hmac_mod
import json
import re
from typing import Any, Dict, Optional, Set, Union


# ---------------------------------------------------------------------------
# Trust decision sum type
# ---------------------------------------------------------------------------

class TrustDecision:
    """Base class for the two-variant trust decision."""


@dataclasses.dataclass(frozen=True)
class Trusted(TrustDecision):
    trust_class: str
    origin_refs: list[str]

    def __post_init__(self):
        if self.trust_class not in {"T-A", "T-X"}:
            raise ValueError("trust_class must be 'T-A' or 'T-X'")
        if not isinstance(self.origin_refs, list):
            raise ValueError("origin_refs must be a list")
        for ref in self.origin_refs:
            if not isinstance(ref, str):
                raise ValueError("origin_refs must contain strings")


@dataclasses.dataclass(frozen=True)
class Untrusted(TrustDecision):
    reason: str

    def __post_init__(self):
        if not isinstance(self.reason, str) or not self.reason:
            raise ValueError("reason must be a non-empty string")


# ---------------------------------------------------------------------------
# JCS canonicalization (RFC 8785)
# ---------------------------------------------------------------------------

def jcs_canonicalize(obj: Any) -> bytes:
    """
    Serialize a JSON value using a deterministic, canonical form:
    - Object keys are sorted alphabetically.
    - No whitespace.
    - Non-ASCII characters are escaped (ensure_ascii=True).
    - Numbers are serialized by Python's json, which should match JCS for our
      constrained payload types (strings, integers, lists, objects).
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# Expected payload schema (V3)
# ---------------------------------------------------------------------------

_EXPECTED_PAYLOAD_FIELDS = {
    "text_sha256", "text_utf8_len", "origin_refs",
    "trust_class", "copied_at", "session_id", "nonce",
}

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SESSION_RE = re.compile(r"^sess_[0-9a-fA-F]+$")
_COPIED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_NONCE_RE = re.compile(r"^[0-9a-fA-F]+$")


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------

def sign(payload: dict, key: bytes, v: int = 3) -> dict:
    """
    Produce a V3 clipboard tag from a payload and a secret key.

    The payload is validated against the expected field set before signing.
    The returned header contains only {'v', 'payload', 'tag'} — no alg/kid.
    """
    if not isinstance(payload, dict):
        raise TypeError("payload must be a dict")
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    # Enforce exact top-level payload fields
    if set(payload.keys()) != _EXPECTED_PAYLOAD_FIELDS:
        raise ValueError(f"payload fields must be exactly {sorted(_EXPECTED_PAYLOAD_FIELDS)}")
    # Validate payload field formats
    if not isinstance(payload["text_sha256"], str) or not _SHA256_RE.fullmatch(payload["text_sha256"]):
        raise ValueError("text_sha256 must be 64 hex chars")
    if not isinstance(payload["text_utf8_len"], int) or payload["text_utf8_len"] < 0:
        raise ValueError("text_utf8_len must be a non-negative integer")
    if not isinstance(payload["origin_refs"], list) or not all(isinstance(r, str) for r in payload["origin_refs"]):
        raise ValueError("origin_refs must be a list of strings")
    if payload["trust_class"] not in {"T-A", "T-X"}:
        raise ValueError("trust_class must be 'T-A' or 'T-X'")
    if not isinstance(payload["copied_at"], str) or not _COPIED_AT_RE.fullmatch(payload["copied_at"]):
        raise ValueError("copied_at must be ISO 8601 UTC")
    if not isinstance(payload["session_id"], str) or not _SESSION_RE.fullmatch(payload["session_id"]):
        raise ValueError("session_id must match 'sess_[hex]'")
    if not isinstance(payload["nonce"], str) or not _NONCE_RE.fullmatch(payload["nonce"]):
        raise ValueError("nonce must contain only hex characters")

    canonical_bytes = jcs_canonicalize(payload)
    tag = hmac_mod.new(key, canonical_bytes, hashlib.sha256).hexdigest()
    return {
        "v": v,
        "payload": payload,
        "tag": tag,
    }


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

def verify_clipboard_tag(
    header: dict,
    key: bytes,
    current_session_id: str,
    valid_nonces: Optional[Set[str]] = None,
) -> TrustDecision:
    """
    Verify a V3 clipboard tag.

    Rules:
    - The header must contain exactly {'v', 'payload', 'tag'}.
      Any alg/kid fields cause rejection (legacy_or_stripped_fields).
    - The payload must contain exactly the expected fields and pass shape checks.
    - The tag must be a valid HMAC-SHA256 over the canonical payload.
    - The session_id must match the current session.
    - If valid_nonces is provided, the nonce must be present in that set.
    - On any failure, return Untrusted with a specific reason. Never raise.
    """
    # 1. Header shape: exactly v + payload + tag, no extras.
    if not isinstance(header, dict):
        return Untrusted("malformed_header")
    if set(header.keys()) != {"v", "payload", "tag"}:
        # Reject any legacy or stripped fields (alg, kid, etc.)
        return Untrusted("legacy_or_stripped_fields")

    v = header.get("v")
    payload = header.get("payload")
    tag = header.get("tag")

    # 2. Version must be 3.
    if v != 3:
        return Untrusted("invalid_version")

    # 3. Payload must be a dict.
    if not isinstance(payload, dict):
        return Untrusted("malformed_payload")

    # 4. Payload must contain exactly the expected fields.
    if set(payload.keys()) != _EXPECTED_PAYLOAD_FIELDS:
        return Untrusted("schema_violation")

    # 5. Shape checks on payload fields.
    if not isinstance(payload["text_sha256"], str) or not _SHA256_RE.fullmatch(payload["text_sha256"]):
        return Untrusted("schema_violation")
    if not isinstance(payload["text_utf8_len"], int) or payload["text_utf8_len"] < 0:
        return Untrusted("schema_violation")
    if not isinstance(payload["origin_refs"], list) or not all(
        isinstance(r, str) for r in payload["origin_refs"]
    ):
        return Untrusted("schema_violation")
    if payload["trust_class"] not in {"T-A", "T-X"}:
        return Untrusted("schema_violation")
    if not isinstance(payload["copied_at"], str) or not _COPIED_AT_RE.fullmatch(payload["copied_at"]):
        return Untrusted("schema_violation")
    if not isinstance(payload["session_id"], str) or not _SESSION_RE.fullmatch(payload["session_id"]):
        return Untrusted("schema_violation")
    if not isinstance(payload["nonce"], str) or not _NONCE_RE.fullmatch(payload["nonce"]):
        return Untrusted("schema_violation")

    # 6. Tag must be a string.
    if not isinstance(tag, str):
        return Untrusted("malformed_tag")

    # 7. Verify HMAC.
    expected_tag = hmac_mod.new(
        key, jcs_canonicalize(payload), hashlib.sha256
    ).hexdigest()
    if not hmac_mod.compare_digest(tag, expected_tag):
        return Untrusted("bad_tag")

    # 8. Session binding.
    if payload["session_id"] != current_session_id:
        return Untrusted("stale_session")

    # 9. Optional nonce registry check.
    if valid_nonces is not None:
        if payload["nonce"] not in valid_nonces:
            return Untrusted("nonce_not_issued_or_replayed")

    return Trusted(
        trust_class=payload["trust_class"],
        origin_refs=payload["origin_refs"],
    )


# ---------------------------------------------------------------------------
# TOCTOU protection: generation counter check (V3-2)
# ---------------------------------------------------------------------------

def verify_clipboard_tag_with_generation(
    header: dict,
    key: bytes,
    current_session_id: str,
    generation_at_read: int,
    generation_at_verify: int,
    valid_nonces: Optional[Set[str]] = None,
) -> TrustDecision:
    """
    Verify tag, then abort if the clipboard generation counter changed between read
    and verification. Mismatch returns Untrusted("generation_changed").
    """
    decision = verify_clipboard_tag(header, key, current_session_id, valid_nonces)
    if isinstance(decision, Untrusted):
        return decision
    if generation_at_read != generation_at_verify:
        return Untrusted("generation_changed")
    return decision
