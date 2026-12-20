"""Tests for the clipboard HMAC verifier.

Covers:
- valid payload + tag -> Trusted
- tampered payload -> Untrusted (bad_tag)
- missing tag / alg:none / legacy fields -> Untrusted (legacy_or_stripped_fields)
- generation counter changed -> Untrusted (generation_changed)
- wrong session_id -> Untrusted (stale_session)
- nonce not in registry -> Untrusted (nonce_not_issued_or_replayed)
- schema violations -> Untrusted (schema_violation or malformed)
"""

import pytest

from lh_core.clipboard_hmac import (
    Trusted,
    Untrusted,
    sign,
    verify_clipboard_tag,
    verify_clipboard_tag_with_generation,
)


# Fixed test key (would come from the OS keystore in production)
KEY = b"test-clipboard-key-32-bytes-long!!!" * 2  # 64 bytes
SESSION = "sess_deadbeef"
NONCE = "abc123"
VALID_NONCES = {NONCE}


def make_valid_payload() -> dict:
    """Return a valid V3 payload dict."""
    return {
        "text_sha256": "a" * 64,
        "text_utf8_len": 42,
        "origin_refs": ["txt_12"],
        "trust_class": "T-A",
        "copied_at": "2026-12-13T17:58:00Z",
        "session_id": SESSION,
        "nonce": NONCE,
    }


def make_header(payload: dict) -> dict:
    """Sign a payload using the test key and return the full header."""
    return sign(payload, KEY, v=3)


def test_valid_payload_and_tag_is_trusted():
    payload = make_valid_payload()
    header = make_header(payload)
    decision = verify_clipboard_tag(header, KEY, SESSION, VALID_NONCES)
    assert isinstance(decision, Trusted)
    assert decision.trust_class == "T-A"
    assert decision.origin_refs == ["txt_12"]


def test_tampered_payload_is_untrusted_bad_tag():
    payload = make_valid_payload()
    header = make_header(payload)
    # Tamper with the payload after signing
    header["payload"]["text_sha256"] = "f" * 64
    decision = verify_clipboard_tag(header, KEY, SESSION, VALID_NONCES)
    assert isinstance(decision, Untrusted)
    assert decision.reason == "bad_tag"


def test_missing_tag_is_untrusted():
    header = {
        "v": 3,
        "payload": make_valid_payload(),
        # no tag
    }
    decision = verify_clipboard_tag(header, KEY, SESSION, VALID_NONCES)
    assert isinstance(decision, Untrusted)
    # The header fields are incomplete, so it's schema violation or legacy.
    # Our verifier rejects unknown/missing fields as legacy_or_stripped_fields.
    assert decision.reason in {"legacy_or_stripped_fields", "malformed_tag"}


def test_alg_none_or_legacy_fields_rejected():
    payload = make_valid_payload()
    header = make_header(payload)
    # Add alg:none to simulate a downgrade attempt; V3 should reject it.
    header["alg"] = "none"
    decision = verify_clipboard_tag(header, KEY, SESSION, VALID_NONCES)
    assert isinstance(decision, Untrusted)
    assert decision.reason == "legacy_or_stripped_fields"


def test_wrong_session_id_is_untrusted_stale_session():
    payload = make_valid_payload()
    payload["session_id"] = "sess_12345678"
    # Sign with the new session id? No, sign uses the payload as is.
    # We need a tag computed for the modified payload to get past HMAC,
    # then check session mismatch. So create a valid header for modified payload.
    header = sign(payload, KEY, v=3)
    decision = verify_clipboard_tag(header, KEY, SESSION, VALID_NONCES)
    assert isinstance(decision, Untrusted)
    assert decision.reason == "stale_session"


def test_generation_counter_changed_is_untrusted():
    payload = make_valid_payload()
    header = make_header(payload)
    gen_read = 10
    gen_verify = 11
    decision = verify_clipboard_tag_with_generation(
        header, KEY, SESSION, gen_read, gen_verify, VALID_NONCES
    )
    assert isinstance(decision, Untrusted)
    assert decision.reason == "generation_changed"


def test_nonce_not_in_registry_is_untrusted():
    payload = make_valid_payload()
    payload["nonce"] = "deadbeef"
    header = sign(payload, KEY, v=3)
    # valid_nonces contains "abc123", not "deadbeef"
    decision = verify_clipboard_tag(header, KEY, SESSION, {"abc123"})
    assert isinstance(decision, Untrusted)
    assert decision.reason == "nonce_not_issued_or_replayed"


def test_missing_payload_field_is_untrusted_schema():
    payload = make_valid_payload()
    del payload["text_sha256"]
    header = {"v": 3, "payload": payload, "tag": "0" * 64}  # sign will raise because fields mismatch
    # We can't sign with missing field; instead construct header manually
    # with a forged tag? Better: test verify directly with a bad payload.
    bad_header = {
        "v": 3,
        "payload": payload,  # missing field
        "tag": "0" * 64,
    }
    decision = verify_clipboard_tag(bad_header, KEY, SESSION, VALID_NONCES)
    assert isinstance(decision, Untrusted)
    assert decision.reason == "schema_violation"


def test_bad_version_is_untrusted():
    payload = make_valid_payload()
    header = sign(payload, KEY, v=3)
    header["v"] = 2
    decision = verify_clipboard_tag(header, KEY, SESSION, VALID_NONCES)
    assert isinstance(decision, Untrusted)
    assert decision.reason == "invalid_version"


def test_sign_raises_on_invalid_payload():
    payload = make_valid_payload()
    payload["extra"] = "unexpected"
    with pytest.raises(ValueError):
        sign(payload, KEY, v=3)
