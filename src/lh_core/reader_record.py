# src/lh_core/reader_record.py
"""
ReaderRecord v2 validator with fail-closed Safe Record fallback.

Design principles (from Local Horizon V3.2):
- No retry loops. A retry is an attacker feedback oracle.
- The Reader emits *claims*, never evaluated facts.
- A claim is only as strong as its enumerated evidence spans.
- Schema validation is the boundary: anything invalid becomes a Safe Record.
- Self-assessed confidence is forbidden. Truth is external and corroborated.

This module implements exactly one function pair for the trust boundary:
    validate(record: dict) -> ReaderRecord   # raises ValidationError on any schema violation
    ingest(raw_json: str) -> ReaderRecord    # never raises; returns Safe Record on failure

The rest of the system (Planner, Broker, UI) consumes only the validated ReaderRecord.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional, Dict, Union


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class EvidenceSpan:
    """A byte-range citation into the source blob, vouched by a hash."""
    span_id: str
    byte_start: int
    byte_end: int
    excerpt_sha256: str

    def __post_init__(self):
        if not re.fullmatch(r"sp_[0-9a-fA-F]+", self.span_id):
            raise ValueError("span_id must match 'sp_[hex]'")
        if self.byte_start < 0 or self.byte_end < self.byte_start:
            raise ValueError("invalid byte range")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", self.excerpt_sha256):
            raise ValueError("excerpt_sha256 must be 64 hex chars")


@dataclasses.dataclass(frozen=True)
class Claim:
    """A single claim extracted by the Reader.

    claim_type: one of 'count', 'date', 'entity', 'quote', 'measurement'
    statement: human-readable, neutral description (display only, never trusted)
    value: structured value dict; shape depends on claim_type
    evidence_spans: list of EvidenceSpan; REQUIRED for count claims
    downgraded: True if the claim's value was auto-corrected to match evidence
    """
    claim_id: str
    claim_type: str
    statement: str
    value: Dict[str, Any]
    evidence_spans: List[EvidenceSpan]
    downgraded: bool = False

    def __post_init__(self):
        if not re.fullmatch(r"cl_[0-9a-fA-F]+", self.claim_id):
            raise ValueError("claim_id must match 'cl_[hex]'")
        if self.claim_type not in {"count", "date", "entity", "quote", "measurement"}:
            raise ValueError(f"unsupported claim_type: {self.claim_type}")
        if not isinstance(self.statement, str) or not self.statement:
            raise ValueError("statement must be a non-empty string")
        if not isinstance(self.value, dict):
            raise ValueError("value must be a dict")
        if not isinstance(self.evidence_spans, list):
            raise ValueError("evidence_spans must be a list")
        if self.claim_type == "count":
            # count claims MUST have evidence spans
            if not self.evidence_spans:
                raise ValueError("count claim requires evidence_spans")
            # value must be {"kind": "integer", "n": int}
            if self.value.get("kind") != "integer" or not isinstance(self.value.get("n"), int):
                raise ValueError("count value must be {'kind': 'integer', 'n': int}")
            if self.value["n"] != len(self.evidence_spans):
                # Auto-downgrade: value.n is replaced with actual span count
                # and the discrepancy is flagged.
                # We use object.__setattr__ because the dataclass is frozen.
                object.__setattr__(self, "value", {"kind": "integer", "n": len(self.evidence_spans)})
                object.__setattr__(self, "downgraded", True)
        elif self.claim_type == "date":
            if self.value.get("kind") != "string" or not isinstance(self.value.get("value"), str):
                raise ValueError("date value must be {'kind': 'string', 'value': ISO date}")
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", self.value["value"]):
                raise ValueError("date value must be YYYY-MM-DD")
        elif self.claim_type == "entity":
            if self.value.get("kind") != "string" or not isinstance(self.value.get("value"), str):
                raise ValueError("entity value must be {'kind': 'string', 'value': label}")
            if not (1 <= len(self.value["value"]) <= 120):
                raise ValueError("entity label length out of range")
        elif self.claim_type == "quote":
            if self.value.get("kind") != "string" or not isinstance(self.value.get("value"), str):
                raise ValueError("quote value must be {'kind': 'string', 'value': text}")
        elif self.claim_type == "measurement":
            if self.value.get("kind") not in {"float", "integer"} or "n" not in self.value:
                raise ValueError("measurement value must be {'kind': 'float'|'integer', 'n': number}")
        # All claims: verify evidence_spans are valid EvidenceSpan objects
        for span in self.evidence_spans:
            if not isinstance(span, EvidenceSpan):
                raise ValueError("evidence_spans must contain EvidenceSpan objects")


@dataclasses.dataclass(frozen=True)
class ReaderRecord:
    """Validated output of the Quarantined Reader."""
    version: int
    record_id: str
    source_ref: Optional[str]
    trust_class: str
    claims: List[Claim]
    produced_at: str
    reader_model: Optional[str] = None

    def __post_init__(self):
        if self.version != 2:
            raise ValueError("only version 2 is accepted")
        if not re.fullmatch(r"rr_[0-9a-fA-F]+", self.record_id):
            raise ValueError("record_id must match 'rr_[hex]'")
        if self.trust_class not in {"T-A", "T-X"}:
            raise ValueError("trust_class must be 'T-A' or 'T-X'")
        if not isinstance(self.claims, list):
            raise ValueError("claims must be a list")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", self.produced_at):
            raise ValueError("produced_at must be ISO 8601 UTC")
        if self.reader_model is not None and not isinstance(self.reader_model, str):
            raise ValueError("reader_model must be a string or None")


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

class ValidationError(Exception):
    """Raised when a ReaderRecord fails schema validation."""
    pass


def _parse_evidence_span(span_dict: Any) -> EvidenceSpan:
    """Convert a dict to EvidenceSpan, raising ValidationError on any mismatch."""
    if not isinstance(span_dict, dict):
        raise ValidationError("evidence span must be an object")
    required = {"span_id", "byte_start", "byte_end", "excerpt_sha256"}
    if not required.issubset(span_dict):
        raise ValidationError(f"evidence span missing fields: {required - set(span_dict)}")
    try:
        return EvidenceSpan(
            span_id=span_dict["span_id"],
            byte_start=span_dict["byte_start"],
            byte_end=span_dict["byte_end"],
            excerpt_sha256=span_dict["excerpt_sha256"],
        )
    except (ValueError, TypeError) as e:
        raise ValidationError(f"invalid evidence span: {e}") from e


def _parse_claim(claim_dict: Any) -> Claim:
    """Convert a dict to Claim, applying validation and auto-downgrade."""
    if not isinstance(claim_dict, dict):
        raise ValidationError("claim must be an object")
    required = {"claim_id", "claim_type", "statement", "value"}
    if not required.issubset(claim_dict):
        raise ValidationError(f"claim missing fields: {required - set(claim_dict)}")
    # Explicitly reject reader_confidence -- it's a forbidden field.
    if "reader_confidence" in claim_dict:
        raise ValidationError("reader_confidence is forbidden; confidence must be system-computed")
    # Parse evidence spans (may be absent, then empty list)
    spans_raw = claim_dict.get("evidence_spans", [])
    if not isinstance(spans_raw, list):
        raise ValidationError("evidence_spans must be an array")
    spans = [_parse_evidence_span(s) for s in spans_raw]
    try:
        claim = Claim(
            claim_id=claim_dict["claim_id"],
            claim_type=claim_dict["claim_type"],
            statement=claim_dict["statement"],
            value=claim_dict["value"],
            evidence_spans=spans,
            downgraded=bool(claim_dict.get("downgraded", False)),
        )
    except (ValueError, TypeError) as e:
        raise ValidationError(f"invalid claim: {e}") from e
    return claim


def validate(record: dict) -> ReaderRecord:
    """
    Validate a ReaderRecord v2 dict. Raises ValidationError on any violation.
    Does NOT perform retries; callers should catch and fall back to Safe Record.
    """
    if not isinstance(record, dict):
        raise ValidationError("record must be an object")
    # Enforce top-level required fields, no extras
    allowed_top = {"version", "record_id", "source_ref", "trust_class", "claims", "produced_at", "reader_model"}
    unknown = set(record) - allowed_top
    if unknown:
        raise ValidationError(f"unknown top-level fields: {unknown}")
    required = {"version", "record_id", "trust_class", "claims", "produced_at"}
    missing = required - set(record)
    if missing:
        raise ValidationError(f"missing top-level fields: {missing}")
    if record["version"] != 2:
        raise ValidationError("unsupported version; only version 2 accepted")
    # source_ref may be string or None
    if "source_ref" in record and record["source_ref"] is not None and not isinstance(record["source_ref"], str):
        raise ValidationError("source_ref must be string or null")
    if not isinstance(record["claims"], list):
        raise ValidationError("claims must be an array")
    claims = [_parse_claim(c) for c in record["claims"]]
    try:
        return ReaderRecord(
            version=record["version"],
            record_id=record["record_id"],
            source_ref=record.get("source_ref"),
            trust_class=record["trust_class"],
            claims=claims,
            produced_at=record["produced_at"],
            reader_model=record.get("reader_model"),
        )
    except (ValueError, TypeError) as e:
        raise ValidationError(f"invalid record: {e}") from e


def safe_record(source_ref: Optional[str] = None) -> ReaderRecord:
    """
    Produce the minimal inert Safe Record used when validation fails.
    It carries no claims, no actionable data, and an 'unknown' intent.
    """
    return ReaderRecord(
        version=2,
        record_id=f"rr_{uuid.uuid4().hex[:8]}",
        source_ref=source_ref,
        trust_class="T-X",  # worst case
        claims=[],
        produced_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        reader_model="safe-record",
    )


def ingest(raw_json: str, source_ref: Optional[str] = None) -> ReaderRecord:
    """
    Ingest a raw JSON string from the Quarantined Reader.
    - Parses exactly once.
    - If parsing or validation fails, returns Safe Record immediately.
    - No retries, no feedback.
    """
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return safe_record(source_ref)
    try:
        return validate(data)
    except ValidationError:
        return safe_record(source_ref)
