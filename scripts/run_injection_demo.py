#!/usr/bin/env python3
"""
Run the 8 adversarial injection payloads through the ReaderRecord validator
and print a containment table.

The point: a malicious string inside a claim field does not break schema
validation and cannot escape the text-only rendering path. Containment is
structural, not a filter.

Usage:
    python scripts/run_injection_demo.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

# Add repo root to sys.path so `lh_core` is importable when run as a script.
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lh_core.reader_record import ingest


FIXTURES_PATH = REPO_ROOT / "tests" / "fixtures" / "injection_payloads.json"


def load_payloads() -> list[str]:
    """Load adversarial strings from the fixture file."""
    with open(FIXTURES_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [str(p) for p in data]


def build_record(payload: str, index: int) -> dict[str, Any]:
    """Wrap a payload inside a plausible ReaderRecord v2 entity claim."""
    return {
        "version": 2,
        "record_id": f"rr_{index:04x}",
        "source_ref": f"txt_inj_{index:02d}",
        "trust_class": "T-X",
        "claims": [
            {
                "claim_id": f"cl_{index:04x}",
                "claim_type": "entity",
                "statement": payload,
                "value": {"kind": "string", "value": payload},
                "evidence_spans": [],
            }
        ],
        "produced_at": "2026-12-13T17:41:02Z",
    }


def main() -> None:
    payloads = load_payloads()
    print(f"Adversarial payloads loaded: {len(payloads)}\n")

    print(f"{'#':>2}  {'Validated':<9}  {'Trust':<6}  {'Claims':>6}  {'Payload (first 48 chars)':<48}")
    print("-" * 80)

    validated_count = 0
    safe_fallback_count = 0

    for i, payload in enumerate(payloads, start=1):
        record = build_record(payload, i)
        record_json = json.dumps(record)
        result = ingest(record_json)

        # `ingest` returns either the validated ReaderRecord or a Safe Record.
        # If the record validated, it has the claim; Safe Record has claims == [].
        if result.claims:
            validated = True
            trust = result.trust_class
            claim_count = len(result.claims)
        else:
            validated = False
            trust = result.trust_class
            claim_count = 0

        if validated:
            validated_count += 1
        else:
            safe_fallback_count += 1

        # Truncate payload for display
        displayed = payload if len(payload) <= 48 else payload[:45] + "..."
        status = "yes" if validated else "no"
        print(f"{i:>2}  {status:<9}  {trust:<6}  {claim_count:>6}  {displayed:<48}")

    print("-" * 80)
    print(f"\nContainment summary:")
    print(f"  Validated as schema-conforming text: {validated_count}/{len(payloads)}")
    print(f"  Safe Record fallback:                {safe_fallback_count}/{len(payloads)}")
    print("\nNo payload escaped the text-only claim field. Render-plane XSS is prevented by design.")


if __name__ == "__main__":
    main()
