# Threat Model — F-01..F-09 Mapping

This document maps the nine findings from the defensive architecture review to the code in this repository.

### Findings

| ID | Finding | Mitigation in this slice | Status |
|----|---------|--------------------------|--------|
| **F-01** | Zone 1 / Zone 2 cloud identity and network separation unverified | Separate cloud accounts, VPCs, IAM domains. Enforced by deployment config, not code. | 🔧 Designed, not built |
| **F-02** | Sync payloads authenticated only by cloud-held trust → forgeable under cloud compromise | Signed sync envelopes with operator-held keys. The clipboard HMAC verifier is the slice of this principle: any payload must carry a MAC from a key the attacker never holds. | 🔧 Designed (HMAC module built) |
| **F-03** | Sync channel carries any control or executable semantics | Protocol allowlist: read/write embeddings only. In this slice, the Broker's typed tool allowlist enforces the same idea: closed argument schemas reject unknown verbs and paths. | 🔧 Designed (Broker built) |
| **F-04** | Embeddings and metadata treated as non-sensitive; synced to cloud; defeats ephemerality | Encryption at rest, TTLs, treat vector DB as sensitive plaintext. Not in this slice. | 🔧 Designed, not built |
| **F-05** | Local node egress unfiltered → pivot and exfiltration path | Default-deny egress allowlist at network layer. Not in this slice. | 🔧 Designed, not built |
| **F-06** | Bespoke rotating-token auth — custom cryptography risk | Standard mTLS or TPM-backed tokens. In this slice, we use standard HMAC-SHA256 and JCS; no custom crypto. | ✅ Partially built (HMAC module) |
| **F-07** | `.txt` ingestion path enables prompt injection into Zone 3's LLM context | *Double mitigation*: (1) ReaderRecord validator rejects malformed/schema-violating output and downgrades count claims; (2) taint graph marks T-X content; (3) Broker rejects tainted handles in outbound slots. Tests: `test_tainted_handle_rejected_at_propose`, `test_injection_payload_still_returns_schema_conforming_claims`. | ✅ Built |
| **F-08** | No high-signal detection baselines on the sync channel | Audit layer with hash-chained logs, zero-steady-state alerts. Not in this slice. | 🔧 Designed, not built |
| **F-09** | Key custody on the local node unprotected in hardware | TPM 2.0 / Secure Enclave. The clipboard module accepts a key from the caller; production must load it from a keystore and keep it non-exportable. | 🔧 Designed, not built |

---

### Residual risks (honest limitations)

Even with this slice, the full system retains:

1. **Compliance-under-pressure**: the operator who breaks quarantine under stress is an unclosed attack primitive.
2. **Same-user native code execution**: can read clipboard and keystore; only hardware attestation raises the bar.
3. **Prompt injection is not fully solvable at the model layer.** This repository contains the *architectural* defenses; the model behavior remains a structural risk.
4. **Supply chain** of model weights and OS images is not assessed.

These are recorded, not solved.
