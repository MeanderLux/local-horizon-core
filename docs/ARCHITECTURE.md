# Local Horizon — Architecture Summary

> **Trust is a property of the input channel, not the text.**

This document is the visible referent for the claims in the repository README and the public pitch. It distills the full Local Horizon architecture into a single, reviewable document. The implemented slice is the **Trust Boundary Core** — four stdlib-only Python modules with 34 passing tests. The rest is specified, not simulated.

---

## Built vs. Designed

| Component | Status |
|-----------|--------|
| ReaderRecord v2 validator + fail-closed Safe Record | ✅ Built |
| Transitive taint graph (`lineage`, `UNION` termination) | ✅ Built |
| Broker freeze-and-bind with atomic dispatch | ✅ Built |
| Clipboard HMAC verifier (V3, JCS canonicalization) | ✅ Built |
| GBNF-constrained tool calls | 🔧 Designed, not built |
| DeepSeek tree-sitter minimizer | 🔧 Designed, not built |
| Hybrid X25519 + ML-KEM-768 sync envelope with RFC 9266 channel binding and monotonic counters | 🔧 Designed, not built |
| ML-DSA signatures | 🔧 Designed, not built |
| Copy ledger / cross-session taint | 🔧 Designed, not built |
| Platform sync suppression & clear-down timers | 🔧 Designed, not built |
| TPM-backed key custody | 🔧 Designed, not built |

The four built modules are the parts of the architecture that can be cloned and tested in under five seconds, with Python 3.11+ and pytest as the only dependencies.

---

## Threat Model Summary

The defensive architecture review produced nine findings. Each is named below with its central risk. The full mapping to code or design status lives in `docs/THREAT_MODEL.md`.

### F-01 — Zone 1 / Zone 2 cloud identity and network separation is unverified

If the public web relayer (`Zone 1`) and the cloud sync gateway (`Zone 2`) share a cloud account, VPC, IAM boundary, or secrets manager, then a compromise of Zone 1 gives the attacker Zone 2's identity almost for free. The boundary must be enforced by account topology, not convention.

### F-02 — Sync payloads are authenticated only by cloud-held trust

TLS and cloud-side tokens prove the node is talking to the cloud. They do not prove the payload reflects operator intent. A cloud-compromised attacker can mint perfectly valid traffic. The fix is a signed sync envelope with keys that never exist in the cloud. This repo's clipboard verifier applies that principle in miniature: every trust decision requires a MAC from a key the attacker never holds.

### F-03 — The sync channel must be a data channel, never a control channel

If the sync protocol can carry commands, configuration, or executable semantics, the tunnel becomes a remote control plane. The protocol must be an allowlisted data-only channel: read/write of embeddings and metadata. The Broker's closed tool allowlist is the same idea applied to local tool calls.

### F-04 — Embeddings and metadata are not anonymous and break ephemerality

Embedding-inversion research shows vectors leak near-plaintext content. A persistent vector store is not meaningfully more private than a plaintext log, and syncing vectors to the cloud extends the blast radius. The vector DB must be treated as sensitive plaintext, encrypted to a key the cloud never holds, and subject to the same retention policy as the ephemeral messaging layer.

### F-05 — Local node egress is unfiltered

The local node's outbound traffic must be default-deny except the sync endpoint, time server, and update host — each individually allowlisted. Egress allowlisting converts a node compromise from silent exfiltration to a loud, detectable event.

### F-06 — Bespoke rotating-token authentication adds custom cryptography risk

Custom token schemes invite subtle protocol bugs. Standard mTLS with hardware-bound client certificates or TPM-backed keys is preferred. The repo uses standard HMAC-SHA256 and JCS canonicalization, never a custom algorithm.

### F-07 — `.txt` ingestion is a prompt-injection channel

Text that will be retrieved into model context is an instruction-delivery channel, not merely data. The quarantined Reader, taint graph, and Broker rejection policy are three architectural layers of defense. These are implemented and tested in this repo: `test_injection_payload_still_returns_schema_conforming_claims` and `test_tainted_handle_rejected_at_propose`.

### F-08 — No high-signal detection baselines on the sync channel

A system this tightly scoped should have near-zero steady-state alerts: signature verification failures, out-of-allowlist verbs, egress violations, token rotation events. Each is high-signal because the expected count is effectively zero. The audit layer is designed, not built.

### F-09 — Key custody on the local node must be hardware-backed

Signing keys in plain files collapse the cloud-demotion design. Keys must live in a TPM 2.0 or secure enclave and be non-exportable. The clipboard module accepts a key from the caller; production must load it from a keystore and keep it non-exportable.

---

## PQE Envelope Design

**Status: Designed, not implemented.**

The sync layer uses a **hybrid cryptographic scheme** to survive both classical and quantum attackers:

- **Key exchange:** X25519 combined with ML-KEM-768. The shared secret is derived from both, so a break in either still leaves the other.
- **Signatures:** ML-DSA (Dilithium) for author-signed envelopes. Author signatures attest authorship, not occasion.
- **Channel binding:** RFC 9266 `tls-exporter` binds each envelope to the live TLS session. This defeats pre-minted signature replay across sessions.
- **Monotonic counters:** each envelope carries a sequence number that cannot be reset by clock rollback. This defeats replay and reordering.
- **Algorithm choice principle:** assemble audited primitives; do not invent new math. Classical crypto is kept alongside PQE to survive a break in either.

**What is specified vs. next to build:**

| Piece | State |
|-------|-------|
| Envelope structure, field list, canonicalization | Specified |
| Hybrid X25519 + ML-KEM-768 key exchange | Specified |
| RFC 9266 channel binding | Specified |
| Monotonic sequence / freshness | Specified |
| ML-DSA signature scheme | Specified |
| NIST ACVP ML-KEM validation harness | Not yet built — vectors obtained (public domain) |
| Full protocol library with CI tests | Not yet built — this is the next research slice |

---

## GBNF / Tree-Sitter Tool-Call Design

**Status: Designed, not built.**

Local Horizon uses two different mechanisms to make model output safe for tool execution.

### GBNF-constrained decoding

The local small model that proposes tool calls runs with a grammar-constrained sampler (GBNF in llama.cpp). A fixed grammar allows only a closed set of tool names, argument shapes, and JSON syntax. The grammar guarantees _syntax_, never semantics. A proposal can still be malicious, but it cannot be malformed. The Broker still validates every field against the typed allowlist.

### Tree-sitter minimizer for DeepSeek

Untrusted heavy computation is sent to DeepSeek only through a minimizer pipeline:

1. AST-walk the source code using tree-sitter.
2. Extract the smallest enclosing method or function that contains the needed change.
3. Launder identifiers deterministically into `VAR_1`, `VAR_2`, etc.
4. Strip comments and string literals that may contain sensitive IP.
5. Inject a canary token for leak attribution.
6. Reassemble the response only through a series of gates: it must parse back into the AST, must not invent unknown aliases, and any text requires operator approval.

The minimizer sends tiny, laundered slices—never repositories, never full files.

---

## Honest Limits

This is a **design document plus a tested slice**, not deployed code. The repository contains four fully tested modules that prove the trust-boundary core. The remaining components are specified here and in the threat model, but they are not yet implemented. No claim in the README or pitch should be read as "the full system is deployed." The honest frame is: *complete enough to prove the insight, honest enough to show the open problems.*

---

## README Link Update

The README currently contains the line:

```text
Full architecture: Master Specification (V3.2 Addendum)
```

Replace that line with:

```markdown
Full architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
```
