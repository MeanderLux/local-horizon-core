# local-horizon-core

Trust-boundary core for a zero-trust local AI assistant.

## Problem
Prompt injection and IP leakage in local-first AI assistants. Trust is a
property of the input channel, not the text.

## Approach
Quarantined Reader -> strict JSON claims. Privileged Planner never sees raw
text. Broker freezes/binds actions. SQLite taint graph computes transitive
trust at freeze time. Fail-closed with no retry.

## Key insight
A retry loop is an attacker's feedback oracle. Fail closed, fall back to
silence.

## What's built vs designed
| Built (this repo) | Designed (full spec) |
|---|---|
| ReaderRecord v2 + Safe Record | GBNF / llama.cpp tool calls |
| SQLite taint graph | DeepSeek tree-sitter minimizer |
| Broker freeze/approve/dispatch | PQE / liboqs bindings |
| Clipboard HMAC verifier | |

## Results
(fill in after build: pytest output + injection containment table)

## Run

## Full spec
Master Spec V3.1 (link TBD)
