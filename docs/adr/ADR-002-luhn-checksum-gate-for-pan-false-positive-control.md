# ADR-002: Luhn Mod-10 Checksum Gate for 16-Digit PAN Candidates

## Status
Accepted

## Context
In `v0.1.0`, the canonicalizer stripped hyphens and spaces before running the 16-digit PAN regex without checksum validation. That bug falsely flagged all 15/60 benign 16-digit shipment and order IDs (`ORD-4539 8120 4411 0001`) as payment card leaks, producing a `25.00%` benign false-positive rate and dropping precision to `80.00%`.

## Decision
Require Luhn mod-10 checksum verification (`require_luhn_for_pan: true` in `configs/policy.json`) on every 16-digit PAN candidate across raw, decoded, and compacted views, backed by a pinned regression suite (`tests/test_luhn_regression.py`).

## Consequences
- Positive: Benign false positives drop from `15/60` (`25.00%`) to `0/60` (`0.00%`), raising precision from `80.00%` to `100.00%` while preserving `100.00%` recall.
- Negative: Approximately 10% of random 16-digit non-card identifiers still pass Luhn by mathematical coincidence (`1/10` mod-10 collision rate). Production deployments with high-volume numeric IDs should combine Luhn with BIN/IIN range checks and proximity keywords.
