# ADR-001: Multi-Stage Canonicalization Before Regex Matching

## Status
Accepted

## Context
Enterprise DLP gateways rely heavily on regular expressions evaluated directly against raw outbound HTTP, email, and webhook strings. On the committed 120-payload corpus, raw regex rules detect 15/15 plain-text leaks (`25.00%` recall) and miss all 45 obfuscated leaks (`75.00%` miss rate) across base64 encoding, Unicode homoglyphs with zero-width joiners, and dot/whitespace splitting.

## Decision
Run a bounded, deterministic canonicalization pipeline prior to entity matching:
1. Strip zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`, `U+2060`), fold Cyrillic confusables, and apply Unicode NFKC normalization.
2. Decode embedded base64 segments up to a configurable `max_base64_depth` (default `1`) with strict validation and UTF-8 decoding.
3. Compact dot-, space-, and hyphen-split tokens into a separate canonical view so split SSN, PAN, MRN, and API-key strings match without mutating the original payload.

## Consequences
- Positive: Recall rises from `25.00%` (15/60) to `100.00%` (60/60) with zero external dependencies and sub-millisecond per-payload latency.
- Negative: Aggressive compaction increases false-positive exposure on numeric lookalikes unless paired with structural validators (addressed in ADR-002).
- Out of scope: Multi-layer recursive compression/encryption (gzip, AES) or image/PDF OCR exfiltration.
