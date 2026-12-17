# ADR-003: Measurement Boundary and Synthetic Corpus Limits

## Status
Accepted

## Context
A `0/60` false-positive count or `60/60` recall score on a finite benchmark can be misread as a universal security guarantee if sample-size resolution floors and excluded threat classes are not stated explicitly.

## Decision
Publish explicit resolution floors alongside every headline metric in `docs/metrics.json` and `README.md`:
- Corpus resolution floor: `1/120` (`0.83%`).
- Benign false-positive resolution floor: `1/60` (`1.67%`).
- Explicitly bound claims to text-level outbound payloads (JSON/HTTP/email/chat) using single-layer base64, NFKC/Cyrillic/zero-width obfuscation, and delimiter splitting.

## Consequences
- Positive: Reviewers and security architects see exact statistical bounds rather than inflated claims.
- Boundary: This tool does not inspect binary attachments, encrypted TLS payloads without proxy termination, steganographic images, or natural-language paraphrasing of secrets.
