# Changelog

All notable changes to `dlp-policy-leak-benchmark` are documented in this file.

## [1.0.0] - 2026-12-17
- Published full technical case study `README.md` with 13 machine-checked receipts anchored directly against `docs/metrics.json`.
- Completed Phase 4 Forensics Audit (fresh-clone offline `make verify` and break-the-checker mutation verification).

## [0.3.0] - 2026-12-17
- Added GitHub Actions CI matrix across Python 3.11, 3.12, and 3.13 (`fail-fast: false`).
- Added three Architecture Decision Records covering canonicalization, Luhn validation, and measurement boundaries.
- Added committed dark hero banner SVG, light architecture SVG, two matplotlib experiment charts, contrast-verified report screenshot, real stdout replay (`docs/demo.gif` and `docs/demo.mp4`), 1280x640 OpenGraph social preview (`assets/social-preview.png`), and zero-CDN interactive explorer (`docs/index.html`).

## [0.2.0] - 2026-12-17
- Expanded offline test suite to 107 unit, integration, and property tests at 97.96% AST line coverage.
- Added three deterministic experiments (`exp1_naive_vs_canonical.json`, `exp2_evasion_breakdown.json`, `exp3_luhn_precision_tradeoff.json`) and receipts tooling (`tools/collect_metrics.py`, `tools/check_numbers.py`).

## [0.1.0] - 2026-12-17
- Initial release of `src/dlp_bench/` with 120-payload deterministic corpus, raw regex baseline, canonicalization pipeline, SQLite store with 3 analytical views, and CLI.
- Follow-up fix enforced Luhn mod-10 validation on 16-digit PAN candidates and pinned regression tests (`tests/test_luhn_regression.py`), eliminating 15/60 false positives on benign 16-digit shipment/order IDs.
