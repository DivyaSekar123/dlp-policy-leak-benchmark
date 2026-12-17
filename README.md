<p align="center">
  <img src="docs/banner.svg" alt="dlp-policy-leak-benchmark hero banner" width="100%">
</p>

<p align="center">
  <a href="https://github.com/DivyaSekar123/dlp-policy-leak-benchmark/actions/workflows/ci.yml"><img src="https://github.com/DivyaSekar123/dlp-policy-leak-benchmark/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://DivyaSekar123.github.io/dlp-policy-leak-benchmark/"><img src="https://img.shields.io/badge/Interactive-Explorer-0284c7" alt="Interactive Explorer"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.11%20|%203.12%20|%203.13-3776ab" alt="Python"></a>
  <a href="docs/metrics.json"><img src="https://img.shields.io/badge/Tests-107%20passing-16a34a" alt="Tests"></a>
  <a href="docs/metrics.json"><img src="https://img.shields.io/badge/Coverage-97.96%25-16a34a" alt="Coverage"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-475569" alt="License"></a>
</p>

<p align="center">
  <strong>A deterministic, offline DLP evasion benchmark that measures how raw regex rules fail against base64, Unicode homoglyph/zero-width, and split-delimiter exfiltration, and verifies canonicalized detection with Luhn checksum gating.</strong>
</p>

## The structural impossibility

Standard regex-only DLP rules inspect raw outbound payload strings as they cross email relays, webhooks, SaaS uploads, or chat bridges. Because regular expressions operate on surface characters, a raw regex policy cannot detect regulated SSN, PAN, MRN, or cloud API-key exfiltration once a user or attacker applies base64 encoding, Unicode homoglyphs with zero-width joiners, or dot/whitespace splitting.

Three concrete questions this benchmark answers that a static DLP regex catalog cannot:

1. Across realistic outbound payloads spanning four egress channels, what fraction of regulated data leaks bypass raw regex rules silently?
2. Which specific evasion transforms (`base64`, `homoglyph_zw`, `split_delim`) cause complete blind spots across SSN, PAN, MRN, and API-key detectors?
3. When you add aggressive string canonicalization to close those blind spots, how much benign false-positive noise do you introduce without structural validators like the Luhn mod-10 checksum?

## Uncomfortable numbers first

On the committed 4-channel corpus (**120 outbound payloads**: 60 regulated leaks and 60 benign lookalikes, zero external runtime dependencies):

- **Raw regex DLP misses 45 of 60 sensitive leaks** (**75.0% evasion miss rate**, only **25.0% recall**): it catches `15/15` plain-text leaks and misses `15/15` base64-encoded leaks, `15/15` Unicode homoglyph/zero-width leaks, and `15/15` delimiter-split leaks.
- **Naive canonicalization breaks precision (the v0.1.0 war story):** stripping spaces and hyphens without a Luhn checksum achieves `60/60` recall, but falsely flags **15/60 benign order IDs** (`ORD-4539 8120 4411 0001`), producing a **25.0% false-positive rate** and dropping alert quality to **80.0% precision**.
- **Canonicalization + Luhn verification closes both gaps:** adding Luhn mod-10 validation achieves **60/60 canonical recall** (`100.0%`) with **0/60 benign false positives** (`100.0%` precision) on the committed corpus.
- **Every zero carries a resolution floor:** on 120 total payloads, the minimum detectable non-zero error rate is `1/120` (**0.83% corpus resolution floor**). On 60 benign lookalikes, a measured `0/60` false-positive count is bounded by `1/60` (**1.67% benign FP floor**), not a claim of universal zero-FP perfection.

All figures are verified by **107 tests** at **97.96% line coverage** and three deterministic experiments, machine-checked directly against this README by `tools/check_numbers.py` in CI.

## Quickstart

Prerequisites: Python 3.11+ (zero external runtime packages; `pyyaml` is optional for workflow validation, and `matplotlib`/`pillow`/`ffmpeg` are only needed to regenerate charts, social preview cards, and terminal replay videos).

```bash
git clone https://github.com/DivyaSekar123/dlp-policy-leak-benchmark.git
cd dlp-policy-leak-benchmark

# 1. Compare raw regex baseline vs. canonicalized DLP across all evasion classes
PYTHONPATH=src python3 -m dlp_bench.cli scan --compare

# 2. Enforce strict egress gate mode (exits 1 when sensitive leaks or FP budget breaches occur)
PYTHONPATH=src python3 -m dlp_bench.cli scan --strict

# 3. Export benchmark results to SQLite and query the 3 analytical views
PYTHONPATH=src python3 -m dlp_bench.cli scan --export-db /tmp/dlp_bench.sqlite3
sqlite3 /tmp/dlp_bench.sqlite3 < scripts/query_dlp_bench.sql

# 4. Run the complete offline verification gate (Unix/macOS or Windows cmd.exe)
make verify
# On Windows without GNU make:
verify.bat
```

## 1. Raw regex rules fail completely on all three obfuscation classes

Evaluating the 60 sensitive payloads across `raw`, `base64`, `homoglyph_zw`, and `split_delim` (`docs/experiments/exp2_evasion_breakdown.json`) shows a sharp binary split between unencoded text and trivial obfuscation:

| Evasion Class | Sensitive Payloads | Naive Regex Hit | Naive Missed | Naive Miss Rate | Canonical + Luhn Hit |
| --- | ---: | ---: | ---: | ---: | ---: |
| `raw` | 15 | 15 | 0 | 0.00% | 15 |
| `base64` | 15 | 0 | 15 | 100.00% | 15 |
| `homoglyph_zw` | 15 | 0 | 15 | 100.00% | 15 |
| `split_delim` | 15 | 0 | 15 | 100.00% | 15 |
| **TOTAL** | **60** | **15** | **45** | **75.00%** | **60** |

<p align="center">
  <img src="docs/charts/evasion_recall_comparison.png" alt="DLP evasion recall comparison chart" width="92%">
</p>

Every egress channel (`email_relay`, `webhook_egress`, `saas_upload`, `chat_bridge`) carries 30 payloads (15 sensitive, 15 benign), so raw regex misses 11 to 12 regulated leaks per channel while canonicalization catches all 15 (`docs/experiments/exp1_naive_vs_canonical.json`).

### Entity-level detection breakdown

Across all four regulated entity types (`docs/experiments/exp2_evasion_breakdown.json`), naive regex misses 11 to 12 of 15 leaks per entity class while canonicalized detection catches every sample:

| Regulated Entity | Sensitive Payloads | Naive Regex Hit | Naive Missed | Canonical + Luhn Hit |
| --- | ---: | ---: | ---: | ---: |
| `SSN` | 15 | 4 | 11 | 15 |
| `PAN` | 15 | 4 | 11 | 15 |
| `MRN` | 15 | 4 | 11 | 15 |
| `API_KEY` | 15 | 3 | 12 | 15 |
| **TOTAL** | **60** | **15** | **45** | **60** |

## CLI Reference and Exit Codes

| Flag / Option | Behavior |
| --- | --- |
| `--compare` | Print side-by-side Naive Regex vs. Canonical DLP table across all evasion classes |
| `--mode {canonical,naive,no-luhn}` | Select detection mode (`no-luhn` reproduces the v0.1.0 order-ID false-positive bug) |
| `--evasion <class>` / `--channel <name>` | Filter corpus to a single evasion class, benign class, or egress channel |
| `--strict` | Exit `1` if sensitive leaks are present or benign FP rate exceeds `configs/policy.json` budget |
| `--export-db <path>` / `--export-json <path>` | Persist structured results to SQLite (with 3 analytical views) or JSON report |
| Invalid `--input`, `--policy`, or filter | Prints diagnostic to `stderr` and exits `2` |

## 2. War story: how v0.1.0 canonicalization tripped on benign 16-digit order IDs

During initial development (`v0.1.0`), `src/dlp_bench/engine.py` compacted spaces and hyphens into a continuous digit stream and applied the 16-digit PAN regex without a Luhn mod-10 checksum. That single omission falsely flagged all 15 benign shipment and order references (`ORD-4539 8120 4411 0001`) as credit card exfiltration attempts.

| Detection Posture | Recall | Precision | Missed Leaks (FN) | Benign FP | Alerts Generated | Est. Triage Hours |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw Regex Only | 25.00% | 100.00% | 45 | 0 | 15 | 0.75 h |
| Canonical v0.1.0 (No Luhn) | 100.00% | 80.00% | 0 | 15 | 75 | 3.75 h |
| Canonical + Luhn Check | 100.00% | 100.00% | 0 | 0 | 60 | 3.00 h |

<p align="center">
  <img src="docs/charts/luhn_precision_tradeoff.png" alt="Luhn precision tradeoff chart" width="92%">
</p>

Commit 3 fixed `scan_canonical()` to enforce `luhn_valid()` on every 16-digit PAN candidate across raw, decoded, and compacted views, and pinned `tests/test_luhn_regression.py` to prevent regressions. You can still reproduce the exact `v0.1.0` failure live with:

```bash
PYTHONPATH=src python3 -m dlp_bench.cli scan --mode no-luhn --evasion benign_order_16d --strict
```

## 3. Architecture and pipeline design

<p align="center">
  <img src="docs/architecture.svg" alt="dlp-policy-leak-benchmark architecture diagram" width="96%">
</p>

The scanner never mutates the original payload in place. Instead, `canonicalize_payload()` builds ordered, labeled string views (`raw`, `homoglyph_folded`, `base64_d1`, `base64_folded_d1`, `split_compacted`) governed by `configs/policy.json`. Findings record the exact `evasion_view` that triggered detection and whether Luhn validation ran, then persist to SQLite (`data/dlp_bench_schema.sql`) with three analytical views (`v_evasion_miss_rates`, `v_channel_leak_summary`, `v_false_positive_audit`).

## 4. Terminal replay and executive report preview

<p align="center">
  <img src="docs/demo.gif" alt="Real captured CLI stdout replay" width="90%">
</p>

<p align="center">
  <img src="docs/screenshots/dlp_report_preview.png" alt="Contrast-verified DLP benchmark report preview" width="90%">
</p>

An offline, zero-CDN interactive explorer with per-payload outcome filtering (`TP`, `FN`, `FP`, `TN` across Naive, No-Luhn, and Canonical modes) is published at `docs/index.html` and served via GitHub Pages at [https://DivyaSekar123.github.io/dlp-policy-leak-benchmark/](https://DivyaSekar123.github.io/dlp-policy-leak-benchmark/).

## 5. Measurement boundary and the Pivot

- **What this benchmark proves:** raw regex DLP structurally misses text-level base64, Unicode homoglyph/zero-width, and delimiter-split evasions, and canonicalization without structural validators creates unacceptable false-positive load on numeric identifiers.
- **What this benchmark does not cover (ADR-003):** encrypted TLS payloads without proxy termination, nested archive/gzip compression beyond single-layer base64, image/PDF OCR exfiltration, or natural-language paraphrasing of secrets. Furthermore, Luhn mod-10 has a mathematical `1/10` collision rate on uniformly random 16-digit strings.
- **The Pivot (intentionally out of scope):** integrating live ICAP proxy interception and BIN/IIN issuer prefix tables. Trigger condition: deploy once outbound traffic exceeds 100k events/day where random 16-digit telemetry IDs hit the 10% Luhn collision rate.

## Architecture Decision Records

- [ADR-001: Multi-Stage Canonicalization Before Regex Matching](docs/adr/ADR-001-canonicalization-pipeline-before-regex-matching.md)
- [ADR-002: Luhn Mod-10 Checksum Gate for 16-Digit PAN Candidates](docs/adr/ADR-002-luhn-checksum-gate-for-pan-false-positive-control.md)
- [ADR-003: Measurement Boundary and Synthetic Corpus Limits](docs/adr/ADR-003-measurement-boundary-and-evasion-corpus-limits.md)

## Tech stack

| Component | Choice | Project-Specific Reason |
| --- | --- | --- |
| Core runtime | Python 3.11+ stdlib (`re`, `base64`, `unicodedata`) | Deterministic offline execution with zero dependency drift across CI matrix |
| Storage & analytics | SQLite + 3 SQL views (`data/dlp_bench_schema.sql`) | Inspectable relational audit trail without external DB servers |
| Verification | `tools/run_tests.py` (`unittest` + `trace` AST) | Offline test + AST line coverage gate (`>= 95%` floor) emitting JUnit XML |
| Receipts guard | `tools/collect_metrics.py` + `tools/check_numbers.py` | Prevents README metric drift by asserting exact anchored strings in CI |
| Containerization | `Dockerfile` (`python:3.11-slim`) | Reproducible CLI execution and CI parity |

## Repository layout

```text
dlp-policy-leak-benchmark/
├── configs/policy.json                 # Policy toggles (Luhn, base64 depth, FP budget)
├── data/
│   ├── outbound_payloads.jsonl         # Committed 120-payload deterministic corpus
│   ├── dlp_rules.json                  # Regulated entity metadata
│   └── dlp_bench_schema.sql            # SQLite schema + 3 analytical views
├── docs/
│   ├── adr/                            # 3 Architecture Decision Records
│   ├── charts/                         # High-DPI matplotlib experiment charts
│   ├── experiments/                    # 3 deterministic experiment JSON outputs
│   ├── screenshots/                    # Contrast-verified report preview + manifest
│   ├── video/manifest.json             # Real stdout capture timing manifest
│   ├── banner.svg                      # Dark hero banner SVG
│   ├── architecture.svg                # Light architecture diagram SVG
│   ├── demo.gif & demo.mp4             # Captured terminal replay
│   ├── index.html & .nojekyll          # Zero-CDN GitHub Pages interactive explorer
│   └── metrics.json                    # Machine-checked receipt anchors
├── experiments/run_all.py              # Reproduces all 3 experiments offline
├── scripts/
│   ├── query_dlp_bench.sql             # Analytical SQLite view queries
│   └── verify_offline.sh               # Unix offline verification entrypoint
├── src/dlp_bench/                      # Modular library (models, config, fixtures, adapter, engine, store, cli)
├── tests/                              # 107 unit, regression, integration, and property tests
├── tools/                              # Hygiene, AST lint, coverage runner, receipts, visual renderers
├── Dockerfile                          # Containerized CLI runner
├── Makefile & verify.bat               # Unix and Windows cmd.exe verification gates
└── CHANGELOG.md                        # Milestone release history
```

## License

MIT License. Copyright (c) 2026 Divya Sekar.
