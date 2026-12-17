"""Aggregate committed experiment JSONs and coverage.json into docs/metrics.json."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    cov = json.loads((ROOT / "coverage.json").read_text(encoding="utf-8"))
    exp1 = json.loads(
        (ROOT / "docs/experiments/exp1_naive_vs_canonical.json").read_text(encoding="utf-8")
    )
    exp2 = json.loads(
        (ROOT / "docs/experiments/exp2_evasion_breakdown.json").read_text(encoding="utf-8")
    )
    exp3 = json.loads(
        (ROOT / "docs/experiments/exp3_luhn_precision_tradeoff.json").read_text(encoding="utf-8")
    )

    naive = exp1["naive"]
    canon = exp1["canonical"]
    v010 = exp3["postures"][1]
    total = int(exp1["total_payloads"])
    benign = int(exp1["benign_payloads"])
    sens = int(exp1["sensitive_payloads"])

    corpus_floor = round(100.0 / total, 2)
    benign_floor = round(100.0 / benign, 2)

    ev_map = {e["evasion_class"]: e for e in exp2["evasions"]}
    metrics = {
        "repository": "dlp-policy-leak-benchmark",
        "tests_run": int(cov["tests_run"]),
        "line_coverage_pct": float(cov["line_coverage_pct"]),
        "total_payloads": total,
        "sensitive_payloads": sens,
        "benign_payloads": benign,
        "naive_true_positives": int(naive["true_positives"]),
        "naive_false_negatives": int(naive["false_negatives"]),
        "naive_recall_pct": float(naive["recall_pct"]),
        "naive_miss_rate_pct": float(naive["miss_rate_pct"]),
        "naive_false_positives": int(naive["false_positives"]),
        "canonical_true_positives": int(canon["true_positives"]),
        "canonical_false_negatives": int(canon["false_negatives"]),
        "canonical_recall_pct": float(canon["recall_pct"]),
        "canonical_precision_pct": float(canon["precision_pct"]),
        "canonical_false_positives": int(canon["false_positives"]),
        "v010_no_luhn_fp": int(v010["false_positives"]),
        "v010_no_luhn_fp_rate_pct": float(v010["fp_rate_pct"]),
        "v010_no_luhn_precision_pct": float(v010["precision_pct"]),
        "base64_naive_missed": int(ev_map["base64"]["naive_missed"]),
        "homoglyph_naive_missed": int(ev_map["homoglyph_zw"]["naive_missed"]),
        "split_naive_missed": int(ev_map["split_delim"]["naive_missed"]),
        "corpus_resolution_floor_pct": corpus_floor,
        "benign_fp_floor_pct": benign_floor,
        "readme_anchors": [
            f"{total} outbound payloads",
            f"{naive['false_negatives']} of {sens} sensitive leaks",
            f"{naive['miss_rate_pct']}% evasion miss rate",
            f"{naive['recall_pct']}% recall",
            f"{canon['true_positives']}/{sens} canonical recall",
            f"{v010['false_positives']}/{benign} benign order IDs",
            f"{v010['fp_rate_pct']}% false-positive rate",
            f"{v010['precision_pct']}% precision",
            f"{canon['false_positives']}/{benign} benign false positives",
            f"{corpus_floor}% corpus resolution floor",
            f"{benign_floor}% benign FP floor",
            f"{cov['tests_run']} tests",
            f"{cov['line_coverage_pct']}% line coverage",
        ],
    }

    out_path = ROOT / "docs" / "metrics.json"
    out_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote docs/metrics.json with {len(metrics['readme_anchors'])} anchored receipts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
