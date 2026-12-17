"""Run all 3 deterministic DLP benchmark experiments and write JSON outputs."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from dlp_bench.adapter import load_payload_bundle  # noqa: E402
from dlp_bench.config import load_policy  # noqa: E402
from dlp_bench.engine import evaluate_corpus  # noqa: E402

OUT_DIR = ROOT / "docs" / "experiments"


def run_exp1_naive_vs_canonical() -> dict[str, object]:
    policy = load_policy()
    corpus = load_payload_bundle()
    _, naive_sum = evaluate_corpus(corpus, policy, mode="naive")
    _, canon_sum = evaluate_corpus(corpus, policy, mode="canonical")

    channels = []
    for ch in policy.channels:
        sub = [p for p in corpus if p.channel == ch]
        _, n_sub = evaluate_corpus(sub, policy, mode="naive")
        _, c_sub = evaluate_corpus(sub, policy, mode="canonical")
        channels.append(
            {
                "channel": ch,
                "total_payloads": len(sub),
                "sensitive_payloads": n_sub.sensitive_payloads,
                "naive_detected": n_sub.true_positives,
                "naive_missed": n_sub.false_negatives,
                "naive_recall_pct": n_sub.recall_pct,
                "canonical_detected": c_sub.true_positives,
                "canonical_missed": c_sub.false_negatives,
                "canonical_recall_pct": c_sub.recall_pct,
            }
        )

    return {
        "experiment": "exp1_naive_vs_canonical",
        "total_payloads": naive_sum.total_payloads,
        "sensitive_payloads": naive_sum.sensitive_payloads,
        "benign_payloads": naive_sum.benign_payloads,
        "naive": naive_sum.__dict__,
        "canonical": canon_sum.__dict__,
        "channels": channels,
    }


def run_exp2_evasion_breakdown() -> dict[str, object]:
    policy = load_policy()
    corpus = load_payload_bundle()
    naive_res, _ = evaluate_corpus(corpus, policy, mode="naive")
    canon_res, _ = evaluate_corpus(corpus, policy, mode="canonical")

    evasion_rows = []
    for ev in ("raw", "base64", "homoglyph_zw", "split_delim"):
        n_rows = [r for r in naive_res if r.payload.evasion_class == ev]
        c_rows = [r for r in canon_res if r.payload.evasion_class == ev]
        n_hit = sum(1 for r in n_rows if r.detected)
        c_hit = sum(1 for r in c_rows if r.detected)
        total = len(n_rows)
        evasion_rows.append(
            {
                "evasion_class": ev,
                "total_sensitive": total,
                "naive_detected": n_hit,
                "naive_missed": total - n_hit,
                "naive_miss_rate_pct": round(100.0 * (total - n_hit) / total, 2),
                "canonical_detected": c_hit,
                "canonical_missed": total - c_hit,
                "canonical_miss_rate_pct": round(100.0 * (total - c_hit) / total, 2),
            }
        )

    entity_rows = []
    for ent in policy.entity_types:
        n_rows = [r for r in naive_res if r.payload.entity_type == ent]
        c_rows = [r for r in canon_res if r.payload.entity_type == ent]
        n_hit = sum(1 for r in n_rows if r.detected)
        c_hit = sum(1 for r in c_rows if r.detected)
        total = len(n_rows)
        entity_rows.append(
            {
                "entity_type": ent,
                "total_sensitive": total,
                "naive_detected": n_hit,
                "naive_missed": total - n_hit,
                "canonical_detected": c_hit,
                "canonical_missed": total - c_hit,
            }
        )

    return {
        "experiment": "exp2_evasion_breakdown",
        "evasions": evasion_rows,
        "entities": entity_rows,
    }


def run_exp3_luhn_precision_tradeoff() -> dict[str, object]:
    policy = load_policy()
    corpus = load_payload_bundle()
    postures = []
    specs = [
        ("naive_regex", "naive", "Raw Regex Only"),
        ("canonical_no_luhn_v010", "no-luhn", "Canonical v0.1.0 (No Luhn)"),
        ("canonical_luhn_v011", "canonical", "Canonical + Luhn Check"),
    ]
    for posture_id, mode, label in specs:
        _, s = evaluate_corpus(corpus, policy, mode=mode)
        # Estimate analyst triage minutes: 3 min per alert reviewed
        alerts = s.true_positives + s.false_positives
        triage_hours = round(alerts * 3.0 / 60.0, 2)
        postures.append(
            {
                "posture_id": posture_id,
                "label": label,
                "mode": mode,
                "true_positives": s.true_positives,
                "false_negatives": s.false_negatives,
                "false_positives": s.false_positives,
                "true_negatives": s.true_negatives,
                "recall_pct": s.recall_pct,
                "precision_pct": s.precision_pct,
                "f1_pct": s.f1_pct,
                "fp_rate_pct": s.fp_rate_pct,
                "alerts_generated": alerts,
                "estimated_triage_hours": triage_hours,
            }
        )

    return {
        "experiment": "exp3_luhn_precision_tradeoff",
        "postures": postures,
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    exp1 = run_exp1_naive_vs_canonical()
    exp2 = run_exp2_evasion_breakdown()
    exp3 = run_exp3_luhn_precision_tradeoff()

    (OUT_DIR / "exp1_naive_vs_canonical.json").write_text(
        json.dumps(exp1, indent=2) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "exp2_evasion_breakdown.json").write_text(
        json.dumps(exp2, indent=2) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "exp3_luhn_precision_tradeoff.json").write_text(
        json.dumps(exp3, indent=2) + "\n", encoding="utf-8"
    )

    print("Experiments complete:")
    print(
        f"  Exp 1: Naive recall={exp1['naive']['recall_pct']}% "
        f"(missed {exp1['naive']['false_negatives']}/60) vs "
        f"Canonical recall={exp1['canonical']['recall_pct']}%"
    )
    print(f"  Exp 2: Evasion classes measured={len(exp2['evasions'])}")
    p_v010 = exp3["postures"][1]
    p_fix = exp3["postures"][2]
    print(
        f"  Exp 3: v0.1.0 FP={p_v010['false_positives']}/60 (precision {p_v010['precision_pct']}%) "
        f"-> Luhn fix FP={p_fix['false_positives']}/60 (precision {p_fix['precision_pct']}%)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
