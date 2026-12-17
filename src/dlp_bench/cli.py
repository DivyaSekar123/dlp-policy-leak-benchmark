"""Command-line interface for dlp-policy-leak-benchmark."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from dlp_bench.adapter import load_payload_bundle
from dlp_bench.config import load_policy
from dlp_bench.engine import evaluate_corpus
from dlp_bench.models import CorpusSummary, EvalResult
from dlp_bench.store import export_to_sqlite


def _format_comparison(
    naive_res: list[EvalResult],
    naive_sum: CorpusSummary,
    canon_res: list[EvalResult],
    canon_sum: CorpusSummary,
) -> str:
    lines = [
        "DLP Policy Leak Benchmark: Naive Regex vs. Canonicalized Detection",
        "=" * 76,
        f"{'Evasion Class':<18} {'Total':>6} {'Naive Hit':>10} "
        f"{'Naive Miss':>11} {'Canon Hit':>10}",
        "-" * 76,
    ]
    evasions = ("raw", "base64", "homoglyph_zw", "split_delim")
    for ev in evasions:
        n_rows = [r for r in naive_res if r.payload.evasion_class == ev]
        c_rows = [r for r in canon_res if r.payload.evasion_class == ev]
        if not n_rows:
            continue
        n_hit = sum(1 for r in n_rows if r.detected)
        n_miss = len(n_rows) - n_hit
        c_hit = sum(1 for r in c_rows if r.detected)
        lines.append(f"{ev:<18} {len(n_rows):>6} {n_hit:>10} {n_miss:>11} {c_hit:>10}")

    lines.append("-" * 76)
    lines.append(
        f"Naive Regex    | Recall: {naive_sum.recall_pct:6.2f}% | "
        f"Missed: {naive_sum.false_negatives:2d}/{naive_sum.sensitive_payloads} | "
        f"Benign FP: {naive_sum.false_positives:2d}/{naive_sum.benign_payloads} "
        f"({naive_sum.fp_rate_pct:.2f}%)"
    )
    lines.append(
        f"Canonical DLP  | Recall: {canon_sum.recall_pct:6.2f}% | "
        f"Missed: {canon_sum.false_negatives:2d}/{canon_sum.sensitive_payloads} | "
        f"Benign FP: {canon_sum.false_positives:2d}/{canon_sum.benign_payloads} "
        f"({canon_sum.fp_rate_pct:.2f}%)"
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dlp-bench", description="Offline DLP evasion benchmark.")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Evaluate outbound payloads against DLP rules.")
    scan.add_argument("--input", type=str, default=None, help="Path to outbound JSONL payloads.")
    scan.add_argument("--policy", type=str, default=None, help="Path to policy JSON.")
    scan.add_argument(
        "--mode",
        choices=("canonical", "naive", "no-luhn"),
        default="canonical",
        help="Detection mode.",
    )
    scan.add_argument("--evasion", type=str, default=None, help="Filter by evasion class.")
    scan.add_argument("--channel", type=str, default=None, help="Filter by egress channel.")
    scan.add_argument("--compare", action="store_true", help="Print naive vs. canonical table.")
    scan.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 when sensitive leaks are detected or FP budget is exceeded.",
    )
    scan.add_argument("--export-db", type=str, default=None, help="Write SQLite database to path.")
    scan.add_argument("--export-json", type=str, default=None, help="Write JSON report to path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        policy = load_policy(args.policy)
        payloads = load_payload_bundle(args.input)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.evasion:
        payloads = [p for p in payloads if p.evasion_class == args.evasion]
        if not payloads:
            print(f"ERROR: No payloads matched evasion class '{args.evasion}'", file=sys.stderr)
            return 2
    if args.channel:
        payloads = [p for p in payloads if p.channel == args.channel]
        if not payloads:
            print(f"ERROR: No payloads matched channel '{args.channel}'", file=sys.stderr)
            return 2

    results, summary = evaluate_corpus(payloads, policy, mode=args.mode)

    if args.compare:
        naive_res, naive_sum = evaluate_corpus(payloads, policy, mode="naive")
        canon_res, canon_sum = evaluate_corpus(payloads, policy, mode="canonical")
        print(_format_comparison(naive_res, naive_sum, canon_res, canon_sum))
    else:
        print(
            f"Mode={summary.mode} | Payloads={summary.total_payloads} | "
            f"TP={summary.true_positives} FN={summary.false_negatives} "
            f"FP={summary.false_positives} TN={summary.true_negatives} | "
            f"Recall={summary.recall_pct:.2f}% Precision={summary.precision_pct:.2f}%"
        )

    if args.export_db:
        export_to_sqlite(args.export_db, results, summary, policy_version=policy.policy_version)

    if args.export_json:
        out_path = Path(args.export_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        report = {
            "mode": summary.mode,
            "summary": summary.__dict__,
            "detected_ids": [r.payload.payload_id for r in results if r.detected],
        }
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.strict:
        has_leaks = summary.true_positives > 0 or summary.false_negatives > 0
        fp_exceeded = summary.fp_rate_pct > policy.max_allowed_false_positive_rate_pct
        if has_leaks or fp_exceeded:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
