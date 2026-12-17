"""SQLite persistence layer with analytical views for DLP benchmark results."""
from __future__ import annotations

from pathlib import Path
import sqlite3

from dlp_bench.models import CorpusSummary, EvalResult

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "data" / "dlp_bench_schema.sql"


def export_to_sqlite(
    db_path: Path | str,
    results: list[EvalResult],
    summary: CorpusSummary,
    policy_version: str = "1.0.0",
    run_id: str = "run-001",
) -> Path:
    """Write benchmark run, payload evaluations, and findings into a SQLite database."""
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()

    conn = sqlite3.connect(str(target))
    try:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        conn.execute(
            """
            INSERT INTO benchmark_runs (
                run_id, mode, policy_version, total_payloads, sensitive_payloads,
                benign_payloads, true_positives, false_negatives, false_positives,
                true_negatives, recall_pct, precision_pct
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                summary.mode,
                policy_version,
                summary.total_payloads,
                summary.sensitive_payloads,
                summary.benign_payloads,
                summary.true_positives,
                summary.false_negatives,
                summary.false_positives,
                summary.true_negatives,
                summary.recall_pct,
                summary.precision_pct,
            ),
        )
        for res in results:
            conn.execute(
                """
                INSERT INTO payloads (
                    payload_id, channel, is_sensitive, entity_type,
                    evasion_class, mode, detected, outcome
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    res.payload.payload_id,
                    res.payload.channel,
                    int(res.payload.is_sensitive),
                    res.payload.entity_type,
                    res.payload.evasion_class,
                    res.mode,
                    int(res.detected),
                    res.outcome,
                ),
            )
            for finding in res.findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        payload_id, mode, entity_type, evasion_view,
                        matched_snippet, luhn_checked
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding.payload_id,
                        res.mode,
                        finding.entity_type,
                        finding.evasion_view,
                        finding.matched_snippet,
                        int(finding.luhn_checked),
                    ),
                )
        conn.commit()
    finally:
        conn.close()
    return target


def query_views(db_path: Path | str) -> dict[str, list[dict[str, object]]]:
    """Query the three analytical SQLite views and return JSON-serializable rows."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        out: dict[str, list[dict[str, object]]] = {}
        for view in ("v_evasion_miss_rates", "v_channel_leak_summary", "v_false_positive_audit"):
            rows = conn.execute(f"SELECT * FROM {view}").fetchall()
            out[view] = [dict(r) for r in rows]
        return out
    finally:
        conn.close()
