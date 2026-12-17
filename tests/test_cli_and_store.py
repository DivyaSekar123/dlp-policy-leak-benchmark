"""Integration tests for CLI exit codes, JSON/SQLite exports, and SQL views."""
from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dlp_bench.cli import main
from dlp_bench.config import load_policy
from dlp_bench.adapter import load_payload_bundle
from dlp_bench.engine import evaluate_corpus
from dlp_bench.store import export_to_sqlite, query_views


class TestCliAndStore(unittest.TestCase):
    def test_cli_compare_exits_zero_and_prints_table(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main(["scan", "--compare"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Naive Regex", out)
        self.assertIn("Canonical DLP", out)
        self.assertIn("25.00%", out)
        self.assertIn("100.00%", out)

    def test_cli_strict_exits_one_when_leaks_present(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main(["scan", "--strict"])
        self.assertEqual(rc, 1)

    def test_cli_strict_exits_zero_on_benign_only_subset(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main(["scan", "--evasion", "benign_order_16d", "--strict"])
        self.assertEqual(rc, 0)

    def test_cli_strict_exits_one_when_no_luhn_exceeds_fp_budget_on_benign_orders(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main(["scan", "--mode", "no-luhn", "--evasion", "benign_order_16d", "--strict"])
        self.assertEqual(rc, 1)

    def test_cli_invalid_input_path_exits_two(self) -> None:
        err = io.StringIO()
        with patch("sys.stderr", err):
            rc = main(["scan", "--input", "/tmp/does_not_exist_dlp.jsonl"])
        self.assertEqual(rc, 2)
        self.assertIn("ERROR:", err.getvalue())

    def test_cli_invalid_policy_path_exits_two(self) -> None:
        err = io.StringIO()
        with patch("sys.stderr", err):
            rc = main(["scan", "--policy", "/tmp/does_not_exist_policy.json"])
        self.assertEqual(rc, 2)

    def test_cli_unknown_evasion_filter_exits_two(self) -> None:
        err = io.StringIO()
        with patch("sys.stderr", err):
            rc = main(["scan", "--evasion", "nonexistent_evasion"])
        self.assertEqual(rc, 2)

    def test_cli_unknown_channel_filter_exits_two(self) -> None:
        err = io.StringIO()
        with patch("sys.stderr", err):
            rc = main(["scan", "--channel", "nonexistent_channel"])
        self.assertEqual(rc, 2)

    def test_cli_channel_filter_works_and_exits_zero(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main(["scan", "--channel", "email_relay"])
        self.assertEqual(rc, 0)
        self.assertIn("Payloads=30", buf.getvalue())

    def test_cli_export_json_and_sqlite_views(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "dlp.sqlite3"
            json_path = Path(tmp) / "report.json"
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = main(
                    ["scan", "--export-db", str(db_path), "--export-json", str(json_path)]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(db_path.exists())
            self.assertTrue(json_path.exists())

            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["true_positives"], 60)
            self.assertEqual(report["summary"]["false_positives"], 0)

            views = query_views(db_path)
            self.assertEqual(len(views["v_evasion_miss_rates"]), 4)
            self.assertEqual(len(views["v_channel_leak_summary"]), 4)
            self.assertEqual(len(views["v_false_positive_audit"]), 4)
            for row in views["v_false_positive_audit"]:
                self.assertEqual(row["false_positives"], 0)

    def test_export_to_sqlite_overwrites_existing_db_cleanly(self) -> None:
        policy = load_policy()
        corpus = load_payload_bundle()
        results, summary = evaluate_corpus(corpus, policy, mode="naive")
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "overwrite.sqlite3"
            export_to_sqlite(db_path, results, summary)
            export_to_sqlite(db_path, results, summary)
            views = query_views(db_path)
            rows = views["v_evasion_miss_rates"]
            miss_by_ev = {r["evasion_class"]: r["missed_count"] for r in rows}
            self.assertEqual(miss_by_ev["raw"], 0)
            self.assertEqual(miss_by_ev["base64"], 15)


if __name__ == "__main__":
    unittest.main()
