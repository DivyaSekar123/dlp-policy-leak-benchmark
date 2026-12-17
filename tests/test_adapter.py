"""Unit tests for the offline JSONL and proxy egress envelope wire adapter."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from dlp_bench.adapter import load_payload_bundle, parse_payload_dict


class TestAdapter(unittest.TestCase):
    def test_default_corpus_loads_120_payloads(self) -> None:
        corpus = load_payload_bundle()
        self.assertEqual(len(corpus), 120)
        self.assertEqual(sum(1 for p in corpus if p.is_sensitive), 60)
        self.assertEqual(sum(1 for p in corpus if not p.is_sensitive), 60)

    def test_proxy_envelope_schema_adapts_cleanly(self) -> None:
        raw = {
            "event_id": "PRX-9001",
            "egress_channel": "webhook_egress",
            "http_body": '{"msg":"hello world"}',
            "is_sensitive": False,
        }
        rec = parse_payload_dict(raw)
        self.assertEqual(rec.payload_id, "PRX-9001")
        self.assertEqual(rec.channel, "webhook_egress")
        self.assertEqual(rec.body, '{"msg":"hello world"}')

    def test_non_dict_record_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            parse_payload_dict(["not", "a", "dict"])  # type: ignore[arg-type]

    def test_missing_payload_id_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            parse_payload_dict({"channel": "email_relay", "body": "abc"})

    def test_missing_channel_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            parse_payload_dict({"payload_id": "P-1", "body": "abc"})

    def test_empty_body_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            parse_payload_dict({"payload_id": "P-1", "channel": "email_relay", "body": "   "})

    def test_missing_corpus_file_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_payload_bundle("/tmp/no_such_dlp_corpus_file.jsonl")

    def test_malformed_jsonl_line_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.jsonl"
            p.write_text('{"payload_id":"P-1","channel":"c","body":"ok"}\n{broken\n', "utf-8")
            with self.assertRaises(ValueError):
                load_payload_bundle(p)

    def test_empty_jsonl_file_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "empty.jsonl"
            p.write_text("\n   \n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_payload_bundle(p)

    def test_blank_lines_between_jsonl_records_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "spaced.jsonl"
            row = json.dumps({"payload_id": "P-1", "channel": "email_relay", "body": "ok"})
            p.write_text(f"\n{row}\n\n", encoding="utf-8")
            loaded = load_payload_bundle(p)
            self.assertEqual(len(loaded), 1)


if __name__ == "__main__":
    unittest.main()
