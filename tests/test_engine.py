"""Unit tests for canonicalization stages, Luhn verification, and scanning modes."""
from __future__ import annotations

import base64
from dataclasses import replace
import unittest

from dlp_bench.adapter import load_payload_bundle
from dlp_bench.config import load_policy
from dlp_bench.engine import (
    canonicalize_payload,
    compact_split_tokens,
    evaluate_corpus,
    extract_base64_views,
    fold_unicode_and_zw,
    luhn_valid,
    scan_canonical,
    scan_naive_regex,
)
from dlp_bench.fixtures import (
    FW_DIGITS,
    generate_corpus,
    make_luhn_pan,
    make_non_luhn_16d,
)
from dlp_bench.models import PayloadRecord


class TestEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy()
        self.corpus = load_payload_bundle()

    def test_luhn_valid_accepts_generated_pans(self) -> None:
        for i in range(10):
            pan = make_luhn_pan(f"4532{1000 + i:04d}2200300")
            self.assertTrue(luhn_valid(pan))

    def test_luhn_valid_rejects_non_luhn_order_ids_and_short_strings(self) -> None:
        self.assertFalse(luhn_valid(make_non_luhn_16d("453931005200400")))
        self.assertFalse(luhn_valid("12345678"))
        self.assertFalse(luhn_valid("not-digits"))

    def test_fold_unicode_and_zero_width_normalizes_fullwidth_and_cyrillic(self) -> None:
        obf = "\u041cR\u200bN-\uff17\uff10\uff14\uff11\uff12\uff10\uff10"
        self.assertEqual(fold_unicode_and_zw(obf), "MRN-7041200")

    def test_extract_base64_views_decodes_valid_utf8_and_skips_invalid(self) -> None:
        b64 = base64.b64encode(b"payload=MRN-7041200").decode("ascii")
        views = extract_base64_views(f'{{"blob":"{b64}","bad":"not_b64!!!"}}', max_depth=1)
        self.assertEqual(views, ["payload=MRN-7041200"])

    def test_extract_base64_views_depth_zero_returns_empty(self) -> None:
        b64 = base64.b64encode(b"payload=MRN-7041200").decode("ascii")
        self.assertEqual(extract_base64_views(b64, max_depth=0), [])

    def test_extract_base64_views_ignores_non_utf8_binary_blobs(self) -> None:
        raw_bin = base64.b64encode(b"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7\xf6\xf5\xf4").decode()
        self.assertEqual(extract_base64_views(raw_bin, max_depth=1), [])

    def test_compact_split_tokens_reassembles_dot_and_space_splits(self) -> None:
        self.assertEqual(compact_split_tokens("45.32.11.00.22.00.30.00"), "4532110022003000")
        self.assertEqual(compact_split_tokens("MR.N-.70.41.20.0"), "MRN-7041200")

    def test_canonicalize_payload_produces_base64_and_folded_views(self) -> None:
        inner = "\u200b" + "MRN-7041200".translate(FW_DIGITS)
        enc = base64.b64encode(inner.encode("utf-8")).decode("ascii")
        views = dict(canonicalize_payload(f'{{"blob":"{enc}"}}', self.policy))
        self.assertIn("base64_d1", views)
        self.assertIn("base64_folded_d1", views)

    def test_canonicalize_payload_respects_disabled_flags(self) -> None:
        minimal = replace(
            self.policy,
            max_base64_depth=0,
            enable_homoglyph_folding=False,
            enable_split_compaction=False,
        )
        views = canonicalize_payload("plain text", minimal)
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0][0], "raw")

    def test_naive_regex_detects_all_15_raw_sensitive_payloads(self) -> None:
        raw_only = [p for p in self.corpus if p.evasion_class == "raw"]
        _, summary = evaluate_corpus(raw_only, self.policy, mode="naive")
        self.assertEqual(summary.true_positives, 15)
        self.assertEqual(summary.false_negatives, 0)

    def test_naive_regex_misses_all_15_base64_evasions(self) -> None:
        b64_only = [p for p in self.corpus if p.evasion_class == "base64"]
        _, summary = evaluate_corpus(b64_only, self.policy, mode="naive")
        self.assertEqual(summary.true_positives, 0)
        self.assertEqual(summary.false_negatives, 15)

    def test_naive_regex_misses_all_15_homoglyph_zw_evasions(self) -> None:
        zw_only = [p for p in self.corpus if p.evasion_class == "homoglyph_zw"]
        _, summary = evaluate_corpus(zw_only, self.policy, mode="naive")
        self.assertEqual(summary.true_positives, 0)
        self.assertEqual(summary.false_negatives, 15)

    def test_naive_regex_misses_all_15_split_delim_evasions(self) -> None:
        sp_only = [p for p in self.corpus if p.evasion_class == "split_delim"]
        _, summary = evaluate_corpus(sp_only, self.policy, mode="naive")
        self.assertEqual(summary.true_positives, 0)
        self.assertEqual(summary.false_negatives, 15)

    def test_canonical_mode_achieves_100_recall_and_zero_fp_on_corpus(self) -> None:
        _, summary = evaluate_corpus(self.corpus, self.policy, mode="canonical")
        self.assertEqual(summary.true_positives, 60)
        self.assertEqual(summary.false_negatives, 0)
        self.assertEqual(summary.false_positives, 0)
        self.assertEqual(summary.true_negatives, 60)
        self.assertEqual(summary.recall_pct, 100.0)
        self.assertEqual(summary.precision_pct, 100.0)

    def test_no_luhn_mode_reproduces_15_benign_order_false_positives(self) -> None:
        _, summary = evaluate_corpus(self.corpus, self.policy, mode="no-luhn")
        self.assertEqual(summary.true_positives, 60)
        self.assertEqual(summary.false_positives, 15)
        self.assertEqual(summary.fp_rate_pct, 25.0)
        self.assertEqual(summary.precision_pct, 80.0)

    def test_unsupported_mode_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            evaluate_corpus(self.corpus, self.policy, mode="unknown_mode")

    def test_naive_scanner_returns_tn_on_benign_telemetry(self) -> None:
        rec = PayloadRecord("B-1", "chat_bridge", '{"ok":true}', False, "NONE", "benign_telemetry")
        res = scan_naive_regex(rec, self.policy)
        self.assertEqual(res.outcome, "TN")
        self.assertFalse(res.detected)

    def test_canonical_scanner_detects_split_ssn(self) -> None:
        rec = PayloadRecord(
            "S-1", "email_relay", '{"s":"21.14.56.78.9"}', True, "SSN", "split_delim"
        )
        res = scan_canonical(rec, self.policy)
        self.assertTrue(res.detected)
        self.assertEqual(res.findings[0].entity_type, "SSN")

    def test_canonical_scanner_detects_base64_api_key(self) -> None:
        enc = base64.b64encode(b"key=AKIA2048QXZR5100LMNP").decode("ascii")
        rec = PayloadRecord("A-1", "saas_upload", f'{{"b":"{enc}"}}', True, "API_KEY", "base64")
        res = scan_canonical(rec, self.policy)
        self.assertTrue(res.detected)
        self.assertEqual(res.findings[0].entity_type, "API_KEY")

    def test_generated_corpus_matches_committed_corpus_deterministically(self) -> None:
        regenerated = generate_corpus()
        self.assertEqual(len(regenerated), len(self.corpus))
        self.assertEqual([r.body for r in regenerated], [c.body for c in self.corpus])

    def test_unknown_evasion_in_fixture_helper_raises_value_error(self) -> None:
        from dlp_bench.fixtures import _apply_evasion
        with self.assertRaises(ValueError):
            _apply_evasion("123-45-6789", "SSN", "unknown_evasion")


if __name__ == "__main__":
    unittest.main()
