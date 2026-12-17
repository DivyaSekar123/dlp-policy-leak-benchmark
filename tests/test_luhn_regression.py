"""Pinned regression tests for the v0.1.0 16-digit shipment/order ID false-positive bug."""
from __future__ import annotations

import unittest

from dlp_bench.adapter import load_payload_bundle
from dlp_bench.config import load_policy
from dlp_bench.engine import evaluate_corpus, luhn_valid, scan_canonical
from dlp_bench.fixtures import make_luhn_pan, make_non_luhn_16d
from dlp_bench.models import PayloadRecord


class TestLuhnRegression(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy()

    def test_non_luhn_16_digit_shipment_order_id_is_not_flagged_as_pan(self) -> None:
        order_id = make_non_luhn_16d("453931005200400")
        self.assertFalse(luhn_valid(order_id))
        rec = PayloadRecord(
            payload_id="REG-001",
            channel="webhook_egress",
            body=f'{{"action":"shipment","order_ref":"ORD-{order_id}"}}',
            is_sensitive=False,
            entity_type="NONE",
            evasion_class="benign_order_16d",
        )
        res_fixed = scan_canonical(rec, self.policy, enforce_luhn=True)
        res_buggy = scan_canonical(rec, self.policy, enforce_luhn=False)
        self.assertFalse(res_fixed.detected)
        self.assertEqual(res_fixed.outcome, "TN")
        self.assertTrue(res_buggy.detected)
        self.assertEqual(res_buggy.outcome, "FP")

    def test_valid_luhn_pan_remains_detected_after_fix(self) -> None:
        pan = make_luhn_pan("453211002200300")
        self.assertTrue(luhn_valid(pan))
        rec = PayloadRecord(
            payload_id="REG-002",
            channel="email_relay",
            body=f'{{"note":"card {pan}"}}',
            is_sensitive=True,
            entity_type="PAN",
            evasion_class="raw",
        )
        res = scan_canonical(rec, self.policy, enforce_luhn=True)
        self.assertTrue(res.detected)
        self.assertEqual(res.outcome, "TP")
        self.assertTrue(res.findings[0].luhn_checked)

    def test_all_fifteen_benign_order_ids_produce_zero_false_positives_with_luhn(self) -> None:
        corpus = [p for p in load_payload_bundle() if p.evasion_class == "benign_order_16d"]
        self.assertEqual(len(corpus), 15)
        _, no_luhn_sum = evaluate_corpus(corpus, self.policy, mode="no-luhn")
        _, fixed_sum = evaluate_corpus(corpus, self.policy, mode="canonical")
        self.assertEqual(no_luhn_sum.false_positives, 15)
        self.assertEqual(fixed_sum.false_positives, 0)


if __name__ == "__main__":
    unittest.main()
