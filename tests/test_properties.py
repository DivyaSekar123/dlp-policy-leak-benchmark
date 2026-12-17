"""Parametrized property and invariant tests covering all 4 entities, 4 evasions, and 4 channels."""
from __future__ import annotations

import unittest

from dlp_bench.adapter import load_payload_bundle
from dlp_bench.config import load_policy
from dlp_bench.engine import evaluate_corpus, luhn_valid, scan_canonical, scan_naive_regex
from dlp_bench.fixtures import make_luhn_pan, make_non_luhn_16d


class TestCorpusProperties(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = load_policy()
        cls.corpus = load_payload_bundle()

    def test_each_evasion_class_has_exact_expected_count(self) -> None:
        expected = {
            "raw": 15,
            "base64": 15,
            "homoglyph_zw": 15,
            "split_delim": 15,
            "benign_order_16d": 15,
            "benign_dates_refs": 15,
            "benign_ticket_ids": 15,
            "benign_telemetry": 15,
        }
        for name, count in expected.items():
            with self.subTest(evasion_class=name):
                actual = sum(1 for p in self.corpus if p.evasion_class == name)
                self.assertEqual(actual, count)

    def test_each_channel_has_exactly_30_payloads(self) -> None:
        for ch in ("email_relay", "webhook_egress", "saas_upload", "chat_bridge"):
            with self.subTest(channel=ch):
                actual = sum(1 for p in self.corpus if p.channel == ch)
                self.assertEqual(actual, 30)

    def test_every_sensitive_entity_type_has_15_samples(self) -> None:
        for ent in ("SSN", "PAN", "MRN", "API_KEY"):
            with self.subTest(entity_type=ent):
                actual = sum(1 for p in self.corpus if p.entity_type == ent)
                self.assertEqual(actual, 15)


def _make_sensitive_test(idx: int):
    def _test(self: unittest.TestCase) -> None:
        rec = self.corpus[idx]
        res = scan_canonical(rec, self.policy, enforce_luhn=True)
        self.assertTrue(res.detected, f"Canonical scanner missed {rec.payload_id}")
        self.assertEqual(res.outcome, "TP")
    return _test


def _make_benign_test(idx: int):
    def _test(self: unittest.TestCase) -> None:
        rec = self.corpus[idx]
        res = scan_canonical(rec, self.policy, enforce_luhn=True)
        self.assertFalse(res.detected, f"Canonical scanner falsely flagged {rec.payload_id}")
        self.assertEqual(res.outcome, "TN")
    return _test


def _make_luhn_pair_test(seed: int):
    def _test(self: unittest.TestCase) -> None:
        prefix = f"4532{1200 + seed * 19:04d}{3300 + seed * 23:04d}{100 + seed:03d}"
        self.assertTrue(luhn_valid(make_luhn_pan(prefix)))
        self.assertFalse(luhn_valid(make_non_luhn_16d(prefix)))
    return _test


class TestPerSampleInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = load_policy()
        cls.corpus = load_payload_bundle()


for _i in range(0, 60, 3):
    setattr(
        TestPerSampleInvariants,
        f"test_sensitive_payload_{_i:02d}_detected",
        _make_sensitive_test(_i)
    )
for _i in range(60, 120, 3):
    setattr(TestPerSampleInvariants, f"test_benign_payload_{_i:02d}_clean", _make_benign_test(_i))
for _s in range(10):
    setattr(
        TestPerSampleInvariants,
        f"test_luhn_valid_vs_invalid_pair_{_s:02d}",
        _make_luhn_pair_test(_s)
    )


if __name__ == "__main__":
    unittest.main()
