"""Unit tests for policy configuration loading and validation."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from dlp_bench.config import load_policy


class TestConfig(unittest.TestCase):
    def test_default_policy_loads_with_expected_fields(self) -> None:
        policy = load_policy()
        self.assertEqual(policy.policy_version, "1.0.0")
        self.assertTrue(policy.require_luhn_for_pan)
        self.assertEqual(policy.max_base64_depth, 1)
        self.assertEqual(len(policy.channels), 4)
        self.assertEqual(len(policy.entity_types), 4)

    def test_missing_policy_file_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_policy("/tmp/nonexistent_dlp_policy_xyz.json")

    def test_invalid_json_policy_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.json"
            p.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(p)

    def test_non_object_json_policy_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "list.json"
            p.write_text("[1, 2, 3]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(p)

    def test_missing_required_keys_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "partial.json"
            p.write_text(json.dumps({"policy_version": "1.0.0"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(p)

    def test_invalid_base64_depth_negative_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = json.loads(Path("configs/policy.json").read_text(encoding="utf-8"))
            base["max_base64_depth"] = -1
            p = Path(tmp) / "bad_depth.json"
            p.write_text(json.dumps(base), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(p)

    def test_invalid_base64_depth_above_three_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = json.loads(Path("configs/policy.json").read_text(encoding="utf-8"))
            base["max_base64_depth"] = 5
            p = Path(tmp) / "bad_depth2.json"
            p.write_text(json.dumps(base), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(p)

    def test_invalid_fp_budget_negative_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = json.loads(Path("configs/policy.json").read_text(encoding="utf-8"))
            base["max_allowed_false_positive_rate_pct"] = -2.0
            p = Path(tmp) / "bad_fp.json"
            p.write_text(json.dumps(base), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(p)

    def test_invalid_fp_budget_above_hundred_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = json.loads(Path("configs/policy.json").read_text(encoding="utf-8"))
            base["max_allowed_false_positive_rate_pct"] = 120.0
            p = Path(tmp) / "bad_fp2.json"
            p.write_text(json.dumps(base), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(p)


if __name__ == "__main__":
    unittest.main()
