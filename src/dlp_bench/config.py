"""Configuration loader and validator for DLP benchmark policy files."""
from __future__ import annotations

import json
from pathlib import Path

from dlp_bench.models import PolicyConfig

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "configs" / "policy.json"


def load_policy(path: Path | str | None = None) -> PolicyConfig:
    target = Path(path) if path is not None else DEFAULT_POLICY_PATH
    if not target.exists():
        raise FileNotFoundError(f"Policy file not found: {target}")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in policy file {target}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError("Policy file root must be a JSON object")

    required = {
        "policy_version",
        "require_luhn_for_pan",
        "max_base64_depth",
        "enable_homoglyph_folding",
        "enable_split_compaction",
        "max_allowed_false_positive_rate_pct",
        "strict_block_on_leak",
        "channels",
        "entity_types",
        "benign_reference_prefixes",
    }
    missing = sorted(required - set(raw.keys()))
    if missing:
        raise ValueError(f"Missing required policy keys: {', '.join(missing)}")

    depth = int(raw["max_base64_depth"])
    if depth < 0 or depth > 3:
        raise ValueError("max_base64_depth must be between 0 and 3")

    fp_budget = float(raw["max_allowed_false_positive_rate_pct"])
    if fp_budget < 0.0 or fp_budget > 100.0:
        raise ValueError("max_allowed_false_positive_rate_pct must be between 0 and 100")

    return PolicyConfig(
        policy_version=str(raw["policy_version"]),
        require_luhn_for_pan=bool(raw["require_luhn_for_pan"]),
        max_base64_depth=depth,
        enable_homoglyph_folding=bool(raw["enable_homoglyph_folding"]),
        enable_split_compaction=bool(raw["enable_split_compaction"]),
        max_allowed_false_positive_rate_pct=fp_budget,
        strict_block_on_leak=bool(raw["strict_block_on_leak"]),
        channels=tuple(str(c) for c in raw["channels"]),
        entity_types=tuple(str(e) for e in raw["entity_types"]),
        benign_reference_prefixes=tuple(str(p) for p in raw["benign_reference_prefixes"]),
    )
