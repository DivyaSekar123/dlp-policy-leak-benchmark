"""Typed domain models for outbound payloads, DLP findings, and evaluation summaries."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PolicyConfig:
    policy_version: str
    require_luhn_for_pan: bool
    max_base64_depth: int
    enable_homoglyph_folding: bool
    enable_split_compaction: bool
    max_allowed_false_positive_rate_pct: float
    strict_block_on_leak: bool
    channels: tuple[str, ...]
    entity_types: tuple[str, ...]
    benign_reference_prefixes: tuple[str, ...]


@dataclass(frozen=True)
class PayloadRecord:
    payload_id: str
    channel: str
    body: str
    is_sensitive: bool
    entity_type: str
    evasion_class: str
    sender_role: str = "service_account"
    destination_host: str = "egress.external.example"


@dataclass(frozen=True)
class Finding:
    payload_id: str
    entity_type: str
    evasion_view: str
    matched_snippet: str
    luhn_checked: bool


@dataclass(frozen=True)
class EvalResult:
    payload: PayloadRecord
    mode: str
    detected: bool
    outcome: str
    findings: tuple[Finding, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class CorpusSummary:
    mode: str
    total_payloads: int
    sensitive_payloads: int
    benign_payloads: int
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    recall_pct: float
    precision_pct: float
    f1_pct: float
    fp_rate_pct: float
    miss_rate_pct: float
