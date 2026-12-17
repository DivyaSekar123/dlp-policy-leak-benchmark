"""Offline wire adapter for loading canonical JSONL and proxy egress envelopes."""
from __future__ import annotations

import json
from pathlib import Path

from dlp_bench.models import PayloadRecord

DEFAULT_DATA_PATH = Path(__file__).resolve().parents[2] / "data" / "outbound_payloads.jsonl"


def parse_payload_dict(raw: dict[str, object], line_no: int = 1) -> PayloadRecord:
    """Adapt either canonical benchmark records or proxy egress envelope JSON."""
    if not isinstance(raw, dict):
        raise ValueError(f"Line {line_no}: expected JSON object")

    payload_id = str(raw.get("payload_id") or raw.get("event_id") or "").strip()
    channel = str(raw.get("channel") or raw.get("egress_channel") or "").strip()
    body = raw.get("body") if "body" in raw else raw.get("http_body")

    if not payload_id:
        raise ValueError(f"Line {line_no}: missing payload_id/event_id")
    if not channel:
        raise ValueError(f"Line {line_no}: missing channel/egress_channel")
    if not isinstance(body, str) or not body.strip():
        raise ValueError(f"Line {line_no}: missing non-empty body/http_body")

    is_sensitive = bool(raw.get("is_sensitive", False))
    entity_type = str(raw.get("entity_type", "NONE"))
    evasion_class = str(raw.get("evasion_class", "unknown"))
    sender_role = str(raw.get("sender_role", "service_account"))
    destination_host = str(raw.get("destination_host", "egress.external.example"))

    return PayloadRecord(
        payload_id=payload_id,
        channel=channel,
        body=body,
        is_sensitive=is_sensitive,
        entity_type=entity_type,
        evasion_class=evasion_class,
        sender_role=sender_role,
        destination_host=destination_host,
    )


def load_payload_bundle(path: Path | str | None = None) -> list[PayloadRecord]:
    """Load and validate an outbound payload JSONL file."""
    target = Path(path) if path is not None else DEFAULT_DATA_PATH
    if not target.exists():
        raise FileNotFoundError(f"Payload corpus not found: {target}")

    records: list[PayloadRecord] = []
    for idx, line in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Line {idx}: invalid JSON: {exc}") from exc
        records.append(parse_payload_dict(parsed, line_no=idx))

    if not records:
        raise ValueError(f"Payload corpus is empty: {target}")
    return records
