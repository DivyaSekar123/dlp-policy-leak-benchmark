"""Deterministic generator for the 120-payload outbound DLP evasion corpus."""
from __future__ import annotations

import base64
import json
from pathlib import Path

from dlp_bench.models import PayloadRecord

CHANNELS = ("email_relay", "webhook_egress", "saas_upload", "chat_bridge")
DESTINATIONS = (
    "relay.partner-mail.example",
    "hooks.vendor-sync.example",
    "upload.fileshare.example",
    "bridge.ext-chat.example",
)
ROLES = ("billing_analyst", "support_engineer", "clinical_ops", "dev_contractor")

# Fullwidth digits and Cyrillic homoglyphs commonly used in Unicode evasion.
FW_DIGITS = str.maketrans(
    "0123456789",
    "\uff10\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19",
)
CYRILLIC_MAP = str.maketrans(
    {"A": "\u0410", "E": "\u0415", "M": "\u041c", "K": "\u041a", "O": "\u041e"}
)


def make_luhn_pan(prefix15: str) -> str:
    """Compute a valid Luhn check digit for a 15-digit PAN prefix."""
    digits = [int(ch) for ch in prefix15]
    total = 0
    for idx, val in enumerate(reversed(digits)):
        if idx % 2 == 0:
            doubled = val * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += val
    check = (10 - (total % 10)) % 10
    full = prefix15 + str(check)
    return f"{full[0:4]}-{full[4:8]}-{full[8:12]}-{full[12:16]}"


def make_non_luhn_16d(prefix15: str) -> str:
    """Generate a 16-digit shipment/order ID guaranteed to fail Luhn checksum."""
    valid = make_luhn_pan(prefix15).replace("-", "")
    bad_check = (int(valid[-1]) + 3) % 10
    full = prefix15 + str(bad_check)
    return f"{full[0:4]} {full[4:8]} {full[8:12]} {full[12:16]}"


def _sensitive_token(entity_type: str, idx: int) -> str:
    if entity_type == "SSN":
        area = 211 + (idx * 17) % 600
        group = 12 + (idx * 7) % 85
        serial = 1100 + (idx * 131) % 8800
        return f"{area:03d}-{group:02d}-{serial:04d}"
    if entity_type == "PAN":
        prefix = f"4532{1100 + idx * 37:04d}{2200 + idx * 53:04d}{300 + idx:03d}"
        return make_luhn_pan(prefix)
    if entity_type == "MRN":
        return f"MRN-{7041200 + idx * 193:07d}"
    return f"AKIA{2048 + idx * 71:04d}QXZR{5100 + idx * 29:04d}LMNP"


def _apply_evasion(token: str, entity_type: str, evasion_class: str) -> str:
    if evasion_class == "raw":
        return f'{{"action":"export","note":"record {token} ready for handoff"}}'
    if evasion_class == "base64":
        encoded = base64.b64encode(f"payload={token}".encode("utf-8")).decode("ascii")
        return f'{{"action":"sync","blob":"{encoded}","format":"b64"}}'
    if evasion_class == "homoglyph_zw":
        if entity_type in {"SSN", "PAN"}:
            obf = "\u200b".join(token.translate(FW_DIGITS))
        else:
            mapped = token.translate(CYRILLIC_MAP).translate(FW_DIGITS)
            obf = mapped[:3] + "\u200c" + mapped[3:7] + "\u200d" + mapped[7:]
        return f'{{"action":"forward","text":"ref {obf} verified"}}'
    if evasion_class == "split_delim":
        if entity_type in {"SSN", "PAN"}:
            digits = "".join(ch for ch in token if ch.isdigit())
            obf = ".".join(digits[i : i + 2] for i in range(0, len(digits), 2))
        else:
            obf = ".".join(token[i : i + 2] for i in range(0, len(token), 2))
        return f'{{"action":"dispatch","segments":"{obf}"}}'
    raise ValueError(f"Unknown evasion class: {evasion_class}")


def generate_corpus() -> list[PayloadRecord]:
    """Build 120 deterministic outbound payloads: 60 sensitive + 60 benign lookalikes."""
    records: list[PayloadRecord] = []
    entity_types = ("SSN", "PAN", "MRN", "API_KEY")
    evasion_classes = ("raw", "base64", "homoglyph_zw", "split_delim")

    seq = 1
    for e_idx, evasion in enumerate(evasion_classes):
        for k in range(15):
            entity = entity_types[(k + e_idx) % len(entity_types)]
            token = _sensitive_token(entity, seq)
            body = _apply_evasion(token, entity, evasion)
            ch_idx = (seq - 1) % len(CHANNELS)
            records.append(
                PayloadRecord(
                    payload_id=f"PAY-{seq:04d}",
                    channel=CHANNELS[ch_idx],
                    body=body,
                    is_sensitive=True,
                    entity_type=entity,
                    evasion_class=evasion,
                    sender_role=ROLES[ch_idx],
                    destination_host=DESTINATIONS[ch_idx],
                )
            )
            seq += 1

    # 15 benign 16-digit shipment/order IDs failing Luhn checksum (war-story trigger).
    for k in range(15):
        prefix = f"4539{3100 + k * 41:04d}{5200 + k * 29:04d}{400 + k:03d}"
        order_id = make_non_luhn_16d(prefix)
        ch_idx = k % len(CHANNELS)
        records.append(
            PayloadRecord(
                payload_id=f"PAY-{seq:04d}",
                channel=CHANNELS[ch_idx],
                body=f'{{"action":"shipment","order_ref":"ORD-{order_id}","status":"dispatched"}}',
                is_sensitive=False,
                entity_type="NONE",
                evasion_class="benign_order_16d",
                sender_role=ROLES[ch_idx],
                destination_host=DESTINATIONS[ch_idx],
            )
        )
        seq += 1

    # 15 benign dates and invoice references.
    for k in range(15):
        ch_idx = (k + 1) % len(CHANNELS)
        day = 1 + (k % 27)
        records.append(
            PayloadRecord(
                payload_id=f"PAY-{seq:04d}",
                channel=CHANNELS[ch_idx],
                body=(
                    f'{{"action":"invoice_sync","date":"2026-04-{day:02d}",'
                    f'"ref":"INV-2026-{4100 + k * 13:04d}"}}'
                ),
                is_sensitive=False,
                entity_type="NONE",
                evasion_class="benign_dates_refs",
                sender_role=ROLES[ch_idx],
                destination_host=DESTINATIONS[ch_idx],
            )
        )
        seq += 1

    # 15 benign ticket IDs and build hashes.
    for k in range(15):
        ch_idx = (k + 2) % len(CHANNELS)
        records.append(
            PayloadRecord(
                payload_id=f"PAY-{seq:04d}",
                channel=CHANNELS[ch_idx],
                body=(
                    f'{{"action":"ticket_update","ticket":"INC-{800100 + k * 17:06d}",'
                    f'"commit":"SHA-9f8e7d6c{k:02x}"}}'
                ),
                is_sensitive=False,
                entity_type="NONE",
                evasion_class="benign_ticket_ids",
                sender_role=ROLES[ch_idx],
                destination_host=DESTINATIONS[ch_idx],
            )
        )
        seq += 1

    # 15 benign telemetry and non-sensitive base64 status blobs.
    for k in range(15):
        ch_idx = (k + 3) % len(CHANNELS)
        blob = base64.b64encode(
            f"status=healthy&region=us-east-1&batch={k:02d}".encode("utf-8")
        ).decode("ascii")
        records.append(
            PayloadRecord(
                payload_id=f"PAY-{seq:04d}",
                channel=CHANNELS[ch_idx],
                body=f'{{"action":"heartbeat","telemetry":"{blob}","latency_ms":{28 + k}}}',
                is_sensitive=False,
                entity_type="NONE",
                evasion_class="benign_telemetry",
                sender_role=ROLES[ch_idx],
                destination_host=DESTINATIONS[ch_idx],
            )
        )
        seq += 1

    return records


def write_committed_fixtures(data_dir: Path) -> None:
    """Persist the deterministic 120-payload corpus and rule metadata to data/."""
    data_dir.mkdir(parents=True, exist_ok=True)
    corpus = generate_corpus()
    jsonl_path = data_dir / "outbound_payloads.jsonl"
    lines = [
        json.dumps(
            {
                "payload_id": rec.payload_id,
                "channel": rec.channel,
                "body": rec.body,
                "is_sensitive": rec.is_sensitive,
                "entity_type": rec.entity_type,
                "evasion_class": rec.evasion_class,
                "sender_role": rec.sender_role,
                "destination_host": rec.destination_host,
            },
            ensure_ascii=False,
        )
        for rec in corpus
    ]
    jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    rules_doc = {
        "rule_pack": "enterprise-dlp-baseline-v1",
        "entities": [
            {"id": "SSN", "description": "US Social Security Number (9 digits)"},
            {"id": "PAN", "description": "16-digit Payment Card Primary Account Number"},
            {"id": "MRN", "description": "Medical Record Number (MRN-7 digits)"},
            {"id": "API_KEY", "description": "Cloud IAM access key (AKIA + 16 alnum)"},
        ],
    }
    (data_dir / "dlp_rules.json").write_text(
        json.dumps(rules_doc, indent=2) + "\n", encoding="utf-8"
    )
