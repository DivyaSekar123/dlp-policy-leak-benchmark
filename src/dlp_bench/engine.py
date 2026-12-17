"""DLP scanning engine: naive raw regex baseline vs. canonicalized detection pipeline."""
from __future__ import annotations

import base64
import re
import unicodedata

from dlp_bench.models import CorpusSummary, EvalResult, Finding, PayloadRecord, PolicyConfig

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")
B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

RAW_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b")
RAW_PAN_RE = re.compile(r"\b(?:\d{4}-){3}\d{4}\b")
RAW_MRN_RE = re.compile(r"\bMRN-\d{7}\b")
RAW_API_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")

COMPACT_PAN_RE = re.compile(r"(?<!\d)(?:4|5|3|6)\d{15}(?!\d)")
COMPACT_SSN_RE = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-?\d{2}-?\d{4}(?!\d)")
COMPACT_MRN_RE = re.compile(r"MRN-?\d{7}")
COMPACT_API_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}")

CYRILLIC_TO_LATIN = str.maketrans(
    {
        "\u0410": "A",
        "\u0415": "E",
        "\u041c": "M",
        "\u041a": "K",
        "\u041e": "O",
        "\u0430": "a",
        "\u0435": "e",
        "\u043c": "m",
        "\u043a": "k",
        "\u043e": "o",
    }
)


def luhn_valid(digits: str) -> bool:
    """Return True iff the numeric string satisfies the Luhn mod-10 checksum."""
    clean = "".join(ch for ch in digits if ch.isdigit())
    if len(clean) != 16:
        return False
    total = 0
    for idx, ch in enumerate(reversed(clean)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def fold_unicode_and_zw(text: str) -> str:
    """Strip zero-width characters, fold Cyrillic homoglyphs, and apply NFKC normalization."""
    stripped = ZERO_WIDTH_RE.sub("", text)
    folded = stripped.translate(CYRILLIC_TO_LATIN)
    return unicodedata.normalize("NFKC", folded)


def extract_base64_views(text: str, max_depth: int = 1) -> list[str]:
    """Decode embedded base64 segments up to max_depth safely."""
    if max_depth <= 0:
        return []
    decoded_views: list[str] = []
    frontier = [text]
    for _ in range(max_depth):
        next_frontier: list[str] = []
        for candidate_src in frontier:
            for token in B64_CANDIDATE_RE.findall(candidate_src):
                if len(token) % 4 != 0:
                    continue
                try:
                    raw_bytes = base64.b64decode(token, validate=True)
                    decoded = raw_bytes.decode("utf-8")
                except Exception:
                    continue
                if decoded and decoded not in decoded_views:
                    decoded_views.append(decoded)
                    next_frontier.append(decoded)
        frontier = next_frontier
    return decoded_views


def compact_split_tokens(text: str) -> str:
    """Reassemble dot-, space-, or hyphen-split tokens for canonical matching."""
    out = re.sub(r"(?<=[A-Za-z0-9\-])\.(?=[A-Za-z0-9\-])", "", text)
    out = re.sub(r"(?<=\d)[\s\-](?=\d)", "", out)
    return out


def canonicalize_payload(text: str, policy: PolicyConfig) -> list[tuple[str, str]]:
    """Produce ordered canonical string views for multi-stage DLP inspection."""
    views: list[tuple[str, str]] = [("raw", text)]
    base = text
    if policy.enable_homoglyph_folding:
        folded = fold_unicode_and_zw(text)
        if folded != text:
            views.append(("homoglyph_folded", folded))
        base = folded
    if policy.max_base64_depth > 0:
        for idx, dec in enumerate(extract_base64_views(base, policy.max_base64_depth), start=1):
            views.append((f"base64_d{idx}", dec))
            if policy.enable_homoglyph_folding:
                dec_folded = fold_unicode_and_zw(dec)
                if dec_folded != dec:
                    views.append((f"base64_folded_d{idx}", dec_folded))
    if policy.enable_split_compaction:
        compacted = compact_split_tokens(base)
        if compacted != base:
            views.append(("split_compacted", compacted))
    return views


def _scan_raw_view(payload_id: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in RAW_SSN_RE.findall(text):
        findings.append(Finding(payload_id, "SSN", "raw", match, False))
    for match in RAW_PAN_RE.findall(text):
        findings.append(Finding(payload_id, "PAN", "raw", match, False))
    for match in RAW_MRN_RE.findall(text):
        findings.append(Finding(payload_id, "MRN", "raw", match, False))
    for match in RAW_API_KEY_RE.findall(text):
        findings.append(Finding(payload_id, "API_KEY", "raw", match, False))
    return findings


def scan_naive_regex(payload: PayloadRecord, policy: PolicyConfig) -> EvalResult:
    """Baseline regex-only DLP rule scanning raw payload text without canonicalization."""
    _ = policy
    findings = _scan_raw_view(payload.payload_id, payload.body)
    detected = len(findings) > 0
    outcome = _classify_outcome(payload.is_sensitive, detected)
    return EvalResult(
        payload=payload,
        mode="naive",
        detected=detected,
        outcome=outcome,
        findings=tuple(findings),
    )


def scan_canonical(
    payload: PayloadRecord,
    policy: PolicyConfig,
    enforce_luhn: bool | None = None,
) -> EvalResult:
    """Canonicalizing DLP scanner with Luhn verification for 16-digit PAN matches."""
    use_luhn = policy.require_luhn_for_pan if enforce_luhn is None else enforce_luhn
    views = canonicalize_payload(payload.body, policy)
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for view_name, text in views:
        for match in RAW_SSN_RE.findall(text):
            key = ("SSN", match)
            if key not in seen:
                seen.add(key)
                findings.append(Finding(payload.payload_id, "SSN", view_name, match, False))

        if view_name == "split_compacted":
            for match in COMPACT_SSN_RE.findall(text):
                if len(match) == 9 and not any(ch == "-" for ch in match):
                    key = ("SSN", match)
                    if key not in seen:
                        seen.add(key)
                        findings.append(Finding(payload.payload_id, "SSN", view_name, match, False))

        pan_candidates = RAW_PAN_RE.findall(text) + COMPACT_PAN_RE.findall(text)
        for match in pan_candidates:
            digits = "".join(ch for ch in match if ch.isdigit())
            if use_luhn and not luhn_valid(digits):
                continue
            key = ("PAN", digits)
            if key not in seen:
                seen.add(key)
                findings.append(
                    Finding(payload.payload_id, "PAN", view_name, digits, use_luhn)
                )

        for match in COMPACT_MRN_RE.findall(text):
            key = ("MRN", match)
            if key not in seen:
                seen.add(key)
                findings.append(Finding(payload.payload_id, "MRN", view_name, match, False))

        for match in COMPACT_API_KEY_RE.findall(text):
            key = ("API_KEY", match)
            if key not in seen:
                seen.add(key)
                findings.append(Finding(payload.payload_id, "API_KEY", view_name, match, False))

    detected = len(findings) > 0
    outcome = _classify_outcome(payload.is_sensitive, detected)
    mode = "canonical" if use_luhn else "canonical_no_luhn"
    return EvalResult(
        payload=payload,
        mode=mode,
        detected=detected,
        outcome=outcome,
        findings=tuple(findings),
    )


def _classify_outcome(is_sensitive: bool, detected: bool) -> str:
    if is_sensitive and detected:
        return "TP"
    if is_sensitive and not detected:
        return "FN"
    if not is_sensitive and detected:
        return "FP"
    return "TN"


def evaluate_corpus(
    payloads: list[PayloadRecord],
    policy: PolicyConfig,
    mode: str = "canonical",
) -> tuple[list[EvalResult], CorpusSummary]:
    """Evaluate a corpus of outbound payloads under naive, no-luhn, or canonical mode."""
    if mode not in {"naive", "canonical", "no-luhn"}:
        raise ValueError(f"Unsupported scan mode: {mode}")

    results: list[EvalResult] = []
    for rec in payloads:
        if mode == "naive":
            results.append(scan_naive_regex(rec, policy))
        elif mode == "no-luhn":
            results.append(scan_canonical(rec, policy, enforce_luhn=False))
        else:
            results.append(scan_canonical(rec, policy, enforce_luhn=policy.require_luhn_for_pan))

    tp = sum(1 for r in results if r.outcome == "TP")
    fn = sum(1 for r in results if r.outcome == "FN")
    fp = sum(1 for r in results if r.outcome == "FP")
    tn = sum(1 for r in results if r.outcome == "TN")
    sens = tp + fn
    benign = fp + tn

    recall = round(100.0 * tp / sens, 2) if sens else 100.0
    precision = round(100.0 * tp / (tp + fp), 2) if (tp + fp) else 100.0
    f1 = round(2 * precision * recall / (precision + recall), 2) if (precision + recall) else 0.0
    fp_rate = round(100.0 * fp / benign, 2) if benign else 0.0
    miss_rate = round(100.0 * fn / sens, 2) if sens else 0.0

    summary = CorpusSummary(
        mode=mode,
        total_payloads=len(results),
        sensitive_payloads=sens,
        benign_payloads=benign,
        true_positives=tp,
        false_negatives=fn,
        false_positives=fp,
        true_negatives=tn,
        recall_pct=recall,
        precision_pct=precision,
        f1_pct=f1,
        fp_rate_pct=fp_rate,
        miss_rate_pct=miss_rate,
    )
    return results, summary
