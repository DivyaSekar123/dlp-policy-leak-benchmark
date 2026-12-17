"""Generate dark-mode docs/banner.svg and light-background docs/architecture.svg."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def render_banner(metrics: dict[str, object]) -> str:
    miss = metrics["naive_false_negatives"]
    sens = metrics["sensitive_payloads"]
    miss_rate = metrics["naive_miss_rate_pct"]
    tests = metrics["tests_run"]
    cov = metrics["line_coverage_pct"]
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="260" viewBox="0 0 1200 260" role="img" aria-label="dlp-policy-leak-benchmark hero banner">
  <defs>
    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0b1120"/>
      <stop offset="55%" stop-color="#131c31"/>
      <stop offset="100%" stop-color="#1e1b4b"/>
    </linearGradient>
    <linearGradient id="titleGrad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="50%" stop-color="#a78bfa"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="260" rx="16" fill="url(#bgGrad)"/>
  <rect x="1.5" y="1.5" width="1197" height="257" rx="15" fill="none" stroke="#1e293b" stroke-width="2"/>
  <g stroke="#1e293b" stroke-width="1" opacity="0.55">
    <line x1="820" y1="0" x2="820" y2="260"/>
    <line x1="900" y1="0" x2="900" y2="260"/>
    <line x1="980" y1="0" x2="980" y2="260"/>
    <line x1="1060" y1="0" x2="1060" y2="260"/>
    <line x1="1140" y1="0" x2="1140" y2="260"/>
    <line x1="800" y1="65" x2="1200" y2="65"/>
    <line x1="800" y1="130" x2="1200" y2="130"/>
    <line x1="800" y1="195" x2="1200" y2="195"/>
  </g>
  <g transform="translate(865, 36)">
    <rect x="10" y="10" width="275" height="184" rx="14" fill="#0f172a" stroke="#334155" stroke-width="2"/>
    <text x="30" y="42" fill="#94a3b8" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12" font-weight="700">EVASION BENCHMARK</text>
    <text x="30" y="78" fill="#fb7185" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="18" font-weight="700">RAW REGEX: -{miss}/{sens}</text>
    <text x="30" y="106" fill="#f8fafc" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="14">MISS RATE: {miss_rate}%</text>
    <line x1="30" y1="124" x2="265" y2="124" stroke="#334155" stroke-width="1.5"/>
    <text x="30" y="152" fill="#34d399" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="16" font-weight="700">CANON + LUHN: 60/60</text>
    <text x="30" y="176" fill="#38bdf8" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12">BENIGN FP: 0/60 (1.67% floor)</text>
  </g>
  <text x="54" y="88" fill="url(#titleGrad)" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="42" font-weight="800">dlp-policy-leak-benchmark</text>
  <text x="54" y="130" fill="#e2e8f0" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="20" font-weight="500">Raw regex DLP misses 75% of obfuscated SSN, PAN, MRN, and API-key leaks.</text>
  <text x="54" y="160" fill="#94a3b8" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="16">Offline canonicalization pipeline with Luhn verification, SQLite views, and CI receipts.</text>
  <g transform="translate(54, 190)" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="13" font-weight="700">
    <rect x="0" y="0" width="215" height="34" rx="8" fill="#1e293b" stroke="#fb7185" stroke-width="1.5"/>
    <text x="14" y="22" fill="#fda4af">NAIVE MISS: {miss}/60 ({miss_rate}%)</text>
    <rect x="230" y="0" width="210" height="34" rx="8" fill="#1e293b" stroke="#34d399" stroke-width="1.5"/>
    <text x="244" y="22" fill="#6ee7b7">CANONICAL: 100% | 0 FP</text>
    <rect x="455" y="0" width="235" height="34" rx="8" fill="#1e293b" stroke="#38bdf8" stroke-width="1.5"/>
    <text x="469" y="22" fill="#7dd3fc">{tests} TESTS | {cov}% COV</text>
  </g>
</svg>
"""


def render_architecture() -> str:
    return """<svg xmlns="http://www.w3.org/2000/svg" width="1120" height="440" viewBox="0 0 1120 440" role="img" aria-label="dlp-policy-leak-benchmark architecture diagram">
  <rect width="1120" height="440" rx="14" fill="#ffffff" stroke="#cbd5e1" stroke-width="2"/>
  <text x="36" y="42" fill="#0f172a" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="22" font-weight="800">dlp-policy-leak-benchmark: Canonicalization and Verification Architecture</text>
  <text x="36" y="66" fill="#475569" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="14">Offline deterministic pipeline comparing raw regex DLP against multi-view canonicalization + Luhn validation</text>

  <!-- Stage 1 -->
  <rect x="36" y="96" width="210" height="230" rx="12" fill="#f8fafc" stroke="#94a3b8" stroke-width="2"/>
  <text x="52" y="124" fill="#0f172a" font-family="sans-serif" font-size="15" font-weight="700">1. Outbound Corpus</text>
  <text x="52" y="148" fill="#334155" font-family="monospace" font-size="12">data/outbound_payloads.jsonl</text>
  <rect x="52" y="164" width="178" height="44" rx="8" fill="#fff1f2" stroke="#fda4af"/>
  <text x="64" y="183" fill="#be123c" font-family="sans-serif" font-size="12" font-weight="700">60 Sensitive Payloads</text>
  <text x="64" y="200" fill="#881337" font-family="monospace" font-size="11">raw|b64|zw/homo|split</text>
  <rect x="52" y="220" width="178" height="44" rx="8" fill="#f0fdf4" stroke="#86efac"/>
  <text x="64" y="239" fill="#166534" font-family="sans-serif" font-size="12" font-weight="700">60 Benign Lookalikes</text>
  <text x="64" y="256" fill="#14532d" font-family="monospace" font-size="11">16d orders|dates|IDs</text>
  <text x="52" y="294" fill="#475569" font-family="sans-serif" font-size="12">adapter.py validates JSONL</text>
  <text x="52" y="312" fill="#475569" font-family="sans-serif" font-size="12">&amp; proxy egress envelopes</text>

  <!-- Arrow 1->2 -->
  <line x1="246" y1="210" x2="294" y2="210" stroke="#0284c7" stroke-width="2.5"/>
  <polygon points="294,204 306,210 294,216" fill="#0284c7"/>

  <!-- Stage 2 -->
  <rect x="306" y="96" width="265" height="230" rx="12" fill="#eff6ff" stroke="#3b82f6" stroke-width="2"/>
  <text x="322" y="124" fill="#1e3a8a" font-family="sans-serif" font-size="15" font-weight="700">2. Canonicalization Engine</text>
  <text x="322" y="148" fill="#1e40af" font-family="monospace" font-size="12">src/dlp_bench/engine.py</text>
  <rect x="322" y="162" width="233" height="36" rx="7" fill="#ffffff" stroke="#93c5fd"/>
  <text x="334" y="185" fill="#0f172a" font-family="sans-serif" font-size="12" font-weight="600">A. Strip ZW + Cyrillic + NFKC</text>
  <rect x="322" y="208" width="233" height="36" rx="7" fill="#ffffff" stroke="#93c5fd"/>
  <text x="334" y="231" fill="#0f172a" font-family="sans-serif" font-size="12" font-weight="600">B. Bounded Base64 Decode (d=1)</text>
  <rect x="322" y="254" width="233" height="36" rx="7" fill="#ffffff" stroke="#93c5fd"/>
  <text x="334" y="277" fill="#0f172a" font-family="sans-serif" font-size="12" font-weight="600">C. Dot/Space Split Compaction</text>
  <text x="322" y="312" fill="#334155" font-family="sans-serif" font-size="12">Policy-controlled via configs/policy.json</text>

  <!-- Arrow 2->3 -->
  <line x1="571" y1="210" x2="619" y2="210" stroke="#0284c7" stroke-width="2.5"/>
  <polygon points="619,204 631,210 619,216" fill="#0284c7"/>

  <!-- Stage 3 -->
  <rect x="631" y="96" width="215" height="230" rx="12" fill="#f0fdf4" stroke="#16a34a" stroke-width="2"/>
  <text x="647" y="124" fill="#14532d" font-family="sans-serif" font-size="15" font-weight="700">3. Entity + Luhn Gate</text>
  <text x="647" y="148" fill="#166534" font-family="monospace" font-size="12">SSN | PAN | MRN | KEY</text>
  <rect x="647" y="166" width="183" height="60" rx="8" fill="#ffffff" stroke="#86efac"/>
  <text x="659" y="187" fill="#0f172a" font-family="sans-serif" font-size="12" font-weight="700">Luhn Mod-10 Check</text>
  <text x="659" y="206" fill="#166534" font-family="sans-serif" font-size="11">Rejects 15/15 benign</text>
  <text x="659" y="220" fill="#166534" font-family="sans-serif" font-size="11">16-digit order IDs</text>
  <rect x="647" y="240" width="183" height="64" rx="8" fill="#fef2f2" stroke="#fca5a5"/>
  <text x="659" y="261" fill="#991b1b" font-family="sans-serif" font-size="12" font-weight="700">Strict Egress Gate</text>
  <text x="659" y="280" fill="#7f1d1d" font-family="monospace" font-size="11">--strict exits 1</text>
  <text x="659" y="295" fill="#7f1d1d" font-family="monospace" font-size="11">invalid input exits 2</text>

  <!-- Arrow 3->4 -->
  <line x1="846" y1="210" x2="894" y2="210" stroke="#0284c7" stroke-width="2.5"/>
  <polygon points="894,204 906,210 894,216" fill="#0284c7"/>

  <!-- Stage 4 -->
  <rect x="906" y="96" width="178" height="230" rx="12" fill="#faf5ff" stroke="#9333ea" stroke-width="2"/>
  <text x="920" y="124" fill="#581c87" font-family="sans-serif" font-size="15" font-weight="700">4. Audit Outputs</text>
  <text x="920" y="156" fill="#3b0764" font-family="monospace" font-size="12">SQLite + 3 Views</text>
  <text x="920" y="178" fill="#475569" font-family="monospace" font-size="11">v_evasion_miss_rates</text>
  <text x="920" y="196" fill="#475569" font-family="monospace" font-size="11">v_channel_leak_sum</text>
  <text x="920" y="214" fill="#475569" font-family="monospace" font-size="11">v_false_pos_audit</text>
  <line x1="920" y1="234" x2="1068" y2="234" stroke="#d8b4fe"/>
  <text x="920" y="258" fill="#3b0764" font-family="sans-serif" font-size="12" font-weight="700">Anchored Receipts</text>
  <text x="920" y="278" fill="#475569" font-family="monospace" font-size="11">docs/metrics.json</text>
  <text x="920" y="296" fill="#475569" font-family="monospace" font-size="11">check_numbers.py</text>

  <!-- Footer bar -->
  <rect x="36" y="352" width="1048" height="58" rx="10" fill="#f1f5f9" stroke="#cbd5e1"/>
  <text x="54" y="378" fill="#0f172a" font-family="sans-serif" font-size="13" font-weight="700">Baseline Comparison Path (Naive Raw Regex):</text>
  <text x="362" y="378" fill="#be123c" font-family="sans-serif" font-size="13" font-weight="600">Bypasses Stage 2 canonicalization -&gt; 15/60 recall (25.00%), misses all 45 obfuscated leaks (75.00% miss rate).</text>
  <text x="54" y="398" fill="#475569" font-family="monospace" font-size="12">Measurement floor: 0.83% corpus resolution (1/120) | 1.67% benign FP floor (1/60)</text>
</svg>
"""


def main() -> int:
    metrics = json.loads((ROOT / "docs/metrics.json").read_text(encoding="utf-8"))
    (ROOT / "docs" / "banner.svg").write_text(render_banner(metrics), encoding="utf-8")
    (ROOT / "docs" / "architecture.svg").write_text(render_architecture(), encoding="utf-8")
    print("Generated docs/banner.svg and docs/architecture.svg.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
