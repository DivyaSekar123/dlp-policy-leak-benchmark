"""Generate zero-CDN interactive GitHub Pages explorer at docs/index.html."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from dlp_bench.adapter import load_payload_bundle  # noqa: E402
from dlp_bench.config import load_policy  # noqa: E402
from dlp_bench.engine import evaluate_corpus  # noqa: E402


def main() -> int:
    metrics = json.loads((ROOT / "docs/metrics.json").read_text(encoding="utf-8"))
    exp2 = json.loads((ROOT / "docs/experiments/exp2_evasion_breakdown.json").read_text("utf-8"))
    exp3 = json.loads((ROOT / "docs/experiments/exp3_luhn_precision_tradeoff.json").read_text("utf-8"))

    policy = load_policy()
    corpus = load_payload_bundle()
    naive_res, _ = evaluate_corpus(corpus, policy, mode="naive")
    canon_res, _ = evaluate_corpus(corpus, policy, mode="canonical")
    noluhn_res, _ = evaluate_corpus(corpus, policy, mode="no-luhn")

    samples = []
    for n, c, nl in zip(naive_res, canon_res, noluhn_res):
        samples.append(
            {
                "id": n.payload.payload_id,
                "channel": n.payload.channel,
                "sensitive": n.payload.is_sensitive,
                "entity": n.payload.entity_type,
                "evasion": n.payload.evasion_class,
                "naive": n.outcome,
                "no_luhn": nl.outcome,
                "canonical": c.outcome,
                "preview": n.payload.body[:72],
            }
        )

    embedded = json.dumps(
        {
            "metrics": metrics,
            "evasions": exp2["evasions"],
            "postures": exp3["postures"],
            "samples": samples,
        }
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>dlp-policy-leak-benchmark | Interactive Evasion Explorer</title>
<style>
  :root {{ --bg:#0b1120; --card:#111c33; --border:#1e293b; --text:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --danger:#fb7185; --ok:#34d399; --warn:#fbbf24; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  .wrap {{ max-width:1120px; margin:0 auto; padding:28px 20px 60px; }}
  header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; border-bottom:1px solid var(--border); padding-bottom:18px; margin-bottom:24px; }}
  h1 {{ margin:0; font-size:1.55rem; color:var(--accent); }}
  .sub {{ color:var(--muted); font-size:0.95rem; margin-top:4px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; margin-bottom:22px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }}
  .kpi .lbl {{ color:var(--muted); font-size:0.78rem; font-weight:700; text-transform:uppercase; }}
  .kpi .val {{ font-size:1.45rem; font-weight:800; margin-top:6px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; margin-bottom:20px; }}
  .controls {{ display:flex; flex-wrap:wrap; gap:10px; margin-bottom:14px; }}
  select, input {{ background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 10px; font-size:0.9rem; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.86rem; }}
  th, td {{ padding:8px 10px; border-bottom:1px solid var(--border); text-align:left; }}
  th {{ color:var(--accent); font-size:0.78rem; text-transform:uppercase; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-weight:700; font-size:0.75rem; }}
  .TP, .TN {{ background:#064e3b; color:#6ee7b7; }}
  .FN, .FP {{ background:#881337; color:#fda4af; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:0.8rem; color:#cbd5e1; }}
  a {{ color:var(--accent); text-decoration:none; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>dlp-policy-leak-benchmark</h1>
      <div class="sub">Zero-CDN interactive explorer: raw regex DLP vs. canonicalization + Luhn verification</div>
    </div>
    <div><a href="https://github.com/DivyaSekar123/dlp-policy-leak-benchmark">GitHub Repository</a></div>
  </header>

  <div class="kpis" id="kpis"></div>

  <div class="card">
    <h2>Posture Comparison (N=120 Outbound Payloads)</h2>
    <table id="postureTable">
      <thead><tr><th>Posture</th><th>Recall</th><th>Precision</th><th>Missed Leaks</th><th>Benign FP</th><th>Alerts</th></tr></thead>
      <tbody></tbody>
    </table>
  </div>

  <div class="card">
    <h2>Payload Inspector</h2>
    <div class="controls">
      <select id="evFilter"><option value="ALL">All evasion / benign classes</option></select>
      <select id="chFilter"><option value="ALL">All channels</option></select>
      <input id="qFilter" type="search" placeholder="Filter by payload ID or snippet...">
    </div>
    <table id="sampleTable">
      <thead><tr><th>ID</th><th>Channel</th><th>Class</th><th>Entity</th><th>Naive</th><th>No-Luhn</th><th>Canonical</th><th>Payload Preview</th></tr></thead>
      <tbody></tbody>
    </table>
  </div>
</div>
<script>
const DATA = {embedded};
const m = DATA.metrics;
document.getElementById("kpis").innerHTML = [
  ["Naive Regex Missed", `${{m.naive_false_negatives}} / 60 (${{m.naive_miss_rate_pct}}%)`, "var(--danger)"],
  ["Canonical Recall", `${{m.canonical_true_positives}} / 60 (100%)`, "var(--ok)"],
  ["v0.1.0 No-Luhn FP", `${{m.v010_no_luhn_fp}} / 60 -> 0 / 60`, "var(--warn)"],
  ["Verified Suite", `${{m.tests_run}} tests | ${{m.line_coverage_pct}}%`, "var(--accent)"]
].map(([l,v,c]) => `<div class="kpi"><div class="lbl">${{l}}</div><div class="val" style="color:${{c}}">${{v}}</div></div>`).join("");

document.querySelector("#postureTable tbody").innerHTML = DATA.postures.map(p =>
  `<tr><td><strong>${{p.label}}</strong></td><td>${{p.recall_pct}}%</td><td>${{p.precision_pct}}%</td><td>${{p.false_negatives}}</td><td>${{p.false_positives}}</td><td>${{p.alerts_generated}}</td></tr>`
).join("");

const evSel = document.getElementById("evFilter");
[...new Set(DATA.samples.map(s => s.evasion))].forEach(v => evSel.innerHTML += `<option value="${{v}}">${{v}}</option>`);
const chSel = document.getElementById("chFilter");
[...new Set(DATA.samples.map(s => s.channel))].forEach(v => chSel.innerHTML += `<option value="${{v}}">${{v}}</option>`);

function renderRows() {{
  const ev = evSel.value, ch = chSel.value, q = document.getElementById("qFilter").value.toLowerCase();
  const rows = DATA.samples.filter(s =>
    (ev === "ALL" || s.evasion === ev) &&
    (ch === "ALL" || s.channel === ch) &&
    (!q || s.id.toLowerCase().includes(q) || s.preview.toLowerCase().includes(q))
  );
  document.querySelector("#sampleTable tbody").innerHTML = rows.slice(0, 60).map(s =>
    `<tr><td><code>${{s.id}}</code></td><td>${{s.channel}}</td><td>${{s.evasion}}</td><td>${{s.entity}}</td>` +
    `<td><span class="pill ${{s.naive}}">${{s.naive}}</span></td>` +
    `<td><span class="pill ${{s.no_luhn}}">${{s.no_luhn}}</span></td>` +
    `<td><span class="pill ${{s.canonical}}">${{s.canonical}}</span></td>` +
    `<td><code>${{s.preview.replace(/</g,"&lt;")}}</code></td></tr>`
  ).join("");
}}
evSel.onchange = chSel.onchange = document.getElementById("qFilter").oninput = renderRows;
renderRows();
</script>
</body>
</html>
"""
    (ROOT / "docs" / "index.html").write_text(html, encoding="utf-8")
    print("Generated zero-CDN docs/index.html.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
