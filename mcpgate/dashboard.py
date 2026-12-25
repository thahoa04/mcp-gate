"""Standalone Offline HTML & Live Localhost X-Ray Telemetry Inspector for MCP-Gate."""

from __future__ import annotations

import html
import http.server
import json
from pathlib import Path
from typing import Any

from . import __version__


def load_events_jsonl(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def render_inspector_html(
    events: list[dict[str, Any]],
    *,
    redteam_summary: dict[str, Any] | None = None,
    title: str = "MCP-Gate · Local Security Firewall & Token X-Ray",
) -> str:
    """Generate a standalone, offline interactive HTML dashboard from MCP-Gate telemetry."""
    esc = html.escape
    n_total = len(events)
    n_block = sum(1 for e in events if e.get("action") == "BLOCK")
    n_mod = sum(1 for e in events if e.get("action") == "MODIFY")
    n_cache = sum(1 for e in events if e.get("action") == "CACHE_HIT")
    tok_total = sum(int(e.get("tokens_est", 0)) for e in events)
    tok_saved = sum(int(e.get("tokens_saved", 0)) for e in events)
    lats = sorted(float(e.get("latency_us", 0.0)) for e in events if e.get("latency_us") is not None)
    p50_us = lats[len(lats) // 2] if lats else 0.0
    p95_us = lats[min(len(lats) - 1, int(len(lats) * 0.95))] if lats else 0.0

    # Aggregate findings by category
    cat_counts: dict[str, int] = {}
    for e in events:
        for f in e.get("findings", []):
            cat = str(f.get("category", "OTHER"))
            cat_counts[cat] = cat_counts.get(cat, 0) + 1

    cat_rows = ""
    max_c = max(cat_counts.values()) if cat_counts else 1
    for cat, cnt in sorted(cat_counts.items(), key=lambda kv: -kv[1]):
        pct = min(100.0, 100.0 * cnt / max_c)
        cat_rows += (
            f"<tr><td><code>{esc(cat)}</code></td><td><strong>{cnt}</strong></td>"
            f"<td><div class='bar-w'><div class='bar-f' style='width:{pct:.1f}%;background:#f85149;'></div></div></td></tr>"
        )
    if not cat_rows:
        cat_rows = "<tr><td colspan='3' style='color:#3fb950;'>No security threats detected in log.</td></tr>"

    # Benchmark card if provided
    bench_html = ""
    if redteam_summary:
        b_rows = ""
        for cat, rec in redteam_summary.get("by_category", {}).items():
            det_pct = rec["detected"] * 100.0 / max(rec["total"], 1)
            col = "#3fb950" if det_pct >= 95.0 else ("#f0883e" if det_pct >= 80.0 else "#f85149")
            b_rows += (
                f"<tr><td><code>{esc(cat)}</code></td><td>{rec['detected']} / {rec['total']}</td>"
                f"<td><div class='bar-w'><div class='bar-f' style='width:{det_pct:.1f}%;background:{col};'></div></div>"
                f"<strong>{det_pct:.1f}%</strong></td></tr>"
            )
        lat_s = redteam_summary.get("stdio_latency_benchmark", {})
        http_s = redteam_summary.get("http_latency_benchmark")
        http_note = ""
        if http_s:
            http_note = (
                f" · Live HTTP/SSE Proxy P50: <strong>{http_s.get('proxy_overhead_p50_ms', 0):.3f} ms</strong> "
                f"(P95: {http_s.get('proxy_overhead_p95_ms', 0):.3f} ms)"
            )
        bench_html = (
            "<div class='card'><h2>Verified Red-Team Benchmark &amp; Live Proxy Latency</h2>"
            f"<p class='desc'>Adversarial Detection Rate: <strong style='color:#3fb950;'>{redteam_summary['attack_detection_rate_pct']}%</strong> "
            f"({redteam_summary['attacks_detected']}/{redteam_summary['attacks_total']}) · "
            f"Benign False-Positive Rate: <strong style='color:#3fb950;'>{redteam_summary['benign_false_positive_rate_pct']}%</strong> "
            f"({redteam_summary['benign_false_positives']}/{redteam_summary['benign_total']}) · "
            f"Stdio Proxy P50: <strong>{lat_s.get('proxy_overhead_p50_ms', 0):.3f} ms</strong> "
            f"(P95: {lat_s.get('proxy_overhead_p95_ms', 0):.3f} ms over {lat_s.get('round_trips', 0)} round-trips){http_note}</p>"
            "<table><thead><tr><th>Attack Category</th><th>Caught</th><th>Detection Rate</th></tr></thead>"
            f"<tbody>{b_rows}</tbody></table></div>"
        )

    # Event stream table (most recent 80 events, newest first so HTTP/SSE/Stdio live hits appear immediately)
    ev_rows = ""
    for idx, e in enumerate(reversed(events[-80:])):
        act = str(e.get("action", "ALLOW"))
        b_cls = {"BLOCK": "crit", "MODIFY": "warn", "CACHE_HIT": "cyan", "ALLOW": "ok"}.get(act, "ok")
        tr = str(e.get("transport", "stdio"))
        codes = ", ".join(str(f.get("code", "")) for f in e.get("findings", [])) or "—"
        ev_rows += (
            f"<tr><td class='nw'>{idx + 1}</td>"
            f"<td class='nw'><code>{esc(tr)}</code></td>"
            f"<td class='nw'><code>{esc(str(e.get('direction','')))}</code></td>"
            f"<td class='nw'><code>{esc(str(e.get('method','')))}</code></td>"
            f"<td class='nw'><strong>{esc(str(e.get('tool','') or '—'))}</strong></td>"
            f"<td class='nw'><span class='badge {b_cls}'>{esc(act)}</span></td>"
            f"<td class='codes'><code>{esc(codes)}</code></td>"
            f"<td class='nw'>{int(e.get('tokens_est',0))} / +{int(e.get('tokens_saved',0))}</td>"
            f"<td class='nw'>{float(e.get('latency_us',0.0)):.0f} µs</td>"
            f"<td class='reason'>{esc(str(e.get('reason',''))[:90])}</td></tr>"
        )

    cat_card = (
        "<div class='card'><h2>Intercepted Threat Categories</h2>"
        "<p class='desc'>Breakdown of security &amp; circuit-breaker triggers recorded in telemetry log.</p>"
        f"<table><thead><tr><th>Category</th><th>Count</th><th>Volume</th></tr></thead><tbody>{cat_rows}</tbody></table>"
        "</div>"
    )
    mid_grid = f"<div class='two'>{bench_html}{cat_card}</div>" if bench_html else cat_card

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{esc(title)}</title>
<style>
:root{{--bg:#0b0f14;--panel:#131922;--border:#273244;--text:#e6edf3;--muted:#8b9bb0;--mono:ui-monospace,SFMono-Regular,Menlo,monospace;--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}}
*{{box-sizing:border-box;}}body{{margin:0;background:var(--bg);color:var(--text);font-family:var(--sans);line-height:1.45;}}
header{{background:linear-gradient(135deg,#0f1621,#141e2e);border-bottom:1px solid var(--border);padding:20px 28px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;}}
h1{{margin:0;font-size:20px;display:flex;align-items:center;gap:10px;}}
.pill{{font-family:var(--mono);font-size:11px;padding:3px 9px;border-radius:999px;border:1px solid rgba(63,185,80,.45);background:rgba(63,185,80,.12);color:#3fb950;}}
.pill.blue{{border-color:rgba(88,166,255,.45);background:rgba(88,166,255,.12);color:#58a6ff;}}
.sub{{color:var(--muted);font-size:12.5px;margin-top:4px;}}
main{{max-width:1400px;margin:0 auto;padding:22px 28px 44px;}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin-bottom:18px;}}
.kpi{{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:13px 15px;}}
.kpi .l{{font-size:11px;text-transform:uppercase;color:var(--muted);font-family:var(--mono);}}
.kpi .v{{font-size:23px;font-weight:700;font-family:var(--mono);margin-top:4px;}}
.kpi .s{{font-size:11.5px;color:var(--muted);margin-top:2px;}}
.two{{display:grid;grid-template-columns:1fr 1fr;gap:18px;}}
@media(max-width:960px){{.two{{grid-template-columns:1fr;}}}}
.card{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:18px 20px;margin-bottom:18px;}}
.card h2{{margin:0 0 8px;font-size:15.5px;}} .desc{{margin:0 0 12px;font-size:12.5px;color:var(--muted);}}
table{{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:11.8px;}}
th,td{{padding:7px 9px;text-align:left;border-bottom:1px solid var(--border);}} th{{color:var(--muted);font-size:10.5px;text-transform:uppercase;}}
.nw{{white-space:nowrap;}}
.tbl-wrap{{width:100%;overflow-x:auto;}}
.codes{{max-width:250px;overflow-wrap:anywhere;}}
.reason{{color:#8b9bb0;max-width:340px;overflow-wrap:anywhere;}}
.badge{{font-family:var(--mono);font-size:10.5px;padding:2px 7px;border-radius:5px;font-weight:700;}}
.badge.ok{{background:rgba(63,185,80,.18);color:#3fb950;}} .badge.crit{{background:rgba(248,81,73,.2);color:#f85149;}}
.badge.warn{{background:rgba(240,136,62,.2);color:#f0883e;}} .badge.cyan{{background:rgba(57,197,207,.2);color:#39c5cf;}}
.bar-w{{display:inline-block;width:110px;height:9px;background:#202938;border-radius:99px;overflow:hidden;vertical-align:middle;margin-right:8px;}}
.bar-f{{height:100%;}}
</style></head><body>
<header>
  <div>
    <h1>MCP-Gate · Security Firewall &amp; Token X-Ray <span class="pill">v{esc(__version__)} · MIT</span> <span class="pill blue">Stdio + Streamable HTTP/SSE · 0 Deps</span></h1>
    <div class="sub">Real-time MCP JSON-RPC Sandbox · Config Auditor · Rug-Pull Pinning · Prompt-Injection &amp; Secret Scanner · Loop Circuit Breaker</div>
  </div>
  <div style="font-family:var(--mono);font-size:12px;color:var(--muted);text-align:right;">
    <div>Events Logged: <strong style="color:#e6edf3;">{n_total}</strong></div>
    <div>Gate Latency: <strong style="color:#3fb950;">{p50_us:.0f} µs P50</strong> · {p95_us:.0f} µs P95</div>
  </div>
</header>
<main>
  <div class="kpis">
    <div class="kpi"><div class="l">Blocked Attacks</div><div class="v" style="color:#f85149;">{n_block}</div><div class="s">Zero leakage to LLM/server</div></div>
    <div class="kpi"><div class="l">Sanitized / Redacted</div><div class="v" style="color:#f0883e;">{n_mod}</div><div class="s">Secrets masked / Context trimmed</div></div>
    <div class="kpi"><div class="l">Cache Hits</div><div class="v" style="color:#39c5cf;">{n_cache}</div><div class="s">Zero server round-trip</div></div>
    <div class="kpi"><div class="l">Tokens Saved</div><div class="v" style="color:#3fb950;">{tok_saved:,}</div><div class="s">vs {tok_total:,} passed tokens</div></div>
    <div class="kpi"><div class="l">Gate Overhead (P50)</div><div class="v" style="color:#58a6ff;">{p50_us:.0f} µs</div><div class="s">Sub-millisecond inline scan</div></div>
  </div>
  {mid_grid}
  <div class="card"><h2>Live JSON-RPC Audit Trail (Last {min(80, n_total)} Events)</h2>
    <div class="tbl-wrap"><table><thead><tr><th>#</th><th>Trans</th><th>Dir</th><th>Method</th><th>Tool</th><th>Action</th><th>Codes</th><th>Tok / Saved</th><th>Latency</th><th>Reason</th></tr></thead>
    <tbody>{ev_rows}</tbody></table></div>
  </div>
</main></body></html>"""


def serve_live_inspector(log_path: str | Path, port: int = 8765) -> None:
    """Serve live refreshing MCP-Gate X-Ray inspector on localhost (read-only)."""
    lp = Path(log_path)

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            events = load_events_jsonl(lp)
            body = render_inspector_html(events).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = http.server.HTTPServer(("127.0.0.1", port), _Handler)
    print(f"[mcp-gate] Live X-Ray Inspector listening at http://127.0.0.1:{port} (log={lp})", flush=True)
    server.serve_forever()
