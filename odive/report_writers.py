from __future__ import annotations

import csv as _csv
import json
from datetime import datetime

from .colour_design_system import (C, CONF_COL, SEP2, SEV_COL,
                                    color, _hit, _ok, _warn)
from .detection_engine import _extract_lines
from .identity_constants import DEV, REPORT_DIR, SITE, TOOL, VERSION


def _print_summary(findings, elapsed, url):
    print(); print(SEP2)
    print(color("  ┌─ SCAN SUMMARY", C.YELLOW + C.BOLD))
    print()
    by_sev = {}
    for f in findings:
        by_sev.setdefault(f.severity, []).append(f)

    _hit("Target",   url[:55])
    _hit("Elapsed",  f"{elapsed:.2f}s")
    _hit("Findings", len(findings),
         C.RED if findings else C.GREEN)

    for sev in ("HIGH", "MEDIUM", "LOW"):
        n = len(by_sev.get(sev, []))
        if n:
            _hit(sev, n, SEV_COL.get(sev, C.DIM))

    if not findings:
        print()
        _ok("No LFI vulnerabilities confirmed.")
        _warn("Try more encodings or different params.")
    else:
        print()
        print(color("  ┌─ CONFIRMED FINDINGS", C.YELLOW + C.BOLD))
        for f in findings:
            sc = SEV_COL.get(f.severity, C.DIM)
            cc = CONF_COL.get(f.confidence, C.DIM)
            print(
                f"\n  {color(f'[{f.severity}]', sc + C.BOLD)}"
                f"  {color(f.ts, C.DIM)}"
                f"  {color(f'conf={f.confidence}', cc)}")
            _hit("Path",    f.path,    C.YELLOW)
            _hit("Param",   f.param,   C.CYAN)
            _hit("Keyword", f.keyword, C.GREEN)
            _hit("Payload",
                 (f.payload[:55] + "…"
                  if len(f.payload) > 55 else f.payload),
                 C.WHITE)
            if f.snippet:
                print()
                print(color(
                    "    ┌─ CONTENT PREVIEW (20 lines)", C.DIM))
                for line in _extract_lines(
                        f.snippet, 20).splitlines():
                    print(f"    {color(line, C.DIM)}")
    print(); print(SEP2)


def _save_report(url, param, method, findings,
                 elapsed, ts, fmt):
    REPORT_DIR.mkdir(exist_ok=True)
    stamp   = datetime.now().strftime("%Y%m%d_%H%M%S")
    saved   = []
    do_txt  = fmt in ("txt",  "both")
    do_json = fmt in ("json", "both")

    by_sev = {}
    for f in findings:
        by_sev.setdefault(f.severity, []).append(f)

    if do_txt:
        out = REPORT_DIR / f"odive_report_{stamp}.txt"
        lines = [
            f"{TOOL} {VERSION}  ·  {DEV}  ·  {SITE}",
            "=" * 62,
            f"Target   : {url}",
            f"Param    : {param}",
            f"Method   : {method}",
            f"Started  : {ts}",
            f"Elapsed  : {elapsed:.2f}s",
            f"Findings : {len(findings)}",
        ]
        for sev in ("HIGH", "MEDIUM", "LOW"):
            n = len(by_sev.get(sev, []))
            if n:
                lines.append(f"  {sev}: {n}")
        lines += ["=" * 62, ""]
        for sev in ("HIGH", "MEDIUM", "LOW"):
            grp = by_sev.get(sev, [])
            if not grp:
                continue
            lines += [
                f"\n── {sev} ({len(grp)}) " +
                "─" * (50 - len(sev)), ""]
            for f in grp:
                lines += [
                    f"  [{f.ts}]  conf={f.confidence}",
                    f"  Path     : {f.path}",
                    f"  Param    : {f.param}",
                    f"  Keyword  : {f.keyword}",
                    f"  Payload  : {f.payload}",
                    "  Preview  :"]
                for ln in f.snippet.splitlines()[:20]:
                    lines.append(f"    {ln}")
                lines.append("")
        lines += ["─" * 62,
                  f"{TOOL}  ·  {DEV}  ·  {SITE}"]
        out.write_text("\n".join(lines), encoding="utf-8")
        saved.append(str(out))

    if do_json:
        out = REPORT_DIR / f"odive_report_{stamp}.json"
        data = {
            "tool":    TOOL,
            "version": VERSION,
            "dev":     DEV,
            "site":    SITE,
            "target":  url,
            "param":   param,
            "method":  method,
            "started": ts,
            "elapsed": round(elapsed, 2),
            "total":   len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        out.write_text(
            json.dumps(data, indent=2), encoding="utf-8")
        saved.append(str(out))

    for p in saved:
        _ok(f"Saved → {p}")


def _save_report_extra(url, param, method, findings, elapsed, ts):
    """CSV + HTML exports (v2.0)."""
    REPORT_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    # CSV
    csv_path = REPORT_DIR / f"odive_report_{stamp}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = _csv.writer(fh)
        w.writerow(["severity", "confidence", "path", "param", "method",
                    "keyword", "payload", "snippet"])
        for f in findings:
            w.writerow([f.severity, f.confidence, f.path, f.param,
                        f.method, f.keyword, f.payload, f.snippet[:200]])
    _ok(f"Saved → {csv_path}")
    # HTML
    html_path = REPORT_DIR / f"odive_report_{stamp}.html"
    rows = []
    for f in findings:
        sn = (f.snippet or "").replace("<", "&lt;").replace(">", "&gt;")[:200]
        rows.append(
            f"<tr><td>{f.severity}</td><td>{f.confidence}</td>"
            f"<td><code>{f.path}</code></td><td>{f.param}</td>"
            f"<td><code>{f.payload[:80]}</code></td>"
            f"<td><pre>{sn}</pre></td></tr>")
    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>{TOOL} report</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0b1220;color:#e6edf3;padding:24px}}
h1{{color:#f0c674}} table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #30363d;padding:8px;vertical-align:top}}
th{{background:#161b22}} code,pre{{color:#7ee787;white-space:pre-wrap}}
</style></head><body>
<h1>{TOOL} {VERSION} — LFI Report</h1>
<p>Target: <code>{url}</code> · Param: {param} · Method: {method}<br>
Started: {ts} · Elapsed: {elapsed:.2f}s · Findings: {len(findings)}</p>
<table><tr><th>Sev</th><th>Conf</th><th>Path</th><th>Param</th><th>Payload</th><th>Snippet</th></tr>
{''.join(rows) or '<tr><td colspan="6">No findings</td></tr>'}
</table>
<footer><p>{DEV} · {SITE}</p></footer></body></html>"""
    html_path.write_text(html, encoding="utf-8")
    _ok(f"Saved → {html_path}")
