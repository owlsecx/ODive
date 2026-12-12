from __future__ import annotations

import time
from datetime import datetime
from urllib.parse import parse_qs, urlparse

from .banner import show_banner
from .colour_design_system import C, color, pause, _err, _info
from .input_helpers import _ask
from .optional_deps import HAVE_REQ
from .path_library import PATHS
from .report_writers import _print_summary, _save_report, _save_report_extra
from .scan_core import launch_scan


def action_multiparam():
    """Auto-discover query params and scan each for LFI."""
    show_banner()
    print(color("  ┌─ MULTI-PARAMETER AUTO SCAN", C.YELLOW + C.BOLD))
    print()
    if not HAVE_REQ:
        _err("pip install requests"); pause(); return
    url = _ask("Target URL (with query string)",
               "http://target.com/page.php?file=a&page=b&doc=c")
    params = list(parse_qs(urlparse(url).query, keep_blank_values=True).keys())
    if not params:
        extra = _ask("Comma-separated params (none in URL)",
                     "file,page,doc,path,include")
        params = [x.strip() for x in extra.split(",") if x.strip()]
    if not params:
        _err("No parameters."); pause(); return
    _info(f"Scanning params: {color(', '.join(params), C.CYAN)}")
    # Quick Linux core paths only for speed
    entries = [e for e in PATHS if e[1] == "linux"][:12]
    encodings = ["plain", "url", "double"]
    all_findings = []
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    t0 = time.time()
    for param in params:
        _info(f"── Param {color(param, C.YELLOW)} ──")
        findings = launch_scan(url, param, "GET", entries,
                               encodings, False, 0, 4)
        all_findings.extend(findings)
    elapsed = time.time() - t0
    _print_summary(all_findings, elapsed, url)
    if all_findings and _ask("Save report? (y/n)", "y").lower() == "y":
        _save_report(url, ",".join(params), "GET",
                     all_findings, elapsed, ts, "both")
        _save_report_extra(url, ",".join(params), "GET",
                           all_findings, elapsed, ts)
    pause()
