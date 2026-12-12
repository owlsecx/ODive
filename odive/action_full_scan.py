from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .banner import show_banner
from .colour_design_system import C, SEP, color, pause, _err, _hit, _info
from .input_helpers import _ask
from .optional_deps import HAVE_REQ
from .path_library import PATHS
from .report_writers import _print_summary, _save_report, _save_report_extra
from .scan_core import launch_scan


def action_scan():
    show_banner()
    print(color("  ┌─ LFI / PATH TRAVERSAL SCAN", C.YELLOW + C.BOLD))
    print()

    if not HAVE_REQ:
        _err("pip install requests"); pause(); return

    url = _ask("Target URL",
               "http://target.com/page.php?file=home.php")
    if not url:
        _err("No URL."); pause(); return

    auto = list(parse_qs(urlparse(url).query).keys())
    if auto:
        _info(f"Detected params: "
              f"{color(', '.join(auto), C.CYAN)}")
    param = _ask("Parameter", auto[0] if auto else "file")

    print()
    print(f"  {color('[1]', C.GREEN)} GET  "
          f"  {color('[2]', C.GREEN)} POST  "
          f"  {color('[3]', C.GREEN)} Cookie")
    method = {
        "1": "GET", "2": "POST", "3": "COOKIE"
    }.get(_ask("Method", "1"), "GET")

    # OS filter
    print()
    print(color("  ┌─ TARGET OS", C.YELLOW + C.BOLD))
    print(f"  {color('[1]', C.GREEN)} Linux  "
          f"  {color('[2]', C.GREEN)} Windows  "
          f"  {color('[3]', C.GREEN)} PHP/Web  "
          f"  {color('[4]', C.GREEN)} All")
    os_filter = {
        "1": ["linux"],
        "2": ["windows"],
        "3": ["php", "python", "java", "generic"],
        "4": None,
    }.get(_ask("OS", "4"), None)
    entries = [
        (p, o, kw, d)
        for p, o, kw, d in PATHS
        if os_filter is None or o in os_filter]

    # Encodings
    print()
    print(color("  ┌─ ENCODINGS", C.YELLOW + C.BOLD))
    all_enc = ["plain", "url", "double",
               "null", "dotdot", "win", "slash",
               "unicode", "mixed", "16bit"]
    print(f"  {color('[1]', C.GREEN)} All  "
          f"  {color('[2]', C.GREEN)} Plain only  "
          f"  {color('[3]', C.GREEN)} URL+Double  "
          f"  {color('[4]', C.GREEN)} Custom  "
          f"  {color('[5]', C.GREEN)} WAF-evasion")
    enc_ch = _ask("Encodings", "1")
    if   enc_ch == "2": encodings = ["plain"]
    elif enc_ch == "3": encodings = ["plain", "url", "double"]
    elif enc_ch == "5": encodings = ["plain", "url", "double", "unicode", "mixed", "16bit", "null"]
    elif enc_ch == "4":
        raw = _ask(
            "Names (plain,url,double,null,"
            "dotdot,win,slash,unicode,mixed,16bit)",
            "plain,url,dotdot,unicode")
        encodings = [e.strip() for e in
                     raw.split(",") if e.strip()]
    else:
        encodings = all_enc

    wrappers = _ask("PHP wrappers? (y/n)", "y").lower() == "y"

    # External paths
    ext = _ask("External paths file (Enter=skip)", "")
    if ext and Path(ext).exists():
        with open(ext, "r", encoding="utf-8",
                  errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    entries.append(
                        (line, "custom", "", "External"))

    # Settings
    print()
    print(color("  ┌─ SETTINGS", C.YELLOW + C.BOLD))
    try:
        delay   = float(_ask("Delay (s)", "0"))
        threads = int(_ask("Threads", "5"))
        delay   = max(0, min(delay, 10.0))
        threads = max(1, min(threads, 20))
    except ValueError:
        delay, threads = 0, 5

    # Summary
    print(); print(SEP)
    _hit("URL",       url[:55])
    _hit("Param",     param,  C.CYAN)
    _hit("Method",    method, C.YELLOW)
    _hit("Paths",     len(entries))
    _hit("Encodings", ", ".join(encodings))
    _hit("Wrappers",  "yes" if wrappers else "no")
    print(SEP); print()

    ts      = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    t_start = time.time()
    findings = launch_scan(
        url, param, method, entries,
        encodings, wrappers, delay, threads)
    elapsed = time.time() - t_start

    _print_summary(findings, elapsed, url)

    if findings:
        print()
        if _ask("Save report? (y/n)", "y").lower() == "y":
            fmt = _ask("Format (txt/json/both/all)", "all")
            if fmt == "all":
                _save_report(url, param, method,
                             findings, elapsed, ts, "both")
                _save_report_extra(url, param, method,
                                   findings, elapsed, ts)
            else:
                _save_report(url, param, method,
                             findings, elapsed, ts, fmt)
    pause()
