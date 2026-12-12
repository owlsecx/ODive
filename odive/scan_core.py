from __future__ import annotations

import concurrent.futures as cf
import threading
import time

from . import scan_settings
from .colour_design_system import (C, CONF_COL, SEV_COL, color, _info, _warn)
from .detection_engine import _detect
from .finding import Finding
from .http_engine import _cookie, _get, _post, _session
from .payload_generators import _gen_traversal, _gen_wrappers


def _scan_entries(url, param, method, entries,
                  encodings, wrappers, delay,
                  stop_evt, findings, lock,
                  print_lock, counter):
    inject = {
        "GET":    _get,
        "POST":   _post,
        "COOKIE": _cookie,
    }.get(method, _get)

    session  = _session()
    baseline = 0
    try:
        r0 = inject(session, url, param, "ODIVE_BASELINE_XxXx")
        if r0:
            baseline = len(r0.text)
    except Exception:
        pass

    for path, os_hint, kw, pdesc in entries:
        if stop_evt.is_set():
            break
        payloads = _gen_traversal(
            path, scan_settings.MAX_TRAVERSE, encodings)
        if wrappers:
            payloads += _gen_wrappers(path)
        found_this = False

        for pl, variant in payloads:
            if stop_evt.is_set() or found_this:
                break
            resp = inject(session, url, param, pl)
            with lock:
                counter["tested"] += 1
            confirmed, sev, conf, mkw, snip = \
                _detect(resp, kw, baseline)
            if not confirmed:
                continue

            f = Finding(
                url, method, param, pl,
                f"{pdesc} [{variant}]",
                path, mkw, sev, conf, snip)

            with lock:
                # One finding per unique path
                already = [x for x in findings
                           if x.path == path]
                if not already:
                    findings.append(f)
                    counter[sev] = counter.get(sev, 0) + 1

            sev_c  = SEV_COL.get(sev, C.DIM)
            conf_c = CONF_COL.get(conf, C.DIM)
            snip_l = snip.replace(
                "\r", "").replace("\n", " ")[:70]
            with print_lock:
                print(
                    f"\n  {color(f'[{sev}]', sev_c + C.BOLD)}"
                    f"  {color(path, C.YELLOW)}"
                    f"  {color(f'conf={conf}', conf_c)}")
                print(
                    f"    {color('param', C.DIM)}"
                    f"  {color(param, C.CYAN)}"
                    f"  {color(method, C.DIM)}")
                print(
                    f"    {color('kw', C.DIM)}"
                    f"  {color(mkw[:45], C.GREEN)}")
                print(
                    f"    {color('payload', C.DIM)}"
                    f"  {color(pl[:65], C.WHITE)}")
                if snip_l:
                    print(
                        f"    {color('▸', C.DIM)}"
                        f"  {color(snip_l, C.DIM)}")
            found_this = True

        if delay > 0:
            time.sleep(delay * 0.5)


def launch_scan(url, param, method, entries,
                encodings, wrappers, delay, threads):
    findings   = []
    lock       = threading.Lock()
    print_lock = threading.Lock()
    stop_evt   = threading.Event()
    counter    = {"tested": 0}

    _info(f"Target    : {color(url, C.WHITE)}")
    _info(f"Param     : {color(param, C.CYAN)}")
    _info(f"Method    : {color(method, C.YELLOW)}")
    _info(f"Paths     : {color(str(len(entries)), C.WHITE)}")
    _info(f"Encodings : {color(', '.join(encodings), C.DIM)}")
    _info(f"Wrappers  : "
          f"{color('yes' if wrappers else 'no', C.WHITE)}")
    print()

    # Progress thread
    def _prog():
        while not stop_evt.is_set():
            time.sleep(0.4)
            with lock:
                done = counter["tested"]
                high = counter.get("HIGH", 0)
                med  = counter.get("MEDIUM", 0)
                low  = counter.get("LOW", 0)
            est   = len(entries) * (scan_settings.MAX_TRAVERSE + 3)
            pct   = min(done / est * 100, 99) if est else 0
            bar_n = int(pct / 2)
            bar   = (color("█" * bar_n, C.YELLOW) +
                     color("░" * (50 - bar_n), C.DIM))
            with print_lock:
                print(
                    f"\r  [{bar}]"
                    f" {color(f'{pct:.0f}%', C.YELLOW)}"
                    f"  {color(f'H={high}', C.RED)}"
                    f"  {color(f'M={med}', C.ORANGE)}"
                    f"  {color(f'L={low}', C.YELLOW)}"
                    f"  {color(f't={done}', C.DIM)}"
                    f"   ",
                    end="", flush=True)

    prog_t = threading.Thread(target=_prog, daemon=True)
    prog_t.start()

    print(color("  ┌─ LIVE FINDINGS", C.YELLOW + C.BOLD))
    print()

    chunk_size = max(1, len(entries) // threads)
    chunks = [entries[i:i + chunk_size]
              for i in range(0, len(entries), chunk_size)]
    try:
        with cf.ThreadPoolExecutor(max_workers=threads) as ex:
            futs = [
                ex.submit(
                    _scan_entries, url, param,
                    method, ch, encodings,
                    wrappers, delay, stop_evt,
                    findings, lock, print_lock,
                    counter)
                for ch in chunks]
            for f in cf.as_completed(futs):
                try:
                    f.result()
                except Exception:
                    pass
    except KeyboardInterrupt:
        stop_evt.set()
        _warn("Scan interrupted.")

    stop_evt.set()
    prog_t.join(timeout=1.0)
    print("\r" + " " * 100 + "\r", end="")
    return findings
