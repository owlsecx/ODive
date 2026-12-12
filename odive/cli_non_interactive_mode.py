from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime
from urllib.parse import parse_qs, urlparse

from . import scan_settings
from .action_sandbox import action_sandbox
from .colour_design_system import _err
from .detection_engine import _detect
from .http_engine import _cookie, _get, _header_inject, _post, _session
from .identity_constants import TOOL, VERSION
from .optional_deps import HAVE_REQ
from .path_library import PATHS, RFI_CLOUD_URLS, RFI_SAFE_URLS
from .payload_generators import _gen_traversal
from .report_writers import _print_summary, _save_report, _save_report_extra
from .scan_core import launch_scan


def _cli():
    """Non-interactive CLI (v2.0)."""
    ap = argparse.ArgumentParser(
        prog="ODive",
        description=f"{TOOL} {VERSION} — LFI / RFI / Path Traversal Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  ODive --url 'http://t/page.php?file=x' --param file --quick /etc/passwd\n"
               "  ODive --url 'http://t/page.php?file=x' --param file --scan --os linux\n"
               "  ODive --sandbox\n",
    )
    ap.add_argument("--url", help="Target URL")
    ap.add_argument("--param", default="file", help="Injection parameter")
    ap.add_argument("--method", default="GET",
                    choices=["GET", "POST", "COOKIE", "HEADER"])
    ap.add_argument("--scan", action="store_true", help="Full LFI scan")
    ap.add_argument("--quick", metavar="PATH", help="Quick probe one path")
    ap.add_argument("--rfi", action="store_true", help="RFI probe")
    ap.add_argument("--multiparam", action="store_true",
                    help="Scan all query params")
    ap.add_argument("--sandbox", action="store_true",
                    help="Offline self-test (no network)")
    ap.add_argument("--os", default="all",
                    choices=["linux", "windows", "php", "all"])
    ap.add_argument("--encodings", default="plain,url,double",
                    help="Comma-separated encoding names")
    ap.add_argument("--wrappers", action="store_true")
    ap.add_argument("--threads", type=int, default=5)
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--timeout", type=int, default=scan_settings.TIMEOUT)
    ap.add_argument("--verify-tls", action="store_true",
                    help="Enable TLS certificate verification")
    ap.add_argument("--cloud-ssrf", action="store_true",
                    help="Allow cloud metadata RFI probes (opt-in)")
    ap.add_argument("--depth", type=int, default=scan_settings.MAX_TRAVERSE)
    ap.add_argument("--txt", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--csv", action="store_true")
    ap.add_argument("--html", action="store_true")
    ap.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    args = ap.parse_args()

    scan_settings.VERIFY_TLS = bool(args.verify_tls)
    scan_settings.ALLOW_CLOUD_SSRF = bool(args.cloud_ssrf)
    scan_settings.TIMEOUT = max(1, args.timeout)
    scan_settings.MAX_TRAVERSE = max(1, min(args.depth, 20))

    if args.sandbox:
        action_sandbox()
        return

    if not HAVE_REQ and not args.sandbox:
        _err("pip install requests"); sys.exit(2)

    if not args.url and not args.sandbox:
        ap.print_help(); sys.exit(1)

    encodings = [e.strip() for e in args.encodings.split(",") if e.strip()]
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if args.quick:
        session = _session()
        inject = {"GET": _get, "POST": _post, "COOKIE": _cookie,
                  "HEADER": _header_inject}.get(args.method, _get)
        payloads = _gen_traversal(args.quick, scan_settings.MAX_TRAVERSE, encodings)
        kw = next((p[2] for p in PATHS if p[0] == args.quick and p[2]), "")
        for pl, variant in payloads:
            resp = inject(session, args.url, args.param, pl)
            confirmed, sev, conf, mkw, snip = _detect(resp, kw, 0)
            if confirmed:
                print(f"[VULN] {sev}/{conf} {args.quick} via {variant}")
                print(f"  payload={pl[:80]}")
                print(f"  kw={mkw}")
                sys.exit(0)
        print("[ ] Not confirmed")
        sys.exit(1)

    if args.rfi:
        probes = list(RFI_SAFE_URLS)
        if scan_settings.ALLOW_CLOUD_SSRF:
            probes += list(RFI_CLOUD_URLS)
        session = _session()
        inject = _get if args.method == "GET" else _post
        hits = 0
        for u in probes:
            resp = inject(session, args.url, args.param, u)
            if resp and (u in resp.text or "ami-id" in resp.text.lower()
                         or "localhost" in resp.text.lower()):
                print(f"[VULN] RFI signal for {u}")
                hits += 1
        sys.exit(0 if hits else 1)

    os_map = {
        "linux": ["linux"],
        "windows": ["windows"],
        "php": ["php", "python", "java", "generic"],
        "all": None,
    }
    filt = os_map[args.os]
    entries = [(a, b, c, d) for a, b, c, d in PATHS
               if filt is None or b in filt]

    if args.multiparam:
        params = list(parse_qs(urlparse(args.url).query,
                               keep_blank_values=True).keys()) or [args.param]
        findings = []
        t0 = time.time()
        for param in params:
            findings.extend(launch_scan(
                args.url, param, args.method if args.method != "HEADER" else "GET",
                entries[:20], encodings, args.wrappers, args.delay,
                max(1, min(args.threads, 20))))
        elapsed = time.time() - t0
        _print_summary(findings, elapsed, args.url)
        fmt = "both" if (args.txt or args.json) else "both"
        if findings:
            _save_report(args.url, ",".join(params), args.method,
                         findings, elapsed, ts, fmt)
            _save_report_extra(args.url, ",".join(params), args.method,
                               findings, elapsed, ts)
        sys.exit(0 if findings else 1)

    if not args.scan and not args.quick and not args.rfi and not args.multiparam:
        # default to full scan when URL given
        args.scan = True

    if args.scan:
        t0 = time.time()
        method = args.method if args.method != "HEADER" else "GET"
        findings = launch_scan(
            args.url, args.param, method, entries, encodings,
            args.wrappers, args.delay, max(1, min(args.threads, 20)))
        elapsed = time.time() - t0
        _print_summary(findings, elapsed, args.url)
        if findings:
            _save_report(args.url, args.param, method, findings,
                         elapsed, ts, "both")
            _save_report_extra(args.url, args.param, method, findings,
                               elapsed, ts)
        sys.exit(0 if findings else 1)
