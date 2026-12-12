from __future__ import annotations

import sys
import time

from .action_full_scan import action_scan
from .action_header_probe import action_header_scan
from .action_log_poisoning import action_log_poison
from .action_multiparam import action_multiparam
from .action_path_browser import action_paths
from .action_quick_probe import action_quick
from .action_rfi import action_rfi
from .action_sandbox import action_sandbox
from .banner import show_banner
from .colour_design_system import C, SEP, clear, color, _warn
from .help import show_help
from .identity_constants import DEV, SITE
from .optional_deps import HAVE_REQ


def main_menu():
    while True:
        show_banner()
        req_s = (color("✔ requests", C.GREEN)
                 if HAVE_REQ
                 else color("✘ pip install requests", C.RED))
        print(f"  {req_s}"); print()

        items = [
            ("1", "Full LFI Scan",
             "all paths × encodings × wrappers"),
            ("2", "RFI Probe",
             "remote file inclusion test"),
            ("3", "Log Poisoning",
             "inject via UA then read via LFI"),
            ("4", "Quick File Probe",
             "single path — preview content"),
            ("5", "Path Browser",
             "view / export built-in library"),
            ("6", "Header LFI Probe",
             "inject payload via HTTP headers"),
            ("7", "Multi-Param Auto",
             "scan every query parameter"),
            ("8", "Offline Sandbox",
             "self-test generators + detector"),
        ]
        for key, name, desc in items:
            print(
                f"  {color(f'[{key}]', C.YELLOW)}"
                f"  {color(name, C.WHITE):<24}"
                f"  {color(f'─ {desc}', C.DIM)}")

        print()
        print(
            f"  {color('[H]', C.CYAN)}"
            f"  {color('Help', C.CYAN)}"
            f"                        "
            f"{color('[X]', C.RED)}"
            f"  {color('Exit', C.RED)}")
        print(); print(SEP)

        choice = input(
            color("[»] Select: ", C.CYAN)
        ).strip().upper()

        if   choice == "1": action_scan()
        elif choice == "2": action_rfi()
        elif choice == "3": action_log_poison()
        elif choice == "4": action_quick()
        elif choice == "5": action_paths()
        elif choice == "6": action_header_scan()
        elif choice == "7": action_multiparam()
        elif choice == "8": action_sandbox()
        elif choice == "H": show_help()
        elif choice in ("X", "Q", "0"):
            clear()
            print(color(
                f"\n  [✔] ODive closed.  {DEV}  ·  {SITE}\n",
                C.CYAN))
            sys.exit(0)
        else:
            _warn("Invalid choice.")
            time.sleep(0.6)
