from __future__ import annotations

from .banner import show_banner
from .colour_design_system import C, color, pause


def show_help():
    show_banner()
    print(color("""
  ╔══════════════════════════════════════════════════════════╗
  ║                    ODive — HELP                          ║
  ╠══════════════════════════════════════════════════════════╣
  ║                                                          ║
  ║  ┌─ MODULES                                              ║
  ║  │  1  Full LFI Scan   — all paths × encodings           ║
  ║  │  2  RFI Probe       — remote file inclusion test      ║
  ║  │  3  Log Poisoning   — inject + read via LFI           ║
  ║  │  4  Quick Probe     — single path + preview           ║
  ║  │  5  Path Browser    — view / export library           ║
  ║  │  6  Header LFI      — inject via HTTP headers         ║
  ║  │  7  Multi-Param     — auto-scan all query params      ║
  ║  │  8  Sandbox         — offline self-test (no network)  ║
  ║                                                          ║
  ║  ┌─ TRAVERSAL ENCODINGS (10 variants per depth)          ║
  ║  │  plain / url / double / null / dotdot / win / slash   ║
  ║  │  unicode  overlong UTF-8 (%c0%af)                     ║
  ║  │  mixed    mixed separators + partial encoding         ║
  ║  │  16bit    %u002e / %u002f IIS-style                   ║
  ║                                                          ║
  ║  ┌─ PHP WRAPPERS (14 entries)                            ║
  ║  │  php://filter  base64 / rot13 / zlib / iconv          ║
  ║  │  php://input   POST body execution                    ║
  ║  │  data://       inline PHP injection                   ║
  ║  │  expect://     OS command via expect                  ║
  ║  │  phar://  zip:// archive wrappers                     ║
  ║                                                          ║
  ║  ┌─ CONFIDENCE SCORING                                   ║
  ║  │  HIGH    keyword match (e.g. root:x:)                 ║
  ║  │  MEDIUM  base64 blob or size anomaly                  ║
  ║  │  LOW     generic file marker (<?php, #!/bin)          ║
  ║                                                          ║
  ║  ┌─ REQUIREMENTS                                         ║
  ║  │  pip install requests                                 ║
  ║                                                          ║
  ║  ┌─ OUTPUT  →  odive_reports/  (TXT + JSON)              ║
  ╚══════════════════════════════════════════════════════════╝
""", C.CYAN))
    pause()
