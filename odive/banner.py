from __future__ import annotations

from .colour_design_system import C, SEP, clear, color
from .identity_constants import VERSION

BANNER_ART = r"""
  ██████╗ ██████╗ ██╗██╗   ██╗███████╗
 ██╔═══██╗██╔══██╗██║██║   ██║██╔════╝
 ██║   ██║██║  ██║██║██║   ██║█████╗
 ██║   ██║██║  ██║██║╚██╗ ██╔╝██╔══╝
 ╚██████╔╝██████╔╝██║ ╚████╔╝ ███████╗
  ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝  ╚══════╝"""


def show_banner():
    clear()
    print(color(BANNER_ART, C.YELLOW))
    print(color("  ODive", C.YELLOW + C.BOLD) +
          color(f"  —  LFI / RFI / Path Traversal Scanner  {VERSION}",
                C.WHITE))
    print(color("  khaled.s.haddad", C.CYAN) +
          color("  ·  owlsec.org", C.CYAN))
    print(SEP)
