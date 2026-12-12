from __future__ import annotations

import os
import sys


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"

    # Disable all codes when stdout is not a tty (piped/redirect)
    @classmethod
    def disable(cls):
        for attr in ("RED", "GREEN", "YELLOW", "CYAN", "WHITE",
                     "BOLD", "RESET", "MAGENTA", "BLUE",
                     "DIM", "ORANGE"):
            setattr(cls, attr, "")


if not sys.stdout.isatty():
    C.disable()


def color(t, c):  return c + str(t) + C.RESET


def clear():      os.system("cls" if os.name == "nt" else "clear")


def pause():
    try:
        input(color("\n[↩] Press Enter to return to main menu...",
                    C.YELLOW))
    except (EOFError, KeyboardInterrupt):
        pass


SEP  = color("─" * 62, C.CYAN)


SEP2 = color("═" * 62, C.YELLOW)


def _ok(m):   print(f"  {color('[✔]', C.GREEN)}  {m}")


def _warn(m): print(f"  {color('[!]', C.ORANGE)}  {m}")


def _err(m):  print(f"  {color('[✘]', C.RED)}  {m}")


def _info(m): print(f"  {color('[*]', C.CYAN)}  {m}")


def _hit(l, v, c=C.WHITE):
    print(color(f"  {l:<22}", C.DIM) + color(str(v), c))


# Severity / confidence → colour maps (presentation only)
SEV_COL = {
    "HIGH":   C.RED,
    "MEDIUM": C.ORANGE,
    "LOW":    C.YELLOW,
}

CONF_COL = {
    "HIGH":   C.RED,
    "MEDIUM": C.YELLOW,
    "LOW":    C.DIM,
}
