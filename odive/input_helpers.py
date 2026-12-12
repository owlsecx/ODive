from __future__ import annotations

from .colour_design_system import C, color


def _ask(prompt, default=""):
    suffix = color(f" [{default}]", C.DIM) if default else ""
    try:
        raw = input(color(f"[»] {prompt}", C.CYAN) +
                    suffix + color(": ", C.CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        raw = ""
    return raw if raw else default
