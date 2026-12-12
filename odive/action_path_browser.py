from __future__ import annotations

from datetime import datetime

from .banner import show_banner
from .colour_design_system import C, color, pause, _ok
from .identity_constants import DEV, REPORT_DIR, SITE, TOOL, VERSION
from .input_helpers import _ask
from .path_library import PATHS, PHP_WRAPPERS


def action_paths():
    show_banner()
    print(color("  ┌─ BUILT-IN PATH LIBRARY", C.YELLOW + C.BOLD))
    print()
    print(color(
        f"  {len(PATHS)} paths  ·  "
        f"7 traversal encodings  ·  "
        f"{len(PHP_WRAPPERS)} PHP wrappers",
        C.WHITE))
    print()

    by_os = {}
    for p, o, kw, d in PATHS:
        by_os.setdefault(o, []).append((p, kw, d))

    for os_name, entries in sorted(by_os.items()):
        print(color(
            f"  ┌─ {os_name.upper()} ({len(entries)})",
            C.YELLOW + C.BOLD))
        for p, kw, d in entries:
            kw_s = (color(f"  [{kw[:30]}]", C.DIM)
                    if kw else "")
            print(f"    {color(p, C.WHITE)}{kw_s}")
        print()

    print(color("  ┌─ PHP WRAPPERS", C.YELLOW + C.BOLD))
    for prefix, desc in PHP_WRAPPERS:
        print(f"    {color(prefix[:55], C.MAGENTA)}"
              f"  {color(desc, C.DIM)}")
    print()

    if _ask("Export path list? (y/n)", "n").lower() == "y":
        REPORT_DIR.mkdir(exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out   = REPORT_DIR / f"odive_paths_{stamp}.txt"
        lines = [
            f"# {TOOL} {VERSION}  ·  {DEV}  ·  {SITE}",
            f"# Total: {len(PATHS)}",
            f"# Wrappers: {len(PHP_WRAPPERS)}", ""]
        for p, o, kw, d in PATHS:
            lines.append(f"# [{o}] {d}")
            lines.append(p)
        lines += ["", "# ── PHP Wrappers ──"]
        for prefix, desc in PHP_WRAPPERS:
            lines.append(f"# {desc}")
            lines.append(prefix)
        out.write_text("\n".join(lines), encoding="utf-8")
        _ok(f"Exported → {out}")
    pause()
