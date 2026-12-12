from __future__ import annotations

import sys

from .cli_non_interactive_mode import _cli
from .colour_design_system import C, clear, color
from .identity_constants import DEV, SITE
from .main_menu import main_menu


def main() -> None:
    # Any CLI flag -> non-interactive mode; otherwise the menu.
    if len(sys.argv) > 1:
        try:
            _cli()
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(0)
    else:
        try:
            main_menu()
        except EOFError:
            print(color(f"\n\n  [✔] ODive closed.  {DEV}  ·  {SITE}\n", C.CYAN))
        except KeyboardInterrupt:
            clear()
            print(color(
                f"\n  [!] ODive interrupted.  {DEV}  ·  {SITE}\n",
                C.YELLOW))
            sys.exit(0)


if __name__ == "__main__":
    main()
