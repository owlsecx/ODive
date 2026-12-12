from __future__ import annotations

from .banner import show_banner
from .colour_design_system import C, SEP, color, pause, _ok
from .detection_engine import _detect
from .path_library import PATHS, PHP_WRAPPERS
from .payload_generators import _gen_traversal, _gen_wrappers


def action_sandbox():
    """Offline self-test — no network, validates payload gens + detectors."""
    show_banner()
    print(color("  ┌─ OFFLINE SANDBOX SELF-TEST", C.YELLOW + C.BOLD))
    print()
    ok_n = 0
    # Traversal generation
    pls = _gen_traversal("/etc/passwd", 3, ["plain", "url", "unicode", "16bit"])
    assert any("../etc/passwd" in p or p.endswith("etc/passwd") for p, _ in pls)
    _ok(f"Traversal generator: {len(pls)} payloads")
    ok_n += 1
    # Wrapper generation
    wps = _gen_wrappers("/etc/passwd")
    assert any("php://filter" in p for p, _ in wps)
    _ok(f"PHP wrapper generator: {len(wps)} payloads")
    ok_n += 1
    # Detector with fake response
    class Fake:
        text = "root:x:0:0:root:/root:/bin/bash\n"
        status_code = 200
    confirmed, sev, conf, kw, snip = _detect(Fake(), "root:x:", 10)
    assert confirmed and sev == "HIGH"
    _ok(f"Detector HIGH hit on /etc/passwd marker (kw={kw})")
    ok_n += 1
    # Path library integrity
    assert len(PATHS) >= 40
    _ok(f"Path library: {len(PATHS)} entries, {len(PHP_WRAPPERS)} wrappers")
    ok_n += 1
    # Encoding coverage
    names = {v for _, v in pls}
    _ok(f"Encoding variants present: {len(names)}")
    ok_n += 1
    print(); print(SEP)
    _ok(f"Sandbox passed ({ok_n}/5). No network used.")
    print(SEP)
    pause()
