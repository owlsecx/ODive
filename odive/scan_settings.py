from __future__ import annotations

from .identity_constants import TOOL, VERSION

# Mutable runtime settings. The interactive actions use the defaults;
# the non-interactive CLI overrides these before launching a scan.

TIMEOUT          = 10               # per-request timeout (seconds)

MAX_TRAVERSE     = 12               # max ../ depth for the generators

UA               = f"Mozilla/5.0 ({TOOL}/{VERSION})"

VERIFY_TLS       = False            # pentest default; enable via --verify-tls

ALLOW_CLOUD_SSRF = False            # cloud-metadata RFI probes opt-in only
