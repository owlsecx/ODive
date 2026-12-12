from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from urllib.parse import urlparse

from .colour_design_system import C, color
from .path_library import GLOBAL_KEYWORDS


def _detect(resp, path_kw, baseline=0):
    """
    Returns (confirmed, severity, confidence, keyword, snippet).
    confidence: HIGH / MEDIUM / LOW
    """
    if resp is None:
        return False, "", "", "", ""
    body = resp.text

    # HIGH confidence — specific keyword match
    if path_kw and path_kw.lower() in body.lower():
        idx  = body.lower().index(path_kw.lower())
        snip = body[max(0, idx - 30):
                    idx + len(path_kw) + 300].strip()
        return True, "HIGH", "HIGH", path_kw, snip

    # HIGH confidence — global keyword match
    for kw in GLOBAL_KEYWORDS:
        if kw.lower() in body.lower():
            idx  = body.lower().index(kw.lower())
            snip = body[max(0, idx - 20):
                        idx + len(kw) + 300].strip()
            return True, "HIGH", "HIGH", kw, snip

    # MEDIUM confidence — base64 blob (PHP wrapper)
    if re.search(r"[A-Za-z0-9+/]{300,}={0,2}", body):
        b64 = re.search(
            r"[A-Za-z0-9+/]{300,}={0,2}", body).group()
        snip = b64[:200]
        return True, "MEDIUM", "MEDIUM", "(base64 blob)", snip

    # MEDIUM confidence — size anomaly
    size = len(body)
    if baseline > 0 and \
       size > baseline + 800 and size > 1200:
        snip = body[:300].strip()
        return True, "MEDIUM", "MEDIUM", "(size anomaly)", snip

    # LOW confidence — generic file markers
    low_signals = [
        "<?php", "#!/bin/", "#!/usr/",
        "[global]", "[DEFAULT]",
        "-----BEGIN", "-----END",
    ]
    for sig in low_signals:
        if sig in body:
            idx  = body.index(sig)
            snip = body[idx:idx + 200].strip()
            return True, "LOW", "LOW", sig, snip

    return False, "", "", "", ""


def _extract_lines(snip, n=20):
    # Clean non-printable except tabs/newlines
    clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]",
                   " ", snip)
    lines = clean.splitlines()
    out   = "\n".join(lines[:n])
    if len(lines) > n:
        out += color(
            f"\n    … (+{len(lines) - n} more lines)",
            C.DIM)
    return out


def _body_hash(text: str) -> str:
    return hashlib.sha256(
        (text or "").encode("utf-8", "ignore")).hexdigest()[:16]


def _differential_score(resp, baseline_hash, baseline_len):
    """Extra signal: response diverged strongly from baseline."""
    if resp is None:
        return False, 0
    h = _body_hash(resp.text)
    size = len(resp.text or "")
    if h != baseline_hash and abs(size - baseline_len) > 400:
        return True, abs(size - baseline_len)
    return False, 0


def _is_private_url(url: str) -> bool:
    try:
        host = urlparse(url).hostname or ""
        if host in ("localhost", "metadata.google.internal"):
            return True
        ip = socket.getaddrinfo(host, None)[0][4][0]
        return (ipaddress.ip_address(ip).is_private or
                ipaddress.ip_address(ip).is_link_local)
    except Exception:
        return False
