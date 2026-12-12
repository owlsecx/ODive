from __future__ import annotations

from urllib.parse import (parse_qs, urlencode, urlparse, urlunparse)

from . import scan_settings
from .optional_deps import requests


def _session(custom_ua=None, extra_headers=None):
    s = requests.Session()
    s.headers.update({
        "User-Agent": custom_ua or scan_settings.UA,
        "Accept":     "*/*",
    })
    if extra_headers:
        s.headers.update(extra_headers)
    s.verify = scan_settings.VERIFY_TLS
    return s


def _get(session, url, param, payload):
    parsed = urlparse(url)
    qp     = parse_qs(parsed.query, keep_blank_values=True)
    qp[param] = [payload]
    nq     = urlencode(qp, doseq=True)
    req_url = urlunparse(parsed._replace(query=nq))
    try:
        return session.get(req_url,
                           timeout=scan_settings.TIMEOUT,
                           allow_redirects=True)
    except Exception:
        return None


def _post(session, url, param, payload):
    try:
        return session.post(url,
                            data={param: payload},
                            timeout=scan_settings.TIMEOUT,
                            allow_redirects=True)
    except Exception:
        return None


def _cookie(session, url, param, payload):
    try:
        return session.get(url,
                           timeout=scan_settings.TIMEOUT,
                           cookies={param: payload},
                           allow_redirects=True)
    except Exception:
        return None


def _header_inject(session, url, param, payload):
    """Inject payload into a named HTTP header (param = header name)."""
    try:
        return session.get(
            url, timeout=scan_settings.TIMEOUT, allow_redirects=True,
            headers={param: payload},
        )
    except Exception:
        return None
