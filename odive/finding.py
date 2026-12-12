from __future__ import annotations

from datetime import datetime


class Finding:
    def __init__(self, url, method, param, payload,
                 desc, path, keyword, severity,
                 confidence, snippet):
        self.url        = url
        self.method     = method
        self.param      = param
        self.payload    = payload
        self.desc       = desc
        self.path       = path
        self.keyword    = keyword
        self.severity   = severity
        self.confidence = confidence
        self.snippet    = snippet
        self.ts = datetime.now().strftime("%H:%M:%S")

    def to_dict(self):
        return {
            "ts": self.ts, "url": self.url,
            "method": self.method,
            "param": self.param,
            "payload": self.payload,
            "desc": self.desc, "path": self.path,
            "keyword": self.keyword,
            "severity": self.severity,
            "confidence": self.confidence,
            "snippet": self.snippet[:300],
        }
