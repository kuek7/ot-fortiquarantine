"""Minimal HTTPS client using only stdlib urllib — no requests dependency."""
from __future__ import annotations
import gzip
import json
import ssl
import urllib.request
import urllib.error
from typing import Any

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


def post_json(url: str, body: Any, headers: dict | None = None, timeout: int = 30) -> Any:
    """POST JSON to url, return parsed response body. Raises on HTTP errors."""
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        url, data=data,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "gzip, identity",
            **(headers or {}),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, context=_CTX, timeout=timeout) as resp:
            raw = resp.read()
            if resp.headers.get("Content-Encoding") == "gzip" or (raw[:2] == b"\x1f\x8b"):
                raw = gzip.decompress(raw)
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode(errors="replace")[:300]
        raise HTTPError(exc.code, body_text) from exc
    except urllib.error.URLError as exc:
        raise HTTPError(0, str(exc.reason)) from exc


class HTTPError(Exception):
    def __init__(self, status: int, body: str):
        self.status = status
        self.body = body
        super().__init__(f"HTTP {status}: {body[:120]}")
