"""Minimal HTTPS client using only stdlib urllib — no requests dependency."""
from __future__ import annotations
import gzip
import json
import ssl
import urllib.request
import urllib.error
from typing import Any, Optional

from .netutil import make_ssl_context

# Fallback only — every client passes its own context built from TLS_VERIFY / TLS_CA_FILE.
_DEFAULT_CTX = make_ssl_context(verify=False)


def post_json(
    url: str,
    body: Any,
    headers: dict | None = None,
    timeout: int = 30,
    context: Optional[ssl.SSLContext] = None,
) -> Any:
    """POST JSON to url, return parsed response body. Raises HTTPError on failures."""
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
        with urllib.request.urlopen(req, context=context or _DEFAULT_CTX, timeout=timeout) as resp:
            raw = resp.read()
            if resp.headers.get("Content-Encoding") == "gzip" or (raw[:2] == b"\x1f\x8b"):
                raw = gzip.decompress(raw)
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode(errors="replace")[:300]
        raise HTTPError(exc.code, body_text) from exc
    except urllib.error.URLError as exc:
        raise HTTPError(0, str(exc.reason)) from exc
    except (TimeoutError, OSError) as exc:
        raise HTTPError(0, str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise HTTPError(0, f"invalid JSON response: {exc}") from exc


class HTTPError(Exception):
    def __init__(self, status: int, body: str):
        self.status = status
        self.body = body
        super().__init__(f"HTTP {status}: {body[:120]}")
