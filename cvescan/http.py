"""Basit HTTP istemcisi (yalnızca standart kütüphane; HTTPS_PROXY ortam değişkenine uyar)."""
from __future__ import annotations

import json
import logging
import ssl
import time
import urllib.error
import urllib.request

log = logging.getLogger("cvescan")
UA = "cvescan/1.0 (+envanter zafiyet taramasi)"


def _headers(msg) -> dict:
    out: dict = {}
    for k, v in (msg.items() if msg else []):
        out[k] = f"{out[k]}, {v}" if k in out else v
    return out


class HTTPError(Exception):
    def __init__(self, status, msg):
        super().__init__(f"HTTP {status}: {msg}")
        self.status = status


def request(url, method="GET", headers=None, data: bytes | None = None, timeout=60,
            verify_tls=True, retries=3, backoff=6.0, direct=False):
    """direct=True: proxy kullanmadan doğrudan bağlan (iç ağ hedefleri için)."""
    h = {"User-Agent": UA}
    h.update(headers or {})
    ctx = None
    if url.startswith("https") and not verify_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    last = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        try:
            handlers = [urllib.request.HTTPSHandler(context=ctx)] if ctx else []
            if direct:
                handlers.append(urllib.request.ProxyHandler({}))
            opener = urllib.request.build_opener(*handlers)
            with opener.open(req, timeout=timeout) as r:
                return r.status, _headers(r.headers), r.read()
        except urllib.error.HTTPError as e:
            body = e.read() if hasattr(e, "read") else b""
            if e.code in (403, 429, 500, 502, 503, 504) and attempt < retries:
                wait = backoff * (attempt + 1)
                log.warning("HTTP %s (%s) - %.0fs sonra tekrar denenecek", e.code, url.split("?")[0], wait)
                time.sleep(wait)
                last = e
                continue
            return e.code, _headers(e.headers), body
        except (urllib.error.URLError, TimeoutError, ConnectionError, ssl.SSLError) as e:
            last = e
            if attempt < retries:
                time.sleep(backoff * (attempt + 1))
                continue
    raise HTTPError(0, str(last))


def get_json(url, headers=None, timeout=60, retries=3, backoff=6.0):
    status, _, body = request(url, headers=headers, timeout=timeout, retries=retries, backoff=backoff)
    if status == 404:
        return None
    if status >= 400:
        raise HTTPError(status, body[:200].decode("utf-8", "replace"))
    return json.loads(body.decode("utf-8"))
