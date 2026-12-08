"""NIST NVD CVE API 2.0 istemcisi ve CVE kaydı ayrıştırma."""
from __future__ import annotations

import json
import logging
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import http

log = logging.getLogger("cvescan")
BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_WINDOW_DAYS = 120
PAGE = 2000


@dataclass
class CVE:
    id: str
    description: str = ""
    published: str = ""
    last_modified: str = ""
    status: str = ""
    cvss: float | None = None
    severity: str = "UNKNOWN"
    vector: str = ""
    cvss_version: str = ""
    cwes: list[str] = field(default_factory=list)
    configurations: list = field(default_factory=list)
    references: list[dict] = field(default_factory=list)
    # zenginleştirme
    kev: dict | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    pocs: list[dict] = field(default_factory=list)

    @property
    def url(self):
        return f"https://nvd.nist.gov/vuln/detail/{self.id}"

    def advisory_links(self, limit=4) -> list[str]:
        pref = [r["url"] for r in self.references
                if {"Patch", "Vendor Advisory", "Mitigation"} & set(r.get("tags", []))]
        return list(dict.fromkeys(pref))[:limit]


_METRIC_KEYS = [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                ("cvssMetricV2", "2.0")]


def parse_item(item: dict) -> CVE:
    c = item.get("cve", item)
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    cve = CVE(id=c["id"], description=desc, published=c.get("published", ""),
              last_modified=c.get("lastModified", ""), status=c.get("vulnStatus", ""),
              configurations=c.get("configurations", []) or [],
              references=c.get("references", []) or [])
    metrics = c.get("metrics", {}) or {}
    for key, ver in _METRIC_KEYS:
        lst = metrics.get(key) or []
        if not lst:
            continue
        m = next((x for x in lst if x.get("type") == "Primary"), lst[0])
        d = m.get("cvssData", {})
        cve.cvss = d.get("baseScore")
        cve.severity = (d.get("baseSeverity") or m.get("baseSeverity") or "UNKNOWN").upper()
        cve.vector = d.get("vectorString", "")
        cve.cvss_version = ver
        break
    for w in c.get("weaknesses", []) or []:
        for d in w.get("description", []):
            if d.get("value", "").startswith("CWE-"):
                cve.cwes.append(d["value"])
    return cve


def load_file(path: str | Path) -> list[CVE]:
    """NVD API yanıtı (vulnerabilities[]) veya CVE listesi içeren JSON dosyası."""
    data = json.loads(Path(path).read_text("utf-8"))
    items = data.get("vulnerabilities", data) if isinstance(data, dict) else data
    return [parse_item(i) for i in items]


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class NVDClient:
    def __init__(self, api_key: str | None = None, cache_dir: str | Path | None = None):
        self.api_key = api_key
        self.delay = 0.7 if api_key else 6.5  # NVD hız limiti: 50/30s anahtarlı, 5/30s anahtarsız
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self._last = 0.0

    def _get(self, params: dict) -> dict:
        wait = self._last + self.delay - time.time()
        if wait > 0:
            time.sleep(wait)
        url = BASE + "?" + urllib.parse.urlencode(params)
        headers = {"apiKey": self.api_key} if self.api_key else {}
        log.debug("NVD: %s", url)
        try:
            data = http.get_json(url, headers=headers, timeout=120, retries=4, backoff=8)
        finally:
            self._last = time.time()
        return data or {}

    def _paged(self, params: dict):
        start = 0
        while True:
            data = self._get({**params, "startIndex": start, "resultsPerPage": PAGE})
            vulns = data.get("vulnerabilities", [])
            for v in vulns:
                yield parse_item(v)
            total = data.get("totalResults", 0)
            start += len(vulns)
            if not vulns or start >= total:
                break

    def recent(self, start: datetime, end: datetime | None = None, by: str = "lastMod") -> list[CVE]:
        """Belirli tarih aralığında yayımlanan (pub) veya güncellenen (lastMod) CVE'ler."""
        end = end or datetime.now(timezone.utc)
        out: dict[str, CVE] = {}
        cur = start
        while cur < end:
            nxt = min(cur + timedelta(days=MAX_WINDOW_DAYS), end)
            log.info("NVD sorgulanıyor (%s): %s -> %s", by, cur.date(), nxt.date())
            for c in self._paged({f"{by}StartDate": _fmt(cur), f"{by}EndDate": _fmt(nxt)}):
                out[c.id] = c
            cur = nxt
        return list(out.values())

    def by_product(self, vendor: str, product: str, part: str = "*") -> list[CVE]:
        """Bir ürünü etkileyen tüm CVE'ler (taban/baseline taraması)."""
        vm = f"cpe:2.3:{part}:{vendor}:{product}"
        log.info("NVD ürün sorgusu: %s", vm)
        return list(self._paged({"virtualMatchString": vm}))

    def by_id(self, cve_id: str) -> CVE | None:
        data = self._get({"cveId": cve_id})
        v = data.get("vulnerabilities", [])
        return parse_item(v[0]) if v else None
