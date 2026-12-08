"""CVE zenginleştirme: CISA KEV (aktif istismar), FIRST EPSS (istismar olasılığı),
herkese açık PoC/exploit varlığı (nomi-sec/PoC-in-GitHub, GitHub arama).

Not: Bu modül PoC kodlarını İNDİRMEZ veya ÇALIŞTIRMAZ; yalnızca varlığını ve
bağlantılarını raporlar. Aktif doğrulama için active.py (nuclei şablonları /
kurum içinde gözden geçirilmiş kontrol eklentileri) kullanılır.
"""
from __future__ import annotations

import json
import logging
import os
import time
import urllib.parse
from pathlib import Path

from . import http

log = logging.getLogger("cvescan")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
POC_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
GH_SEARCH = "https://api.github.com/search/repositories"


class Cache:
    def __init__(self, directory: str | Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def get(self, name: str, max_age_h: float):
        p = self.dir / name
        if p.exists() and (time.time() - p.stat().st_mtime) < max_age_h * 3600:
            return json.loads(p.read_text("utf-8"))
        return None

    def put(self, name: str, data):
        (self.dir / name).write_text(json.dumps(data), "utf-8")


def load_kev(cache: Cache | None, path: str | None = None, offline=False) -> dict:
    data = None
    if path:
        data = json.loads(Path(path).read_text("utf-8"))
    elif cache:
        data = cache.get("kev.json", 12)
    if data is None and not offline:
        try:
            data = http.get_json(KEV_URL, timeout=60)
            if cache and data:
                cache.put("kev.json", data)
        except Exception as e:  # noqa: BLE001
            log.warning("CISA KEV indirilemedi: %s", e)
            if cache:
                stale = cache.dir / "kev.json"
                if stale.exists():
                    data = json.loads(stale.read_text("utf-8"))
    if not data:
        return {}
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}


def load_epss(cve_ids: list[str], offline=False) -> dict[str, tuple[float, float]]:
    out: dict[str, tuple[float, float]] = {}
    if offline or not cve_ids:
        return out
    ids = sorted(set(cve_ids))
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        url = EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(chunk)})
        try:
            data = http.get_json(url, timeout=60, retries=2, backoff=3) or {}
        except Exception as e:  # noqa: BLE001
            log.warning("EPSS sorgusu başarısız: %s", e)
            break
        for row in data.get("data", []):
            out[row["cve"]] = (float(row["epss"]), float(row.get("percentile", 0)))
    return out


def find_pocs(cve_id: str, cache: Cache | None = None, offline=False, github_token=None) -> list[dict]:
    key = f"poc_{cve_id}.json"
    if cache:
        hit = cache.get(key, 24)
        if hit is not None:
            return hit
    if offline:
        return []
    pocs: list[dict] = []
    year = cve_id.split("-")[1]
    try:
        data = http.get_json(POC_URL.format(year=year, cve=cve_id), timeout=30, retries=1, backoff=2)
        for r in data or []:
            pocs.append({"name": r.get("full_name"), "url": r.get("html_url"),
                         "stars": r.get("stargazers_count", 0), "source": "PoC-in-GitHub"})
    except Exception as e:  # noqa: BLE001
        log.debug("PoC-in-GitHub sorgusu başarısız (%s): %s", cve_id, e)
    if not pocs and github_token:
        try:
            url = GH_SEARCH + "?" + urllib.parse.urlencode({"q": f"{cve_id} in:name,description,readme",
                                                            "sort": "stars", "per_page": 10})
            data = http.get_json(url, headers={"Authorization": f"Bearer {github_token}",
                                               "Accept": "application/vnd.github+json"},
                                 timeout=30, retries=1, backoff=5) or {}
            for r in data.get("items", []):
                pocs.append({"name": r.get("full_name"), "url": r.get("html_url"),
                             "stars": r.get("stargazers_count", 0), "source": "GitHub arama"})
            time.sleep(2.1)  # GitHub arama limiti: 30/dk
        except Exception as e:  # noqa: BLE001
            log.debug("GitHub araması başarısız (%s): %s", cve_id, e)
    pocs.sort(key=lambda p: -(p.get("stars") or 0))
    pocs = pocs[:10]
    if cache:
        cache.put(key, pocs)
    return pocs


def enrich(cves, kev: dict, cache: Cache | None, offline=False, poc_lookup=True):
    epss = load_epss([c.id for c in cves], offline=offline)
    token = os.environ.get("GITHUB_TOKEN")
    for c in cves:
        c.kev = kev.get(c.id)
        if c.id in epss:
            c.epss, c.epss_percentile = epss[c.id]
        if poc_lookup:
            c.pocs = find_pocs(c.id, cache, offline=offline, github_token=token)
