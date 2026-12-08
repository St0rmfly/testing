"""CVE <-> envanter eşleştirme motoru ve önceliklendirme."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import cpe as CPE
from . import versions as V
from .inventory import Asset, Component
from .nvd import CVE

STATUS_TR = {
    "confirmed": "DOĞRULANDI (aktif test)",
    "vulnerable": "Etkileniyor (sürüm eşleşmesi)",
    "possible": "Olası (manuel doğrulama gerekli)",
    "not_detected": "Aktif testte tespit edilmedi",
}


@dataclass
class Finding:
    asset: Asset
    component: Component
    cve: CVE
    status: str  # vulnerable | possible | confirmed | not_detected
    reason: str = ""
    fix: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    priority: str = "P4"
    teams: list[str] = field(default_factory=list)

    @property
    def key(self):
        return (self.asset.asset_id, self.component.name.lower(), self.cve.id)

    def to_dict(self):
        c = self.cve
        return {
            "asset_id": self.asset.asset_id, "hostname": self.asset.hostname, "ip": self.asset.ip,
            "criticality": self.asset.criticality, "component": self.component.name,
            "version": self.component.version, "update": self.component.update,
            "component_source": self.component.source,
            "cve": c.id, "status": self.status, "status_tr": STATUS_TR.get(self.status, self.status),
            "priority": self.priority, "cvss": c.cvss, "severity": c.severity, "vector": c.vector,
            "kev": bool(c.kev), "kev_due_date": (c.kev or {}).get("dueDate"),
            "ransomware": (c.kev or {}).get("knownRansomwareCampaignUse"),
            "epss": c.epss, "poc_count": len(c.pocs), "pocs": [p["url"] for p in c.pocs[:3]],
            "fix": self.fix, "reason": self.reason, "evidence": self.evidence,
            "teams": self.teams, "published": c.published, "description": c.description,
            "nvd_url": c.url, "advisories": c.advisory_links(),
        }


def _combine(values, op):
    values = list(values)
    if not values:
        return False
    if op == "AND":
        if any(v is False for v in values):
            return False
        if any(v is None for v in values):
            return None
        return True
    if any(v is True for v in values):
        return True
    if any(v is None for v in values):
        return None
    return False


def _neg(v, negate):
    if not negate or v is None:
        return v
    return not v


def _eval_node(node, asset: Asset, hits: list):
    results = []
    for m in node.get("cpeMatch", []):
        if m.get("vulnerable", True):
            best = False
            for comp in asset.components:
                r = CPE.match_component(m, comp)
                if r is not False:
                    hits.append((comp, r, m))
                if r is True:
                    best = True
                elif r is None and best is False:
                    best = None
            results.append(best)
        else:
            # Platform ("running on/with") koşulu
            if any(CPE.match_platform(m, c) for c in asset.components):
                results.append(True)
            else:
                part = CPE.parse(m["criteria"])["part"]
                # Envanterde bu türde (ör. işletim sistemi) bileşen bildirilmemişse varsay
                results.append(False if asset.has_part(part) else True)
    return _neg(_combine(results, node.get("operator", "OR")), node.get("negate"))


def _eval_config(conf, asset):
    hits: list = []
    vals = [_eval_node(n, asset, hits) for n in conf.get("nodes", [])]
    return _neg(_combine(vals, conf.get("operator", "OR")), conf.get("negate")), hits


_BOUND_RE = re.compile(r"(before|prior to|earlier than|through|up to(?: and including)?|<=?)\s*"
                       r"(?:version\s*)?v?(\d+(?:\.\d+)+[a-z0-9.\-]*)", re.I)


def _text_fallback(cve: CVE, asset: Asset):
    """NVD'nin henüz CPE ile zenginleştirmediği (Awaiting Analysis) CVE'ler için açıklama
    metni üzerinden düşük güvenli eşleşme."""
    text = cve.description.lower()
    out = []
    for comp in asset.components:
        names = {comp.name.lower()} | {p.replace("_", " ") for _, p in comp.cpes}
        names = {n for n in names if len(n) >= 3}
        if not any(re.search(r"(?<![\w.])" + re.escape(n) + r"(?![\w])", text) for n in names):
            continue
        bounds = _BOUND_RE.findall(cve.description)
        if bounds and V.is_valid(comp.version):
            affected = False
            for kw, b in bounds:
                incl = kw.lower().startswith(("through", "up to", "<="))
                c = V.compare(comp.version, b)
                if c < 0 or (incl and c == 0):
                    affected = True
            if not affected:
                continue
            reason = ("NVD henüz CPE analizi yapmamış; açıklamadaki sürüm sınırlarına göre olası eşleşme ("
                      + ", ".join(f"{k} {b}" for k, b in bounds[:4]) + ")")
        else:
            reason = "NVD henüz CPE analizi yapmamış; ürün adı CVE açıklamasında geçiyor"
        out.append((comp, reason))
    return out


def match_cve(cve: CVE, asset: Asset) -> list[Finding]:
    findings: dict[str, Finding] = {}
    if cve.configurations:
        for conf in cve.configurations:
            res, hits = _eval_config(conf, asset)
            if res is False:
                continue
            for comp, r, m in hits:
                if r is False:
                    continue
                status = "vulnerable" if (res is True and r is True) else "possible"
                key = comp.name.lower()
                f = findings.get(key)
                if f is None or (f.status == "possible" and status == "vulnerable"):
                    reason = f"CPE eşleşmesi: {m['criteria']}"
                    rng = [f"{k}={m[k]}" for k in ("versionStartIncluding", "versionStartExcluding",
                                                   "versionEndIncluding", "versionEndExcluding") if m.get(k)]
                    if rng:
                        reason += " (" + ", ".join(rng) + ")"
                    if status == "possible":
                        reason += " — sürüm/update bilgisi eksik veya platform koşulu doğrulanamadı"
                    f = Finding(asset, comp, cve, status, reason, fix=[] if f is None else f.fix)
                    findings[key] = f
                hint = CPE.fix_hint(m)
                if hint and hint not in f.fix and r is not False:
                    f.fix.append(hint)
    else:
        for comp, reason in _text_fallback(cve, asset):
            findings.setdefault(comp.name.lower(), Finding(asset, comp, cve, "possible", reason))
    for f in findings.values():
        if f.component.note:
            f.evidence.append(f.component.note)
        if f.component.source != "envanter":
            f.evidence.append(f"Sürüm bilgisi aktif keşiften alındı ({f.component.source})")
    return list(findings.values())


def match_all(cves: list[CVE], assets: list[Asset]) -> list[Finding]:
    # Hızlı ön filtre: CVE'de geçen vendor:product çiftleri
    index: dict[tuple[str, str], list[Asset]] = {}
    for a in assets:
        for c in a.components:
            for vp in c.cpes:
                index.setdefault(vp, []).append(a)
    out = []
    for cve in cves:
        candidates: dict[str, Asset] = {}
        if cve.configurations:
            for conf in cve.configurations:
                for node in conf.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        if not m.get("vulnerable", True):
                            continue
                        p = CPE.parse(m["criteria"])
                        for a in index.get((p["vendor"], p["product"]), []):
                            candidates[a.asset_id] = a
        else:
            candidates = {a.asset_id: a for a in assets}
        for a in candidates.values():
            out.extend(match_cve(cve, a))
    return out


_ORDER = ["P1", "P2", "P3", "P4"]


def prioritize(f: Finding, cfg: dict | None = None):
    cfg = cfg or {}
    c = f.cve
    score = c.cvss or 0.0
    epss = c.epss or 0.0
    epss_hi = cfg.get("epss_high", 0.1)
    if f.status == "confirmed" or c.kev or (score >= 9.0 and (c.pocs or epss >= epss_hi)):
        p = "P1"
    elif score >= 7.0 or epss >= epss_hi or (c.pocs and score >= 5):
        p = "P2"
    elif score >= 4.0:
        p = "P3"
    elif c.cvss is None:
        p = "P3"  # NVD henüz puanlamamış: en az orta öncelikle incelenmeli
    else:
        p = "P4"
    idx = _ORDER.index(p)
    if f.asset.criticality in ("yuksek", "yüksek", "high", "kritik", "critical") and idx > 0:
        idx -= 1
    if f.status == "possible" and idx < 3 and not c.kev:
        idx += 1
    f.priority = _ORDER[idx]
    return f.priority


SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, "UNKNOWN": 0}
