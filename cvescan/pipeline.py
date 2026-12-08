"""Tarama akışı: envanter -> (keşif) -> CVE -> eşleştirme -> zenginleştirme -> (aktif doğrulama)
-> önceliklendirme -> yönlendirme -> rapor -> e-posta onay kuyruğu.

CLI (cli.py) ve web arayüzü (webui.py) bu modülü kullanır.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import active, discovery, enrich, inventory, matcher, notify, nvd, outbox, report
from .state import State

log = logging.getLogger("cvescan")


@dataclass
class ScanOptions:
    inventory: str = ""
    out: str = "out"
    mode: str = "recent"
    days: int = 7
    since: str | None = None
    since_last: bool = False
    nvd_file: list[str] | None = None
    kev_file: str | None = None
    offline: bool = False
    no_poc: bool = False
    discover: bool = False
    active: bool = False
    min_severity: str | None = None
    include_possible: bool = True
    force: bool = False
    no_mail: bool = False
    extra: dict = field(default_factory=dict)


def _collect_cves(args, cfg, assets, state, data_dir) -> tuple[list, dict]:
    meta = {}
    if args.nvd_file:
        cves = []
        for f in args.nvd_file:
            cves += nvd.load_file(f)
        meta["kaynak"] = "dosya: " + ", ".join(args.nvd_file)
        return cves, meta
    key = os.environ.get(cfg["nvd"].get("api_key_env", "NVD_API_KEY"))
    if not key:
        log.warning("NVD API anahtarı yok: sorgular yavaş olacak (https://nvd.nist.gov/developers/request-an-api-key)")
    client = nvd.NVDClient(api_key=key)
    if args.mode == "product":
        seen, out = set(), {}
        for a in assets:
            for c in a.components:
                for v, p in c.cpes:
                    if (v, p) in seen:
                        continue
                    seen.add((v, p))
                    for cve in client.by_product(v, p):
                        out[cve.id] = cve
        meta["kaynak"] = f"NVD ürün sorgusu ({len(seen)} ürün)"
        return list(out.values()), meta
    end = datetime.now(timezone.utc)
    if args.since:
        start = datetime.fromisoformat(args.since).replace(tzinfo=timezone.utc)
    elif args.since_last and state.get_meta("last_scan"):
        start = datetime.fromisoformat(state.get_meta("last_scan")) - timedelta(hours=1)
    else:
        start = end - timedelta(days=args.days)
    cves = client.recent(start, end, by=cfg["nvd"].get("date_field", "lastMod"))
    meta["kaynak"] = f"NVD {cfg['nvd'].get('date_field', 'lastMod')} {start:%Y-%m-%d %H:%M} -> {end:%Y-%m-%d %H:%M} UTC"
    meta["_end"] = end.isoformat()
    meta["_start"] = start
    return cves, meta


def run_scan(cfg: dict, aliases: dict, args) -> dict:
    """Tarama akışı (CLI ve web arayüzü ortak). E-posta GÖNDERMEZ; yalnızca onay kuyruğuna alır."""
    data_dir = Path(cfg["data_dir"])
    state = State(data_dir / "state.db")
    cache = enrich.Cache(data_dir / "cache")
    assets = inventory.load(args.inventory, aliases)
    log.info("Envanter: %d varlık, %d bileşen", len(assets), sum(len(a.components) for a in assets))

    scope = active.Scope(cfg["active"].get("allowed_networks"), cfg["active"].get("allowed_hosts"))
    if args.discover:
        for line in discovery.discover(assets, aliases, scope=scope, timeout=cfg["active"]["timeout"],
                                       verify_tls=cfg["active"]["verify_tls"]):
            log.info(line)

    cves, meta = _collect_cves(args, cfg, assets, state, data_dir)
    log.info("Değerlendirilecek CVE sayısı: %d", len(cves))

    kev = enrich.load_kev(cache, path=args.kev_file, offline=args.offline)
    # Pencere içinde KEV kataloğuna yeni eklenen (eski) CVE'leri de değerlendir
    if "_start" in meta and kev and not args.offline:
        known = {c.id for c in cves}
        start = meta["_start"].date().isoformat()
        new_kev = [k for k, v in kev.items() if v.get("dateAdded", "") >= start and k not in known]
        if new_kev:
            log.info("KEV'e yeni eklenen %d CVE NVD'den çekiliyor", len(new_kev))
            client = nvd.NVDClient(api_key=os.environ.get(cfg["nvd"].get("api_key_env", "NVD_API_KEY")))
            for cid in new_kev:
                try:
                    c = client.by_id(cid)
                    if c:
                        cves.append(c)
                except Exception as e:  # noqa: BLE001
                    log.warning("%s alınamadı: %s", cid, e)

    findings = matcher.match_all(cves, assets)
    matched = {f.cve.id: f.cve for f in findings}
    log.info("Eşleşen: %d bulgu / %d farklı CVE", len(findings), len(matched))
    enrich.enrich(list(matched.values()), kev, cache, offline=args.offline, poc_lookup=not args.no_poc)

    if args.active:
        a = cfg["active"]
        nuc = active.Nuclei(a["nuclei"].get("binary", "nuclei"), a["nuclei"].get("templates_dir"))
        if not nuc.available:
            log.warning("nuclei veya şablon dizini bulunamadı; yalnızca Python kontrol eklentileri kullanılacak")
        plugins = active.load_plugins(a.get("checks_dir"))
        if not scope.networks and not scope.hosts:
            log.warning("active.allowed_networks boş: hiçbir hedef aktif olarak test edilmeyecek")
        for line in active.verify(findings, scope, nuc, plugins):
            log.info(line)

    for f in findings:
        matcher.prioritize(f, cfg.get("priority"))
    if args.min_severity:
        lim = matcher.SEV_RANK[args.min_severity.upper()]
        findings = [f for f in findings if matcher.SEV_RANK.get(f.cve.severity, 0) >= lim or f.cve.kev]
    if not args.include_possible:
        findings = [f for f in findings if f.status != "possible"]

    notify.route(findings, cfg)
    out_dir = Path(args.out)
    meta_pub = {k: v for k, v in meta.items() if not k.startswith("_")}
    meta_pub.update({"tarih": datetime.now().strftime("%d.%m.%Y %H:%M"), "envanter": str(args.inventory),
                     "varlık": len(assets), "değerlendirilen CVE": len(cves), "bulgu": len(findings)})
    paths = report.write(findings, out_dir, meta_pub)
    notify.route(findings, cfg)
    out_dir = Path(args.out)
    meta_pub = {k: v for k, v in meta.items() if not k.startswith("_")}
    meta_pub.update({"tarih": datetime.now().strftime("%d.%m.%Y %H:%M"), "envanter": str(args.inventory),
                     "varlık": len(assets), "değerlendirilen CVE": len(cves), "bulgu": len(findings)})
    paths = report.write(findings, out_dir, meta_pub)
    log.info("Rapor yazıldı: %s", paths["html"])

    batch = None
    if not args.no_mail:
        msgs = notify.build_messages(findings, cfg, state=state, force=args.force)
        if msgs:
            batch = outbox.create_batch(msgs, cfg, data_dir, report=paths["html"])
            log.info("%d ekip için e-posta ONAY KUYRUĞUNA alındı (parti %s)", len(msgs), batch["id"])
        else:
            log.info("Bildirilecek yeni bulgu yok (daha önce bildirilenler atlandı)")

    if "_end" in meta and not args.nvd_file:
        state.set_meta("last_scan", meta["_end"])
    unrouted = [f for f in findings if not f.teams]
    if unrouted:
        log.warning("%d bulgu hiçbir ekibe yönlendirilemedi (default_team / routing tanımlayın)", len(unrouted))
    return {"findings": findings, "assets": assets, "cves": cves, "paths": paths, "batch": batch,
            "meta": meta_pub, "state": state, "data_dir": data_dir}
