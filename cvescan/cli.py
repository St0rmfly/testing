"""Komut satırı arayüzü.

Örnekler:
  python -m cvescan scan -i envanter.csv -c config.yaml --days 7            # son 7 günün CVE'leri, mail dry-run
  python -m cvescan scan -i envanter.csv -c config.yaml --since-last --send # son taramadan beri, mail gönder
  python -m cvescan scan -i envanter.csv -c config.yaml --mode product      # envanterdeki ürünlerin TÜM CVE'leri
  python -m cvescan scan ... --discover --active                            # canlı sürüm keşfi + PoC/şablon doğrulama
  python -m cvescan discover -i envanter.csv -c config.yaml -o guncel.csv   # sadece sürüm keşfi
  python -m cvescan inventory -i envanter.csv                               # CPE eşlemesini kontrol et
  python -m cvescan test-mail -c config.yaml --team sistem --send
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import active, config, discovery, enrich, inventory, matcher, notify, nvd, report
from .state import State

log = logging.getLogger("cvescan")


def _setup(args):
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    cfg = config.load(args.config)
    aliases = inventory.load_aliases(cfg.get("aliases"))
    return cfg, aliases


def _scope(cfg):
    a = cfg["active"]
    return active.Scope(a.get("allowed_networks"), a.get("allowed_hosts"))


def cmd_inventory(args):
    cfg, aliases = _setup(args)
    assets = inventory.load(args.inventory, aliases)
    for a in assets:
        print(f"{a.label()} [{a.ip}] ekip={a.team or '-'} kategori={a.category or '-'} kritiklik={a.criticality}")
        for c in a.components:
            cp = ", ".join(f"{v}:{p}" for v, p in c.cpes)
            print(f"   - {c.display():35s} -> {cp} (part={c.part or '?'})" + (f"  ⚠ {c.note}" if c.note else ""))
    print(f"\nToplam {len(assets)} varlık, {sum(len(a.components) for a in assets)} bileşen.")


def cmd_discover(args):
    cfg, aliases = _setup(args)
    assets = inventory.load(args.inventory, aliases)
    a = cfg["active"]
    for line in discovery.discover(assets, aliases, scope=_scope(cfg), timeout=a["timeout"],
                                   verify_tls=a["verify_tls"]):
        print(line)
    if args.output:
        inventory.write_csv(assets, args.output)
        print(f"Güncel envanter yazıldı: {args.output}")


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


def cmd_scan(args):
    cfg, aliases = _setup(args)
    data_dir = Path(cfg["data_dir"])
    state = State(data_dir / "state.db")
    cache = enrich.Cache(data_dir / "cache")
    assets = inventory.load(args.inventory, aliases)
    log.info("Envanter: %d varlık, %d bileşen", len(assets), sum(len(a.components) for a in assets))

    scope = _scope(cfg)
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
    print(f"\nRapor: {paths['html']}\n       {paths['csv']}\n       {paths['json']}")

    _print_summary(findings)

    if not args.no_mail:
        msgs = notify.build_messages(findings, cfg, state=state, force=args.force)
        if not msgs:
            print("\nBildirilecek yeni bulgu yok (daha önce bildirilenler atlandı).")
        for line in notify.send(msgs, cfg, dry_run=not args.send, out_dir=out_dir, state=state):
            print(line)
        if not args.send and msgs:
            print("(Mailler gönderilmedi; .eml olarak kaydedildi. Göndermek için --send ekleyin.)")

    if "_end" in meta and not args.nvd_file:
        state.set_meta("last_scan", meta["_end"])
    unrouted = [f for f in findings if not f.teams]
    if unrouted:
        print(f"\nUYARI: {len(unrouted)} bulgu hiçbir ekibe yönlendirilemedi (default_team / routing tanımlayın).")
    return 2 if any(f.priority == "P1" for f in findings) else (1 if findings else 0)


def _print_summary(findings):
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    print(f"\n{'ÖNC':4} {'VARLIK':18} {'BİLEŞEN':26} {'CVE':17} {'CVSS':5} {'KEV':4} {'PoC':4} DURUM")
    for f in sorted(findings, key=lambda f: (order[f.priority], -(f.cve.cvss or 0))):
        print(f"{f.priority:4} {f.asset.label()[:18]:18} {f.component.display()[:26]:26} {f.cve.id:17} "
              f"{str(f.cve.cvss or '-'):5} {'EVET' if f.cve.kev else '':4} {len(f.cve.pocs) or '':<4} "
              f"{matcher.STATUS_TR.get(f.status)} -> {','.join(f.teams) or '?'}")


def cmd_test_mail(args):
    cfg, aliases = _setup(args)
    from email.message import EmailMessage
    tc = cfg["teams"].get(args.team)
    if not tc:
        raise SystemExit(f"Ekip bulunamadı: {args.team}. Tanımlı ekipler: {', '.join(cfg['teams'])}")
    msg = EmailMessage()
    msg["Subject"] = "[cvescan] Test e-postası"
    msg["From"] = cfg["smtp"].get("from")
    msg["To"] = ", ".join(tc["emails"])
    msg.set_content(f"Bu bir test e-postasıdır. Ekip: {tc.get('name', args.team)}")
    for line in notify.send([(args.team, msg, [])], cfg, dry_run=not args.send, out_dir=args.out):
        print(line)


def main(argv=None):
    p = argparse.ArgumentParser(prog="cvescan", description="Envanter tabanlı CVE etki analizi ve ekip bildirimi")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, inv=True):
        if inv:
            sp.add_argument("-i", "--inventory", required=True, help="Envanter dosyası (CSV/JSON/YAML)")
        sp.add_argument("-c", "--config", help="Yapılandırma dosyası (YAML/JSON)")
        sp.add_argument("--out", default="out", help="Çıktı dizini (rapor ve .eml)")

    s = sub.add_parser("scan", help="CVE taraması yap, raporla ve ekiplere bildir")
    common(s)
    s.add_argument("--mode", choices=["recent", "product"], default="recent",
                   help="recent: yeni/güncellenen CVE'ler; product: envanter ürünlerinin tüm CVE'leri")
    s.add_argument("--days", type=int, default=7, help="recent modunda geriye dönük gün (varsayılan 7)")
    s.add_argument("--since", help="Başlangıç tarihi (YYYY-MM-DD)")
    s.add_argument("--since-last", action="store_true", help="Son başarılı taramadan bu yana")
    s.add_argument("--nvd-file", action="append", help="Çevrimdışı: NVD JSON dosyası (birden çok verilebilir)")
    s.add_argument("--kev-file", help="Çevrimdışı: CISA KEV JSON dosyası")
    s.add_argument("--offline", action="store_true", help="İnternetten zenginleştirme (KEV/EPSS/PoC) yapma")
    s.add_argument("--no-poc", action="store_true", help="PoC araması yapma")
    s.add_argument("--discover", action="store_true", help="Taramadan önce hedeflerden canlı sürüm keşfi yap")
    s.add_argument("--active", action="store_true", help="Eşleşen CVE'leri nuclei/kontrol eklentileriyle doğrula")
    s.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    s.add_argument("--include-possible", action=argparse.BooleanOptionalAction, default=True,
                   help="'Olası' bulguları dahil et (varsayılan: evet)")
    s.add_argument("--send", action="store_true", help="E-postaları gerçekten gönder (varsayılan: dry-run)")
    s.add_argument("--force", action="store_true", help="Daha önce bildirilen bulguları da gönder")
    s.add_argument("--no-mail", action="store_true", help="E-posta adımını atla")
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("discover", help="Hedeflerden canlı sürüm keşfi (HTTP başlıkları, vCenter/ESXi SDK)")
    common(d)
    d.add_argument("-o", "--output", help="Keşif sonuçlarıyla güncellenmiş envanter CSV")
    d.set_defaults(func=cmd_discover)

    iv = sub.add_parser("inventory", help="Envanteri ve CPE eşlemelerini göster")
    common(iv)
    iv.set_defaults(func=cmd_inventory)

    t = sub.add_parser("test-mail", help="SMTP ayarlarını test et")
    common(t, inv=False)
    t.add_argument("--team", required=True)
    t.add_argument("--send", action="store_true")
    t.set_defaults(func=cmd_test_mail)

    args = p.parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
