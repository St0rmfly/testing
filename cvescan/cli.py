"""Komut satırı arayüzü.

Örnekler:
  python -m cvescan scan -i envanter.csv -c config.yaml --days 7            # son 7 gün; mailler onay kuyruğuna
  python -m cvescan scan -i envanter.csv -c config.yaml --since-last --no-prompt   # cron: onay sorma, kuyrukta beklet
  python -m cvescan outbox list|show|approve|reject [PARTI] -c config.yaml  # onay kuyruğu
  python -m cvescan scan -i envanter.csv -c config.yaml --mode product      # envanterdeki ürünlerin TÜM CVE'leri
  python -m cvescan scan ... --discover --active                            # canlı sürüm keşfi + PoC/şablon doğrulama
  python -m cvescan discover -i envanter.csv -c config.yaml -o guncel.csv   # sadece sürüm keşfi
  python -m cvescan inventory -i envanter.csv                               # CPE eşlemesini kontrol et
  python -m cvescan test-mail -c config.yaml --team sistem
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import active, config, discovery, inventory, matcher, notify, outbox, pipeline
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


def cmd_scan(args):
    cfg, aliases = _setup(args)
    res = pipeline.run_scan(cfg, aliases, args)
    findings, paths, batch, state, data_dir = (res["findings"], res["paths"], res["batch"], res["state"],
                                               res["data_dir"])
    print(f"\nRapor: {paths['html']}\n       {paths['csv']}\n       {paths['json']}")
    _print_summary(findings)
    if batch:
        print(f"\n{len(batch['teams'])} ekip için e-posta hazırlandı ve ONAY KUYRUĞUNA alındı (parti {batch['id']}).")
        print(outbox.describe(batch, details=False))
        if sys.stdin.isatty() and not args.no_prompt:
            for line in outbox.interactive_review(batch, cfg, data_dir, state):
                print(line)
        pending = [t for t, i in batch["teams"].items() if i["status"] == "pending"]
        if pending:
            c = args.config or "config.yaml"
            print(f"\nOnay bekleyen e-postalar: {', '.join(pending)}")
            print(f"  Önizleme : python -m cvescan outbox show {batch['id']} -c {c}   (veya web arayüzü)")
            print(f"  Onayla   : python -m cvescan outbox approve {batch['id']} -c {c} [--team EKIP]")
            print(f"  Reddet   : python -m cvescan outbox reject {batch['id']} -c {c}")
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
    msg["Subject"] = "[cvescan] SMTP test e-postası"
    msg["From"] = cfg["smtp"].get("from")
    msg["To"] = ", ".join(tc["emails"])
    msg.set_content(f"Bu bir test e-postasıdır. Ekip: {tc.get('name', args.team)}")
    print(f"Kime: {msg['To']}\nSMTP: {cfg['smtp'].get('host')}:{cfg['smtp'].get('port')}")
    if input("Test e-postası gönderilsin mi? Onay için 'GÖNDER' yazın: ").strip().upper() not in ("GÖNDER", "GONDER"):
        print("İptal edildi.")
        return 0
    for line in notify.deliver([(args.team, msg)], cfg):
        print(line)


def _outbox_batch(args, cfg):
    return outbox.load(Path(cfg["data_dir"]), args.batch)


def cmd_outbox(args):
    cfg, _ = _setup(args)
    data_dir = Path(cfg["data_dir"])
    if args.action == "list":
        batches = outbox.list_batches(data_dir)
        if not batches:
            print("Kuyrukta parti yok.")
        for b in batches:
            st = ", ".join(f"{t}:{outbox.STATUS_TR.get(i['status'], i['status'])}" for t, i in b["teams"].items())
            print(f"{b['id']}  {st}")
        return 0
    batch = _outbox_batch(args, cfg)
    if args.action == "show":
        print(outbox.describe(batch, args.team[0] if args.team else None))
        return 0
    if args.action == "reject":
        for line in outbox.reject(batch, args.team, data_dir, args.reason or ""):
            print(line)
        return 0
    # approve
    if args.team:
        for t in args.team:
            print(outbox.describe(batch, t, details=True))
    else:
        print(outbox.describe(batch, details=False))
    targets = [t for t, i in batch["teams"].items()
               if (not args.team or t in args.team) and i["status"] in ("pending", "failed")]
    if not targets:
        print("Onay bekleyen e-posta yok.")
        return 0
    print(f"\nGönderilecek ekipler: {', '.join(targets)}")
    if not args.yes:
        ans = input("Bu e-postaların gönderimini onaylıyor musunuz? Onay için 'GÖNDER' yazın: ").strip().upper()
        if ans not in ("GÖNDER", "GONDER"):
            print("Onay verilmedi; e-postalar kuyrukta bekliyor.")
            return 0
    state = State(data_dir / "state.db")
    for line in outbox.approve(batch, targets, cfg, data_dir, state):
        print(line)
    return 0


def cmd_ui(args):
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    from . import webui
    webui.serve(args.config, args.inventory, host=args.host, port=args.port, out_dir=args.out,
                tls_cert=args.tls_cert, tls_key=args.tls_key)
    return 0


def _utf8_console():
    # Windows'ta çıktı dosyaya yönlendirildiğinde (zamanlanmış görev) Türkçe/özel karakter hatası olmasın
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    _utf8_console()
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
    s.add_argument("--no-prompt", action="store_true",
                   help="Tarama sonunda onay sorma; e-postalar kuyrukta beklesin (cron için)")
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
    t.set_defaults(func=cmd_test_mail)

    u = sub.add_parser("ui", help="Web arayüzünü başlat")
    u.add_argument("-c", "--config")
    u.add_argument("-i", "--inventory", help="Başlangıç envanteri (arayüzden de yüklenebilir)")
    u.add_argument("--out", default="out")
    u.add_argument("--host", default="127.0.0.1", help="Dinlenecek adres (varsayılan yalnızca bu makine)")
    u.add_argument("--port", type=int, default=8765)
    u.add_argument("--tls-cert")
    u.add_argument("--tls-key")
    u.set_defaults(func=cmd_ui)

    o = sub.add_parser("outbox", help="Onay kuyruğundaki e-postaları listele / önizle / onayla / reddet")
    o.add_argument("action", choices=["list", "show", "approve", "reject"])
    o.add_argument("batch", nargs="?", default="last", help="Parti kimliği (varsayılan: son bekleyen)")
    o.add_argument("-c", "--config")
    o.add_argument("--team", action="append", help="Yalnızca bu ekip(ler)")
    o.add_argument("--yes", action="store_true", help="approve: 'GÖNDER' onay sorusunu atla (açık onay sayılır)")
    o.add_argument("--reason", help="reject: ret gerekçesi")
    o.set_defaults(func=cmd_outbox)

    args = p.parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
