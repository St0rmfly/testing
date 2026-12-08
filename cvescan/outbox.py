"""Onay kuyruğu: hazırlanan e-postalar onay verilmeden GÖNDERİLMEZ.

Tarama, ekip e-postalarını <data_dir>/outbox/<parti_id>/ altına kaydeder (manifest.json,
<ekip>.eml, <ekip>.html önizleme). Gönderim yalnızca:
  * etkileşimli terminalde tarama sonunda ekip ekip sorulan onayla, veya
  * `cvescan outbox approve <parti_id>` komutu ile
yapılır. Onaylayan kullanıcı ve zaman manifest'e kaydedilir.
"""
from __future__ import annotations

import getpass
import json
import logging
from datetime import datetime
from email import policy
from email.parser import BytesParser
from pathlib import Path

from . import notify

log = logging.getLogger("cvescan")

STATUS_TR = {"pending": "ONAY BEKLİYOR", "sent": "GÖNDERİLDİ", "rejected": "REDDEDİLDİ",
             "superseded": "YENİ PARTİYLE DEĞİŞTİRİLDİ", "failed": "GÖNDERİM HATASI"}


def _root(data_dir) -> Path:
    p = Path(data_dir) / "outbox"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _save(data_dir, batch):
    d = _root(data_dir) / batch["id"]
    (d / "manifest.json").write_text(json.dumps(batch, ensure_ascii=False, indent=2), "utf-8")


def _overall(batch) -> str:
    st = {t["status"] for t in batch["teams"].values()}
    if "pending" in st:
        return "pending" if st == {"pending"} else "partial"
    if st == {"sent"}:
        return "sent"
    return "closed"


def create_batch(messages, cfg: dict, data_dir, report: str | None = None) -> dict | None:
    if not messages:
        return None
    # Önceki onay bekleyen partiler yenisiyle değişir (yeni parti tüm bildirilmemiş bulguları içerir)
    for old in list_batches(data_dir):
        changed = False
        for t in old["teams"].values():
            if t["status"] == "pending":
                t["status"] = "superseded"
                changed = True
        if changed:
            old["status"] = _overall(old)
            _save(data_dir, old)
    base = datetime.now().strftime("%Y%m%d-%H%M%S")
    bid, n = base, 1
    while (_root(data_dir) / bid).exists():
        n += 1
        bid = f"{base}-{n}"
    d = (_root(data_dir) / bid).resolve()
    d.mkdir(parents=True)
    batch = {"id": bid, "created": datetime.now().isoformat(timespec="seconds"), "report": report,
             "status": "pending", "teams": {}}
    for team, msg, fl in messages:
        (d / f"{team}.eml").write_bytes(bytes(msg))
        html_part = msg.get_body(("html",))
        if html_part is not None:
            (d / f"{team}.html").write_text(html_part.get_content(), "utf-8")
        batch["teams"][team] = {
            "status": "pending", "name": cfg["teams"][team].get("name", team),
            "to": msg["To"], "cc": msg.get("Cc", ""), "subject": msg["Subject"],
            "count": len(fl), "p1": sum(1 for f in fl if f.priority == "P1"),
            "eml": f"{team}.eml", "preview": str(d / f"{team}.html"),
            "findings": [{"asset_id": f.asset.asset_id, "host": f.asset.label(), "ip": f.asset.ip,
                          "component": f.component.name.lower(), "component_display": f.component.display(),
                          "cve": f.cve.id, "cvss": f.cve.cvss, "kev": bool(f.cve.kev),
                          "priority": f.priority, "status": f.status} for f in fl],
        }
    _save(data_dir, batch)
    return batch


def list_batches(data_dir) -> list[dict]:
    out = []
    for m in sorted(_root(data_dir).glob("*/manifest.json")):
        try:
            out.append(json.loads(m.read_text("utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return out


def load(data_dir, bid: str) -> dict:
    batches = list_batches(data_dir)
    if bid in ("last", "son"):
        pend = [b for b in batches if any(t["status"] == "pending" for t in b["teams"].values())]
        if not pend:
            raise SystemExit("Onay bekleyen parti yok.")
        return pend[-1]
    for b in batches:
        if b["id"] == bid:
            return b
    raise SystemExit(f"Parti bulunamadı: {bid}")


def describe(batch: dict, team: str | None = None, details=True) -> str:
    lines = [f"Parti {batch['id']}  (oluşturma: {batch['created']})"]
    if batch.get("report"):
        lines.append(f"Rapor: {batch['report']}")
    for t, info in batch["teams"].items():
        if team and t != team:
            continue
        lines.append("")
        lines.append(f"── Ekip: {info['name']} ({t})  [{STATUS_TR.get(info['status'], info['status'])}]")
        lines.append(f"   Kime : {info['to']}" + (f"   Bilgi: {info['cc']}" if info.get("cc") else ""))
        lines.append(f"   Konu : {info['subject']}")
        lines.append(f"   Bulgu: {info['count']} (P1: {info['p1']})")
        lines.append(f"   Önizleme: {info['preview']}")
        if info.get("sent_at"):
            lines.append(f"   {info['status']} @ {info['sent_at']} ({info.get('approved_by', '')})")
        if details:
            for f in info["findings"]:
                lines.append(f"     - [{f['priority']}] {f['host']:<22} {f['component_display']:<28} {f['cve']:<16} "
                             f"CVSS {f['cvss'] if f['cvss'] is not None else '-':<4} {'KEV' if f['kev'] else ''}")
    return "\n".join(lines)


def _send_team(batch, team, cfg, data_dir, state) -> str:
    info = batch["teams"][team]
    d = _root(data_dir) / batch["id"]
    msg = BytesParser(policy=policy.default).parsebytes((d / info["eml"]).read_bytes())
    try:
        res = notify.deliver([(team, msg)], cfg)
    except Exception as e:  # noqa: BLE001
        info["status"] = "failed"
        info["error"] = str(e)
        _save(data_dir, batch)
        return f"[HATA] {team}: gönderilemedi: {e}"
    info["status"] = "sent"
    info["sent_at"] = datetime.now().isoformat(timespec="seconds")
    info["approved_by"] = getpass.getuser()
    if state is not None:
        for f in info["findings"]:
            state.mark_raw(f["asset_id"], f["component"], f["cve"], team, f["priority"], f["status"])
    batch["status"] = _overall(batch)
    _save(data_dir, batch)
    return res[0]


def approve(batch: dict, teams: list[str] | None, cfg: dict, data_dir, state) -> list[str]:
    out = []
    for t, info in batch["teams"].items():
        if teams and t not in teams:
            continue
        if info["status"] not in ("pending", "failed"):
            out.append(f"[ATLANDI] {t}: durum {STATUS_TR.get(info['status'], info['status'])}")
            continue
        out.append(_send_team(batch, t, cfg, data_dir, state))
    return out


def reject(batch: dict, teams: list[str] | None, data_dir, reason: str = "") -> list[str]:
    out = []
    for t, info in batch["teams"].items():
        if teams and t not in teams:
            continue
        if info["status"] == "pending":
            info["status"] = "rejected"
            info["sent_at"] = datetime.now().isoformat(timespec="seconds")
            info["approved_by"] = getpass.getuser()
            info["reason"] = reason
            out.append(f"[REDDEDİLDİ] {t}")
    batch["status"] = _overall(batch)
    _save(data_dir, batch)
    return out


def interactive_review(batch: dict, cfg: dict, data_dir, state, ask=input) -> list[str]:
    """Ekip ekip özet gösterip onay ister. Varsayılan yanıt 'beklet'tir (gönderim yapılmaz)."""
    results = []
    print("\n" + "=" * 78)
    print(" E-POSTA GÖNDERİM ONAYI — onay verilmeyen e-postalar gönderilmez, kuyrukta bekler")
    print("=" * 78)
    for t, info in batch["teams"].items():
        if info["status"] != "pending":
            continue
        print(describe(batch, t))
        while True:
            ans = ask(f"\n'{info['name']}' ekibine gönderilsin mi? "
                      "[e]vet / [h]ayır-beklet / [r]eddet / [t]ümünü beklet: ").strip().lower()
            if ans in ("e", "evet", "y", "yes"):
                confirm = ask(f"  Onaylıyor musunuz? {info['to']} adresine {info['count']} bulgu gönderilecek. "
                              "Onay için 'GÖNDER' yazın: ").strip()
                if confirm.upper() == "GÖNDER" or confirm.upper() == "GONDER":
                    results.append(_send_team(batch, t, cfg, data_dir, state))
                else:
                    results.append(f"[BEKLİYOR] {t}: onay metni girilmedi")
                break
            if ans in ("r", "reddet"):
                results += reject(batch, [t], data_dir, "etkileşimli ret")
                break
            if ans in ("t", "tümü", "tumu"):
                results.append("[BEKLİYOR] kalan ekipler")
                return results
            if ans in ("h", "hayır", "hayir", "n", ""):
                results.append(f"[BEKLİYOR] {t}")
                break
    return results
