"""Bulguların ilgili ekiplere yönlendirilmesi ve e-posta ile iletilmesi."""
from __future__ import annotations

import csv
import fnmatch
import html
import io
import logging
import os
import smtplib
import ssl
from collections import defaultdict
from datetime import date, datetime, timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

from .mailtext import remediation_tr, risk_tr, severity_tr, summary_tr, vuln_type
from .matcher import STATUS_TR, Finding

log = logging.getLogger("cvescan")

PRIO_TR = {"P1": "ACİL (P1)", "P2": "Yüksek (P2)", "P3": "Orta (P3)", "P4": "Düşük (P4)"}
PRIO_SLA = {"P1": "48 saat", "P2": "7 gün", "P3": "30 gün", "P4": "90 gün"}
PRIO_SLA_DAYS = {"P1": 2, "P2": 7, "P3": 30, "P4": 90}
PRIO_COLOR = {"P1": "#b00020", "P2": "#e65100", "P3": "#b28900", "P4": "#546e7a"}


def _rule_matches(rule: dict, f: Finding) -> bool:
    """Kural alanları: category, product, tags, hostname, criticality, min_cvss, kev (glob destekli)."""
    a, c = f.asset, f.component
    for k, v in rule.items():
        vals = v if isinstance(v, list) else [v]
        vals = [str(x).lower() for x in vals]
        if k == "category":
            if not any(fnmatch.fnmatch(a.category, p) for p in vals):
                return False
        elif k == "product":
            names = {c.name.lower()} | {p for _, p in c.cpes} | {f"{v_}:{p}" for v_, p in c.cpes}
            if not any(fnmatch.fnmatch(n, p) for n in names for p in vals):
                return False
        elif k == "vendor":
            if not any(fnmatch.fnmatch(v_, p) for v_, _ in c.cpes for p in vals):
                return False
        elif k == "tags":
            if not set(vals) & set(a.tags):
                return False
        elif k == "hostname":
            if not any(fnmatch.fnmatch(a.hostname.lower(), p) for p in vals):
                return False
        elif k == "criticality":
            if a.criticality not in vals:
                return False
        elif k == "min_cvss":
            if (f.cve.cvss or 0) < float(v):
                return False
        elif k == "kev":
            if bool(f.cve.kev) != bool(v):
                return False
        elif k == "priority":
            if f.priority.lower() not in vals:
                return False
    return True


def route(findings: list[Finding], cfg: dict):
    teams_cfg = cfg.get("teams", {})
    rules = cfg.get("routing", [])
    default = cfg.get("default_team")
    for f in findings:
        teams = []
        if f.asset.team and f.asset.team in teams_cfg:
            teams.append(f.asset.team)
        elif f.asset.team:
            log.warning("Envanterdeki ekip '%s' config'te tanımlı değil (%s)", f.asset.team, f.asset.label())
        if not teams:
            for r in rules:
                if _rule_matches(r.get("match", {}), f):
                    teams.append(r["team"])
                    if not r.get("continue"):
                        break
        # her zaman bilgilendirilecek ekipler (ör. SOME / güvenlik ekibi)
        for r in cfg.get("always_notify", []):
            if _rule_matches(r.get("match", {}), f) and r["team"] not in teams:
                teams.append(r["team"])
        if not teams and default:
            teams.append(default)
        f.teams = [t for t in dict.fromkeys(teams) if t in teams_cfg]
    return findings


def _team_filter(f: Finding, team_cfg: dict) -> bool:
    from .matcher import SEV_RANK
    min_sev = team_cfg.get("min_severity")
    if min_sev and SEV_RANK.get(f.cve.severity, 0) < SEV_RANK.get(min_sev.upper(), 0) and not f.cve.kev:
        return False
    if not team_cfg.get("include_possible", True) and f.status == "possible":
        return False
    if f.status == "not_detected" and not team_cfg.get("include_not_detected", False):
        return False
    return True


def _esc(s):
    return html.escape(str(s if s is not None else ""))


TD = "border:1px solid #c9ced6;padding:6px 8px;vertical-align:top"
TH = TD + ";background:#1f3864;color:#fff;text-align:left;font-weight:600"
PRIO_BG = {"P1": "#fde7e9", "P2": "#fff1e0", "P3": "#fff9db", "P4": "#eef2f5"}

DEFAULT_MAIL = {
    "greeting": "Sayın {team} Yetkilileri,",
    "intro": ("{org} Bilgi Güvenliği birimi tarafından gerçekleştirilen periyodik zafiyet taraması sonucunda, "
              "sorumluluğunuzda bulunan sistemlerde aşağıda ayrıntıları sunulan güvenlik zafiyetleri tespit "
              "edilmiştir. Kurumumuz bilgi güvenliği politikaları gereği, söz konusu zafiyetlerin belirtilen hedef "
              "tarihlere kadar giderilmesini ve sonucun tarafımıza bildirilmesini rica ederiz."),
    "closing": "Bilgilerinize sunar, desteğiniz için teşekkür ederiz.",
    "regards": "Saygılarımızla,",
    "signature": "Bilgi Güvenliği Birimi",
    "contact": "",
    "confidentiality": ("Bu e-posta ve ekleri kuruma ait gizli bilgiler içermektedir. Zafiyet bilgileri yalnızca "
                        "ilgili sistem sorumlularıyla paylaşılmalı, kurum dışına iletilmemelidir."),
}


def mail_texts(cfg: dict) -> dict:
    m = dict(DEFAULT_MAIL)
    if cfg.get("signature"):
        m["signature"] = cfg["signature"]
    m.update({k: v for k, v in (cfg.get("mail") or {}).items() if v is not None})
    return m


def sla_text(priority: str, cfg: dict) -> str:
    days = int((cfg.get("notify", {}).get("sla_days") or {}).get(priority, PRIO_SLA_DAYS[priority]))
    return "48 saat" if days == 2 else ("24 saat" if days == 1 else f"{days} gün")


def due_date(priority: str, cfg: dict, start: date | None = None) -> date:
    days = (cfg.get("notify", {}).get("sla_days") or {}).get(priority, PRIO_SLA_DAYS[priority])
    return (start or date.today()) + timedelta(days=int(days))


def _group_by_cve(findings):
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.cve.id, []).append(f)
    return groups


def render_html(team_name: str, findings: list[Finding], cfg: dict) -> str:
    t = mail_texts(cfg)
    org = cfg.get("organization", "Kurum")
    fmt = {"team": team_name, "org": org}
    counts = defaultdict(int)
    for f in findings:
        counts[f.priority] += 1

    # --- Özet tablosu
    summary_rows = "".join(
        f"<tr style='background:{PRIO_BG[p]}'><td style='{TD}'><b style='color:{PRIO_COLOR[p]}'>{PRIO_TR[p]}</b></td>"
        f"<td style='{TD};text-align:center'>{counts[p]}</td><td style='{TD}'>{sla_text(p, cfg)}</td>"
        f"<td style='{TD}'>{due_date(p, cfg):%d.%m.%Y}</td></tr>"
        for p in ("P1", "P2", "P3", "P4") if counts[p])

    # --- Zafiyetli envanter tablosu
    inv_rows = []
    for i, f in enumerate(findings, 1):
        c = f.cve
        kev = " <b style='color:#b00020'>[KEV]</b>" if c.kev else ""
        inv_rows.append(
            f"<tr style='background:{PRIO_BG[f.priority]}'>"
            f"<td style='{TD};text-align:center'>{i}</td>"
            f"<td style='{TD}'><b>{_esc(f.asset.hostname or f.asset.asset_id)}</b></td>"
            f"<td style='{TD}'>{_esc(f.asset.ip)}</td>"
            f"<td style='{TD}'>{_esc(f.asset.criticality)}</td>"
            f"<td style='{TD}'>{_esc(f.component.name)}</td>"
            f"<td style='{TD}'>{_esc(f.component.version or '?')}{(' ' + _esc(f.component.update)) if f.component.update else ''}</td>"
            f"<td style='{TD}'><a href='{c.url}'>{c.id}</a>{kev}</td>"
            f"<td style='{TD}'>{_esc(c.cvss if c.cvss is not None else '-')} {_esc(severity_tr(c.severity))}</td>"
            f"<td style='{TD};color:{PRIO_COLOR[f.priority]}'><b>{f.priority}</b></td>"
            f"<td style='{TD}'>{_esc(STATUS_TR.get(f.status, f.status))}</td>"
            f"<td style='{TD}'>{_esc(', '.join(f.fix) or 'Üretici bülteni')}</td>"
            f"<td style='{TD}'>{due_date(f.priority, cfg):%d.%m.%Y}</td></tr>")
    inv_head = "".join(f"<th style='{TH}'>{h}</th>" for h in
                       ("#", "Sunucu / Varlık", "IP Adresi", "Kritiklik", "Bileşen", "Mevcut Sürüm", "CVE",
                        "CVSS", "Öncelik", "Durum", "Hedef Sürüm", "Son Tarih"))

    # --- Zafiyet detayları (CVE başına)
    details = []
    for n, (cid, fl) in enumerate(_group_by_cve(findings).items(), 1):
        c = fl[0].cve
        product = fl[0].component.name
        vtype, _ = vuln_type(c)
        fixes = list(dict.fromkeys(x for f in fl for x in f.fix))
        hosts = ", ".join(_esc(f"{f.asset.label()} ({f.component.display()})") for f in fl)
        steps = "".join(f"<li style='margin-bottom:4px'>{s}</li>" for s in remediation_tr(c, product, fixes))
        evidence = list(dict.fromkeys(e for f in fl for e in f.evidence))
        prio = min(f.priority for f in fl)
        ev_html = ("<tr><td style='" + TD + ";width:170px;background:#f4f6f9'><b>Tespit Kanıtı</b></td><td style='"
                   + TD + "'>" + "<br>".join(_esc(e) for e in evidence) + "</td></tr>") if evidence else ""
        details.append(f"""
<h3 style='font-size:15px;color:#1f3864;margin:22px 0 6px'>{n}. {c.id} — {_esc(vtype)} ({_esc(product)})
 <span style='color:{PRIO_COLOR[prio]};font-size:13px'>[{PRIO_TR[prio]}]</span></h3>
<table style='border-collapse:collapse;width:100%;font-size:13px'>
<tr><td style='{TD};width:170px;background:#f4f6f9'><b>Zafiyet Nedir?</b></td><td style='{TD}'>{summary_tr(c, product)}
 <br><span style='color:#666;font-size:12px'><i>Üretici/NVD açıklaması:</i> {_esc(c.description[:700])}</span></td></tr>
<tr><td style='{TD};background:#f4f6f9'><b>Risk</b></td><td style='{TD}'>{risk_tr(c, len(fl))}</td></tr>
<tr><td style='{TD};background:#f4f6f9'><b>Etkilenen Sistemler</b></td><td style='{TD}'>{hosts}</td></tr>
<tr><td style='{TD};background:#f4f6f9'><b>Çözüm / Kapatma Adımları</b></td><td style='{TD}'><ol style='margin:0;padding-left:18px'>{steps}</ol></td></tr>
{ev_html}
<tr><td style='{TD};background:#f4f6f9'><b>Hedef Kapatma Tarihi</b></td><td style='{TD}'><b>{due_date(prio, cfg):%d.%m.%Y}</b> ({sla_text(prio, cfg)})</td></tr>
<tr><td style='{TD};background:#f4f6f9'><b>Referans</b></td><td style='{TD}'><a href='{c.url}'>{c.url}</a></td></tr>
</table>""")

    possible_note = ""
    if any(f.status == "possible" for f in findings):
        possible_note = ("<li>Durumu <b>“Olası”</b> olarak belirtilen kayıtlarda envanterdeki sürüm/update bilgisi "
                         "zafiyeti kesinleştirmek için yeterli değildir. Bu sistemlerin güncel sürüm bilgisinin "
                         "doğrulanarak iletilmesini rica ederiz.</li>")
    contact = f"<br>{_esc(t['contact'])}" if t.get("contact") else ""
    return f"""<html><body style='font-family:Calibri,Segoe UI,Arial,sans-serif;font-size:14px;color:#222;line-height:1.45'>
<p>{_esc(t['greeting'].format(**fmt))}</p>
<p>{_esc(t['intro'].format(**fmt))}</p>

<h3 style='font-size:15px;color:#1f3864;margin:18px 0 6px'>Özet</h3>
<table style='border-collapse:collapse;font-size:13px'>
<tr><th style='{TH}'>Öncelik</th><th style='{TH}'>Bulgu Sayısı</th><th style='{TH}'>Kapatma Süresi</th><th style='{TH}'>Hedef Tarih</th></tr>
{summary_rows}
</table>

<h3 style='font-size:15px;color:#1f3864;margin:22px 0 6px'>Zafiyetli Envanter Listesi</h3>
<table style='border-collapse:collapse;font-size:12px;width:100%'>
<tr>{inv_head}</tr>
{''.join(inv_rows)}
</table>
<p style='font-size:12px;color:#555'>Aynı liste, ekteki CSV dosyasında Excel ile açılabilir biçimde de sunulmuştur.</p>

<h3 style='font-size:15px;color:#1f3864;margin:22px 0 6px'>Zafiyet Detayları, Riskler ve Çözüm Önerileri</h3>
{''.join(details)}

<h3 style='font-size:15px;color:#1f3864;margin:22px 0 6px'>Sizden Beklenen Aksiyonlar</h3>
<ol>
<li>Yukarıdaki zafiyetlerin, belirtilen hedef tarihlere kadar güncelleme/yama uygulanarak giderilmesi,</li>
<li>Yama hemen uygulanamıyorsa ilgili bölümde belirtilen geçici önlemlerin devreye alınması,</li>
<li>Kapatma işleminin ardından güncel sürüm bilgisinin bu e-postaya yanıt olarak iletilmesi,</li>
<li>Hedef tarihte kapatılamayacak zafiyetler için gerekçesiyle birlikte risk kabul / istisna talebinin iletilmesi.</li>
{possible_note}
</ol>

<p>{_esc(t['closing'])}</p>
<p>{_esc(t['regards'])}<br><b>{_esc(t['signature'])}</b>{contact}</p>
<hr style='border:none;border-top:1px solid #ddd'>
<p style='font-size:11px;color:#888'>{_esc(t['confidentiality'])}<br>
Bu bildirim, {datetime.now():%d.%m.%Y %H:%M} tarihinde gerçekleştirilen otomatik tarama sonucunda hazırlanmış ve
gönderim öncesinde Bilgi Güvenliği birimi tarafından onaylanmıştır.</p>
</body></html>"""


def render_text(team_name: str, findings: list[Finding], cfg: dict | None = None) -> str:
    cfg = cfg or {}
    t = mail_texts(cfg)
    fmt = {"team": team_name, "org": cfg.get("organization", "Kurum")}
    lines = [t["greeting"].format(**fmt), "", t["intro"].format(**fmt), "", "ZAFİYETLİ ENVANTER LİSTESİ", ""]
    for i, f in enumerate(findings, 1):
        lines.append(f"{i}. [{f.priority}] {f.asset.label()} ({f.asset.ip}) | {f.component.display()} | {f.cve.id} "
                     f"CVSS {f.cve.cvss if f.cve.cvss is not None else '-'} | {STATUS_TR.get(f.status)} | "
                     f"Hedef sürüm: {', '.join(f.fix) or 'üretici bülteni'} | Son tarih: "
                     f"{due_date(f.priority, cfg):%d.%m.%Y}{' | CISA KEV' if f.cve.kev else ''}")
    lines += ["", "Zafiyet detayları, risk değerlendirmesi ve çözüm adımları için e-postanın HTML görünümüne "
              "bakınız.", "", t["closing"], "", t["regards"], t["signature"]]
    return "\n".join(lines)


def findings_csv(findings: list[Finding]) -> bytes:
    buf = io.StringIO()
    cols = ["priority", "hostname", "ip", "component", "version", "update", "cve", "cvss", "severity",
            "status_tr", "kev", "kev_due_date", "epss", "poc_count", "fix", "nvd_url", "advisories", "reason"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore", delimiter=";")
    w.writeheader()
    for f in findings:
        d = f.to_dict()
        d["fix"] = ", ".join(d["fix"])
        d["advisories"] = " ".join(d["advisories"])
        w.writerow(d)
    return ("﻿" + buf.getvalue()).encode("utf-8")  # Excel uyumlu BOM


def build_messages(findings: list[Finding], cfg: dict, state=None, force=False):
    """Ekip başına EmailMessage listesi döndürür: [(team_id, msg, findings, reasons)]"""
    teams_cfg = cfg.get("teams", {})
    smtp = cfg.get("smtp", {})
    renotify = cfg.get("notify", {}).get("renotify_days", 14)
    by_team: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        for t in f.teams:
            tc = teams_cfg[t]
            if not _team_filter(f, tc):
                continue
            if state is not None and not force:
                ok, why = state.should_notify(f, t, renotify)
                if not ok:
                    continue
            by_team[t].append(f)
    out = []
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    for t, fl in by_team.items():
        fl.sort(key=lambda f: (order[f.priority], -(f.cve.cvss or 0), f.asset.label()))
        tc = teams_cfg[t]
        name = tc.get("name", t)
        p1 = sum(1 for f in fl if f.priority == "P1")
        prefix = cfg.get("notify", {}).get("subject_prefix", "[Zafiyet Bildirimi]")
        subject = f"{prefix} {name}: {len(fl)} bulgu" + (f", {p1} ACİL" if p1 else "") + \
                  f" - {datetime.now():%d.%m.%Y}"
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = smtp.get("from", "cvescan@localhost")
        msg["To"] = ", ".join(tc.get("emails", []))
        if tc.get("cc"):
            msg["Cc"] = ", ".join(tc["cc"])
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain=smtp.get("from", "x@cvescan").split("@")[-1])
        if p1:
            msg["X-Priority"] = "1"
            msg["Importance"] = "High"
        msg.set_content(render_text(name, fl, cfg))
        msg.add_alternative(render_html(name, fl, cfg), subtype="html")
        msg.add_attachment(findings_csv(fl), maintype="text", subtype="csv",
                           filename=f"zafiyetler_{t}_{datetime.now():%Y%m%d}.csv")
        out.append((t, msg, fl))
    return out


def deliver(messages, cfg: dict) -> list[str]:
    """E-postaları SMTP ile gönderir. Yalnızca onay akışından (outbox) çağrılır."""
    results = []
    server = None
    try:
        for team, msg in messages:
            if server is None:
                server = _connect(cfg.get("smtp", {}))
            server.send_message(msg)
            results.append(f"[GÖNDERİLDİ] {team}: {msg['To']}")
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:  # noqa: BLE001
                pass
    return results


def _connect(c: dict):
    host, port = c.get("host", "localhost"), int(c.get("port", 25))
    timeout = c.get("timeout", 30)
    if c.get("ssl"):
        s = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        s = smtplib.SMTP(host, port, timeout=timeout)
        if c.get("starttls", True):
            s.starttls(context=ssl.create_default_context())
    user = c.get("username")
    if user:
        pw = os.environ.get(c.get("password_env", "CVESCAN_SMTP_PASSWORD"), "")
        if not pw:
            raise RuntimeError(f"SMTP şifresi bulunamadı: {c.get('password_env', 'CVESCAN_SMTP_PASSWORD')} "
                               f"ortam değişkenini ayarlayın")
        s.login(user, pw)
    return s
