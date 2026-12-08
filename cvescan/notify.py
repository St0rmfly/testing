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
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

from .matcher import STATUS_TR, Finding

log = logging.getLogger("cvescan")

PRIO_TR = {"P1": "ACİL (P1)", "P2": "Yüksek (P2)", "P3": "Orta (P3)", "P4": "Düşük (P4)"}
PRIO_SLA = {"P1": "48 saat", "P2": "7 gün", "P3": "30 gün", "P4": "90 gün"}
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


def render_html(team_name: str, findings: list[Finding], cfg: dict) -> str:
    org = cfg.get("organization", "Kurum")
    counts = defaultdict(int)
    for f in findings:
        counts[f.priority] += 1
    rows = []
    for f in findings:
        c = f.cve
        badges = []
        if c.kev:
            badges.append(f"<b style='color:#b00020'>CISA KEV — aktif istismar ediliyor"
                          f"{' (fidye yazılımı)' if c.kev.get('knownRansomwareCampaignUse') == 'Known' else ''}</b>")
        if c.pocs:
            badges.append(f"Herkese açık PoC: {len(c.pocs)} (<a href='{_esc(c.pocs[0]['url'])}'>örnek</a>)")
        if c.epss is not None:
            badges.append(f"EPSS: %{c.epss*100:.1f}")
        fix = ", ".join(f.fix) if f.fix else "Üretici bültenine bakınız"
        adv = "".join(f"<br><a href='{_esc(u)}'>{_esc(u[:70])}</a>" for u in c.advisory_links(3))
        ev = "".join(f"<br><small>{_esc(e)}</small>" for e in f.evidence)
        rows.append(f"""
<tr>
 <td style='border:1px solid #ddd;padding:6px;color:{PRIO_COLOR[f.priority]}'><b>{PRIO_TR[f.priority]}</b><br><small>SLA: {PRIO_SLA[f.priority]}</small></td>
 <td style='border:1px solid #ddd;padding:6px'><b>{_esc(f.asset.label())}</b><br>{_esc(f.asset.ip)}<br><small>kritiklik: {_esc(f.asset.criticality)}</small></td>
 <td style='border:1px solid #ddd;padding:6px'>{_esc(f.component.display())}</td>
 <td style='border:1px solid #ddd;padding:6px'><a href='{c.url}'><b>{c.id}</b></a><br>CVSS {_esc(c.cvss)} ({_esc(c.severity)})<br><small>{'<br>'.join(badges)}</small></td>
 <td style='border:1px solid #ddd;padding:6px'>{_esc(STATUS_TR.get(f.status, f.status))}{ev}</td>
 <td style='border:1px solid #ddd;padding:6px'>Önerilen sürüm: <b>{_esc(fix)}</b>{adv}</td>
</tr>
<tr><td colspan='6' style='border:1px solid #ddd;padding:6px;font-size:12px;color:#444'>{_esc(c.description[:600])}</td></tr>""")
    summary = " · ".join(f"{PRIO_TR[p]}: {counts[p]}" for p in ("P1", "P2", "P3", "P4") if counts[p])
    return f"""<html><body style='font-family:Segoe UI,Arial,sans-serif;font-size:14px'>
<p>Merhaba {_esc(team_name)},</p>
<p>{_esc(org)} envanterinde sorumluluğunuzdaki sistemlerde aşağıdaki güvenlik zafiyetleri tespit edilmiştir.
Lütfen belirtilen süreler içinde ilgili güncellemeleri/yamaları uygulayınız ve kapatma durumunu bildiriniz.</p>
<p><b>Özet:</b> {summary} (toplam {len(findings)} bulgu)</p>
<table style='border-collapse:collapse;font-size:13px'>
<tr style='background:#f0f0f0'><th style='border:1px solid #ddd;padding:6px'>Öncelik</th><th style='border:1px solid #ddd;padding:6px'>Varlık</th>
<th style='border:1px solid #ddd;padding:6px'>Bileşen</th><th style='border:1px solid #ddd;padding:6px'>CVE</th>
<th style='border:1px solid #ddd;padding:6px'>Durum</th><th style='border:1px solid #ddd;padding:6px'>Çözüm</th></tr>
{''.join(rows)}
</table>
<p style='font-size:12px;color:#666'>"Olası" durumundaki bulgular sürüm/update bilgisinin eksik olması nedeniyle kesinleştirilememiştir;
lütfen sistem üzerinde sürümü doğrulayınız. Ayrıntılı liste ekteki CSV dosyasındadır.</p>
<p>{_esc(cfg.get('signature', 'Bilgi Güvenliği Ekibi'))}</p>
<p style='font-size:11px;color:#999'>Bu e-posta cvescan tarafından {datetime.now():%d.%m.%Y %H:%M} tarihinde otomatik oluşturulmuştur.</p>
</body></html>"""


def render_text(team_name: str, findings: list[Finding]) -> str:
    lines = [f"Merhaba {team_name},", "", "Sorumluluğunuzdaki sistemlerde tespit edilen zafiyetler:", ""]
    for f in findings:
        lines.append(f"- [{f.priority}] {f.asset.label()} ({f.asset.ip}) | {f.component.display()} | {f.cve.id} "
                     f"CVSS {f.cve.cvss} | {STATUS_TR.get(f.status)} | Çözüm: {', '.join(f.fix) or 'üretici bülteni'}"
                     f"{' | CISA KEV' if f.cve.kev else ''}")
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
        msg.set_content(render_text(name, fl))
        msg.add_alternative(render_html(name, fl, cfg), subtype="html")
        msg.add_attachment(findings_csv(fl), maintype="text", subtype="csv",
                           filename=f"zafiyetler_{t}_{datetime.now():%Y%m%d}.csv")
        out.append((t, msg, fl))
    return out


def send(messages, cfg: dict, dry_run=True, out_dir: str | Path = "out", state=None):
    smtp_cfg = cfg.get("smtp", {})
    results = []
    out = Path(out_dir) / "mails"
    out.mkdir(parents=True, exist_ok=True)
    server = None
    try:
        for team, msg, fl in messages:
            fname = out / f"{datetime.now():%Y%m%d_%H%M%S}_{team}.eml"
            fname.write_bytes(bytes(msg))
            if dry_run:
                results.append(f"[DRY-RUN] {team}: {msg['To']} <- {len(fl)} bulgu ({fname})")
                continue
            if server is None:
                server = _connect(smtp_cfg)
            server.send_message(msg)
            results.append(f"[GÖNDERİLDİ] {team}: {msg['To']} <- {len(fl)} bulgu")
            if state is not None:
                for f in fl:
                    state.mark(f, team)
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
