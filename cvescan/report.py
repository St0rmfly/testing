"""Tarama raporları: JSON, CSV ve HTML."""
from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .matcher import STATUS_TR
from .notify import PRIO_COLOR, PRIO_TR, findings_csv


def write(findings, out_dir: str | Path, meta: dict) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    data = {"meta": meta, "findings": [f.to_dict() for f in findings]}
    paths = {
        "json": out / f"rapor_{stamp}.json",
        "csv": out / f"rapor_{stamp}.csv",
        "html": out / f"rapor_{stamp}.html",
    }
    paths["json"].write_text(json.dumps(data, ensure_ascii=False, indent=2), "utf-8")
    paths["csv"].write_bytes(findings_csv(findings))
    paths["html"].write_text(_html(findings, meta), "utf-8")
    return {k: str(v) for k, v in paths.items()}


def _html(findings, meta) -> str:
    e = lambda s: html.escape(str(s if s is not None else ""))  # noqa: E731
    pc = Counter(f.priority for f in findings)
    sc = Counter(f.status for f in findings)
    tc = Counter(t for f in findings for t in f.teams)
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    rows = "".join(
        f"<tr><td style='color:{PRIO_COLOR[f.priority]}'><b>{f.priority}</b></td><td>{e(f.asset.label())}<br><small>{e(f.asset.ip)}</small></td>"
        f"<td>{e(f.component.display())}</td><td><a href='{f.cve.url}'>{f.cve.id}</a></td><td>{e(f.cve.cvss)}</td>"
        f"<td>{'✔' if f.cve.kev else ''}</td><td>{'' if f.cve.epss is None else f'{f.cve.epss*100:.1f}%'}</td>"
        f"<td>{len(f.cve.pocs) or ''}</td><td>{e(STATUS_TR.get(f.status))}</td><td>{e(', '.join(f.fix))}</td>"
        f"<td>{e(', '.join(f.teams))}</td><td><small>{e(f.reason)}</small></td></tr>"
        for f in sorted(findings, key=lambda f: (order[f.priority], -(f.cve.cvss or 0))))
    cards = "".join(f"<div class='card'><b style='color:{PRIO_COLOR[p]}'>{pc[p]}</b><br>{PRIO_TR[p]}</div>"
                    for p in ("P1", "P2", "P3", "P4"))
    metas = "".join(f"<li>{e(k)}: {e(v)}</li>" for k, v in meta.items())
    return f"""<!DOCTYPE html><html lang='tr'><head><meta charset='utf-8'><title>CVE Tarama Raporu</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px}}table{{border-collapse:collapse;width:100%;font-size:13px}}
td,th{{border:1px solid #ddd;padding:5px;vertical-align:top}}th{{background:#f3f3f3;position:sticky;top:0}}
.card{{display:inline-block;border:1px solid #ddd;border-radius:6px;padding:10px 18px;margin-right:8px;text-align:center}}
.card b{{font-size:24px}}</style></head><body>
<h2>CVE Envanter Tarama Raporu</h2><ul>{metas}</ul>
<div>{cards}</div>
<p>Durum: {e(', '.join(f'{STATUS_TR.get(k, k)}: {v}' for k, v in sc.items()))}<br>
Ekipler: {e(', '.join(f'{k}: {v}' for k, v in tc.items()))}</p>
<table><tr><th>Öncelik</th><th>Varlık</th><th>Bileşen</th><th>CVE</th><th>CVSS</th><th>KEV</th><th>EPSS</th>
<th>PoC</th><th>Durum</th><th>Çözüm</th><th>Ekip</th><th>Gerekçe</th></tr>{rows}</table></body></html>"""
