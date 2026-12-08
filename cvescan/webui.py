"""cvescan web arayüzü (yalnızca Python standart kütüphanesi).

  python -m cvescan ui -c config.yaml -i envanter.csv [--host 127.0.0.1 --port 8765]

Güvenlik:
  * Varsayılan olarak yalnızca 127.0.0.1 dinlenir. Ağa açmak için --host ve tercihen --tls-cert/--tls-key.
  * Giriş: CVESCAN_UI_PASSWORD ortam değişkenindeki parola; tanımlı değilse açılışta rastgele bir
    erişim anahtarı üretilip konsola yazılır.
  * Oturum çerezi HttpOnly + SameSite=Strict; tüm POST isteklerinde CSRF anahtarı zorunludur.
  * E-posta gönderimi, sunucu tarafında da "GÖNDER" onay metni doğrulanmadan yapılmaz.
"""
from __future__ import annotations

import csv
import hmac
import io
import json
import logging
import os
import re
import secrets
import ssl
import threading
import time
import traceback
from datetime import datetime
from email.message import EmailMessage
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import config as config_mod
from . import inventory, notify, outbox, pipeline
from .state import State

log = logging.getLogger("cvescan")
CONFIRM_WORDS = ("GÖNDER", "GONDER")
_ID_RE = re.compile(r"^[0-9]{8}-[0-9]{6}(-[0-9]+)?$")
_TEAM_RE = re.compile(r"^[\w.\-]+$")
MAX_UPLOAD = 20 * 1024 * 1024


class Job:
    def __init__(self, jid: str, opts: dict):
        self.id = jid
        self.opts = opts
        self.status = "running"
        self.lines: list[str] = []
        self.result: dict = {}
        self.started = datetime.now().isoformat(timespec="seconds")
        self.finished: str | None = None
        self.thread_id: int | None = None

    def to_dict(self, since=0):
        return {"id": self.id, "status": self.status, "started": self.started, "finished": self.finished,
                "opts": self.opts, "result": self.result, "lines": self.lines[since:], "total": len(self.lines)}


class _JobLogHandler(logging.Handler):
    def __init__(self, app: "App"):
        super().__init__(logging.INFO)
        self.app = app
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S"))

    def emit(self, record):
        job = self.app.job_by_thread.get(record.thread)
        if job is not None:
            job.lines.append(self.format(record))


class App:
    def __init__(self, config_path: str | None, inventory_path: str | None, out_dir: str = "out",
                 password: str | None = None):
        self.config_path = config_path
        self.cfg = config_mod.load(config_path)
        self.data_dir = Path(self.cfg["data_dir"])
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.out_dir = Path(out_dir)
        self.password = password
        self.sessions: dict[str, dict] = {}
        self.jobs: dict[str, Job] = {}
        self.job_by_thread: dict[int, Job] = {}
        self.scan_lock = threading.Lock()
        self.send_lock = threading.Lock()
        st = State(self.data_dir / "state.db")
        saved = st.get_meta("ui_inventory")
        st.db.close()
        self.inventory_path = saved if saved and Path(saved).exists() else inventory_path
        handler = _JobLogHandler(self)
        logging.getLogger("cvescan").addHandler(handler)
        logging.getLogger("cvescan").setLevel(logging.INFO)

    # ---------------- yardımcılar
    def aliases(self):
        return inventory.load_aliases(self.cfg.get("aliases"))

    def reload_config(self):
        self.cfg = config_mod.load(self.config_path)

    def latest_report(self, name: str | None = None) -> dict | None:
        files = sorted(self.out_dir.glob("rapor_*.json"))
        if name:
            files = [f for f in files if f.name == name]
        if not files:
            return None
        data = json.loads(files[-1].read_text("utf-8"))
        data["file"] = files[-1].name
        return data

    def reports(self) -> list[str]:
        return [f.name for f in sorted(self.out_dir.glob("rapor_*.json"), reverse=True)]

    # ---------------- tarama işi
    def start_scan(self, body: dict) -> Job:
        if not self.inventory_path:
            raise ValueError("Önce bir envanter dosyası yükleyin")
        if not self.scan_lock.acquire(blocking=False):
            raise ValueError("Devam eden bir tarama var")
        mode = body.get("mode", "recent")
        if mode not in ("recent", "product"):
            self.scan_lock.release()
            raise ValueError("Geçersiz mod")
        sev = body.get("min_severity") or None
        if sev and sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            self.scan_lock.release()
            raise ValueError("Geçersiz önem derecesi")
        opts = pipeline.ScanOptions(
            inventory=self.inventory_path, out=str(self.out_dir), mode=mode,
            days=max(1, min(int(body.get("days") or 7), 3650)),
            since=body.get("since") or None, since_last=bool(body.get("since_last")),
            nvd_file=[p for p in [body.get("nvd_file")] if p] or None, kev_file=body.get("kev_file") or None,
            offline=bool(body.get("offline")), no_poc=bool(body.get("no_poc")),
            discover=bool(body.get("discover")), active=bool(body.get("active")), min_severity=sev,
            include_possible=body.get("include_possible", True) is not False, force=bool(body.get("force")))
        for p in (opts.nvd_file or []) + ([opts.kev_file] if opts.kev_file else []):
            if not Path(p).is_file():
                self.scan_lock.release()
                raise ValueError(f"Dosya bulunamadı: {p}")
        jid = datetime.now().strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(3)
        job = Job(jid, {k: v for k, v in opts.__dict__.items() if k != "extra"})
        self.jobs[jid] = job

        def run():
            job.thread_id = threading.get_ident()
            self.job_by_thread[job.thread_id] = job
            try:
                self.reload_config()
                res = pipeline.run_scan(self.cfg, self.aliases(), opts)
                res["state"].db.close()
                job.result = {"report": Path(res["paths"]["json"]).name, "findings": len(res["findings"]),
                              "p1": sum(1 for f in res["findings"] if f.priority == "P1"),
                              "batch": res["batch"]["id"] if res["batch"] else None}
                job.status = "done"
                job.lines.append("Tarama tamamlandı.")
            except Exception as e:  # noqa: BLE001
                job.status = "error"
                job.lines.append(f"HATA: {e}")
                job.lines += traceback.format_exc().splitlines()[-6:]
            finally:
                job.finished = datetime.now().isoformat(timespec="seconds")
                self.job_by_thread.pop(job.thread_id, None)
                self.scan_lock.release()

        threading.Thread(target=run, name=f"scan-{jid}", daemon=True).start()
        return job

    # ---------------- envanter
    def inventory_view(self) -> dict:
        if not self.inventory_path:
            return {"path": None, "assets": []}
        assets = inventory.load(self.inventory_path, self.aliases())
        return {"path": str(self.inventory_path), "assets": [{
            "asset_id": a.asset_id, "hostname": a.hostname, "ip": a.ip, "team": a.team, "category": a.category,
            "criticality": a.criticality, "tags": a.tags, "targets": a.targets,
            "components": [c.to_dict() for c in a.components]} for a in assets]}

    def save_inventory(self, filename: str, content: bytes) -> dict:
        suffix = Path(filename or "envanter.csv").suffix.lower()
        if suffix not in (".csv", ".json", ".yaml", ".yml"):
            raise ValueError("Desteklenen biçimler: .csv, .json, .yaml")
        d = self.data_dir / "inventory"
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"envanter_{datetime.now():%Y%m%d_%H%M%S}{suffix}"
        path.write_bytes(content)
        try:
            assets = inventory.load(path, self.aliases())
        except Exception as e:  # noqa: BLE001
            path.unlink(missing_ok=True)
            raise ValueError(f"Envanter okunamadı: {e}") from e
        if not assets:
            path.unlink(missing_ok=True)
            raise ValueError("Envanterde varlık bulunamadı")
        self.inventory_path = str(path)
        st = State(self.data_dir / "state.db")
        st.set_meta("ui_inventory", str(path))
        st.db.close()
        return {"path": str(path), "assets": len(assets), "components": sum(len(a.components) for a in assets)}

    # ---------------- onay kuyruğu
    def outbox_action(self, bid: str, action: str, body: dict) -> list[str]:
        if not _ID_RE.match(bid):
            raise ValueError("Geçersiz parti")
        teams = body.get("teams") or None
        if teams and not all(isinstance(t, str) and _TEAM_RE.match(t) for t in teams):
            raise ValueError("Geçersiz ekip")
        batch = outbox.load(self.data_dir, bid)
        if action == "reject":
            return outbox.reject(batch, teams, self.data_dir, str(body.get("reason") or "")[:500])
        if action == "approve":
            if str(body.get("confirm", "")).strip().upper() not in CONFIRM_WORDS:
                raise ValueError("Gönderim için onay metni olarak GÖNDER yazılmalıdır")
            if not teams:
                raise ValueError("Gönderilecek ekip(ler) seçilmelidir")
            self.reload_config()
            with self.send_lock:
                st = State(self.data_dir / "state.db")
                try:
                    return outbox.approve(batch, teams, self.cfg, self.data_dir, st)
                finally:
                    st.db.close()
        raise ValueError("Geçersiz işlem")

    def config_view(self) -> dict:
        c = self.cfg
        smtp = {k: v for k, v in c.get("smtp", {}).items() if k in ("host", "port", "starttls", "ssl", "from",
                                                                   "username", "password_env")}
        smtp["password_set"] = bool(os.environ.get(c.get("smtp", {}).get("password_env", "CVESCAN_SMTP_PASSWORD")))
        return {"organization": c.get("organization"), "config_path": self.config_path, "teams": c.get("teams"),
                "routing": c.get("routing"), "always_notify": c.get("always_notify"),
                "default_team": c.get("default_team"), "smtp": smtp, "notify": c.get("notify"),
                "active": c.get("active"),
                "nvd_key_set": bool(os.environ.get(c["nvd"].get("api_key_env", "NVD_API_KEY")))}

    def test_mail(self, body: dict) -> list[str]:
        team = body.get("team")
        tc = self.cfg["teams"].get(team)
        if not tc:
            raise ValueError("Ekip bulunamadı")
        if str(body.get("confirm", "")).strip().upper() not in CONFIRM_WORDS:
            raise ValueError("Gönderim için onay metni olarak GÖNDER yazılmalıdır")
        msg = EmailMessage()
        msg["Subject"] = "[cvescan] SMTP test e-postası"
        msg["From"] = self.cfg["smtp"].get("from")
        msg["To"] = ", ".join(tc["emails"])
        msg.set_content(f"Bu bir test e-postasıdır. Ekip: {tc.get('name', team)}")
        with self.send_lock:
            return notify.deliver([(team, msg)], self.cfg)


def _index_html() -> bytes:
    return resources.files("cvescan.web").joinpath("index.html").read_bytes()


_LOGIN = """<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><title>cvescan - Giriş</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font-family:Segoe UI,Arial,sans-serif;background:#0f1b2d;display:flex;align-items:center;
justify-content:center;height:100vh;margin:0}form{background:#fff;padding:32px;border-radius:10px;width:320px}
h1{font-size:20px;margin:0 0 4px;color:#1f3864}p{color:#666;font-size:13px}input{width:100%;padding:10px;
box-sizing:border-box;margin:12px 0;border:1px solid #ccd;border-radius:6px}button{width:100%;padding:10px;
background:#1f3864;color:#fff;border:0;border-radius:6px;cursor:pointer}.e{color:#b00020;font-size:13px}</style>
</head><body><form method="post" action="/login"><h1>cvescan</h1><p>Envanter CVE Tarama ve Bildirim</p>
<input type="password" name="password" placeholder="Parola / erişim anahtarı" autofocus required>
<button>Giriş</button>__ERR__</form></body></html>"""


def make_handler(app: App):
    class H(BaseHTTPRequestHandler):
        server_version = "cvescan-ui"

        def log_message(self, fmt, *args):
            log.debug("ui %s - %s", self.address_string(), fmt % args)

        # ---- yanıt yardımcıları
        def _send(self, code, body: bytes, ctype="application/json; charset=utf-8", headers=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, data, code=200):
            self._send(code, json.dumps(data, ensure_ascii=False, default=str).encode("utf-8"))

        def _err(self, msg, code=400):
            self._json({"error": msg}, code)

        def _session(self):
            c = SimpleCookie(self.headers.get("Cookie", ""))
            sid = c["cvescan_sid"].value if "cvescan_sid" in c else None
            s = app.sessions.get(sid) if sid else None
            if s and s["expires"] > time.time():
                return s
            return None

        def _login_ok(self, given: str) -> bool:
            return bool(given) and hmac.compare_digest(given.encode(), app.password.encode())

        def _new_session(self, redirect="/"):
            sid = secrets.token_urlsafe(32)
            app.sessions[sid] = {"csrf": secrets.token_urlsafe(24), "expires": time.time() + 12 * 3600}
            secure = "; Secure" if isinstance(self.connection, ssl.SSLSocket) else ""
            self.send_response(303)
            self.send_header("Location", redirect)
            self.send_header("Set-Cookie", f"cvescan_sid={sid}; HttpOnly; SameSite=Strict; Path=/{secure}")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _body(self) -> bytes:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_UPLOAD:
                raise ValueError("İstek çok büyük")
            return self.rfile.read(n) if n else b""

        # ---- GET
        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if u.path == "/login" or (u.path == "/" and not self._session()):
                tok = (q.get("token") or [""])[0]
                if tok and self._login_ok(tok):
                    return self._new_session("/")
                return self._send(200, _LOGIN.replace("__ERR__", "").encode(), "text/html; charset=utf-8")
            s = self._session()
            if not s:
                return self._err("Oturum gerekli", 401)
            try:
                return self._route_get(u.path, q, s)
            except ValueError as e:
                return self._err(str(e))
            except SystemExit as e:
                return self._err(str(e), 404)
            except Exception as e:  # noqa: BLE001
                log.exception("UI hatası")
                return self._err(f"Sunucu hatası: {e}", 500)

        def _route_get(self, path, q, s):
            if path == "/":
                return self._send(200, _index_html(), "text/html; charset=utf-8",
                                  {"Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                   "style-src 'self' 'unsafe-inline'; frame-src 'self'; img-src 'self' data:; "
                                   "object-src 'none'; base-uri 'none'; form-action 'self'"})
            if path == "/api/state":
                batches = outbox.list_batches(app.data_dir)
                pending = sum(1 for b in batches for t in b["teams"].values() if t["status"] == "pending")
                running = next((j.id for j in app.jobs.values() if j.status == "running"), None)
                rep = app.latest_report()
                return self._json({"csrf": s["csrf"], "organization": app.cfg.get("organization"),
                                   "inventory": app.inventory_path, "pending_mails": pending,
                                   "running_job": running, "reports": app.reports()[:30],
                                   "last_report": rep["meta"] if rep else None})
            if path == "/api/report":
                name = (q.get("name") or [None])[0]
                rep = app.latest_report(name)
                return self._json(rep or {"meta": None, "findings": []})
            if path == "/api/inventory":
                return self._json(app.inventory_view())
            if path == "/api/inventory/download":
                if not app.inventory_path:
                    return self._err("Envanter yok", 404)
                assets = inventory.load(app.inventory_path, app.aliases())
                buf = io.StringIO()
                tmp = app.data_dir / "_export.csv"
                inventory.write_csv(assets, tmp)
                buf.write(tmp.read_text("utf-8"))
                tmp.unlink(missing_ok=True)
                return self._send(200, ("﻿" + buf.getvalue()).encode("utf-8"), "text/csv; charset=utf-8",
                                  {"Content-Disposition": "attachment; filename=envanter.csv"})
            if path == "/api/inventory/template":
                fields = inventory.CSV_FIELDS
                buf = io.StringIO()
                w = csv.writer(buf)
                w.writerow(fields)
                w.writerow(["WEB01", "web01.kurum.local", "10.0.0.11", "web", "", "yuksek", "dmz",
                            "https://web01.kurum.local", "", "PHP", "8.1.25", "", "", "", ""])
                return self._send(200, ("﻿" + buf.getvalue()).encode("utf-8"), "text/csv; charset=utf-8",
                                  {"Content-Disposition": "attachment; filename=envanter_sablon.csv"})
            if path == "/api/outbox":
                return self._json({"batches": list(reversed(outbox.list_batches(app.data_dir)))})
            m = re.match(r"^/api/outbox/([^/]+)/([^/]+)/preview$", path)
            if m:
                bid, team = m.groups()
                if not _ID_RE.match(bid) or not _TEAM_RE.match(team):
                    return self._err("Geçersiz istek")
                p = (app.data_dir / "outbox" / bid / f"{team}.html").resolve()
                if not str(p).startswith(str((app.data_dir / "outbox").resolve())) or not p.is_file():
                    return self._err("Önizleme bulunamadı", 404)
                return self._send(200, p.read_bytes(), "text/html; charset=utf-8",
                                  {"Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; "
                                   "img-src data:", "X-Frame-Options": "SAMEORIGIN"})
            m = re.match(r"^/api/jobs/([\w\-]+)$", path)
            if m:
                job = app.jobs.get(m.group(1))
                if not job:
                    return self._err("İş bulunamadı", 404)
                return self._json(job.to_dict(int((q.get("since") or ["0"])[0])))
            if path == "/api/jobs":
                return self._json({"jobs": [j.to_dict(len(j.lines)) for j in
                                            sorted(app.jobs.values(), key=lambda j: j.id, reverse=True)][:20]})
            if path == "/api/config":
                return self._json(app.config_view())
            m = re.match(r"^/reports/(rapor_[\w]+\.(html|csv))$", path)
            if m:
                p = app.out_dir / m.group(1)
                if not p.is_file():
                    return self._err("Rapor bulunamadı", 404)
                ctype = "text/html; charset=utf-8" if m.group(2) == "html" else "text/csv; charset=utf-8"
                extra = {"Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'"}
                if m.group(2) == "csv":
                    extra["Content-Disposition"] = f"attachment; filename={m.group(1)}"
                return self._send(200, p.read_bytes(), ctype, extra)
            return self._err("Bulunamadı", 404)

        # ---- POST
        def do_POST(self):
            u = urlparse(self.path)
            if u.path == "/login":
                try:
                    form = parse_qs(self._body().decode("utf-8", "replace"))
                except ValueError:
                    return self._err("Geçersiz istek")
                if self._login_ok((form.get("password") or [""])[0]):
                    return self._new_session("/")
                time.sleep(1)
                return self._send(401, _LOGIN.replace("__ERR__", "<p class='e'>Hatalı parola</p>").encode(),
                                  "text/html; charset=utf-8")
            s = self._session()
            if not s:
                return self._err("Oturum gerekli", 401)
            if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), s["csrf"]):
                return self._err("CSRF doğrulaması başarısız", 403)
            try:
                if u.path == "/api/inventory":
                    name = self.headers.get("X-Filename", "envanter.csv")
                    return self._json(app.save_inventory(name, self._body()))
                body = json.loads(self._body() or b"{}")
                if u.path == "/logout":
                    c = SimpleCookie(self.headers.get("Cookie", ""))
                    app.sessions.pop(c["cvescan_sid"].value if "cvescan_sid" in c else "", None)
                    return self._json({"ok": True})
                if u.path == "/api/scan":
                    return self._json(app.start_scan(body).to_dict())
                m = re.match(r"^/api/outbox/([^/]+)/(approve|reject)$", u.path)
                if m:
                    return self._json({"results": app.outbox_action(m.group(1), m.group(2), body)})
                if u.path == "/api/test-mail":
                    return self._json({"results": app.test_mail(body)})
                return self._err("Bulunamadı", 404)
            except (ValueError, json.JSONDecodeError) as e:
                return self._err(str(e))
            except SystemExit as e:
                return self._err(str(e), 404)
            except Exception as e:  # noqa: BLE001
                log.exception("UI hatası")
                return self._err(f"Sunucu hatası: {e}", 500)

    return H


def serve(config_path, inventory_path, host="127.0.0.1", port=8765, out_dir="out", tls_cert=None, tls_key=None):
    password = os.environ.get("CVESCAN_UI_PASSWORD")
    generated = False
    if not password:
        password = secrets.token_urlsafe(18)
        generated = True
    app = App(config_path, inventory_path, out_dir=out_dir, password=password)
    httpd = ThreadingHTTPServer((host, port), make_handler(app))
    scheme = "http"
    if tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls_cert, tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    shown = "127.0.0.1" if host in ("0.0.0.0", "") else host
    print(f"cvescan arayüzü: {scheme}://{shown}:{port}/")
    if generated:
        print(f"Erişim anahtarı (bu oturum için): {password}")
        print(f"Doğrudan giriş: {scheme}://{shown}:{port}/?token={password}")
        print("(Kalıcı parola için CVESCAN_UI_PASSWORD ortam değişkenini ayarlayın.)")
    if host not in ("127.0.0.1", "localhost", "::1") and not tls_cert:
        print("UYARI: Arayüz ağa TLS olmadan açılıyor; --tls-cert/--tls-key kullanmanız önerilir.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return app

