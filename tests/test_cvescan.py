import email
import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

from cvescan import active, cli, config, cpe, discovery, inventory, matcher, notify, nvd
from cvescan import versions as V
from cvescan.state import State

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples"


class TestVersions(unittest.TestCase):
    def test_compare(self):
        cases = [("8.1.25", "8.1.29", -1), ("8.1.29", "8.1.29", 0), ("1.0", "1.0.0", 0),
                 ("10.0.17763.5329", "10.0.17763.6189", -1), ("2.4.10", "2.4.9", 1),
                 ("1.0rc1", "1.0", -1), ("1.1.1k", "1.1.1j", 1), ("1.1.1a", "1.1.1", 1),
                 ("7.0u3", "7.0", 1), ("v2.0", "2.0", 0), ("1.0a1", "1.0", -1)]
        for a, b, exp in cases:
            self.assertEqual(V.compare(a, b), exp, f"{a} vs {b}")

    def test_split_update(self):
        self.assertEqual(V.split_update("8.0 U2c"), ("8.0", "update2c"))
        self.assertEqual(V.split_update("7.0u3"), ("7.0", "update3"))
        self.assertEqual(V.split_update("7.0 Update 1"), ("7.0", "update1"))
        self.assertEqual(V.split_update("8.0"), ("8.0", None))


class TestCPE(unittest.TestCase):
    def setUp(self):
        self.aliases = inventory.load_aliases()

    def test_parse_escaped(self):
        p = cpe.parse(r"cpe:2.3:a:veeam:veeam_backup_\&_replication:12.0:*:*:*:*:*:*:*")
        self.assertEqual(p["product"], "veeam_backup_&_replication")
        self.assertEqual(p["version"], "12.0")

    def test_range(self):
        c = inventory.make_component("PHP", "8.1.25", self.aliases)
        m = {"criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", "versionStartIncluding": "8.1.0",
             "versionEndExcluding": "8.1.29"}
        self.assertTrue(cpe.match_component(m, c))
        c2 = inventory.make_component("php", "8.1.29", self.aliases)
        self.assertFalse(cpe.match_component(m, c2))
        c3 = inventory.make_component("php", "", self.aliases)
        self.assertIsNone(cpe.match_component(m, c3))

    def test_update(self):
        c = inventory.make_component("vCenter", "7.0 U1c", self.aliases)
        self.assertEqual((c.version, c.update), ("7.0", "update1c"))
        m = {"criteria": "cpe:2.3:a:vmware:vcenter_server:7.0:update1b:*:*:*:*:*:*"}
        self.assertFalse(cpe.match_component(m, c))
        m2 = {"criteria": "cpe:2.3:a:vmware:vcenter_server:7.0:update1c:*:*:*:*:*:*"}
        self.assertTrue(cpe.match_component(m2, c))
        c_unknown = inventory.make_component("vCenter", "7.0", self.aliases)
        self.assertIsNone(cpe.match_component(m2, c_unknown))

    def test_platform(self):
        win = inventory.make_component("Windows Server 2019", "10.0.17763.1", self.aliases)
        self.assertTrue(cpe.match_platform({"criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}, win))


class TestMatcher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = config.load(EX / "config.yaml")
        cls.aliases = inventory.load_aliases(cls.cfg["aliases"])
        cls.assets = inventory.load(EX / "envanter.csv", cls.aliases)
        cls.cves = nvd.load_file(EX / "nvd_ornek.json")
        cls.findings = matcher.match_all(cls.cves, cls.assets)

    def _keys(self):
        return {(f.asset.asset_id, f.cve.id): f for f in self.findings}

    def test_expected(self):
        k = self._keys()
        self.assertEqual(k[("WEB01", "CVE-2024-4577")].status, "vulnerable")
        self.assertEqual(k[("WEB01", "CVE-2024-4577")].fix, [">= 8.1.29"])
        self.assertIn(("WEB02", "CVE-2021-41773"), k)
        self.assertIn(("VC01", "CVE-2021-21972"), k)
        self.assertIn(("ESX01", "CVE-2024-37085"), k)
        self.assertIn(("WEB01", "CVE-2024-38063"), k)
        self.assertEqual(k[("APP01", "CVE-2026-99001")].status, "possible")

    def test_negatives(self):
        k = self._keys()
        self.assertNotIn(("DC01", "CVE-2024-38063"), k)      # yamalı build
        self.assertNotIn(("WEB02", "CVE-2024-4577"), k)      # PHP 8.3.10 düzeltilmiş + Windows değil
        self.assertFalse(any(f.cve.id == "CVE-2021-23017" for f in self.findings))

    def test_platform_and_rejects_linux(self):
        a = inventory.Asset("X", components=[inventory.make_component("php", "8.1.2", self.aliases),
                                             inventory.make_component("ubuntu", "22.04", self.aliases)])
        cve = next(c for c in self.cves if c.id == "CVE-2024-4577")
        self.assertEqual(matcher.match_cve(cve, a), [])
        b = inventory.Asset("Y", components=[inventory.make_component("php", "8.1.2", self.aliases)])
        self.assertEqual(len(matcher.match_cve(cve, b)), 1)  # OS bilinmiyor -> varsay

    def test_text_fallback_bounds(self):
        a = inventory.Asset("Z", components=[inventory.make_component("Portal", "3.2.0", self.aliases)])
        cve = next(c for c in self.cves if c.id == "CVE-2026-99001")
        self.assertEqual(matcher.match_cve(cve, a), [])

    def test_priority_and_routing(self):
        kev = json.loads((EX / "kev_ornek.json").read_text())
        kevd = {v["cveID"]: v for v in kev["vulnerabilities"]}
        for f in self.findings:
            f.cve.kev = kevd.get(f.cve.id)
            matcher.prioritize(f)
        notify.route(self.findings, self.cfg)
        k = self._keys()
        self.assertEqual(k[("WEB01", "CVE-2024-4577")].priority, "P1")
        self.assertEqual(k[("WEB01", "CVE-2024-4577")].teams, ["web", "guvenlik"])
        self.assertEqual(k[("WEB01", "CVE-2024-38063")].teams[0], "sistem")
        self.assertEqual(k[("VC01", "CVE-2021-21972")].teams[0], "sanallastirma")
        self.assertEqual(k[("APP01", "CVE-2026-99001")].teams, ["yazilim"])


class TestNotifyState(unittest.TestCase):
    def test_messages_and_dedup(self):
        cfg = config.load(EX / "config.yaml")
        aliases = inventory.load_aliases(cfg["aliases"])
        assets = inventory.load(EX / "envanter.csv", aliases)
        findings = matcher.match_all(nvd.load_file(EX / "nvd_ornek.json"), assets)
        for f in findings:
            matcher.prioritize(f)
        notify.route(findings, cfg)
        with tempfile.TemporaryDirectory() as td:
            st = State(Path(td) / "s.db")
            self.addCleanup(st.db.close)
            msgs = notify.build_messages(findings, cfg, state=st)
            teams = {t for t, _, _ in msgs}
            self.assertIn("web", teams)
            web = next(m for t, m, _ in msgs if t == "web")
            self.assertEqual(web["To"], "web@kurum.local")
            self.assertEqual(web["Cc"], "web-lider@kurum.local")
            html = web.get_body(("html",)).get_content()
            self.assertIn("CVE-2024-4577", html)
            self.assertIn("&gt;= 8.1.29", html)
            res = notify.send(msgs, cfg, dry_run=True, out_dir=td)
            self.assertTrue(all(r.startswith("[DRY-RUN]") for r in res))
            eml = list((Path(td) / "mails").glob("*.eml"))
            self.assertEqual(len(eml), len(msgs))
            parsed = email.message_from_bytes(eml[0].read_bytes())
            self.assertTrue(any(p.get_filename() for p in parsed.walk()))
            # gönderildi olarak işaretle -> tekrar mail oluşmamalı
            for t, _, fl in msgs:
                for f in fl:
                    st.mark(f, t)
            self.assertEqual(notify.build_messages(findings, cfg, state=st), [])
            # durum yükselirse tekrar bildirilir
            f0 = msgs[0][2][0]
            f0.status = "confirmed"
            self.assertTrue(notify.build_messages(findings, cfg, state=st))


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/ui/vropspluginui"):
            self.send_response(405)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Server", "Microsoft-IIS/10.0")
        self.send_header("X-Powered-By", "PHP/8.1.25")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        body = (b'<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
                b'<soapenv:Body><RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><about>'
                b'<name>VMware vCenter Server</name><fullName>VMware vCenter Server 7.0.1 build-17327517</fullName>'
                b'<version>7.0.1</version><build>17327517</build><apiType>VirtualCenter</apiType>'
                b'</about></returnval></RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>')
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.end_headers()
        self.wfile.write(body)


class TestActive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_discovery(self):
        aliases = inventory.load_aliases()
        a = inventory.Asset("W", targets=[self.url],
                            components=[inventory.make_component("php", "7.4.0", aliases)])
        logs = discovery.discover([a], aliases, scope=active.Scope(["127.0.0.0/8"]))
        names = {c.name: c for c in a.components}
        self.assertEqual(names["php"].version, "8.1.25")       # envanterdeki 7.4.0 güncellendi
        self.assertIn("Envanterdeki sürüm: 7.4.0", names["php"].note)
        self.assertEqual(names["iis"].version, "10.0")
        self.assertEqual(names["vcenter"].version, "7.0")
        self.assertTrue(any("BULUNDU" in l for l in logs))

    def test_scope_blocks(self):
        aliases = inventory.load_aliases()
        a = inventory.Asset("W", targets=[self.url])
        logs = discovery.discover([a], aliases, scope=active.Scope(["10.0.0.0/8"]))
        self.assertTrue(logs[0].startswith("[ATLANDI]"))
        self.assertEqual(a.components, [])

    def test_plugin_confirms(self):
        aliases = inventory.load_aliases()
        plugins = active.load_plugins(ROOT / "checks")
        self.assertTrue(plugins)
        a = inventory.Asset("V", targets=[self.url],
                            components=[inventory.make_component("vcenter", "7.0 U1", aliases)])
        cves = nvd.load_file(EX / "nvd_ornek.json")
        fs = matcher.match_all(cves, [a])
        f = next(x for x in fs if x.cve.id == "CVE-2021-21972")
        active.verify([f], active.Scope(["127.0.0.0/8"]), None, plugins)
        self.assertEqual(f.status, "confirmed")
        matcher.prioritize(f)
        self.assertEqual(f.priority, "P1")


class TestCLI(unittest.TestCase):
    def test_scan_offline(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = config.load(EX / "config.yaml")
            cfg["data_dir"] = str(Path(td) / "data")
            cfg_path = Path(td) / "c.json"
            cfg_path.write_text(json.dumps(cfg))
            rc = cli.main(["scan", "-i", str(EX / "envanter.csv"), "-c", str(cfg_path), "--out", td,
                           "--nvd-file", str(EX / "nvd_ornek.json"), "--kev-file", str(EX / "kev_ornek.json"),
                           "--offline"])
            self.assertEqual(rc, 2)
            rep = json.loads(next(Path(td).glob("rapor_*.json")).read_text())
            self.assertEqual(len(rep["findings"]), 6)
            self.assertTrue(list((Path(td) / "mails").glob("*.eml")))


if __name__ == "__main__":
    unittest.main()
