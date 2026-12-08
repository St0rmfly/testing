"""Aktif doğrulama: eşleşen CVE'leri hedef üzerinde PoC/tespit şablonlarıyla test eder.

İki mekanizma:
  1. Nuclei (ProjectDiscovery) — topluluk tarafından yazılmış, CVE bazlı tespit
     şablonları (nuclei-templates). Kurulu ise eşleşen her CVE için ilgili şablon
     yalnızca o varlığın hedeflerine karşı çalıştırılır.
  2. Kurum içi Python kontrol eklentileri (checks/ dizini) — internetten bulunan
     PoC'lerin GÖZDEN GEÇİRİLMİŞ, zararsız (non-destructive) tespit sürümleri.

Güvenlik: yalnızca config'teki allowed_networks içindeki hedefler test edilir ve
yalnızca --active verildiğinde çalışır. İnternetten indirilen PoC kodu otomatik
olarak ÇALIŞTIRILMAZ.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import logging
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from .matcher import Finding

log = logging.getLogger("cvescan")


class Scope:
    def __init__(self, networks: list[str] | None, hosts: list[str] | None = None):
        self.networks = [ipaddress.ip_network(n, strict=False) for n in (networks or [])]
        self.hosts = {h.lower() for h in (hosts or [])}

    def allowed(self, host: str | None) -> bool:
        if not host:
            return False
        if host.lower() in self.hosts:
            return True
        if not self.networks:
            return False
        try:
            ips = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
        except socket.gaierror:
            return False
        return bool(ips) and all(any(ipaddress.ip_address(ip.split("%")[0]) in n for n in self.networks)
                                 for ip in ips)


@dataclass
class CheckResult:
    vulnerable: bool | None  # True: doğrulandı, False: tespit edilmedi, None: belirsiz
    evidence: str = ""


class Check:
    """Kontrol eklentisi temel sınıfı. checks/*.py dosyalarında CHECKS = [MyCheck()] tanımlayın.

    Yalnızca non_destructive = True olarak işaretlenmiş eklentiler çalıştırılır. Bu bayrak,
    eklentinin gözden geçirildiğini ve yalnızca tespit yaptığını (payload, dosya yazma,
    komut çalıştırma, servis kesintisi YOK) beyan eder.
    """
    cve_ids: list[str] = []
    name = "check"
    non_destructive = False

    def applies(self, finding: Finding) -> bool:
        return finding.cve.id in self.cve_ids

    def run(self, target: str, finding: Finding) -> CheckResult:  # pragma: no cover
        raise NotImplementedError


def load_plugins(directory: str | Path | None) -> list[Check]:
    checks: list[Check] = []
    if not directory or not Path(directory).is_dir():
        return checks
    for f in sorted(Path(directory).glob("*.py")):
        if f.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"cvescan_check_{f.stem}", f)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)  # type: ignore[union-attr]
            for c in getattr(mod, "CHECKS", []):
                if getattr(c, "non_destructive", False) is True:
                    checks.append(c)
                else:
                    log.warning("Eklenti atlandı (%s / %s): non_destructive = True beyan edilmemiş; "
                                "yalnızca tespit yapan kontroller çalıştırılır", f.name, getattr(c, "name", "?"))
        except Exception as e:  # noqa: BLE001
            log.warning("Kontrol eklentisi yüklenemedi %s: %s", f, e)
    return checks


# Bu etiketlere sahip nuclei şablonları çalıştırılmaz (istismar/servis etkisi riski)
UNSAFE_TAGS = {"intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force", "rce-exploit", "default-login"}
# Şablon içinde bu protokoller varsa çalıştırılmaz (yerel kod çalıştırma / tarayıcı otomasyonu)
UNSAFE_PROTOCOLS = ("\ncode:", "\nheadless:", "\njavascript:")


def template_is_safe(path: Path) -> tuple[bool, str]:
    """nuclei şablonunun yalnızca tespit amaçlı olup olmadığını kontrol eder."""
    try:
        text = path.read_text("utf-8", errors="replace")
    except OSError as e:
        return False, str(e)
    tags = set()
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("tags:"):
            tags = {t.strip().lower() for t in s[5:].split(",") if t.strip()}
            break
    bad = tags & UNSAFE_TAGS
    if bad:
        return False, "müdahaleci etiket: " + ", ".join(sorted(bad))
    for proto in UNSAFE_PROTOCOLS:
        if proto in "\n" + text:
            return False, f"izin verilmeyen protokol: {proto.strip()}"
    return True, ""


class Nuclei:
    def __init__(self, binary="nuclei", templates_dir=None, extra_args=None, timeout=300):
        self.bin = shutil.which(binary) or (binary if Path(binary).exists() else None)
        self.templates_dir = Path(templates_dir).expanduser() if templates_dir else Path.home() / "nuclei-templates"
        self.extra = extra_args or ["-rl", "20", "-timeout", "10"]
        # nuclei tarafında da müdahaleci şablonları dışla (çift güvence)
        self.extra = [*self.extra, "-etags", ",".join(sorted(UNSAFE_TAGS))]
        self.timeout = timeout
        self._index: dict[str, Path] | None = None

    @property
    def available(self):
        return bool(self.bin) and self.templates_dir.is_dir()

    def update_templates(self):
        if self.bin:
            subprocess.run([self.bin, "-update-templates", "-silent"], timeout=600, check=False)

    def template_for(self, cve_id: str) -> Path | None:
        if self._index is None:
            self._index = {}
            for p in self.templates_dir.rglob("CVE-*.yaml"):
                self._index.setdefault(p.stem.upper(), p)
        return self._index.get(cve_id.upper())

    def run(self, template: Path, target: str) -> CheckResult:
        ok, why = template_is_safe(template)
        if not ok:
            return CheckResult(None, f"nuclei {template.stem} çalıştırılmadı ({why})")
        cmd = [self.bin, "-t", str(template), "-u", target, "-jsonl", "-silent", "-nc", "-duc", *self.extra]
        log.info("nuclei: %s -> %s", template.name, target)
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            return CheckResult(None, "nuclei zaman aşımı")
        hits = []
        for line in p.stdout.splitlines():
            try:
                j = json.loads(line)
            except json.JSONDecodeError:
                continue
            hits.append(j.get("matched-at") or j.get("host") or target)
        if hits:
            return CheckResult(True, f"nuclei {template.stem} eşleşti: {', '.join(hits[:3])}")
        return CheckResult(False, f"nuclei {template.stem} eşleşme bulmadı")


def _targets(finding: Finding) -> list[str]:
    out = []
    for t in finding.asset.targets:
        out.append(t if "://" in t else f"https://{t}")
    return out


def verify(findings: list[Finding], scope: Scope, nuclei: Nuclei | None, plugins: list[Check]) -> list[str]:
    logs = []
    for f in findings:
        targets = _targets(f)
        if not targets:
            continue
        checks = [c for c in plugins if c.applies(f)]
        tpl = nuclei.template_for(f.cve.id) if nuclei and nuclei.available else None
        if not checks and not tpl:
            continue
        results: list[CheckResult] = []
        for t in targets:
            host = urlparse(t).hostname
            if not scope.allowed(host):
                logs.append(f"[ATLANDI] {f.asset.label()} {t} {f.cve.id}: kapsam dışı")
                continue
            for c in checks:
                try:
                    results.append(c.run(t, f))
                except Exception as e:  # noqa: BLE001
                    results.append(CheckResult(None, f"{c.name} hata: {e}"))
            if tpl:
                results.append(nuclei.run(tpl, t))
        for r in results:
            if r.evidence:
                f.evidence.append(r.evidence)
        if any(r.vulnerable is True for r in results):
            f.status = "confirmed"
        elif results and all(r.vulnerable is False for r in results) and f.status == "possible":
            f.status = "not_detected"
        logs.append(f"[TEST] {f.asset.label()} {f.cve.id}: {f.status}")
    return logs
