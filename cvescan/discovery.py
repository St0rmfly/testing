"""Aktif sürüm keşfi (non-destructive fingerprinting).

Envanterdeki hedeflere (URL / host) bağlanıp çalışan servis/eklenti sürümlerini
okur ve envantere ekler. Hiçbir istismar yükü göndermez:

  * HTTP başlıkları: Server, X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version
    -> IIS, Apache, nginx, PHP, ASP.NET, Tomcat ...
  * VMware vCenter / ESXi: /sdk SOAP RetrieveServiceContent (standart, kimlik
    doğrulama gerektirmeyen sürüm sorgusu) -> ürün, sürüm, build
"""
from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

from . import http
from .inventory import Asset, make_component

log = logging.getLogger("cvescan")

_HEADER_PATTERNS = [
    # (başlık, regex, envanter ürün adı)
    ("server", r"Microsoft-IIS/([\d.]+)", "iis"),
    ("server", r"Apache/(\d[\w.]*)", "apache httpd"),
    ("server", r"nginx/(\d[\w.]*)", "nginx"),
    ("server", r"Apache-Coyote/([\d.]+)", None),
    ("server", r"OpenSSL/(\d[\w.]*)", "openssl"),
    ("server", r"PHP/(\d[\w.]*)", "php"),
    ("x-powered-by", r"PHP/(\d[\w.]*)", "php"),
    ("x-powered-by", r"ASP\.NET", None),
    ("x-powered-by", r"Servlet/[\d.]+.*?Tomcat[/-]?(\d[\w.]*)", "tomcat"),
    ("x-aspnet-version", r"(\d[\d.]+)", "asp.net"),
    ("x-aspnetmvc-version", r"(\d[\d.]+)", None),
]


def parse_headers(headers: dict) -> list[tuple[str, str, str]]:
    """HTTP başlıklarından (ürün, sürüm, kanıt) listesi çıkarır."""
    h = {k.lower(): v for k, v in headers.items()}
    found: dict[str, tuple[str, str, str]] = {}
    for name, pat, product in _HEADER_PATTERNS:
        val = h.get(name)
        if not val or not product:
            continue
        m = re.search(pat, val, re.I)
        if m and m.groups():
            found.setdefault(product, (product, m.group(1).rstrip("."), f"{name}: {val}"))
    return list(found.values())


_SOAP = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
         "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">"
         "<soap:Body><RetrieveServiceContent xmlns=\"urn:vim25\">"
         "<_this type=\"ServiceInstance\">ServiceInstance</_this>"
         "</RetrieveServiceContent></soap:Body></soap:Envelope>")


def parse_vmware_about(xml_text: str) -> dict | None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    about = {}
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag in ("fullName", "name", "version", "build", "apiType", "productLineId", "osType"):
            about.setdefault(tag, (el.text or "").strip())
    return about if about.get("version") else None


def vmware_component(about: dict, aliases: dict):
    api = about.get("apiType", "")
    name = "vcenter" if api == "VirtualCenter" or "vCenter" in about.get("name", "") else "esxi"
    ver = about["version"]  # ör. 8.0.2
    parts = ver.split(".")
    base = ".".join(parts[:2])
    comp = make_component(name, base, aliases, source="kesif:vmware-sdk")
    comp.update = None  # build -> update harf eşlemesi kesin değil
    comp.note = (f"{about.get('fullName', '')} (build {about.get('build', '?')}). "
                 f"Update seviyesi build numarasından doğrulanmalı (ör. 8.0 U2c).")
    if len(parts) > 2 and parts[2] != "0":
        comp.note += f" Muhtemel update: U{parts[2]}x"
    return comp


def _host_urls(asset: Asset) -> list[str]:
    urls = []
    for t in asset.targets:
        urls.append(t if "://" in t else f"https://{t}")
    return urls


def probe_http(url: str, timeout=8, verify_tls=False) -> dict:
    status, headers, _ = http.request(url, timeout=timeout, verify_tls=verify_tls, retries=0, backoff=0, direct=True)
    return headers


def probe_vmware(url: str, timeout=8, verify_tls=False) -> dict | None:
    u = urlparse(url)
    sdk = f"{u.scheme or 'https'}://{u.netloc}/sdk"
    status, _, body = http.request(sdk, method="POST", data=_SOAP.encode(), timeout=timeout,
                                   verify_tls=verify_tls, retries=0, backoff=0, direct=True,
                                   headers={"Content-Type": "text/xml; charset=utf-8",
                                            "SOAPAction": "urn:vim25/6.0"})
    if status != 200:
        return None
    return parse_vmware_about(body.decode("utf-8", "replace"))


def discover(assets: list[Asset], aliases: dict, scope=None, timeout=8, verify_tls=False,
             vmware=True) -> list[str]:
    """Varlıkların hedeflerini yoklar; bulunan sürümleri bileşen olarak ekler/günceller."""
    log_lines = []
    for a in assets:
        for url in _host_urls(a):
            host = urlparse(url).hostname
            if scope and not scope.allowed(host):
                log_lines.append(f"[ATLANDI] {a.label()} {url}: kapsam (allowed_networks) dışında")
                continue
            found = []
            try:
                headers = probe_http(url, timeout, verify_tls)
                found += [(p, v, ev) for p, v, ev in parse_headers(headers)]
            except Exception as e:  # noqa: BLE001
                log_lines.append(f"[HATA] {a.label()} {url}: {e}")
                continue
            if vmware:
                try:
                    about = probe_vmware(url, timeout, verify_tls)
                    if about:
                        comp = vmware_component(about, aliases)
                        _upsert(a, comp)
                        log_lines.append(f"[BULUNDU] {a.label()} {url}: {comp.display()} ({about.get('fullName')})")
                except Exception as e:  # noqa: BLE001
                    log.debug("vmware sdk yoklaması başarısız %s: %s", url, e)
            for product, version, ev in found:
                comp = make_component(product, version, aliases, source=f"kesif:http-baslik")
                comp.note = (comp.note + " " if comp.note else "") + f"Kanıt: {ev}"
                _upsert(a, comp)
                log_lines.append(f"[BULUNDU] {a.label()} {url}: {product} {version} ({ev})")
    return log_lines


def _upsert(asset: Asset, comp):
    for i, c in enumerate(asset.components):
        if c.cpe_ids() & comp.cpe_ids():
            if c.version and comp.version and c.version != comp.version:
                comp.note = (comp.note or "") + f" (Envanterdeki sürüm: {c.version} — keşif ile farklı!)"
            if comp.version or not c.version:
                asset.components[i] = comp
            return
    asset.components.append(comp)
