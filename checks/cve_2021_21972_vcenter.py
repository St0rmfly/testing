"""Örnek kurum içi kontrol eklentisi: CVE-2021-21972 (vCenter vROps eklentisi RCE).

Zararsız (non-destructive) tespit: savunmasız sürümlerde kimlik doğrulamasız erişilebilen
uploadova uç noktasına yalnızca GET isteği gönderilir. Savunmasız sistem 405 (Method Not
Allowed) döner; yamalı / workaround uygulanmış sistem 404 döner. Dosya yüklenmez,
komut çalıştırılmaz.

Yeni eklenti yazarken:
  * internetten bulunan PoC'yi okuyun, yalnızca TESPİT kısmını (sürüm/uç nokta/yanıt farkı)
    alın; payload, dosya yazma, komut çalıştırma içeren adımları ALMAYIN,
  * sınıfa non_destructive = True ekleyin (bu bayrak yoksa eklenti çalıştırılmaz),
  * CHECKS listesine Check alt sınıfı örneği ekleyin,
  * run() -> CheckResult(True=doğrulandı / False=tespit edilmedi / None=belirsiz, kanıt).
"""
from urllib.parse import urlparse

from cvescan import http
from cvescan.active import Check, CheckResult


class VCenterUploadOva(Check):
    name = "vcenter-uploadova"
    non_destructive = True  # yalnızca GET; gözden geçirildi
    cve_ids = ["CVE-2021-21972"]

    def run(self, target, finding):
        u = urlparse(target)
        url = f"{u.scheme or 'https'}://{u.netloc}/ui/vropspluginui/rest/services/uploadova"
        status, _, _ = http.request(url, timeout=10, verify_tls=False, retries=0, backoff=0, direct=True)
        if status == 405:
            return CheckResult(True, f"{url} -> HTTP 405 (uç nokta erişilebilir, savunmasız)")
        if status in (404, 401, 403):
            return CheckResult(False, f"{url} -> HTTP {status} (uç nokta kapalı)")
        return CheckResult(None, f"{url} -> HTTP {status} (belirsiz)")


CHECKS = [VCenterUploadOva()]
