"""E-posta için Türkçe zafiyet açıklaması, risk değerlendirmesi ve çözüm (remediation) metinleri.

NVD açıklamaları İngilizcedir; bu modül CVSS vektörü, CWE sınıfı, açıklamadaki anahtar
kelimeler, CISA KEV / EPSS / PoC bilgisinden kurumsal dilde Türkçe metin üretir.
Orijinal açıklama da e-postada ayrıca yer alır.
"""
from __future__ import annotations

import re
from html import escape as _e

# (anahtar kelime regex, Türkçe zafiyet türü, geçici önlem anahtarı)
_KEYWORD_TYPES = [
    (r"remote code execution|(execute|run) arbitrary [\w ]{0,20}(code|commands)|arbitrary code execution|code injection",
     "Uzaktan Kod Çalıştırma (RCE)", "rce"),
    (r"command injection|os command", "İşletim Sistemi Komut Enjeksiyonu", "rce"),
    (r"authentication bypass|bypass authentication|unauthenticated access|missing authentication",
     "Kimlik Doğrulama Atlatma", "auth"),
    (r"sql injection", "SQL Enjeksiyonu", "web"),
    (r"path traversal|directory traversal", "Dizin Atlatma (Path Traversal)", "web"),
    (r"server-side request forgery|ssrf", "Sunucu Taraflı İstek Sahteciliği (SSRF)", "web"),
    (r"deserializ", "Güvensiz Seri Durumdan Çıkarma (Deserialization)", "rce"),
    (r"cross-site scripting|xss", "Siteler Arası Betik Çalıştırma (XSS)", "web"),
    (r"privilege escalation|elevation of privilege|escalate privileges", "Yetki Yükseltme", "privesc"),
    (r"denial of service|crash|resource exhaustion", "Hizmet Engelleme (DoS)", "dos"),
    (r"information disclosure|sensitive information|reveal the source|disclose", "Bilgi İfşası", "info"),
    (r"file upload", "Kısıtlanmamış Dosya Yükleme", "rce"),
    (r"buffer overflow|out-of-bounds write|heap overflow|memory corruption|use-after-free|use after free",
     "Bellek Bozulması", "rce"),
    (r"csrf|cross-site request forgery", "Siteler Arası İstek Sahteciliği (CSRF)", "web"),
]

_CWE_TYPES = {
    "CWE-78": ("İşletim Sistemi Komut Enjeksiyonu", "rce"), "CWE-77": ("Komut Enjeksiyonu", "rce"),
    "CWE-94": ("Kod Enjeksiyonu", "rce"), "CWE-89": ("SQL Enjeksiyonu", "web"),
    "CWE-79": ("Siteler Arası Betik Çalıştırma (XSS)", "web"), "CWE-22": ("Dizin Atlatma (Path Traversal)", "web"),
    "CWE-287": ("Hatalı Kimlik Doğrulama", "auth"), "CWE-306": ("Kritik Fonksiyonda Kimlik Doğrulama Eksikliği", "auth"),
    "CWE-288": ("Kimlik Doğrulama Atlatma", "auth"), "CWE-862": ("Eksik Yetkilendirme", "auth"),
    "CWE-863": ("Hatalı Yetkilendirme", "auth"), "CWE-502": ("Güvensiz Seri Durumdan Çıkarma", "rce"),
    "CWE-434": ("Kısıtlanmamış Dosya Yükleme", "rce"), "CWE-918": ("SSRF", "web"),
    "CWE-611": ("XML Dış Varlık (XXE)", "web"), "CWE-352": ("CSRF", "web"),
    "CWE-787": ("Sınır Dışı Bellek Yazma", "rce"), "CWE-125": ("Sınır Dışı Bellek Okuma", "info"),
    "CWE-416": ("Serbest Bırakılmış Belleğin Kullanımı", "rce"), "CWE-119": ("Bellek Taşması", "rce"),
    "CWE-120": ("Arabellek Taşması", "rce"), "CWE-400": ("Kontrolsüz Kaynak Tüketimi (DoS)", "dos"),
    "CWE-200": ("Bilgi İfşası", "info"), "CWE-269": ("Hatalı Yetki Yönetimi", "privesc"),
    "CWE-798": ("Gömülü (Hard-coded) Kimlik Bilgisi", "auth"), "CWE-20": ("Hatalı Girdi Doğrulama", "web"),
    "CWE-1321": ("Prototip Kirletme", "web"), "CWE-74": ("Enjeksiyon", "web"),
    "CWE-732": ("Hatalı Dosya/Kaynak İzinleri", "privesc"), "CWE-427": ("Kontrolsüz Arama Yolu", "privesc"),
}

_MITIGATION = {
    "rce": "Yama uygulanana kadar ilgili servise erişimi yalnızca yetkili IP adresleriyle sınırlayınız; "
           "servis internete açık ise erişimi geçici olarak kapatmayı değerlendiriniz. WAF/IPS üzerinde ilgili "
           "imzaları etkinleştiriniz ve sunucuda olağandışı süreç/dosya oluşumlarını izleyiniz.",
    "auth": "Yama uygulanana kadar yönetim arayüzlerine erişimi yalnızca yönetim ağı/VPN üzerinden olacak şekilde "
            "kısıtlayınız, yetkili hesapları ve oturum kayıtlarını gözden geçiriniz.",
    "web": "Yama uygulanana kadar WAF kurallarını etkinleştiriniz, uygulamanın erişim kayıtlarını şüpheli "
           "istekler açısından izleyiniz.",
    "privesc": "Sisteme erişebilen kullanıcı ve yetkili hesap sayısını en aza indiriniz; EDR/log izlemesinde "
               "yetki yükseltme belirtilerini takip ediniz.",
    "dos": "Hız sınırlama (rate limiting) ve erişim kısıtlaması uygulayınız; servis erişilebilirliğini izleyiniz.",
    "info": "İlgili servise erişimi kısıtlayınız ve ifşa olabilecek kimlik bilgisi/anahtarları gözden geçiriniz.",
    None: "Üretici bülteninde yer alan geçici çözüm (workaround) adımlarını uygulayınız, servise erişimi "
          "kısıtlayınız ve ilgili kayıtları izleyiniz.",
}

_AV = {"N": "ağ üzerinden uzaktan", "A": "aynı ağ segmentinden", "L": "sisteme yerel erişimle",
       "P": "fiziksel erişimle"}
_PR = {"N": "herhangi bir kimlik doğrulaması gerektirmeden", "L": "düşük yetkili bir kullanıcı hesabıyla",
       "H": "yönetici yetkisine sahip bir hesapla"}
_UI = {"N": "kullanıcı etkileşimi olmaksızın", "R": "bir kullanıcının etkileşimini (ör. bağlantı açma) gerektirerek",
       "P": "kullanıcının aktif etkileşimini gerektirerek", "A": "kullanıcının aktif etkileşimini gerektirerek"}
_SEV_TR = {"CRITICAL": "Kritik", "HIGH": "Yüksek", "MEDIUM": "Orta", "LOW": "Düşük", "NONE": "Yok",
           "UNKNOWN": "Henüz puanlanmamış"}


def severity_tr(sev: str) -> str:
    return _SEV_TR.get((sev or "UNKNOWN").upper(), sev)


def _vector(v: str) -> dict:
    return dict(p.split(":", 1) for p in (v or "").split("/") if ":" in p)


def vuln_type(cve) -> tuple[str, str | None]:
    text = (cve.description or "").lower()
    for pat, name, mit in _KEYWORD_TYPES:
        if re.search(pat, text):
            return name, mit
    for cwe in cve.cwes:
        if cwe in _CWE_TYPES:
            return _CWE_TYPES[cwe]
    return "Güvenlik Zafiyeti", None


def summary_tr(cve, product: str) -> str:
    """'Zafiyet nedir' paragrafı."""
    name, _ = vuln_type(cve)
    vec = _vector(cve.vector)
    s = f"{cve.id}, {_e(product)} ürününde bulunan <b>{name}</b> türünde bir zafiyettir."
    if vec.get("AV"):
        parts = [_AV.get(vec["AV"]), _PR.get(vec.get("PR", "")), _UI.get(vec.get("UI", ""))]
        parts = [p for p in parts if p]
        s += " Zafiyet, saldırgan tarafından " + ", ".join(parts) + " istismar edilebilmektedir."
    return s


def risk_tr(cve, asset_count: int = 1) -> str:
    vec = _vector(cve.vector)
    impacts = []
    if vec.get("C") == "H" or vec.get("VC") == "H":
        impacts.append("sistemdeki gizli/kişisel verilere yetkisiz erişim")
    if vec.get("I") == "H" or vec.get("VI") == "H":
        impacts.append("veri ve sistem bütünlüğünün bozulması (sistemin ele geçirilmesi dahil)")
    if vec.get("A") == "H" or vec.get("VA") == "H":
        impacts.append("hizmet kesintisi")
    name, _ = vuln_type(cve)
    if not impacts:
        impacts.append("sistemin güvenliğinin olumsuz etkilenmesi")
    score = f"CVSS {cve.cvss} ({severity_tr(cve.severity)})" if cve.cvss is not None else \
        "Henüz CVSS puanı yayımlanmamıştır"
    out = [f"<b>Risk seviyesi:</b> {score}.",
           "Başarılı bir istismar durumunda " + ", ".join(impacts) + " söz konusu olabilir."]
    if vec.get("AV") == "N" and vec.get("PR") == "N":
        out.append("Zafiyet kimlik doğrulama gerektirmeden ağ üzerinden istismar edilebildiğinden, özellikle "
                   "internete veya geniş ağ segmentlerine açık sistemler için risk yüksektir.")
    if cve.kev:
        r = ("<b>Bu zafiyet, CISA Bilinen İstismar Edilen Zafiyetler (KEV) kataloğunda yer almaktadır; "
             "yani gerçek saldırılarda aktif olarak istismar edilmektedir.</b>")
        if (cve.kev.get("knownRansomwareCampaignUse") or "").lower() == "known":
            r += " Fidye yazılımı kampanyalarında kullanıldığı bilinmektedir."
        out.append(r)
    if cve.pocs:
        out.append(f"İnternet üzerinde herkese açık {len(cve.pocs)} adet kavram kanıtı (PoC) / istismar kodu "
                   "bulunmaktadır; bu durum istismar edilme olasılığını önemli ölçüde artırmaktadır.")
    if cve.epss is not None:
        out.append(f"FIRST EPSS modeline göre önümüzdeki 30 gün içinde istismar edilme olasılığı "
                   f"%{cve.epss * 100:.1f}'dir.")
    if asset_count > 1:
        out.append(f"Sorumluluğunuzdaki {asset_count} sistem bu zafiyetten etkilenmektedir.")
    return " ".join(out)


def remediation_tr(cve, product: str, fixes: list[str]) -> list[str]:
    """Çözüm/remediation adımları (HTML parçaları listesi)."""
    _, mit = vuln_type(cve)
    steps = []
    if fixes:
        steps.append(f"{_e(product)} bileşenini üreticinin yayımladığı düzeltilmiş sürüme "
                     f"(<b>{_e(', '.join(fixes))}</b>) veya daha güncel desteklenen bir sürüme yükseltiniz.")
    else:
        steps.append(f"{_e(product)} bileşeni için üreticinin yayımladığı güvenlik güncellemesini/yamayı uygulayınız "
                     f"(etkilenmeyen sürüm bilgisi aşağıdaki üretici bülteninde yer almaktadır).")
    links = cve.advisory_links(3)
    if links:
        steps.append("Üretici güvenlik bülteni: " + ", ".join(f"<a href='{_e(u)}'>{_e(u)}</a>" for u in links))
    if cve.kev and cve.kev.get("requiredAction"):
        steps.append(f"CISA tarafından önerilen aksiyon: <i>{_e(cve.kev['requiredAction'])}</i>")
    steps.append("<b>Geçici önlem</b> (yama hemen uygulanamıyorsa): " + _MITIGATION.get(mit, _MITIGATION[None]))
    steps.append("Güncelleme sonrasında sürüm bilgisini doğrulayarak bu e-postaya yanıt olarak iletiniz; "
                 "kapatma doğrulama taraması Bilgi Güvenliği birimi tarafından gerçekleştirilecektir.")
    return steps
