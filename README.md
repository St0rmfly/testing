# cvescan — Envanter Tabanlı CVE Etki Analizi ve Ekip Bildirimi

Kurum envanterini (sunucular, uygulamalar, üzerlerinde çalışan eklentiler: PHP, IIS/ASPX,
Windows, vCenter/ESXi, Apache, Tomcat, Fortinet, …) yeni yayımlanan CVE'lerle karşılaştırır,
etkilenen sistemleri bulur, isteğe bağlı olarak hedef üzerinde **aktif doğrulama** yapar ve
bulguları **önceden tanımlanmış ekiplere e-posta ile** iletir.

```
 Envanter (CSV/JSON/YAML)                     İnternet kaynakları
        │                         ┌───────────────────────────────────────────┐
        ▼                         │ NVD API 2.0  → CVE + CPE/sürüm aralıkları  │
 [discover] canlı sürüm keşfi     │ CISA KEV     → aktif istismar edilenler    │
  HTTP başlıkları, vCenter SDK    │ FIRST EPSS   → istismar olasılığı          │
        │                         │ PoC-in-GitHub/GitHub → herkese açık PoC    │
        ▼                         └───────────────────────────────────────────┘
 [match] CPE + sürüm aralığı eşleştirme ◄──────────────┘
        │
        ▼
 [active] nuclei CVE şablonları / kurum içi kontrol eklentileri (yalnızca izinli ağlar)
        │
        ▼
 [prioritize] P1–P4 (KEV, CVSS, EPSS, PoC, varlık kritikliği)
        │
        ▼
 [route + notify] ekip kuralları → HTML e-posta + CSV eki → SMTP   |  rapor (HTML/CSV/JSON)
```

Yalnızca Python standart kütüphanesi kullanır (Python ≥ 3.9). YAML config için `pyyaml` gerekir.

## Kurulum

```bash
pip install -e '.[yaml]'          # veya: pip install pyyaml  ve  python -m cvescan ...
export NVD_API_KEY=...            # https://nvd.nist.gov/developers/request-an-api-key (ücretsiz, hız için şart)
export CVESCAN_SMTP_PASSWORD=...  # config'te smtp.username tanımlıysa
export GITHUB_TOKEN=...           # (isteğe bağlı) PoC araması için GitHub arama API'si
```

Aktif doğrulama için (isteğe bağlı): [nuclei](https://github.com/projectdiscovery/nuclei) kurun ve
`nuclei -update-templates` çalıştırın.

## Hızlı deneme (çevrimdışı örnek veri ile)

```bash
python -m cvescan inventory -i examples/envanter.csv -c examples/config.yaml
python -m cvescan scan -i examples/envanter.csv -c examples/config.yaml \
    --nvd-file examples/nvd_ornek.json --kev-file examples/kev_ornek.json --offline
```

`out/` altında `rapor_*.html|csv|json` ve `out/mails/*.eml` (ekip başına gönderilecek e-postalar) oluşur.

## Gerçek kullanım

```bash
# Son 7 günde yayımlanan/güncellenen CVE'ler; e-postalar dry-run (.eml olarak kaydedilir)
python -m cvescan scan -i envanter.csv -c config.yaml --days 7

# Zamanlanmış görev: son başarılı taramadan beri olanlar, e-postaları gönder
python -m cvescan scan -i envanter.csv -c config.yaml --since-last --send

# İlk kurulum / taban tarama: envanterdeki ürünleri etkileyen TÜM bilinen CVE'ler
python -m cvescan scan -i envanter.csv -c config.yaml --mode product --min-severity HIGH

# Canlı sürüm keşfi + aktif doğrulama (yalnızca active.allowed_networks içindeki hedefler)
python -m cvescan scan -i envanter.csv -c config.yaml --days 7 --discover --active --send

# Sadece sürüm keşfi yapıp güncel envanter üret
python -m cvescan discover -i envanter.csv -c config.yaml -o envanter_guncel.csv

# SMTP testi
python -m cvescan test-mail -c config.yaml --team web --send
```

Çıkış kodları: `0` bulgu yok, `1` bulgu var, `2` en az bir P1 (acil) bulgu var — izleme/CI için.

Örnek cron (her gün 07:30):
```
30 7 * * * cd /opt/cvescan && python -m cvescan scan -i envanter.csv -c config.yaml --since-last --send >> cvescan.log 2>&1
```

## Envanter biçimi

CSV (virgül, noktalı virgül veya tab ayraçlı; Excel'den kaydedilebilir). Aynı `asset_id`
(yoksa `hostname`) ile gelen satırlar tek varlığın bileşenleri olarak birleşir:

| sütun | açıklama |
|---|---|
| `asset_id`, `hostname`, `ip` | varlık kimliği |
| `category` | yönlendirme kuralları için (web, sunucu, sanallastirma …) |
| `team` | doluysa doğrudan bu ekibe gider (config'teki `teams` anahtarı) |
| `criticality` | `dusuk/orta/yuksek/kritik` — yüksek/kritik öncelik bir kademe artar |
| `tags` | `;` ayraçlı etiketler (dmz, internet …) |
| `targets` | aktif keşif/doğrulama için URL/host (`https://web01`, `;` ayraçlı) |
| `product`, `version` | ürün adı ve sürüm (`PHP`, `8.1.25`; `vCenter`, `7.0 U3o`; `Windows Server 2019`, `10.0.17763.5329`) |
| `vendor`, `update` | isteğe bağlı |
| `cpe` | isteğe bağlı, kesin eşleşme için tam CPE (`cpe:2.3:a:php:php:8.1.25:*:*:*:*:*:*:*`) |

Ürün adları `cvescan/data/product_aliases.json` ile NVD CPE adlarına çevrilir (PHP, IIS, ASP.NET,
vCenter, ESXi, Windows Server/10/11, Apache, Tomcat, nginx, Exchange, SQL Server, FortiOS, PAN-OS,
NetScaler, Ivanti, Confluence, GitLab … ). Kuruma özel ürünler `config.yaml → aliases` ile eklenir.
`python -m cvescan inventory` komutu her bileşenin hangi CPE'ye eşlendiğini ve tahmini eşlemeleri gösterir.

**Sürüm ipuçları**
- Windows: NVD, Windows CVE'lerini **build numarasıyla** tanımlar → `10.0.17763.5329` gibi tam
  build girin (`winver` / `[System.Environment]::OSVersion` / `ver`).
- vCenter/ESXi: update seviyesini de yazın: `7.0 U3o`, `8.0 U2c`. Sadece `8.0` yazılırsa bulgular
  "Olası" olarak işaretlenir.

JSON/YAML biçimi de desteklenir: `{"assets": [{"asset_id": .., "team": .., "components": [{"product": "php", "version": "8.1.25"}]}]}`

## Eşleştirme mantığı

- NVD kaydındaki `configurations` ağacı (AND/OR, negate, `vulnerable` bayrağı) değerlendirilir;
  `versionStart/EndIncluding/Excluding` aralıkları ve CPE `update` alanı karşılaştırılır.
- "running on" platform koşulları (ör. CVE-2024-4577: PHP **ve** Windows) envanterdeki işletim
  sistemine göre doğrulanır; işletim sistemi bilinmiyorsa koşul sağlanmış varsayılır.
- NVD'nin henüz CPE analizi yapmadığı yeni CVE'ler (*Awaiting Analysis*) açıklama metnindeki ürün
  adı ve "before X / through Y" sürüm sınırlarıyla **"Olası"** olarak işaretlenir.
- `lastMod` modu NVD'nin sonradan CPE eklediği CVE'leri de yakalar; ayrıca tarama penceresinde
  CISA KEV'e yeni eklenen eski CVE'ler de değerlendirilir.

Durumlar: **Doğrulandı** (aktif test eşleşti) · **Etkileniyor** (sürüm eşleşmesi) ·
**Olası** (sürüm/update eksik, manuel doğrulama) · **Tespit edilmedi** (yalnızca "olası" bulgular için,
aktif testte iz bulunamadı).

Öncelik: **P1** (48 saat) KEV / aktif doğrulanmış / CVSS≥9 + PoC veya yüksek EPSS ·
**P2** (7 gün) CVSS≥7, EPSS≥0.1 · **P3** (30 gün) CVSS≥4 veya henüz puanlanmamış · **P4** (90 gün).
Varlık kritikliği yüksek/kritik ise bir kademe yükselir; "Olası" bulgular (KEV değilse) bir kademe düşer.

## Aktif doğrulama (PoC) — güvenlik ilkeleri

`--active` verildiğinde, sürüm eşleşmesi bulunan CVE'ler hedef üzerinde test edilir:

1. **nuclei şablonları**: `nuclei-templates` içinde `CVE-XXXX-YYYY.yaml` varsa yalnızca o şablon,
   yalnızca o varlığın `targets` adreslerine karşı çalıştırılır.
2. **Kurum içi kontrol eklentileri** (`checks/*.py`): internetten bulunan PoC'lerin **sadece tespit
   kısmı** alınarak yazılmış zararsız kontroller. Örnek: `checks/cve_2021_21972_vcenter.py`
   (yalnızca GET isteği; dosya yüklemez, komut çalıştırmaz).

Bilinçli tasarım kararları:
- İnternetten indirilen PoC/exploit kodu **otomatik çalıştırılmaz**. GitHub'daki PoC depolarının
  önemli bir kısmı sahte ya da zararlı yazılım içerir; ayrıca çoğu PoC tespit değil istismar yapar
  (servis çökmesi, dosya yazma). Bulunan PoC bağlantıları rapora ve e-postaya eklenir ve önceliği
  artırır; doğrulama için gözden geçirilip `checks/` altına eklenmelidir.
- Aktif testler yalnızca `active.allowed_networks` / `allowed_hosts` içindeki hedeflere yapılır;
  liste boşsa hiçbir hedef test edilmez. Taramadan önce yazılı onay/kapsam alınmalıdır.
- Aktif testte eşleşme bulunmaması, sürümle eşleşmiş bir bulguyu kapatmaz (şablon/koşul farkları olabilir).

### Yeni kontrol eklentisi

```python
from cvescan import http
from cvescan.active import Check, CheckResult

class MyCheck(Check):
    name = "urun-xyz"
    cve_ids = ["CVE-2026-12345"]
    def run(self, target, finding):
        status, headers, body = http.request(target + "/version", verify_tls=False, retries=0, direct=True)
        ...
        return CheckResult(True, "kanıt")   # True / False / None

CHECKS = [MyCheck()]
```

## Canlı sürüm keşfi (`--discover`)

Envanterdeki sürüm eski/yanlış olabilir. `targets` tanımlı varlıklarda istismar yükü göndermeden:
- HTTP başlıkları: `Server`, `X-Powered-By`, `X-AspNet-Version` → IIS, Apache, nginx, PHP, ASP.NET, Tomcat, OpenSSL
- VMware `/sdk` `RetrieveServiceContent` → vCenter/ESXi ürün, sürüm ve build

Bulunan sürüm envanterdekinden farklıysa bulguya not düşülür. (Windows build bilgisi için
envanter/CMDB/SCCM/WSUS dışa aktarımı önerilir.)

## E-posta bildirimleri

- `teams`: ekip adı, `emails`, `cc`, `min_severity`, `include_possible`
- `routing`: envanterde `team` yoksa ilk eşleşen kural (alanlar: `category`, `product`, `vendor`,
  `tags`, `hostname`, `criticality`, `min_cvss`, `kev`, `priority`; glob desteklenir, `continue: true`)
- `always_notify`: ek olarak bilgilendirilecek ekipler (ör. KEV ve P1 → SOME)
- `default_team`: hiçbir kurala uymayanlar
- Her ekibe tek, önceliğe göre sıralı bir HTML e-posta + Excel uyumlu CSV eki gönderilir.
- **Tekrar bildirim engeli**: gönderilen bulgular `.cvescan/state.db`'ye kaydedilir; aynı bulgu
  tekrar gönderilmez. Öncelik yükselirse, durum değişirse (ör. aktif testte doğrulandı) veya
  `renotify_days` geçmişse hatırlatma gönderilir. `--force` ile hepsi tekrar gönderilir.
- Varsayılan **dry-run**: e-postalar `out/mails/*.eml` olarak kaydedilir; `--send` ile gönderilir.

## Testler

```bash
python -m unittest discover -s tests -v
```

## Bilinen sınırlamalar

- Eşleştirme NVD'nin CPE verisi kadar iyidir; NVD analiz kuyruğundaki CVE'ler yalnızca metin tabanlı
  "Olası" eşleşme alır.
- Linux dağıtım paketlerinde (backport edilmiş yamalar) upstream sürüm numarası yanıltıcı olabilir;
  bu varlıklar için dağıtımın kendi güvenlik bültenleri esas alınmalıdır.
- vCenter/ESXi build → update harfi eşlemesi otomatik yapılmaz; keşif "Olası" üretir, envanterde
  update seviyesi belirtilmelidir.
