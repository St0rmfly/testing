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

> **İlk kez kuruyorsanız:** adım adım anlatım için [KURULUM.md](KURULUM.md) dosyasına bakın.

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

## Web arayüzü

```bash
export CVESCAN_UI_PASSWORD='güçlü-bir-parola'     # tanımlanmazsa açılışta tek kullanımlık anahtar üretilir
python -m cvescan ui -c config.yaml -i envanter.csv  # http://127.0.0.1:8765/
```

| Sekme | İçerik |
|---|---|
| **Panel** | Öncelik dağılımı, KEV sayısı, etkilenen varlık, ekip bazında dağılım, öne çıkan zafiyetler, onay bekleyen e-postalar |
| **Bulgular** | Rapor geçmişi, öncelik/durum/ekip filtresi, arama, bulgu detayı (CVSS vektörü, KEV, EPSS, PoC, çözüm, kanıt), CSV/HTML rapor |
| **Envanter** | CSV/JSON/YAML yükleme, boş şablon, ürün → NVD CPE eşlemesi ve tahmini eşleme uyarıları |
| **Tarama** | Kapsam (yeni CVE / ürün bazlı), dönem, canlı sürüm keşfi, aktif doğrulama (nuclei + kontrol PoC'leri), canlı tarama günlüğü |
| **Onay Kuyruğu** | Ekip e-postalarını önizleme, **GÖNDER** yazarak onaylama, gerekçeyle reddetme, gönderim geçmişi (kim/ne zaman) |
| **Ayarlar** | Ekipler, yönlendirme kuralları, SMTP durumu, aktif test kapsamı, SLA süreleri, test e-postası |

Güvenlik: varsayılan olarak yalnızca `127.0.0.1` dinlenir; ağa açmak için `--host 0.0.0.0 --tls-cert sertifika.pem
--tls-key anahtar.pem` kullanın. Oturum çerezi HttpOnly/SameSite=Strict, tüm değişiklik isteklerinde CSRF
anahtarı zorunlu; e-posta önizlemeleri sandbox içinde gösterilir. E-posta gönderimi sunucu tarafında da
"GÖNDER" onayı olmadan yapılmaz.

## Hızlı deneme (çevrimdışı örnek veri ile)

```bash
python -m cvescan inventory -i examples/envanter.csv -c examples/config.yaml
python -m cvescan scan -i examples/envanter.csv -c examples/config.yaml \
    --nvd-file examples/nvd_ornek.json --kev-file examples/kev_ornek.json --offline
```

Arayüzde aynısı için: Tarama sekmesinde "Çevrimdışı" seçip "Çevrimdışı veri" alanlarına
`examples/nvd_ornek.json` ve `examples/kev_ornek.json` yollarını girin.

`out/` altında `rapor_*.html|csv|json` oluşur; ekip e-postaları `.cvescan/outbox/<parti>/` altında **onay kuyruğuna** alınır (gönderilmez).

## Gerçek kullanım

```bash
# Son 7 günde yayımlanan/güncellenen CVE'ler; tarama sonunda ekip ekip gönderim onayı sorulur
python -m cvescan scan -i envanter.csv -c config.yaml --days 7

# Zamanlanmış görev: son taramadan beri olanlar; onay sorulmaz, e-postalar kuyrukta bekler
python -m cvescan scan -i envanter.csv -c config.yaml --since-last --no-prompt

# Onay kuyruğu
python -m cvescan outbox list -c config.yaml                     # partiler ve durumları
python -m cvescan outbox show [PARTI] -c config.yaml             # alıcı, konu, bulgular, HTML önizleme yolu
python -m cvescan outbox approve [PARTI] -c config.yaml [--team web]   # 'GÖNDER' yazılarak onaylanır
python -m cvescan outbox reject [PARTI] -c config.yaml --reason "..."

# İlk kurulum / taban tarama: envanterdeki ürünleri etkileyen TÜM bilinen CVE'ler
python -m cvescan scan -i envanter.csv -c config.yaml --mode product --min-severity HIGH

# Canlı sürüm keşfi + aktif doğrulama (yalnızca active.allowed_networks içindeki hedefler)
python -m cvescan scan -i envanter.csv -c config.yaml --days 7 --discover --active

# Sadece sürüm keşfi yapıp güncel envanter üret
python -m cvescan discover -i envanter.csv -c config.yaml -o envanter_guncel.csv

# SMTP testi
python -m cvescan test-mail -c config.yaml --team web     # gönderim öncesi onay ister
```

Çıkış kodları: `0` bulgu yok, `1` bulgu var, `2` en az bir P1 (acil) bulgu var — izleme/CI için.

Örnek cron (her gün 07:30):
```
30 7 * * * cd /opt/cvescan && python -m cvescan scan -i envanter.csv -c config.yaml --since-last --no-prompt >> cvescan.log 2>&1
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

## Aktif doğrulama (PoC) — yalnızca kontrol yapan testler

`--active` verildiğinde, sürüm eşleşmesi bulunan CVE'ler hedef üzerinde **sadece iki yolla** test edilir:

1. **nuclei CVE şablonları**: `nuclei-templates` içinde `CVE-XXXX-YYYY.yaml` varsa yalnızca o şablon,
   yalnızca o varlığın `targets` adreslerine karşı çalıştırılır. Şu şablonlar **çalıştırılmaz**:
   `intrusive`, `dos`, `fuzz`, `bruteforce`, `default-login` etiketliler ve `code`, `headless`,
   `javascript` protokolü içerenler (şablon dosyası çalıştırılmadan önce incelenir, ayrıca nuclei'ye
   `-etags` ile aynı liste verilir).
2. **Kontrol PoC eklentileri** (`checks/*.py`): internetten bulunan PoC'lerin **yalnızca tespit kısmı**
   alınarak yazılmış kontroller. Eklenti sınıfında `non_destructive = True` beyanı yoksa **yüklenmez**.
   Örnek: `checks/cve_2021_21972_vcenter.py` (yalnızca GET; dosya yüklemez, komut çalıştırmaz).

Diğer ilkeler:
- İnternetten indirilen PoC/exploit kodu **otomatik çalıştırılmaz** (bir kısmı sahte/zararlıdır, çoğu
  tespit yerine istismar yapar). Bulunan PoC bağlantıları rapora/e-postaya eklenir ve önceliği artırır.
- Aktif testler yalnızca `active.allowed_networks` / `allowed_hosts` içindeki hedeflere yapılır;
  liste boşsa hiçbir hedef test edilmez. Taramadan önce yazılı onay/kapsam alınmalıdır.
- Aktif testte eşleşme bulunmaması, sürümle eşleşmiş bir bulguyu kapatmaz.

### Yeni kontrol eklentisi

```python
from cvescan import http
from cvescan.active import Check, CheckResult

class MyCheck(Check):
    name = "urun-xyz"
    non_destructive = True     # zorunlu: yalnızca tespit yapıldığının beyanı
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

### İçerik
Her ekibe tek bir kurumsal e-posta hazırlanır (`config.yaml → mail` ile metinler özelleştirilebilir):

1. **Selamlama ve giriş** — "Sayın {Ekip} Yetkilileri," + taramanın amacı ve talep
2. **Özet** — öncelik bazında bulgu sayısı, kapatma süresi ve hedef tarih (`notify.sla_days`)
3. **Zafiyetli Envanter Listesi (tablo)** — sunucu, IP, kritiklik, bileşen, mevcut sürüm, CVE, CVSS,
   öncelik, durum, hedef sürüm, son tarih. Aynı tablo Excel uyumlu **CSV eki** olarak da eklenir.
4. **Zafiyet Detayları** (her CVE için):
   - *Zafiyet Nedir?* — zafiyet türü (RCE, kimlik doğrulama atlatma, SQLi …) ve istismar koşulları
     (CVSS vektöründen Türkçe), altında orijinal NVD açıklaması
   - *Risk* — CVSS, etki (gizlilik/bütünlük/erişilebilirlik), CISA KEV / fidye yazılımı kullanımı,
     herkese açık PoC sayısı, EPSS olasılığı, etkilenen sistem sayısı
   - *Etkilenen Sistemler*
   - *Çözüm / Kapatma Adımları* — hedef sürüm, üretici bülteni, CISA önerilen aksiyon, yama hemen
     uygulanamazsa zafiyet türüne göre geçici önlem, kapatma bildirimi
   - *Hedef Kapatma Tarihi*, *Tespit Kanıtı* (aktif testten), *Referans*
5. **Sizden Beklenen Aksiyonlar**, kapanış, imza, gizlilik notu

### Gönderim onayı
**Hiçbir e-posta onay verilmeden gönderilmez.**
- `scan` e-postaları `.cvescan/outbox/<parti>/` altına kaydeder (`.eml` + HTML önizleme + `manifest.json`).
- Terminalden çalıştırıldıysa tarama sonunda her ekip için alıcılar, konu ve bulgu listesi gösterilir;
  `e` seçilip ardından **`GÖNDER`** yazılırsa o ekibin e-postası gönderilir. Varsayılan yanıt "beklet"tir.
- Cron vb. etkileşimsiz çalışmada (`--no-prompt` veya terminal yoksa) e-postalar kuyrukta bekler;
  `cvescan outbox approve` ile (yine `GÖNDER` onayıyla) gönderilir veya `outbox reject` ile reddedilir.
- Onaylayan kullanıcı, zaman ve sonuç `manifest.json`'a kaydedilir. Yeni tarama yeni bir parti
  oluşturduğunda onay bekleyen eski parti "yenisiyle değiştirildi" olarak kapanır.

### Yönlendirme ve tekrar bildirim
- `teams`: ekip adı, `emails`, `cc`, `min_severity`, `include_possible`
- `routing`: envanterde `team` yoksa ilk eşleşen kural (alanlar: `category`, `product`, `vendor`,
  `tags`, `hostname`, `criticality`, `min_cvss`, `kev`, `priority`; glob desteklenir, `continue: true`)
- `always_notify`: ek olarak bilgilendirilecek ekipler (ör. KEV ve P1 → SOME)
- `default_team`: hiçbir kurala uymayanlar
- Gönderilen bulgular `.cvescan/state.db`'ye kaydedilir; aynı bulgu tekrar kuyruğa alınmaz. Öncelik
  yükselirse, durum değişirse veya `renotify_days` geçmişse hatırlatma hazırlanır. `--force` ile hepsi.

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
