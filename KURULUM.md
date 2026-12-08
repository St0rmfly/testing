# cvescan — Adım Adım Kurulum ve Kullanım Kılavuzu

Bu kılavuz, daha önce hiç Python programı kurmamış birinin bile **cvescan**'i kurup çalıştırabilmesi
için yazılmıştır. Adımları sırayla uygulayın; her bölümün sonunda "Kontrol" başlığı altında doğru
gidip gitmediğinizi nasıl anlayacağınız yazar.

---

## İçindekiler

0. [Bu uygulama ne yapar?](#0-bu-uygulama-ne-yapar)
1. [Ne gerekiyor? (ön koşullar)](#1-ne-gerekiyor-ön-koşullar)
2. [Python'u kurun](#2-pythonu-kurun)
3. [Uygulama dosyalarını bilgisayara indirin](#3-uygulama-dosyalarını-bilgisayara-indirin)
4. [Komut satırını uygulama klasöründe açın](#4-komut-satırını-uygulama-klasöründe-açın)
5. [Sanal ortam oluşturun ve uygulamayı kurun](#5-sanal-ortam-oluşturun-ve-uygulamayı-kurun)
6. [İlk deneme: örnek verilerle çalıştırın](#6-i̇lk-deneme-örnek-verilerle-çalıştırın)
7. [Web arayüzünü açın](#7-web-arayüzünü-açın)
8. [Kendi kurumunuz için ayarlar (config.yaml)](#8-kendi-kurumunuz-için-ayarlar-configyaml)
9. [Envanter dosyanızı hazırlayın](#9-envanter-dosyanızı-hazırlayın)
10. [NVD API anahtarı alın](#10-nvd-api-anahtarı-alın)
11. [E-posta (SMTP) ayarını yapın ve test edin](#11-e-posta-smtp-ayarını-yapın-ve-test-edin)
12. [İlk gerçek taramayı yapın](#12-i̇lk-gerçek-taramayı-yapın)
13. [E-postaları onaylayıp gönderin](#13-e-postaları-onaylayıp-gönderin)
14. [(İsteğe bağlı) Canlı sürüm keşfi ve aktif doğrulama (nuclei)](#14-i̇steğe-bağlı-canlı-sürüm-keşfi-ve-aktif-doğrulama-nuclei)
15. [Taramayı her gün otomatik çalıştırın](#15-taramayı-her-gün-otomatik-çalıştırın)
16. [Arayüzü başka bilgisayarlardan erişilebilir yapmak](#16-arayüzü-başka-bilgisayarlardan-erişilebilir-yapmak)
17. [Günlük kullanım özeti](#17-günlük-kullanım-özeti)
18. [Sık karşılaşılan sorunlar ve çözümleri](#18-sık-karşılaşılan-sorunlar-ve-çözümleri)
19. [Sözlük](#19-sözlük)

---

## 0. Bu uygulama ne yapar?

Kurumunuzdaki sunucuların ve üzerlerinde çalışan yazılımların (PHP, IIS, Windows Server, vCenter,
Apache, Fortinet vb.) listesini **envanter** olarak alır ve şunları yapar:

1. İnternetteki resmi zafiyet veritabanından (**NVD**) yeni yayımlanan güvenlik açıklarını (**CVE**) çeker.
2. Bu açıkların envanterinizdeki hangi sunucuları, hangi sürüm nedeniyle etkilediğini bulur.
3. Açığın gerçek saldırılarda kullanılıp kullanılmadığını (**CISA KEV**), istismar olasılığını (**EPSS**)
   ve internette hazır saldırı kodu (**PoC**) olup olmadığını kontrol edip önceliklendirir.
4. İsterseniz sunuculara bağlanıp gerçekte çalışan sürümü okur, zararsız kontrollerle açığı doğrular.
5. Her ekip için kurumsal dille yazılmış bir e-posta hazırlar (zafiyet nedir, riski, nasıl kapatılır,
   etkilenen sunucu tablosu).
6. **Sizin onayınız olmadan hiçbir e-postayı göndermez.** Onayı web arayüzünden veya komut satırından verirsiniz.

---

## 1. Ne gerekiyor? (ön koşullar)

| Gereken | Açıklama |
|---|---|
| Bir bilgisayar/sunucu | Windows 10/11, Windows Server 2016+ veya Linux. Uygulama hafiftir; 2 GB RAM yeterlidir. Sürekli açık kalacak bir sunucu idealdir. |
| Python 3.9 veya üstü | Uygulamanın yazıldığı dil. Kurulumu 2. adımda anlatılıyor. |
| İnternet erişimi | Aşağıdaki adreslere HTTPS (443) ile çıkış izni gerekir (bkz. tablo). |
| Kurum içi e-posta sunucusu (SMTP) bilgisi | Sunucu adı, port, gerekiyorsa kullanıcı adı/parola. Sistem/e-posta ekibinizden alın. |
| Envanter listesi | Excel'de tutuyorsanız yeterli; 9. adımda nasıl hazırlanacağı anlatılıyor. |

**İnternet erişimi gereken adresler** (firewall/proxy ekibinize iletin):

| Adres | Ne için |
|---|---|
| `services.nvd.nist.gov` | CVE veritabanı (zorunlu) |
| `www.cisa.gov` | Aktif istismar edilen zafiyetler listesi (KEV) |
| `api.first.org` | İstismar olasılığı (EPSS) |
| `raw.githubusercontent.com`, `api.github.com` | Herkese açık PoC olup olmadığının kontrolü |
| `pypi.org`, `files.pythonhosted.org` | Yalnızca kurulum sırasında (PyYAML paketi) |

> Kurumunuzda internete **proxy** üzerinden çıkılıyorsa 18. bölümdeki "Proxy" maddesine bakın.

---

## 2. Python'u kurun

### Windows

1. Tarayıcıda **https://www.python.org/downloads/** adresine gidin.
2. Sarı **"Download Python 3.x.x"** düğmesine tıklayın, inen dosyayı çalıştırın.
3. Açılan kurulum penceresinin **en altındaki** şu kutuyu **mutlaka işaretleyin**:
   `☑ Add python.exe to PATH`
   (Bu işaretlenmezse komut satırı Python'u bulamaz. En sık yapılan hata budur.)
4. **"Install Now"** seçin, kurulum bitince **"Close"** ile kapatın.

**Kontrol:** Başlat menüsüne `cmd` yazıp **Komut İstemi**'ni açın ve şunu yazıp Enter'a basın:

```
python --version
```

`Python 3.12.x` gibi bir çıktı görmelisiniz. "python tanınmıyor" hatası alırsanız 18. bölüme bakın.

### Linux (Ubuntu/Debian)

Python genelde kuruludur. Terminal açıp kontrol edin; eksik parçaları kurun:

```bash
python3 --version
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git
```

RHEL/Rocky/AlmaLinux için: `sudo dnf install -y python3 python3-pip git`

> Linux'ta bu kılavuzdaki `python` komutlarının yerine `python3` yazın.

---

## 3. Uygulama dosyalarını bilgisayara indirin

Uygulama GitHub'da `st0rmfly/testing` deposunun `ccr-d89fdd48-8hzccb` dalındadır.

### Yöntem A — ZIP olarak indirme (en kolayı)

1. GitHub'da depoya girin, sol üstteki dal (branch) seçicisinden **`ccr-d89fdd48-8hzccb`** dalını seçin.
2. Yeşil **"Code"** düğmesi → **"Download ZIP"**.
3. ZIP'i kalıcı bir yere çıkarın. Örnek:
   - Windows: `C:\cvescan`
   - Linux: `/opt/cvescan`

   Klasörün içinde `cvescan`, `examples`, `checks`, `README.md`, `pyproject.toml` gibi öğeler görmelisiniz.
   (ZIP bazen içine bir klasör daha koyar: `C:\cvescan\testing-ccr-...\` gibi. Bu durumda içteki
   klasörün içeriğini `C:\cvescan` içine taşıyın; `pyproject.toml` doğrudan `C:\cvescan` altında olmalı.)

### Yöntem B — git ile (git kuruluysa)

```bash
git clone -b ccr-d89fdd48-8hzccb https://github.com/st0rmfly/testing.git cvescan
```

> Depo gizliyse (private) GitHub hesabınızla giriş yapmanız istenir.

**Kontrol:** Uygulama klasörünüzde `pyproject.toml` dosyası var mı? Varsa doğru yerdesiniz.

---

## 4. Komut satırını uygulama klasöründe açın

Bundan sonraki **tüm komutları uygulama klasörünün içindeyken** çalıştırmalısınız. Uygulama ayarlarını,
raporlarını ve kontrol eklentilerini bu klasörde arar.

- **Windows:** Dosya Gezgini'nde `C:\cvescan` klasörünü açın, üstteki adres çubuğuna tıklayın,
  `cmd` yazıp Enter'a basın. Komut İstemi doğrudan bu klasörde açılır.
  (Ya da Komut İstemi'nde: `cd C:\cvescan`)
- **Linux:** `cd /opt/cvescan`

**Kontrol:** Windows'ta `dir`, Linux'ta `ls` yazın; listede `pyproject.toml` görünmeli.

---

## 5. Sanal ortam oluşturun ve uygulamayı kurun

"Sanal ortam" (venv), bu uygulamanın ihtiyaç duyduğu paketleri bilgisayarınızdaki diğer Python
programlarından ayrı tutan bir klasördür. Bir kez oluşturulur.

### Windows (Komut İstemi)

```bat
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -e .[yaml]
```

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e '.[yaml]'
```

`activate` komutundan sonra satırın başında **`(.venv)`** yazısını görürsünüz. Bu, sanal ortamın
etkin olduğu anlamına gelir.

> **Önemli:** Komut satırını her kapatıp açtığınızda, uygulamayı kullanmadan önce (4. adımdaki gibi
> klasöre girip) yalnızca `activate` satırını tekrar çalıştırmanız gerekir. Kurulum (`pip install`)
> tekrar gerekmez.

> **PowerShell kullanıyorsanız:** `activate` yerine `.venv\Scripts\Activate.ps1` yazın. "betik
> çalıştırma devre dışı" hatası alırsanız 18. bölüme bakın. Komut İstemi (cmd) kullanmak daha kolaydır.

**Kontrol:**

```
cvescan --help
```

`scan`, `discover`, `inventory`, `test-mail`, `ui`, `outbox` komutlarının listelendiği bir yardım
metni görmelisiniz.

---

## 6. İlk deneme: örnek verilerle çalıştırın

Kendi ayarlarınızla uğraşmadan önce uygulamanın çalıştığını örnek verilerle görelim. Bu adım
internete çıkmaz ve **e-posta göndermez**.

Önce örnek ayar ve envanter dosyalarını kendi çalışma kopyanız olarak kopyalayın:

- Windows:
  ```bat
  copy examples\config.yaml config.yaml
  copy examples\envanter.csv envanter.csv
  ```
- Linux:
  ```bash
  cp examples/config.yaml config.yaml
  cp examples/envanter.csv envanter.csv
  ```

Envanterin doğru okunduğunu görün:

```
cvescan inventory -i envanter.csv -c config.yaml
```

Örnek verilerle bir tarama yapın (Windows'ta `^`, Linux'ta `\` alt satıra devam demektir; tek satıra da yazabilirsiniz):

- Windows:
  ```bat
  cvescan scan -i envanter.csv -c config.yaml --nvd-file examples\nvd_ornek.json --kev-file examples\kev_ornek.json --offline --no-prompt
  ```
- Linux:
  ```bash
  cvescan scan -i envanter.csv -c config.yaml \
    --nvd-file examples/nvd_ornek.json --kev-file examples/kev_ornek.json --offline --no-prompt
  ```

**Kontrol:** Ekranda bir bulgu tablosu (P1, P4 öncelikli 6 bulgu) ve sonunda
"**Onay bekleyen e-postalar: web, guvenlik, sanallastirma, sistem, yazilim**" yazısı görmelisiniz.
Uygulama klasöründe iki yeni klasör oluşur:

- `out\` → raporlar (`rapor_....html` dosyasını çift tıklayıp tarayıcıda açabilirsiniz)
- `.cvescan\` → uygulamanın hafızası (gönderim geçmişi, onay kuyruğu). **Bu klasörü silmeyin.**

> Bu örnek verideki sunucular ve e-posta adresleri hayalidir. Kendi ayarlarınızı yapmadan
> e-posta onaylamayın.

---

## 7. Web arayüzünü açın

Önce arayüz için bir parola belirleyin, sonra arayüzü başlatın:

- Windows (Komut İstemi):
  ```bat
  set CVESCAN_UI_PASSWORD=BurayaGucluBirParola
  cvescan ui -c config.yaml -i envanter.csv
  ```
- Linux:
  ```bash
  export CVESCAN_UI_PASSWORD='BurayaGucluBirParola'
  cvescan ui -c config.yaml -i envanter.csv
  ```

Ekranda `cvescan arayüzü: http://127.0.0.1:8765/` yazısını göreceksiniz. **Bu pencereyi kapatmayın**.
Kapatırsanız arayüz de kapanır.

Tarayıcınızda **http://127.0.0.1:8765/** adresini açın ve belirlediğiniz parolayla giriş yapın.

> Parola belirlemezseniz uygulama her açılışta rastgele bir **erişim anahtarı** üretip ekrana yazar.
> Ekrandaki "Doğrudan giriş" bağlantısını tarayıcıya yapıştırarak girebilirsiniz.

**Arayüzdeki sekmeler:**

| Sekme | Ne işe yarar |
|---|---|
| **Panel** | Son taramanın özeti: kaç acil bulgu var, hangi ekipte ne kadar var, en kritik zafiyetler |
| **Bulgular** | Tüm bulguların listesi; satıra tıklayınca ayrıntı açılır. Filtre, arama, CSV/HTML indirme |
| **Envanter** | Envanter dosyası yükleme, boş şablon indirme, ürünlerin nasıl tanındığını görme |
| **Tarama** | Yeni tarama başlatma ve taramanın günlüğünü canlı izleme |
| **Onay Kuyruğu** | Hazırlanan e-postaları önizleme, onaylayıp gönderme veya reddetme |
| **Ayarlar** | Ekipler, yönlendirme kuralları, e-posta sunucusu durumu, test e-postası |

Arayüzü kapatmak için komut penceresinde **Ctrl + C**'ye basın.

---

## 8. Kendi kurumunuz için ayarlar (config.yaml)

`config.yaml` dosyası uygulamanın tüm ayarlarını içerir. **Not Defteri** (Windows) veya
**Notepad++ / VS Code** ile açabilirsiniz (dosyaya sağ tık → Birlikte aç → Not Defteri).

> **YAML yazım kuralları** (hata almamak için):
> - Girinti için **boşluk** kullanın, **Tab tuşu kullanmayın**.
> - Aynı seviyedeki satırlar aynı sayıda boşlukla başlamalı (genelde 2 boşluk).
> - `#` ile başlayan satırlar açıklamadır; uygulama dikkate almaz.
> - Kaydederken kodlamanın **UTF-8** olduğundan emin olun (Not Defteri → Farklı Kaydet → Kodlama: UTF-8).

Değiştirmeniz gereken bölümler:

### 8.1 Kurum adı ve e-posta imzası

```yaml
organization: "Örnek Kurum A.Ş."      # e-postalarda geçecek kurum adı
mail:
  greeting: "Sayın {team} Yetkilileri,"   # {team} yerine ekip adı yazılır
  signature: "Bilgi Güvenliği Birimi"
  contact: "Dahili: 1234 · bilgiguvenligi@kurum.com.tr"
```

`intro` (giriş paragrafı), `closing`, `regards` metinlerini de kendi kurum dilinize göre değiştirebilirsiniz.

### 8.2 E-posta sunucusu

```yaml
smtp:
  host: smtp.kurum.local      # e-posta sunucunuzun adı veya IP adresi
  port: 587                   # 25 (iç röle), 587 (STARTTLS) veya 465 (SSL)
  starttls: true              # 587 için true; şifresiz iç röle (25) için false
  username: cvescan@kurum.local   # kimlik doğrulama yoksa bu satırı silin
  password_env: CVESCAN_SMTP_PASSWORD   # parola dosyaya YAZILMAZ, bu isimli ortam değişkeninden okunur
  from: "CVE Tarama <cvescan@kurum.local>"
```

Hangi değerleri yazacağınızı e-posta/Exchange yöneticinize sorun. 11. adımda test edeceğiz.

### 8.3 Ekipler

Her ekip için bir **anahtar** (kısa, Türkçe karakter ve boşluk içermeyen ad), görünen ad ve e-posta
adresleri tanımlanır:

```yaml
teams:
  sistem:                              # anahtar: envanterde ve kurallarda bu ad kullanılır
    name: "Sistem Yönetimi Ekibi"      # e-postada görünen ad
    emails: [sistem@kurum.local]       # birden fazlaysa: [a@kurum.local, b@kurum.local]
  web:
    name: "Web / Uygulama Sunucuları Ekibi"
    emails: [web@kurum.local]
    cc: [web-lider@kurum.local]        # bilgi (CC) - isteğe bağlı
  guvenlik:
    name: "SOME / Bilgi Güvenliği"
    emails: [some@kurum.local]
    min_severity: HIGH                 # bu ekibe yalnızca Yüksek/Kritik olanlar (KEV'ler her zaman)

default_team: guvenlik                 # hiçbir kurala uymayan bulgular bu ekibe gider
```

### 8.4 Hangi bulgu hangi ekibe gidecek? (yönlendirme)

İki yol var; ikisini birlikte kullanabilirsiniz:

1. **Envanterde `team` sütunu** doluysa o sunucunun bütün bulguları doğrudan o ekibe gider.
2. Doluysa değilse `routing` kurallarına bakılır; **yukarıdan aşağı ilk uyan kural** uygulanır:

```yaml
routing:
  - match: {product: [vcenter, esxi]}            # ürün adı vcenter veya esxi ise
    team: sanallastirma
  - match: {product: [php, iis, "apache*"]}      # * = joker karakter
    team: web
  - match: {category: sunucu, product: ["windows*"]}   # kategori sunucu VE ürün windows... ise
    team: sistem

always_notify:                                   # kurallardan bağımsız, EK olarak bilgilendirilecekler
  - match: {kev: true}                           # aktif istismar edilenler
    team: guvenlik
```

Kurallarda kullanılabilecek alanlar: `category`, `product`, `vendor`, `tags`, `hostname`,
`criticality`, `min_cvss`, `kev`, `priority`.

### 8.5 Kapatma süreleri

```yaml
notify:
  sla_days: {P1: 2, P2: 7, P3: 30, P4: 90}   # öncelik başına gün; e-postadaki hedef tarihler buradan
  renotify_days: 14                          # kapatılmayan bulgular için kaç günde bir hatırlatma
```

### 8.6 Aktif test yapılabilecek ağlar

```yaml
active:
  allowed_networks: ["10.0.0.0/8"]   # canlı keşif ve aktif doğrulama SADECE bu ağlardaki hedeflere yapılır
```

Boş bırakırsanız (`[]`) hiçbir sunucuya aktif istek gönderilmez. Yalnızca **taramaya yetkiniz olan**
ağları yazın.

### 8.7 Kuruma özel ürünler

Uygulama yaklaşık 80 yaygın ürünü tanır (PHP, IIS, Windows Server, vCenter, Fortinet…). Tanımadığı
bir ürün için NVD'deki adını şöyle tanıtabilirsiniz:

```yaml
aliases:
  "muhasebe portali": {cpe: ["ornekfirma:portal"], part: a}
```

NVD'deki doğru adı bulmak için https://nvd.nist.gov/products/cpe/search adresinde ürünü arayın;
`cpe:2.3:a:ornekfirma:portal:...` gibi bir sonuçta `ornekfirma:portal` kısmını yazın.

**Kontrol:** Ayarları kaydettikten sonra:

```
cvescan inventory -i envanter.csv -c config.yaml
```

Hata vermiyorsa dosya doğru yazılmıştır. "Config hatası: ..." derse mesajda belirtilen satırı düzeltin.

---

## 9. Envanter dosyanızı hazırlayın

En kolay yol Excel'dir.

1. Arayüzde **Envanter → "Boş şablon (CSV)"** ile şablonu indirin (veya `examples\envanter.csv`'yi Excel'de açın).
2. Her satır **bir sunucudaki bir yazılım** olmalı. Bir sunucuda 3 yazılım varsa 3 satır yazın ve
   `asset_id` sütununa üçünde de aynı değeri verin. Uygulama bunları tek sunucu olarak birleştirir.

| Sütun | Zorunlu mu | Ne yazılır | Örnek |
|---|---|---|---|
| `asset_id` | Evet | Sunucunun benzersiz kısa adı | `WEB01` |
| `hostname` | Önerilir | Tam bilgisayar adı | `web01.kurum.local` |
| `ip` | Önerilir | IP adresi | `10.10.1.11` |
| `product` | Evet | Yazılımın adı | `PHP`, `IIS`, `Windows Server 2019`, `vCenter` |
| `version` | Evet | Yazılımın **tam** sürümü | `8.1.25` |
| `category` | Hayır | Yönlendirme kuralları için | `web`, `sunucu`, `sanallastirma` |
| `team` | Hayır | Doğrudan gönderilecek ekip anahtarı (config'teki) | `web` |
| `criticality` | Hayır | `dusuk`, `orta`, `yuksek`, `kritik` | `yuksek` |
| `tags` | Hayır | `;` ile ayrılmış etiketler | `dmz;internet` |
| `targets` | Aktif test için | Sunucunun web adresi | `https://web01.kurum.local` |
| `vendor`, `update`, `cpe` | Hayır | İleri düzey (aşağıya bakın) | |
| `notes` | Hayır | Açıklama | `Kurumsal web sitesi` |

**Sürüm yazarken dikkat** (doğru sonuç için çok önemli):

- **Windows:** Sürüm olarak **tam build numarasını** yazın, örn. `10.0.17763.5329`. Sunucuda Komut
  İstemi'ne `ver` yazarak öğrenebilirsiniz (`Microsoft Windows [Version 10.0.17763.5329]`).
  Yalnızca "2019" yazarsanız yamalı/yamasız ayrımı yapılamaz.
- **vCenter / ESXi:** Update seviyesini de yazın: `7.0 U3o`, `8.0 U2c`. vCenter yönetim arayüzünde
  "Summary/Özet" sayfasında görünür. Yalnızca `8.0` yazarsanız bulgular "Olası" olarak işaretlenir.
- **PHP, Apache, IIS vb.:** `8.1.25`, `2.4.58`, `10.0` gibi.

**Excel'den kaydetme:** Dosya → Farklı Kaydet → Kayıt türü: **"CSV UTF-8 (Virgülle ayrılmış) (*.csv)"**.
(Normal "CSV (virgülle ayrılmış)" da çalışır; uygulama Türkçe Excel'in noktalı virgül ve Türkçe
karakter biçimini de tanır.)

**Yükleme:** Arayüzde **Envanter → Dosya seç → Yükle**, ya da komut satırında `-i envanter.csv` ile
kullanın.

**Kontrol:** Arayüzdeki Envanter sekmesinde (veya `cvescan inventory ...` komutunda) her yazılımın
yanında `→ php:php`, `→ microsoft:windows_server_2019` gibi bir eşleme görünmeli. Sarı
**"tahmini CPE"** etiketi olan satırlarda uygulama ürünü tanımamış demektir; 8.7'deki gibi
`aliases` ekleyin veya envanterde `cpe` sütununu doldurun.

---

## 10. NVD API anahtarı alın

NVD anahtarsız da çalışır ama çok yavaştır (30 saniyede 5 sorgu). Ücretsiz anahtar 10 kat hızlandırır.

1. **https://nvd.nist.gov/developers/request-an-api-key** adresine gidin.
2. Kurum adı ve e-posta adresinizi girip formu gönderin.
3. Gelen e-postadaki bağlantıya tıklayın; anahtarınız (uzun bir harf-rakam dizisi) görüntülenir.
4. Anahtarı bir **ortam değişkenine** kaydedin:
   - **Windows (kalıcı):** Komut İstemi'nde
     ```bat
     setx NVD_API_KEY "anahtarınız-buraya"
     ```
     `setx` yalnızca **yeni açılan** pencerelerde geçerli olur. Komut İstemi'ni kapatıp yeniden açın.
   - **Linux (kalıcı):** `~/.bashrc` dosyasının sonuna `export NVD_API_KEY="anahtarınız-buraya"` ekleyip
     `source ~/.bashrc` çalıştırın.

**Kontrol:** Arayüzde **Ayarlar → "NVD API anahtarı: Tanımlı"** yazmalı. Tarama sekmesindeki sarı
uyarı da kaybolur.

---

## 11. E-posta (SMTP) ayarını yapın ve test edin

1. 8.2'deki `smtp` bölümünü doldurun.
2. Sunucu kullanıcı adı/parola istiyorsa parolayı ortam değişkenine koyun (dosyaya yazmayın):
   - Windows: `setx CVESCAN_SMTP_PASSWORD "parola"` (sonra Komut İstemi'ni kapatıp açın)
   - Linux: `~/.bashrc` içine `export CVESCAN_SMTP_PASSWORD='parola'`
3. **Exchange/iç röle kullanıyorsanız:** E-posta yöneticinizden, uygulamanın çalıştığı sunucunun IP
   adresinin röle (relay) izni olmasını isteyin. Bu durumda genellikle `port: 25`, `starttls: false`
   olur ve `username` satırı silinir.
4. Test e-postası gönderin. Önce config'teki `guvenlik` ekibinin adresini kendi adresiniz yapmanız önerilir:
   ```
   cvescan test-mail -c config.yaml --team guvenlik
   ```
   Uygulama alıcıyı gösterip onay ister; **`GÖNDER`** yazıp Enter'a basın.
   (Arayüzde: **Ayarlar → ekip seç → kutuya GÖNDER yaz → Test e-postası gönder**.)

**Kontrol:** "[GÖNDERİLDİ]" yazısını görmeli ve e-postayı almalısınız. Hata alırsanız 18. bölüme bakın.

---

## 12. İlk gerçek taramayı yapın

### Arayüzden

1. **Tarama** sekmesine gidin.
2. **Kapsam:**
   - *Yeni / güncellenen CVE'ler*: Son N günde yayımlanan zafiyetlere bakar. **Günlük kullanım için budur.**
   - *Envanter ürünlerinin tüm CVE'leri (taban tarama)*: Ürünlerinizi etkileyen **bilinen tüm**
     zafiyetlere bakar. **İlk kurulumda bir kez** yapılması önerilir. Uzun sürebilir ve çok sayıda bulgu
     çıkarabilir. "Minimum önem: Yüksek ve üstü" seçmek iyi bir başlangıçtır.
3. **Dönem:** İlk seferde "Son 7 gün" (veya 30 gün) seçin.
4. "Çevrimdışı" kutusunun ve "Çevrimdışı veri" alanlarının **boş** olduğundan emin olun (bunlar yalnızca örnek veri içindir).
5. **Taramayı başlat**'a tıklayın. Günlük penceresinde ilerlemeyi izleyin. NVD anahtarı yoksa
   birkaç dakika sürebilir.
6. Bitince **"Bulguları gör"** ve **"E-postaları incele ve onayla"** düğmeleri çıkar.

### Komut satırından

```
cvescan scan -i envanter.csv -c config.yaml --days 7
```

Tarama sonunda uygulama her ekip için onay sorar (13. adım).

**Bulgu durumlarının anlamı:**

| Durum | Anlamı |
|---|---|
| **Doğrulandı** | Aktif testte zafiyet sunucu üzerinde doğrulandı |
| **Etkileniyor** | Sunucudaki sürüm, zafiyetin etkilediği sürümler arasında |
| **Olası** | Sürüm/update bilgisi eksik ya da NVD henüz analiz etmemiş; elle kontrol edilmeli |
| **Tespit edilmedi** | "Olası" bir bulgu aktif testte doğrulanamadı |

**Öncelikler:** P1 (Acil, 48 saat) · P2 (Yüksek, 7 gün) · P3 (Orta, 30 gün) · P4 (Düşük, 90 gün).
Aktif istismar edilenler (KEV) her zaman P1'dir.

---

## 13. E-postaları onaylayıp gönderin

**Hiçbir e-posta siz onaylamadan gitmez.** Tarama e-postaları yalnızca **Onay Kuyruğu**na koyar.

### Arayüzden

1. **Onay Kuyruğu** sekmesine gidin. Her ekip için bir satır görürsünüz (alıcılar, konu, bulgu sayısı).
2. **Önizle**: E-postanın alıcıya gidecek halini birebir görürsünüz. Selamlama, zafiyetli envanter
   tablosu, her zafiyet için "Zafiyet Nedir / Risk / Çözüm" bölümleri ve imza bulunur.
3. Uygunsa **Onayla…** → açılan pencerede kutuya **GÖNDER** yazın → **Gönder**.
   (Kutuya GÖNDER yazılmadan düğme etkinleşmez.)
4. Göndermek istemediklerinizi **Reddet** ile kapatabilirsiniz (gerekçe yazabilirsiniz).
5. Birden fazla bekleyen varsa üstteki **"Bekleyen N e-postayı onayla…"** ile hepsini tek seferde onaylayabilirsiniz.

Gönderilen satırda **Gönderildi**, tarih ve onaylayan kullanıcı görünür.

### Komut satırından

```
cvescan outbox list -c config.yaml                    (kuyruktaki partiler)
cvescan outbox show -c config.yaml                    (son bekleyen partinin ayrıntısı)
cvescan outbox approve -c config.yaml --team web      (GÖNDER yazmanız istenir)
cvescan outbox reject -c config.yaml --team web --reason "Yanlış ekip"
```

**Bilmekte fayda var:**

- Gönderilen bulgu, bir sonraki taramada **tekrar gönderilmez**. Yalnızca önceliği yükselirse, aktif
  testte doğrulanırsa veya `renotify_days` süresi dolup hâlâ açıksa hatırlatma hazırlanır.
- Yeni bir tarama yaptığınızda, onay bekleyen eski e-postalar "Yenisiyle değişti" olarak kapanır.
  Yeni parti, bildirilmemiş tüm bulguları zaten içerir.

---

## 14. (İsteğe bağlı) Canlı sürüm keşfi ve aktif doğrulama (nuclei)

Bu özellikler sunuculara **ağ üzerinden istek gönderir**. Kullanmadan önce:

- Taranacak sistemler için **yazılı yetki/onay** alın.
- `config.yaml` → `active.allowed_networks` içine yalnızca yetkili ağları yazın.
- Envanterde ilgili sunucuların `targets` sütununu (`https://sunucu-adi`) doldurun.

### 14.1 Canlı sürüm keşfi

Tarama sekmesinde **"Canlı sürüm keşfi"** kutusunu işaretleyin (komut satırında `--discover`).
Uygulama sunucunun web yanıtından PHP/IIS/Apache/ASP.NET sürümünü, vCenter/ESXi'nin kendi
sürüm sorgusundan da ürün/sürüm/build bilgisini okur. Hiçbir saldırı isteği göndermez.
Envanterdeki sürüm canlı sürümden farklıysa bulguda belirtilir.

### 14.2 Aktif doğrulama için nuclei kurulumu

**nuclei**, topluluk tarafından yazılmış CVE tespit şablonlarını çalıştıran ücretsiz bir araçtır.

1. **https://github.com/projectdiscovery/nuclei/releases** adresinden işletim sisteminize uygun dosyayı
   indirin (Windows için `nuclei_x.y.z_windows_amd64.zip`, Linux için `..._linux_amd64.zip`).
2. ZIP'i açın:
   - Windows: `nuclei.exe` dosyasını örn. `C:\Tools\nuclei\` içine koyun ve bu klasörü PATH'e ekleyin
     (Başlat → "ortam değişkenleri" → Ortam Değişkenleri → Path → Düzenle → Yeni → `C:\Tools\nuclei`).
     Ya da `config.yaml` içinde tam yolu verin: `nuclei: {binary: "C:/Tools/nuclei/nuclei.exe"}`
   - Linux: `sudo mv nuclei /usr/local/bin/`
3. Şablonları indirin (internet gerekir; `github.com` erişimi olmalı):
   ```
   nuclei -update-templates
   ```
   Şablonlar kullanıcı klasörünüzdeki `nuclei-templates` dizinine iner.
4. Tarama sekmesinde **"Aktif doğrulama"** kutusunu işaretleyin (komut satırında `--active`).

Uygulama, sürümü eşleşen her CVE için varsa o CVE'nin nuclei şablonunu **yalnızca o sunucuya**
karşı çalıştırır. **Güvenlik için şu şablonlar hiç çalıştırılmaz:** `intrusive`, `dos`, `fuzz`,
`bruteforce`, `default-login` etiketliler ve sunucuda kod/tarayıcı çalıştıranlar.

### 14.3 Kendi kontrol eklentileriniz

`checks\` klasöründeki Python dosyaları, internetteki PoC'lerin **yalnızca tespit eden** kısmından
yazılmış zararsız kontrollerdir. Örnek: `checks\cve_2021_21972_vcenter.py`. Yeni eklenti yazmak
için README.md'deki "Yeni kontrol eklentisi" bölümüne bakın. İçinde `non_destructive = True`
yazmayan eklentiler güvenlik nedeniyle **çalıştırılmaz**.

---

## 15. Taramayı her gün otomatik çalıştırın

Otomatik tarama **e-posta göndermez**; e-postaları onay kuyruğuna koyar. Siz arayüzden onaylarsınız.

### Windows — Görev Zamanlayıcı

1. Uygulama klasöründe `gunluk_tarama.bat` adlı bir dosya oluşturun (Not Defteri → Farklı Kaydet →
   Kayıt türü: Tüm Dosyalar) ve içine şunu yazın (yolları kendinize göre düzeltin):
   ```bat
   @echo off
   cd /d C:\cvescan
   call .venv\Scripts\activate.bat
   cvescan scan -i envanter.csv -c config.yaml --since-last --no-prompt >> tarama.log 2>&1
   ```
   > Arayüzden envanter yüklediyseniz, yüklenen dosya `.cvescan\inventory\` altına kaydedilir.
   > Otomatik taramada da aynı dosyayı kullanmak için `-i` kısmına o dosyanın yolunu yazın veya
   > `envanter.csv`'yi güncel tutun.
2. Başlat → **Görev Zamanlayıcı** → sağda **"Temel Görev Oluştur"**.
3. Ad: `cvescan günlük tarama` → Tetikleyici: **Günlük**, saat: örn. 07:30 →
   Eylem: **Program başlat** → Program: `C:\cvescan\gunluk_tarama.bat` → Son.
4. Oluşan göreve sağ tık → **Özellikler** → "Kullanıcı oturum açmış olsun veya olmasın çalıştır" seçin.
   NVD_API_KEY'i `setx` ile **aynı kullanıcı** için tanımladığınızdan emin olun.

### Linux — cron

`crontab -e` komutuyla açılan dosyanın sonuna ekleyin:

```
30 7 * * * cd /opt/cvescan && NVD_API_KEY=anahtariniz .venv/bin/cvescan scan -i envanter.csv -c config.yaml --since-last --no-prompt >> tarama.log 2>&1
```

**Kontrol:** Ertesi gün `tarama.log` dosyasına ve arayüzdeki Onay Kuyruğu'na bakın.

### Arayüzün sürekli açık kalması (isteğe bağlı)

- **Windows:** Görev Zamanlayıcı'da ikinci bir görev oluşturun. Tetikleyici: **"Bilgisayar başladığında"**.
  Eylem olarak içinde `cd /d C:\cvescan`, `call .venv\Scripts\activate.bat`,
  `set CVESCAN_UI_PASSWORD=...` ve `cvescan ui -c config.yaml -i envanter.csv` satırları olan bir
  `.bat` dosyası verin.
- **Linux:** bir systemd servisi tanımlayın (`ExecStart=/opt/cvescan/.venv/bin/cvescan ui -c config.yaml`,
  `WorkingDirectory=/opt/cvescan`, `Environment=CVESCAN_UI_PASSWORD=...`).

---

## 16. Arayüzü başka bilgisayarlardan erişilebilir yapmak

Varsayılan olarak arayüze **yalnızca kurulu olduğu bilgisayardan** girilebilir (güvenlik için).
Ekibinizin kendi bilgisayarından erişmesi gerekiyorsa:

1. Kurum sertifika otoritenizden (veya sistem ekibinizden) sunucu için bir **TLS sertifikası**
   (`sertifika.pem`) ve **özel anahtar** (`anahtar.pem`) alın.
2. Arayüzü şöyle başlatın:
   ```
   cvescan ui -c config.yaml --host 0.0.0.0 --port 8765 --tls-cert sertifika.pem --tls-key anahtar.pem
   ```
3. Sunucunun güvenlik duvarında 8765 portunu **yalnızca yetkili kişilerin IP'lerine** açın.
4. Erişim adresi: `https://sunucu-adi:8765/`

TLS olmadan ağa açmayın. Aksi halde parola ve zafiyet bilgileri ağda şifresiz dolaşır.

---

## 17. Günlük kullanım özeti

Kurulum bittikten sonra her gün yapacaklarınız:

1. Tarayıcıda arayüzü açın, **Panel**'e bakın.
2. **Onay Kuyruğu**nda bekleyen e-postaları **Önizle** → **Onayla (GÖNDER)** veya **Reddet**.
3. Gerekirse **Bulgular**'da ayrıntılara bakın, CSV indirip takip edin.
4. Ekiplerden "kapattık" yanıtı geldiğinde envanterdeki sürümü güncelleyip yeni envanteri yükleyin.
   Kapanan bulgu bir sonraki taramada artık çıkmaz.

Komut penceresini yeniden açtığınızda unutmayın: önce `cd C:\cvescan`, sonra `.venv\Scripts\activate`.

---

## 18. Sık karşılaşılan sorunlar ve çözümleri

| Sorun | Çözüm |
|---|---|
| `'python' iç veya dış komut... olarak tanınmıyor` | Python kurulurken "Add python.exe to PATH" işaretlenmemiş. Python'u yeniden kurun ve kutuyu işaretleyin, ya da `python` yerine `py` yazın. |
| `'cvescan' tanınmıyor` | Sanal ortam etkin değil. Uygulama klasörüne girip `.venv\Scripts\activate` (Linux: `source .venv/bin/activate`) çalıştırın. Alternatif: `python -m cvescan ...` |
| PowerShell: "bu sistemde betiklerin çalıştırılması devre dışı" | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` çalıştırın ya da PowerShell yerine Komut İstemi (cmd) kullanın. |
| `pip install` sırasında bağlantı hatası | Kurum proxy'si var. `pip install --proxy http://proxy.kurum.local:8080 -e .[yaml]` |
| Taramada NVD'ye bağlanamıyor / zaman aşımı | **Proxy:** Windows'ta `setx HTTPS_PROXY http://proxy.kurum.local:8080`, Linux'ta `export HTTPS_PROXY=...`. İç ağ hedefleri için `NO_PROXY=.kurum.local,10.0.0.0/8`. Firewall'da 1. bölümdeki adreslerin açık olduğunu kontrol edin. |
| NVD `HTTP 403` / `429` | Hız sınırı. NVD API anahtarı alın (10. adım). Uygulama otomatik bekleyip tekrar dener. |
| SSL/sertifika hatası (kurum SSL denetimi yapıyorsa) | Kurumun kök sertifikasını Python'a tanıtın: `set SSL_CERT_FILE=C:\yol\kurum-kok-sertifika.pem` |
| `Config hatası: ...` | `config.yaml`'da yazım hatası: Tab karakteri, eksik/fazla boşluk, kapanmamış tırnak. Mesajdaki ekip/kural adını kontrol edin. |
| `SMTP şifresi bulunamadı` | `CVESCAN_SMTP_PASSWORD` tanımlı değil veya `setx`'ten sonra pencere yeniden açılmadı. |
| SMTP `Relay access denied` / `5.7.1` | Exchange'de sunucunuzun IP'sine röle izni verilmeli; e-posta yöneticinize başvurun. |
| SMTP `STARTTLS extension not supported` | `starttls: false` yapın (sunucu TLS desteklemiyor) veya port 587 kullanın. |
| Envanterde Türkçe karakterler bozuk | Excel'den "CSV UTF-8" olarak kaydedin. |
| Bulgu beklediğim halde çıkmıyor | Sürümü tam yazdınız mı (Windows build, vCenter U seviyesi)? Ürün "tahmini CPE" mi? Tarama dönemi yeterince geniş mi? İlk kurulumda "taban tarama" (ürün bazlı) yapın. |
| Çok fazla "Olası" bulgu | Envanterde sürüm/update bilgisini tamamlayın veya taramada "'Olası' bulguları dahil et" kutusunu kaldırın. |
| Arayüz açılmıyor (`Address already in use`) | 8765 portu kullanımda: `--port 8766` ile başka port deneyin. |
| Arayüze girişte sürekli giriş ekranına dönüyor | Tarayıcı çerezleri engelliyor olabilir; adresi `127.0.0.1` ile (localhost değil) açtığınız adresle aynı tutun. |
| Aktif testte "kapsam dışı" | Sunucunun IP'si `active.allowed_networks` içinde değil. |
| "nuclei veya şablon dizini bulunamadı" | nuclei PATH'te değil veya `nuclei -update-templates` çalıştırılmadı (14.2). |

Daha fazla ayrıntı için komutları `-v` ile çalıştırın: `cvescan -v scan ...` (ayrıntılı günlük).

---

## 19. Sözlük

| Terim | Anlamı |
|---|---|
| **CVE** | Bir güvenlik açığına verilen uluslararası kimlik numarası (örn. CVE-2024-4577). |
| **NVD** | ABD NIST'in CVE'leri, etkilenen ürün/sürümleri ve puanlarıyla yayımladığı veritabanı. |
| **CPE** | Bir ürünü standart biçimde adlandırma şekli (örn. `php:php`, `microsoft:windows_server_2019`). |
| **CVSS** | Zafiyetin ciddiyet puanı (0–10). 9+ Kritik, 7–8.9 Yüksek, 4–6.9 Orta. |
| **KEV** | CISA'nın "gerçek saldırılarda aktif olarak kullanıldığı bilinen zafiyetler" listesi. |
| **EPSS** | Bir zafiyetin önümüzdeki 30 günde istismar edilme olasılığı (yüzde). |
| **PoC** | Proof of Concept: zafiyetin istismar edilebildiğini gösteren örnek kod. |
| **nuclei** | CVE tespit şablonlarını çalıştıran açık kaynak tarama aracı. |
| **SMTP** | E-posta gönderme protokolü / e-posta sunucusu. |
| **Sanal ortam (venv)** | Uygulamanın paketlerini sistemden ayrı tutan klasör (`.venv`). |
| **Ortam değişkeni** | Parola/anahtar gibi bilgileri dosyaya yazmadan programa iletmenin yolu (`setx`, `export`). |
| **Onay kuyruğu (outbox)** | Hazırlanan ama henüz onaylanmamış e-postaların beklediği yer. |
