# nobetci

Web uygulaması güvenlik değerlendirmesini uçtan uca otomatikleştiren, Türkçe çıktı veren komut satırı aracı.
Bir açığı bulmakla yetinmez: doğrular, tespit kuralını ve kapatma önerisini üretir, düzeltmeyi yeniden
test eder ve her şeyi bütünlüğü doğrulanabilir bir adli kanıt paketiyle belgeler.

```
 Tara ──► Doğrula ──► Tespit kuralı ──► Sertleştirme ──► Kanıt paketi ──► Yeniden test ──► Rapor
 (ZAP)    (zararsız    (Wazuh XML +      (nginx önerisi    (pcap, HTTP,      (geçici nginx     (Türkçe
          istekle      wazuh-logtest)    + nginx -t)       log, SIEM,        kopyasında        HTML)
          teyit)                                           hash zinciri)     önce/sonra)
```

## Neden?

Elle yapılan bir değerlendirmede tarayıcının yüzlerce uyarısı tek tek ayıklanır, her açık elle doğrulanır,
SIEM kuralı ve sunucu ayarı ayrı ayrı yazılır, kanıtlar dağınık kalır. nobetci bu akışı tek komuta indirir
ve her adımda **dürüst** olmaya çalışır: yanlış pozitifleri eler, tespit edemediğini söyler, geçici bir
engeli "düzeltildi" diye göstermez ve canlı sisteme hiçbir ayarı kendiliğinden uygulamaz.

## Örnek sonuç (OWASP Juice Shop lab'ı, tek komut, 75 saniye)

| Aşama | Sonuç |
|---|---|
| Tarama | 623 ham ZAP uyarısı → 10 tekilleştirilmiş bulgu |
| Doğrulama | 6 doğrulandı (SQL enjeksiyonu, yetkisiz veri ifşası, 4 CSP zayıflığı), 1 yanlış pozitif elendi, 3 manuel inceleme |
| Tespit | 3 Wazuh kuralı, `wazuh-logtest` ile 4/4 deneme başarılı (saldırıda alarm, masum istekte sessiz) |
| Sertleştirme | 3 nginx önerisi, mevcut yapılandırmanın kopyasıyla `nginx -t` geçti |
| Kanıt | 34 dosya, 35 satırlık hash zinciri, `evidence verify` 7/7 kontrol |
| Önce/sonra | Geçici kopyada: 1 KAPANDI, 1 ENGELLENDİ (kök neden uygulamada), 4 HÂLÂ AÇIK |

## Gereksinimler

- Python 3.10+ ve bağımlılıklar: `requests`, `jinja2`, `pyyaml`, `typer` (testler için `pytest`)
- OWASP ZAP (daemon modu, REST API) - tarama için
- Docker - Wazuh kural denemesi, `nginx -t` denemesi ve geçici nginx kopyası için
- tshark - kanıt paketindeki pcap kaydı için (kullanıcı `wireshark` grubunda olmalı)
- Wazuh (isteğe bağlı) - yoksa ilgili adım atlanır, araç çökmez

## Kurulum

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp examples/config.yaml config.yaml     # operator alanına kendi adınızı yazın
nobetci check                            # yapılandırmayı ve kapsamı doğrula (hiçbir hedefe istek atmaz)
```

## Hızlı başlangıç

```bash
(cd lab && docker compose up -d)   # hedef lab: Juice Shop + nginx (bkz. lab/README.md)
./scripts/start-zap.sh       # ayrı bir terminalde ZAP'i başlatır (yalnızca 127.0.0.1)
nobetci run --stage          # tüm akış: tara, doğrula, kural, öneri, kanıt, önce/sonra, rapor
xdg-open out/rapor.html
```

Adım adım kullanım kılavuzu: [docs/nobetci-kullanim-kilavuzu.pdf](docs/nobetci-kullanim-kilavuzu.pdf)
Ayrıntılı gösterim senaryosu: [docs/DEMO.md](docs/DEMO.md)

## Komutlar

| Komut | Ne yapar |
|---|---|
| `nobetci check` | Yapılandırmayı ve kapsam listesini doğrular |
| `nobetci scan` | ZAP ile tarar, uyarıları bulgulara dönüştürür (`--zap-json`, `--no-active`) |
| `nobetci verify` | Bulguları zararsız isteklerle doğrular, yanlış pozitifleri eler |
| `nobetci rules` | Wazuh kuralları üretir ve `wazuh-logtest` ile dener (`--no-test`) |
| `nobetci harden` | nginx önerileri + uygulama düzeyi tavsiyeler üretir, `nginx -t` ile dener (`--no-check`) |
| `nobetci evidence collect` | Adli kanıt paketini toplar ve paketler (`--no-pcap`) |
| `nobetci evidence verify PAKET` | Paketin ve gözetim zincirinin bütünlüğünü kontrol eder |
| `nobetci retest` | Önce/sonra karşılaştırması (`--stage`: geçici nginx kopyasında) |
| `nobetci report` | Türkçe tek dosyalık HTML rapor (`-o`) |
| `nobetci run` | Hepsini sırayla çalıştırır (`--stage`, `--zap-json`, `--no-active`, `--no-pcap`) |

Tüm komutlar `-c/--config` ile farklı bir yapılandırma dosyası alabilir (varsayılan: `config.yaml`).

## Etik kullanım: kapsam kilidi

nobetci yalnızca izin verilen lab hedeflerine istek atar. Bu bir ayar değil, aracın temel özelliğidir:

- `scope.allowed_hosts` listesine **yalnızca yerel/lab hedefleri** yazılabilir: loopback ve özel
  (RFC 1918) IP/CIDR blokları, `localhost`, tek parçalı Docker servis adları (ör. `juice-shop`)
  ve `.localhost` / `.test` / `.local` uzantılı adlar. İnternet üzerindeki bir alan adı ya da genel
  bir IP adresi listeye eklenirse araç başlamadan hata verir.
- Taranacak hedef (`target`) ve ZAP API adresi de bu listede olmak zorundadır.
- Aracın attığı her HTTP isteği, gönderilmeden önce kapsam kontrolünden geçer. Yönlendirmeler
  (HTTP 3xx) de dahildir: kapsam içindeki bir sayfa dışarıya yönlendirirse istek gönderilmez ve
  araç açık bir hata ile durur.
- Host adları DNS ile çözülmez; birebir eşleşme aranır. Şüpheli durumda araç isteği reddeder.

Bu aracı yalnızca sahibi olduğunuz ya da test etme yetkiniz bulunan sistemlerde kullanın.

## Adımlar ayrıntılı

### ZAP ile tarama

```bash
./scripts/start-zap.sh            # ayrı bir terminalde; ZAP'i 127.0.0.1:8090'da başlatır
nobetci scan -c config.yaml       # spider + pasif + sınırlı aktif tarama
nobetci scan -c config.yaml --no-active                     # saldırı yükü göndermeden
nobetci scan -c config.yaml --zap-json out/zap_alerts.json  # kayıtlı çıktıyı yeniden işle
```

- `start-zap.sh` rastgele bir API anahtarı üretir ve repo dışında (`~/.config/nobetci/`, izin 600) saklar.
- ZAP içinde hedefle sınırlı bir bağlam kurulur; sayfalardaki dış linkler takip edilmez.
- Aktif tarama yalnızca `seed_paths` adreslerine ve yalnızca seçili kurallarla
  (SQLi, açık yönlendirme, dizin listeleme), 2 iş parçacığı ve istekler arası gecikmeyle yapılır.
  Juice Shop istek başına bellek sızdırdığı için bu sınırlar bilinçli olarak düşük tutuldu.
- Ham ZAP çıktısı `out/zap_alerts.json`, normalize edilmiş bulgular `out/findings.json` dosyasına yazılır.
- ZAP kapalıysa araç çökmez; nasıl başlatılacağını söyleyen bir hata verir (çıkış kodu 3).

### Doğrulama

```bash
nobetci verify -c config.yaml
```

Tarayıcı bulguları hedefe yeniden sorularak teyit edilir; her bulgu **DOĞRULANDI**, **ELENDİ**
(yanlış pozitif ya da artık düzeltilmiş) veya **MANUEL** (otomatik doğrulayıcı yok) olarak işaretlenir.

| Tür | Nasıl doğrulanır |
|---|---|
| SQL enjeksiyonu | Parametreye tek tırnak eklenir; normal yanıtta olmayan bir SQL hata imzası aranır |
| Güvenlik başlıkları | Yanıt başlıkları okunur; CSP yönergeleri tek tek ayrıştırılır |
| CORS | Yabancı bir `Origin` ile istek atılır; `Access-Control-Allow-Origin` kontrol edilir |
| Açık yönlendirme | Önce doğrudan dış adres, sonra izin listesi atlatma denenir; yönlendirme takip edilmez |
| Hassas dosya/dizin | Kimlik doğrulamasız erişim ve dizin listesi imzası kontrol edilir |
| Yetkisiz veri ifşası | API kimlik doğrulamasız çağrılır; kullanıcıya bağlı alanlar (`UserId`, `email`...) aranır |

- Yalnızca zararsız istekler atılır; veri çekilmez ya da değiştirilmez.
- Dış adres olarak hiçbir zaman çözülemeyen `nobetci-test.invalid` kullanılır.
- İkili dosyaların içeriği saklanmaz; yalnızca boyut ve SHA-256 kaydedilir.
- `verify.unauth_api_paths` ve `verify.sensitive_paths` ile ZAP'in kaçırdığı durumlar da kontrol edilir;
  yalnızca doğrulananlar bulgu olarak eklenir.
- Her doğrulamanın ham istek/yanıtı `out/verification.json` dosyasına yazılır (kanıt paketinin girdisi).

### Adli kanıt paketi

```bash
nobetci evidence collect -c config.yaml          # topla + paketle
nobetci evidence verify out/evidence/EV-....zip  # paketin ve zincirin bütünlüğünü kontrol et
sha256sum -c out/evidence/EV-....zip.sha256      # aynı kontrol, araç olmadan
```

Her doğrulanan bulgu için doğrulama isteği **tshark kaydı altında yeniden gönderilir** ve aynı anın
bağımsız kayıtları toplanır:

| Dosya | İçerik | Kimin gözünden |
|---|---|---|
| `http_N.txt` | Ham HTTP istek ve yanıtı | Araç |
| `capture.pcap` | Ağ trafiği | tshark |
| `nginx_access.log` | Yalnızca bu isteklerin log satırları (dosya ofsetiyle) | Sunucu |
| `wazuh_alerts.json` | Bu nginx satırlarından üretilen alarmlar | SIEM (Wazuh açıksa) |
| `result.json` | Toplama anında bulgu hâlâ doğrulanıyor mu | Araç |

- Her dosyanın SHA-256 değeri hem `manifest.json`'a hem gözetim zincirine (`custody.log`) yazılır.
- Gözetim zincirinde her satır bir önceki satırın hash'ini taşır; satır değiştirme, silme ya da
  araya ekleme `evidence verify` ile tespit edilir. Zincirin ucu (son hash) ekrana ve rapora yazılır.
- Paket zip'lenir; zip'in hash'i `<paket>.zip.sha256` yan dosyasına yazılır.
- `evidence verify` sonucu paketin içine değil, yanındaki çalışma kaydına `verified` satırı olarak eklenir
  (pakete yazmak paketin hash'ini değiştirirdi).
- tshark ya da Wazuh yoksa araç çökmez; eksik kayıt manifest'teki notlara yazılır.
- Var olan bir kanıt klasörünün üzerine asla yazılmaz.

### Wazuh tespit kuralları

```bash
nobetci rules -c config.yaml            # kural üret + wazuh-logtest ile dene
nobetci rules -c config.yaml --no-test  # yalnızca XML üret
```

Doğrulanan bulgulardan `out/rules/nobetci_rules.xml` üretilir. Kurallar nginx access log'unu çözen
hazır Wazuh kurallarının (31100/31108) altına bağlanır ve istek satırındaki URL'ye bakar.

| Bulgu türü | Üretilen kural |
|---|---|
| SQL enjeksiyonu | Uç nokta + parametreye özel tırnak/boolean deseni (seviye 12) |
| Açık yönlendirme | Parametrede dış adres şeması (seviye 8) |
| Hassas dosya/dizin | Yola erişim (seviye 10) |
| Yetkisiz veri ifşası | Erişim kaydı (seviye 5) + 60 sn'de aynı IP'den 10 istek (seviye 10) |
| Başlıklar, CORS | Kural yok: yanıt başlıkları access log'da görünmez; nedeni XML'e not düşülür |

- Her kural bir **saldırı** örneğiyle (tetiklenmeli) ve bir **masum** örnekle (tetiklenmemeli) denenir.
- Wazuh açıksa kurallar konteynere geçici olarak kopyalanır, `wazuh-logtest` ile denenir ve silinir;
  çalışan manager yeniden başlatılmaz, kurallar kalıcı olarak yüklenmez.
- Kural kimlikleri `wazuh.rule_id_base` değerinden başlar (varsayılan 100500).
- Tespit sınırı: access log istek gövdesini ve `Authorization` başlığını görmez; gövdedeki saldırılar
  (ör. giriş formunda SQLi) bu yöntemle yakalanamaz.

### nginx sertleştirme önerileri

```bash
nobetci harden -c config.yaml             # öneri üret + nginx -t ile dene
nobetci harden -c config.yaml --no-check  # yalnızca dosyaları üret
```

Çıktı `out/hardening/` altına yazılır; **hiçbir ayar otomatik uygulanmaz**.

| Dosya | İçerik |
|---|---|
| `conf.d/nobetci_http.conf` | http düzeyi: `map`, `limit_req_zone`, `server_tokens` |
| `conf.d/nobetci/nobetci_server.conf` | server düzeyi: `add_header`, `if (...) { return 403; }`, `limit_req` |
| `ONERILER.md` | Her öneri için nginx satırları, bedeli ve uygulama düzeyindeki kalıcı çözüm |
| `nginx_t.txt` | Sözdizimi denemesinin çıktısı |

- Her öneri, nginx'in sorunu **tamamen** mi yoksa **geçici olarak** mı kapattığını ve neyi kırabileceğini söyler
  (ör. SQLi engeli tırnaklı masum aramaları da engeller; kalıcı çözüm parametreli sorgudur).
- Önerilen CSP, doğrulamada gözlenen gerçek CSP'den türetilir; mevcut izinler korunur, yalnızca eksik yönerge eklenir.
- Yola özel önlemler yeni `location` bloğu yerine `map` ile yazılır; mevcut `proxy_pass` ve `add_header` ayarları bozulmaz.
- `nginx.config_path` verilirse öneriler mevcut yapılandırmanın **kopyasıyla** birlikte geçici bir nginx
  konteynerinde `nginx -t` ile denenir: ağsız (`--network none`), imaj indirilmeden (`--pull never`), iş bitince silinir.
  Aynı başlık hem mevcut yapılandırmada hem öneride varsa uyarı verilir.

### Yeniden test (önce/sonra)

```bash
nobetci retest -c config.yaml           # canlı hedefe karşı yeniden test
nobetci retest -c config.yaml --stage   # önerileri GEÇİCİ bir nginx kopyasında uygulayıp orada test et
```

Bulgular aynı doğrulayıcılarla yeniden sınanır ve kimlik üzerinden önceki durumla karşılaştırılır:

| Sonuç | Anlamı |
|---|---|
| KAPANDI | Açık artık doğrulanmıyor |
| ENGELLENDİ | Saldırı isteği 403/429 ile reddediliyor ama kök neden uygulamada duruyor (geçici önlem) |
| HÂLÂ AÇIK | Açık hâlâ doğrulanıyor |
| YENİDEN AÇILDI | Önce kapalı olan açık yeniden doğrulanıyor (gerileme) |
| BELİRSİZ | İstek gönderilemedi; "kapandı" sayılmaz |

- Hedef çökmüşse (ör. 502) yeniden test hiç başlamaz; aksi hâlde her bulgu yanlışlıkla kapanmış görünürdü.
- `--stage`: `nobetci harden` çıktısı, mevcut nginx yapılandırmasının **kopyasına** (`out/stage/`) uygulanır;
  kopya `127.0.0.1:<stage_port>` üzerinde geçici bir konteynerde çalışır ve iş bitince silinir.
  Çalışan proxy'ye ve yapılandırma dosyasına dokunulmaz; düzeltme canlıya uygulanmadan önce doğrulanır.
- Sonuç `out/retest.json` dosyasına (rapor bunu okur) ve `out/retest/RT-<zaman>.json` geçmişine yazılır.

### Rapor

```bash
nobetci report -c config.yaml               # out/rapor.html
nobetci report -c config.yaml -o rapor.html
```

Önceki adımların `out/` altındaki sonuçlarından tek dosyalık Türkçe bir HTML rapor üretilir; hedefe istek atılmaz.

Bölümler: yönetici özeti, kapsam ve yöntem, bulgular (ve manuel inceleme gerekenler), Wazuh tespit
kuralları, nginx sertleştirme önerileri, önce/sonra karşılaştırması, adli kanıt paketi (paket hash'i,
gözetim zinciri ucu, dosya hash'leri) ve tespit sınırları.

- Çalıştırılmamış adımın bölümünde "çalıştırılmadı" yazar; rapor yine üretilir.
- Rapor dışarıdan hiçbir kaynak (yazı tipi, CSS, JavaScript) yüklemez; internetsiz açılır ve yazdırılabilir.
- Tüm değerler otomatik kaçışlanır: hedef uygulamadan gelen metinler (ör. yanıt gövdesindeki `<script>`)
  rapor açıldığında çalışmaz.

## Proje yapısı

```
nobetci/
├── cli.py                 # komutlar
├── config.py              # YAML yapılandırma + kapsam kilidi (ScopedSession)
├── models.py              # Finding veri modeli
├── scanner/zap.py         # ZAP REST API istemcisi
├── scanner/normalize.py   # ZAP uyarısı -> Finding (tür, CWE, şiddet, tekilleştirme)
├── verify.py              # tür bazlı doğrulayıcılar
├── detection/wazuh.py     # Wazuh kural üretici + wazuh-logtest
├── remediation/nginx.py   # nginx önerileri + nginx -t denemesi
├── remediation/stage.py   # geçici nginx kopyası
├── retest.py              # önce/sonra karşılaştırması
├── evidence/              # collector (pcap, HTTP, log), custody (hash zinciri), package (zip + doğrulama)
└── report/                # rapor verisi + Jinja2 şablonu
```

## Testler

```bash
pytest
```

262 test canlı lab, ZAP, Docker ya da Wazuh olmadan çalışır. Test verileri (`tests/fixtures/`) lab'dan
kaydedilmiş gerçek ZAP uyarıları, HTTP yanıtları ve `wazuh-logtest` çıktısıdır; kaynakları
`tests/fixtures/README.md` içinde açıklanmıştır.

## Sınırlar

- nginx access log istek gövdesini ve `Authorization` başlığını görmez; gövdedeki saldırılar
  (ör. giriş formunda SQL enjeksiyonu) log tabanlı kurallarla yakalanamaz.
- Otomatik doğrulama altı tür için yapılır (SQLi, güvenlik başlıkları, CORS, hassas dosya/dizin, açık
  yönlendirme, yetkisiz veri ifşası); diğerleri "manuel inceleme gerekli" olarak listelenir.
- Aktif tarama hedefi çökertmemek için bilinçli olarak sınırlıdır; kapsamlı bir sızma testinin yerini tutmaz.
- Gözetim zincirini dosyaya yazma yetkisi olan biri baştan hesaplayabilir; bu yüzden zincirin ucu rapora ve
  ekrana yazılır ve dışarıda saklanmalıdır.
