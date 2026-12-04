# nobetci

Web uygulaması güvenlik değerlendirmesini uçtan uca otomatikleştiren komut satırı aracı:

**Tara → Doğrula → Tespit kuralı üret → Sertleştirme önerisi üret → Yeniden test et → Adli kanıt paketi oluştur → Rapor**

> Durum: geliştirme aşamasında (MVP). Çalışan kısımlar: kapsam kontrolü, ZAP taraması, bulgu normalizasyonu ve doğrulama.

## Kurulum

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Hızlı başlangıç

```bash
cp examples/config.yaml config.yaml
nobetci check --config config.yaml
```

## ZAP ile tarama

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

## Doğrulama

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

## Testler

```bash
pytest
```

Testler canlı lab gerektirmez.
