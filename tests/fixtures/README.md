# Test verileri

## zap_alerts.json

ZAP 2.17.0 REST API'nin `/JSON/core/view/alerts/` yanıt biçiminde hazırlanmıştır.
İçerik, Juice Shop lab'ında yapılan elle değerlendirmede (Web-Security-Assessment, Faz 3)
görülen gerçek uyarılara dayanır: CSP eksikliği (10038), CORS `*` (10098), Server sürüm
sızıntısı (10036), Modern Web Application (10109), `/ftp` dizin listeleme, aramada SQLi,
`/redirect?to=` açık yönlendirme.

Testlerin kapsadığı özel durumlar:
- Aynı başlık uyarısı iki farklı sayfada → tek bulguya indirgenmeli.
- `confidence: "False Positive"` olan uyarı → atlanmalı.
- `cweid: "-1"` ve bilinmeyen kural (10109) → `unknown` (manuel inceleme); iki sayfada görülse de tek bulgu.
- CSP zayıflığı (10055) canlı lab taramasında görüldü (nginx'e CSP eklendikten sonra);
  aynı kuralın farklı alt türleri (`alertRef` 10055-5, 10055-10) ayrı bulgu kalmalı.

## http_lab.json

`nobetci verify` canlı lab'a karşı çalıştırılırken kaydedilen **gerçek** HTTP yanıtlarıdır
(2026-12-04, lab sertleştirilmiş hâlde: CSP var, `/ftp` ve yönlendirme atlatması nginx'te 403).
Yalnızca testlerin ihtiyaç duyduğu başlıklar tutuldu. Sertleştirme öncesi (Faz 3) davranışlar
`tests/test_verify.py` içinde `FAZ3` sözlüğünde ayrıca tanımlıdır.

## wazuh_logtest_output.txt

Lab'daki Wazuh 4.14 manager konteynerinde çalıştırılan **gerçek** `wazuh-logtest` çıktısı
(2026-12-05): tek oturumda bir SQLi satırı (kural 100101 tetikleniyor) ve bir masum arama satırı
(yalnızca temel kural 31100). Phase 2'deki `id: '500'` HTTP durum kodudur; ayrıştırıcının bunu
kural kimliği sanmaması test edilir.
