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
- `cweid: "-1"` ve bilinmeyen kural (10109) → `unknown` (manuel inceleme).
