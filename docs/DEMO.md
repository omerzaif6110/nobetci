# Demo senaryosu

Jüri ya da değerlendirici önünde canlı gösterim için yaklaşık 10 dakikalık akış. Her adımda
**çalıştırılacak komut**, **ekranda gösterilecek şey** ve **söylenecek tek cümle** var.

## Hazırlık (gösterimden önce, 5 dakika)

```bash
cd ~/Projects/nobetci/lab && docker compose up -d                       # Juice Shop + nginx
~/Projects/Web-Security-Assessment/lab/wazuh/wazuh.sh -f ~/Projects/nobetci/lab/wazuh-nobetci.yml up -d   # Wazuh (isteğe bağlı)
cd ~/Projects/nobetci && source .venv/bin/activate
./scripts/start-zap.sh                    # ayrı terminalde bırakın; "ZAP is now listening" görünene kadar bekleyin
docker restart juice-shop                 # Juice Shop istek başına bellek sızdırır; taramadan önce temiz başlatın
nobetci check                             # operatör adınız ve "Kapsam kontrolü geçti" görünmeli
```

Yedek plan: canlı tarama aksarsa daha önce kaydedilmiş ZAP çıktısıyla aynı akış çalışır:
`nobetci run --stage --zap-json out/zap_alerts.json`

## 1. Etik kilit (1 dk)

```bash
printf 'operator: "x"\ntarget: "http://example.com"\nscope:\n  allowed_hosts: [localhost]\n' > /tmp/kapsam-disi.yaml
nobetci check -c /tmp/kapsam-disi.yaml
```

- **Göster:** `example.com` hedefi kırmızı HATA ile reddediliyor, çıkış kodu 2.
- **Söyle:** "Araç yalnızca izinli lab hedeflerine istek atabilir; internetteki bir adresi listeye yazmak bile mümkün değil."

## 2. Tek komut, tüm akış (2 dk)

```bash
time nobetci run --stage
```

- **Göster:** `[1/7]`'den `[7/7]`'ye adımlar ve en sondaki özet tablosu: yedi adım da TAMAM.
- **Söyle:** "623 tarayıcı uyarısı 10 bulguya indi, 6'sı hedefe yeniden sorularak doğrulandı; kural, öneri, kanıt ve rapor tek komutla, yaklaşık 75 saniyede üretildi."

## 3. Yanlış pozitif eleme (1 dk)

Rapor ya da `run` çıktısındaki doğrulama tablosu.

- **Göster:** ZAP'in "açık yönlendirme" uyarısı ELENDİ (dış adres 406, atlatma denemesi 403); `/api/Feedbacks` ise ZAP'in hiç bulamadığı ama aracın kendi kontrolüyle DOĞRULANDI.
- **Söyle:** "Tarayıcıya körü körüne güvenmiyoruz: her bulgu zararsız bir istekle teyit ediliyor, kaçırılanlar ek kontrollerle yakalanıyor."

## 4. Tespit kuralı (1 dk)

```bash
cat out/rules/nobetci_rules.xml
cat out/rules/logtest.json
```

- **Göster:** SQLi kuralı (100500) ve `/api/Feedbacks` için "60 sn'de 10 istek" kuralı; `wazuh-logtest` 4/4.
- **Söyle:** "Her kural Wazuh'un kendi test aracıyla hem saldırıda alarm verdiği hem masum istekte sessiz kaldığı için deneniyor."

## 5. Adli kanıt ve kurcalama (2 dk) - en önemli bölüm

```bash
nobetci evidence verify out/evidence/EV-*.zip

# Kurcalama: paketin bir kopyasında SQLi kanıtındaki "500" yanıtını "200" yap
rm -rf /tmp/kurcala && mkdir /tmp/kurcala
cp out/evidence/EV-*.zip /tmp/kurcala/paket.zip && cp out/evidence/EV-*.zip.sha256 /tmp/kurcala/paket.zip.sha256
(cd /tmp/kurcala && unzip -q paket.zip && rm paket.zip \
  && sed -i 's/500 Internal Server Error/200 OK/' EV-*/F-*/http_2.txt && zip -qr paket.zip EV-*)
nobetci evidence verify /tmp/kurcala/paket.zip

tshark -r out/evidence/EV-*/F-34a6890c4d/capture.pcap -Y http
```

- **Göster:** Sağlam pakette 7/7 OK; kurcalanmış pakette (HTTP 500 → 200 yapılmış) hangi dosyanın değiştiği tam olarak bulunuyor; aynı SQLi isteğinin pcap'teki izi.
- **Söyle:** "Her kanıt dosyası hash'lenip, her satırı bir öncekinin hash'ini taşıyan bir zincire yazılıyor; tek bir bayt değişse hangi dosyada olduğu tespit ediliyor."

## 6. Önce/sonra ve dürüstlük (1 dk)

Rapordaki "6. Önce / sonra" bölümü.

- **Göster:** CSP `form-action` bulgusu KAPANDI; SQLi ise ENGELLENDİ.
- **Söyle:** "Öneriler canlıya uygulanmadan önce geçici bir nginx kopyasında deneniyor. SQLi'nin engellenmesi 'düzeldi' sayılmıyor, çünkü kök neden uygulama kodunda."

## 7. Rapor (1 dk)

```bash
xdg-open out/rapor.html
```

- **Göster:** Yönetici özeti, öneri kartları (bedeli ve kalıcı çözümüyle), kanıt hash'leri.
- **Söyle:** "Rapor tek dosya, internetsiz açılıyor ve hiçbir dış kaynak yüklemiyor; hedef uygulamadan gelen metinler raporda çalışamaz."

## Sık sorulabilecek sorular

| Soru | Kısa cevap |
|---|---|
| Gözetim zinciri baştan hesaplanırsa? | Zincirin ucu rapora ve ekrana yazılıyor; dışarıda saklanan bu değerle karşılaştırılınca fark ediliyor. |
| Neden ayarları otomatik uygulamıyor? | Üretimdeki bir ayarı insan onayı olmadan değiştirmek risklidir; araç öneriyi üretir, `nginx -t` ve geçici kopyada doğrular, uygulamayı insana bırakır. |
| Giriş formundaki SQLi neden kuralda yok? | nginx access log istek gövdesini görmüyor; bu bir tespit sınırı ve raporda açıkça yazıyor. |
| Juice Shop'u çökertmiyor mu? | Aktif tarama yalnızca seçili adreslere, seçili kurallarla, 2 iş parçacığı ve gecikmeyle yapılıyor; uçtan uca çalıştırmada yeniden başlama 0. |
| Testler lab'a bağımlı mı? | Hayır; 262 test lab'dan kaydedilmiş gerçek verilerle çevrimdışı çalışıyor. |

## Gösterim sonrası

```bash
pkill -f '[z]ap-2.17.0.jar'     # ZAP'i kapat
```
