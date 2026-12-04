# nobetci

Web uygulaması güvenlik değerlendirmesini uçtan uca otomatikleştiren komut satırı aracı:

**Tara → Doğrula → Tespit kuralı üret → Sertleştirme önerisi üret → Yeniden test et → Adli kanıt paketi oluştur → Rapor**

> Durum: geliştirme aşamasında (MVP). Şu an yalnızca yapılandırma ve kapsam kontrolü çalışıyor.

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
