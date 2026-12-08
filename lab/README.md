# Lab: OWASP Juice Shop + nginx

nobetci'nin gösterimde taradığı hedef ortam. Yalnızca 127.0.0.1:8080'den erişilir.

```bash
cd lab && docker compose up -d       # başlat
docker restart juice-shop            # taramadan önce temiz başlat (bellek sızıntısı)
docker compose down                  # kapat
```

- `nginx/default.conf`: Juice Shop önündeki reverse proxy yapılandırması.
- `logs/nginx/`: nginx erişim logu (çalışınca oluşur, git'e girmez).

Bu lab'ı kullanıyorsanız `config.yaml` içindeki nginx yollarını buna göre ayarlayın:

```yaml
nginx:
  access_log: "lab/logs/nginx/access.log"
  config_path: "lab/nginx/default.conf"
```

Wazuh bu klasöre dahil değildir ve isteğe bağlıdır; yoksa ilgili adımlar atlanır.
Wazuh'un bu lab'ın loglarını okuması için başlatırken `wazuh-nobetci.yml` eklenir:

```bash
~/Projects/Web-Security-Assessment/lab/wazuh/wazuh.sh -f ~/Projects/nobetci/lab/wazuh-nobetci.yml up -d
```

Kullanım adımları: [docs/nobetci-kullanim-kilavuzu.pdf](../docs/nobetci-kullanim-kilavuzu.pdf)
