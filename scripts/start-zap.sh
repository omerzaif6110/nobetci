#!/usr/bin/env bash
# ZAP'i nobetci için daemon modunda başlatır.
# - Yalnızca 127.0.0.1:8090 üzerinden dinler (ağdan erişilemez).
# - API anahtarı rastgele üretilir ve repo dışında, yalnızca kullanıcının
#   okuyabileceği bir dosyada (izin 600) saklanır.
# - Güncelleme kontrolleri kapalı: ZAP hedef dışında hiçbir yere bağlanmasın.
set -euo pipefail

KEY_FILE="${HOME}/.config/nobetci/zap-api-key"
PORT="${ZAP_PORT:-8090}"

if [ ! -s "$KEY_FILE" ]; then
  mkdir -p "$(dirname "$KEY_FILE")"
  ( umask 077 && head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$KEY_FILE" )
  echo "Yeni API anahtarı üretildi: $KEY_FILE"
fi

echo "ZAP başlatılıyor: 127.0.0.1:${PORT} (hazır olması 30-60 sn sürebilir)"
exec zaproxy -Xmx1024m -daemon -host 127.0.0.1 -port "$PORT" \
  -config api.key="$(cat "$KEY_FILE")" \
  -config start.checkForUpdates=false \
  -config start.checkAddonUpdates=false \
  -config start.installAddonUpdates=false
