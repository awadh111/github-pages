#!/usr/bin/env bash
# خبت — إزالة التثبيت من لينكس
set -uo pipefail
SHARE="${XDG_DATA_HOME:-$HOME/.local/share}"
BASE="$SHARE/khabt"
if command -v systemctl >/dev/null 2>&1; then
  systemctl --user disable --now khabt.service 2>/dev/null
  rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/khabt.service"
  systemctl --user daemon-reload 2>/dev/null
fi
pkill -f "$BASE/app/server.js" 2>/dev/null
rm -f "$HOME/.local/bin/khabt" "$SHARE/applications/khabt.desktop"
rm -rf "$BASE/app" "$BASE/uninstall.sh"
read -r -p "حذف المحادثات والإعدادات أيضاً؟ (y/N) " a || true
if [[ "$a" =~ ^[yY] ]]; then rm -rf "$BASE" "$SHARE/nawah"; echo "✓ تم حذف البيانات"; else echo "تم الإبقاء على بياناتك في: $BASE/data"; fi
echo "✓ تمت إزالة خبت (Ollama والنماذج لم تُحذف)"
