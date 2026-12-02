#!/usr/bin/env bash
# خبت — مثبّت ومحدّث لينكس (Ubuntu / Debian / Fedora / Arch / openSUSE ...)
# الاستخدام:  bash install/linux/install.sh      (يحدّث تلقائياً من «نواة» ويحافظ على بياناتك)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SHARE="${XDG_DATA_HOME:-$HOME/.local/share}"
BASE="$SHARE/khabt"
APP_DIR="$BASE/app"
BIN_DIR="$HOME/.local/bin"
SYSTEMD_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
DESKTOP_DIR="$SHARE/applications"

g() { printf '\033[1;32m%s\033[0m\n' "$*"; }
c() { printf '\033[1;36m%s\033[0m\n' "$*"; }
y() { printf '\033[1;33m%s\033[0m\n' "$*"; }
r() { printf '\033[1;31m%s\033[0m\n' "$*"; }
ask() { local a; read -r -p "$1 (Y/n) " a || true; [[ ! "$a" =~ ^[nN] ]]; }
has() { command -v "$1" >/dev/null 2>&1; }
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
HAS_SYSTEMD=0; has systemctl && systemctl --user show-environment >/dev/null 2>&1 && HAS_SYSTEMD=1

echo
y "  ╔════════════════════════════════════╗"
y "  ║     خبت — Khabt AI   الإصدار 2.3    ║"
y "  ╚════════════════════════════════════╝"
echo

UPDATE=0; [ -d "$APP_DIR" ] || [ -d "$SHARE/nawah/app" ] && UPDATE=1
WAS_ENABLED=0
if [ $HAS_SYSTEMD = 1 ]; then
  systemctl --user is-enabled khabt.service >/dev/null 2>&1 && WAS_ENABLED=1
  systemctl --user is-enabled nawah.service >/dev/null 2>&1 && WAS_ENABLED=1
fi
[ $UPDATE = 1 ] && g "▸ تم العثور على نسخة سابقة — سيتم التحديث مع الحفاظ على محادثاتك وإعداداتك"

# ── 1) Node.js 18+ ──
node_ok() { has node && [ "$(node -p 'process.versions.node.split(".")[0]')" -ge 18 ]; }
if node_ok; then
  g "✓ Node.js موجود ($(node -v))"
else
  y "Node.js 18+ غير موجود."
  if ask "تثبيت Node.js الآن؟"; then
    if has apt-get; then
      $SUDO apt-get update -y && $SUDO apt-get install -y ca-certificates curl
      curl -fsSL https://deb.nodesource.com/setup_22.x | $SUDO -E bash -
      $SUDO apt-get install -y nodejs
    elif has dnf; then $SUDO dnf install -y nodejs
    elif has pacman; then $SUDO pacman -Sy --noconfirm nodejs
    elif has zypper; then $SUDO zypper install -y nodejs22 || $SUDO zypper install -y nodejs
    else r "مدير الحزم غير معروف — ثبّت Node.js 18+ يدوياً من https://nodejs.org"; exit 1
    fi
  fi
  node_ok || { r "✗ Node.js 18+ مطلوب."; exit 1; }
  g "✓ Node.js $(node -v)"
fi
NODE_BIN="$(command -v node)"

# ── 2) Ollama ──
if has ollama; then
  g "✓ Ollama موجود"
elif ask "تثبيت Ollama لتشغيل النماذج محلياً بدون إنترنت؟"; then
  curl -fsSL https://ollama.com/install.sh | sh
  g "✓ تم تثبيت Ollama"
fi

# ── 3) إيقاف وإزالة النسخ السابقة (البيانات تبقى وتُنقل تلقائياً) ──
if [ $HAS_SYSTEMD = 1 ]; then
  systemctl --user disable --now nawah.service 2>/dev/null || true
  systemctl --user stop khabt.service 2>/dev/null || true
  rm -f "$SYSTEMD_DIR/nawah.service"
fi
pkill -f "$SHARE/nawah/app/server.js" 2>/dev/null || true
pkill -f "$APP_DIR/server.js" 2>/dev/null || true
rm -rf "$SHARE/nawah/app" "$SHARE/nawah/uninstall.sh" "$BIN_DIR/nawah" "$DESKTOP_DIR/nawah.desktop"

# ── 4) نسخ ملفات التطبيق ──
c "▸ نسخ الملفات إلى $APP_DIR"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR" "$BIN_DIR"
cp -r "$ROOT/server.js" "$ROOT/package.json" "$ROOT/src" "$ROOT/public" "$ROOT/README.md" "$APP_DIR/"
cp "$ROOT/install/linux/uninstall.sh" "$BASE/uninstall.sh"
chmod +x "$BASE/uninstall.sh"

# ── 5) أمر التشغيل ──
cat > "$BIN_DIR/khabt" <<EOF
#!/usr/bin/env bash
# khabt            → تشغيل الخادم وفتح النافذة
# khabt --no-open  → تشغيل الخادم فقط
if [ "\${1:-}" = "--no-open" ]; then shift; exec "$NODE_BIN" "$APP_DIR/server.js" "\$@"; fi
exec "$NODE_BIN" "$APP_DIR/server.js" --open "\$@"
EOF
chmod +x "$BIN_DIR/khabt"
g "✓ الأمر: khabt"

# ── 6) خدمة systemd ──
if [ $HAS_SYSTEMD = 1 ]; then
  mkdir -p "$SYSTEMD_DIR"
  cat > "$SYSTEMD_DIR/khabt.service" <<EOF
[Unit]
Description=Khabt local AI platform
After=network-online.target

[Service]
ExecStart=$NODE_BIN $APP_DIR/server.js
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  if [ $WAS_ENABLED = 1 ] || { [ $UPDATE = 0 ] && ask "تشغيل خبت تلقائياً في الخلفية عند تسجيل الدخول؟"; }; then
    systemctl --user enable --now khabt.service
    g "✓ الخدمة تعمل: systemctl --user status khabt"
  fi
fi

# ── 7) أيقونة في قائمة التطبيقات ──
mkdir -p "$DESKTOP_DIR"
cat > "$DESKTOP_DIR/khabt.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Khabt AI
Name[ar]=خبت
Comment=Local AI assistant
Comment[ar]=ذكاء اصطناعي على جهازك
Exec=$BIN_DIR/khabt
Icon=$APP_DIR/public/icon-512.png
Terminal=false
Categories=Utility;Development;Office;
Keywords=AI;Chat;LLM;Ollama;Voice;
EOF
has update-desktop-database && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
g "✓ تمت إضافة «خبت» إلى قائمة التطبيقات"

case ":$PATH:" in *":$BIN_DIR:"*) ;; *) y "! أضف $BIN_DIR إلى PATH لتشغيل الأمر khabt من الطرفية";; esac
has chromium || has chromium-browser || has google-chrome || has google-chrome-stable || has brave-browser || has microsoft-edge || \
  y "تلميح: ثبّت Chrome أو Edge ليعمل خبت كنافذة تطبيق مستقلة وتعمل ميزات الصوت."
has wl-copy || has xclip || has xsel || y "تلميح: لتفعيل النسخ إلى الحافظة ثبّت wl-clipboard أو xclip."

echo
g "══════════════════════════════════════"
[ $UPDATE = 1 ] && g "  ✓ تم التحديث إلى خبت 2.3!" || g "  ✓ اكتمل التثبيت!"
g "  شغّل «خبت» من قائمة التطبيقات أو بالأمر: khabt"
g "  الواجهة: http://127.0.0.1:3939"
g "  للإزالة: bash $BASE/uninstall.sh"
y "  للصوت بدون إنترنت: الإعدادات ← الصوت ← حمّل النموذجين مرة واحدة"
g "══════════════════════════════════════"
