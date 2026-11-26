#!/usr/bin/env bash
# Installs the websec command for the current user (Kali / Linux / macOS) without root.
set -euo pipefail
cd "$(dirname "$0")/../.."
command -v python3 >/dev/null || { echo "[-] python3 is required"; exit 1; }
DEST="${HOME}/.local/share/websec-scanner"
BIN="${HOME}/.local/bin"
rm -rf "$DEST"; mkdir -p "$DEST" "$BIN"
cp -r websec_scanner "$DEST/"
cat > "$BIN/websec" <<SH
#!/usr/bin/env bash
PYTHONPATH="$DEST\${PYTHONPATH:+:\$PYTHONPATH}" exec python3 -m websec_scanner "\$@"
SH
chmod +x "$BIN/websec"
echo "[+] installed: $BIN/websec"
case ":$PATH:" in *":$BIN:"*) ;; *) echo "[!] add to your shell profile: export PATH=\"\$HOME/.local/bin:\$PATH\"";; esac
"$BIN/websec" --version
