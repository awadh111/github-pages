#!/usr/bin/env bash
# Builds websec-scanner_<version>_all.deb for Kali / Debian / Ubuntu.
# Usage: packaging/linux/build-deb.sh   (run from websec-scanner/)
set -euo pipefail
cd "$(dirname "$0")/../.."
VERSION=$(python3 -c "import websec_scanner; print(websec_scanner.__version__)")
PKG=build/websec-scanner_${VERSION}_all
rm -rf "$PKG"
install -d "$PKG/DEBIAN" "$PKG/usr/lib/python3/dist-packages" "$PKG/usr/bin" \
           "$PKG/usr/share/man/man1" "$PKG/usr/share/doc/websec-scanner"
cp -r websec_scanner "$PKG/usr/lib/python3/dist-packages/"
find "$PKG" -name __pycache__ -type d -prune -exec rm -rf {} +
cat > "$PKG/usr/bin/websec" <<'SH'
#!/usr/bin/python3
import sys
from websec_scanner.cli import main
sys.exit(main())
SH
chmod 755 "$PKG/usr/bin/websec"
ln -s websec "$PKG/usr/bin/websec-scanner"
gzip -9n -c packaging/linux/websec.1 > "$PKG/usr/share/man/man1/websec.1.gz"
cp README.md "$PKG/usr/share/doc/websec-scanner/"
cat > "$PKG/DEBIAN/control" <<CTRL
Package: websec-scanner
Version: ${VERSION}
Section: net
Priority: optional
Architecture: all
Depends: python3 (>= 3.8)
Maintainer: WebSec Scanner <noreply@localhost>
Description: Web vulnerability scanner with Arabic remediation reports
 Checks TLS, security headers, cookies, CORS, exposed files, page content
 and outdated JS libraries, then writes HTML/Markdown/JSON reports with a
 prioritized fix plan. For authorized security testing only.
CTRL
printf '#!/bin/sh\nset -e\nfind /usr/lib/python3/dist-packages/websec_scanner -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true\n' > "$PKG/DEBIAN/prerm"
chmod 755 "$PKG/DEBIAN/prerm"
dpkg-deb --root-owner-group --build "$PKG" >/dev/null
echo "built: $PKG.deb"
