"""نقطة الدخول لبناء websec.exe عبر PyInstaller."""
import sys

from websec_scanner.cli import main

if __name__ == "__main__":
    sys.exit(main())
