"""مخرجات الطرفية بأسلوب أدوات Kali: ألوان، بادئات [+] [*] [!] [-]، دعم ويندوز، ولغتان."""

from __future__ import annotations

import os
import sys

# ------------------------------------------------------------------ اللغة
_LANG = "ar"


def set_lang(lang: str) -> None:
    global _LANG
    if lang == "auto":
        lang = "en" if os.name == "nt" else "ar"
    _LANG = lang if lang in ("ar", "en") else "ar"


def lang() -> str:
    return _LANG


def _(ar: str, en: str) -> str:
    """اختيار النص حسب لغة الطرفية."""
    return en if _LANG == "en" else ar


# ------------------------------------------------------------------ الألوان
_COLOR = True

CODES = {
    "red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m", "blue": "\033[94m", "magenta": "\033[95m",
    "cyan": "\033[96m", "grey": "\033[90m", "bold": "\033[1m", "reset": "\033[0m", "crit": "\033[1;97;41m",
}
SEV_COLOR = {"critical": "crit", "high": "red", "medium": "yellow", "low": "blue", "info": "grey"}
SEV_EN = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}


def setup_console(color: bool = True) -> None:
    """تهيئة الطرفية: UTF-8 وتفعيل ألوان ANSI على ويندوز."""
    global _COLOR
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            for handle_id in (-11, -12):
                h = k.GetStdHandle(handle_id)
                mode = ctypes.c_uint32()
                if k.GetConsoleMode(h, ctypes.byref(mode)):
                    k.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            k.SetConsoleOutputCP(65001)
        except Exception:  # noqa: BLE001
            color = False
    _COLOR = color and sys.stderr.isatty() and os.environ.get("NO_COLOR") is None


def c(text: str, color: str) -> str:
    return f"{CODES[color]}{text}{CODES['reset']}" if _COLOR else text


def sev_label(sev: str) -> str:
    from .models import SEVERITY_AR
    label = SEV_EN[sev] if _LANG == "en" else SEVERITY_AR[sev]
    return c(f"[{label}]", SEV_COLOR[sev])


def _out(prefix: str, color: str, msg: str, stream=None) -> None:
    print(f"{c(prefix, color)} {msg}", file=stream or sys.stderr, flush=True)


def info(msg: str) -> None:
    _out("[*]", "blue", msg)


def good(msg: str) -> None:
    _out("[+]", "green", msg)


def warn(msg: str) -> None:
    _out("[!]", "yellow", msg)


def bad(msg: str) -> None:
    _out("[-]", "red", msg)


def verbose(msg: str) -> None:
    _out("[v]", "grey", c(msg, "grey"))


BANNER = r"""
 __      __      ___.     _________
/  \    /  \ ____\_ |__  /   _____/ ____   ____
\   \/\/   // __ \| __ \ \_____  \_/ __ \_/ ___\
 \        /\  ___/| \_\ \/        \  ___/\  \___
  \__/\  /  \___  >___  /_______  /\___  >\___  >
       \/       \/    \/        \/     \/     \/
"""


def banner(version: str) -> None:
    print(c(BANNER, "cyan"), file=sys.stderr)
    print(c(f"   WebSec Scanner v{version}", "bold") +
          c(_("  |  فحص الثغرات وتقارير الإصلاح", "  |  Web vulnerability scanner & remediation reports"), "grey"),
          file=sys.stderr)
    print(c("   " + _("للاستخدام المصرّح به فقط", "For authorized testing only"), "grey") + "\n", file=sys.stderr)
