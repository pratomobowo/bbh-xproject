"""
bbhx — hybrid Python opener core.

Bagian Python cuma megang lapisan pembuka/UI (banner, warna, kotak, helper menu).
Semua action/exploit tetap dijalankan engine PHP (bbhx.php + lib/*.php).
Stdlib-only: gak butuh pip install apa pun.
"""

from __future__ import annotations

import os
import sys
from typing import Any

BBHX_VERSION = "3.11.0"

# State global kecil buat output (pengganti $G di PHP sebatas yang dipakai UI).
G: dict[str, Any] = {
    "color": True,
    "json": False,
    "debug": False,
}


# ------------------------------------------------------------------ helpers
def _php_str(v: Any) -> str:
    if v is None or v is False:
        return ""
    if v is True:
        return "1"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def has(hay: Any, needle: Any) -> bool:
    if hay is None or hay is False:
        return False
    return _php_str(needle) in _php_str(hay)


def starts_with(s: Any, p: Any) -> bool:
    return _php_str(s).startswith(_php_str(p))


def arr(v: Any) -> list[str]:
    """list option: 'a,b,c' atau '@file.txt' (sama seperti core.php arr())."""
    v = _php_str(v).strip()
    if v == "":
        return []
    if v.startswith("@"):
        f = v[1:]
        if not os.path.isfile(f):
            sys.stderr.write(f"file tidak ditemukan: {f}\n")
            raise SystemExit(1)
        out: list[str] = []
        with open(f, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line != "" and not line.startswith("#"):
                    out.append(line)
        return out
    return [x.strip() for x in v.split(",") if x.strip() != ""]


# ------------------------------------------------------------------ output (tema: blood & neon)
_COLOR_MAP = {
    "r": "1;38;5;196", "R": "1;38;5;160", "g": "1;38;5;46", "y": "1;38;5;214",
    "b": "38;5;33", "m": "38;5;201", "c": "1;38;5;51", "w": "38;5;231",
    "br": "38;5;240", "B": "1;97",
    "blood": "1;38;5;88", "eye": "1;38;5;196", "toxic": "1;38;5;82",
    "bone": "38;5;255", "ash": "38;5;243",
}


def col(s: Any, c: str) -> str:
    if not G.get("color"):
        return _php_str(s)
    code = _COLOR_MAP.get(c, "0")
    return "\033[" + code + "m" + _php_str(s) + "\033[0m"


def _out(s: str) -> None:
    sys.stdout.write(s)
    sys.stdout.flush()


def say(tag: str, msg: Any, c: str = "w") -> None:
    if G.get("json"):
        return
    _out(tag + " " + col(msg, c) + "\n")


def ok(m: Any) -> None:
    say(col("  [+]", "g"), m, "toxic")


def info(m: Any) -> None:
    say(col("  [*]", "c"), m, "bone")


def warn(m: Any) -> None:
    say(col("  [!]", "y"), m, "y")


def bad(m: Any) -> None:
    say(col("  [-]", "r"), m, "r")


def dim(m: Any) -> None:
    say(col("    ·", "ash"), m, "br")


def dbg(m: Any) -> None:
    if G.get("debug"):
        sys.stderr.write(col("[dbg] " + _php_str(m), "br") + "\n")
        sys.stderr.flush()


def _strlen_bytes(s: str) -> int:
    return len(s.encode("utf-8", errors="replace"))


def head_text(m: Any) -> str:
    t = _php_str(m)
    plain = "  ▓▒░ " + t + " ░▒▓ "
    pad = max(4, 76 - _strlen_bytes(plain))
    return (col("  ▓▒░ ", "R") + col(t, "r") + col(" ░▒▓ ", "R")
            + col("─" * pad, "blood"))


def head(m: Any) -> None:
    if G.get("json"):
        return
    _out("\n" + head_text(m) + "\n")


def bbhx_logo_lines() -> list[str]:
    return [
        "██████╗ ██████╗ ██╗  ██╗██╗  ██╗",
        "██╔══██╗██╔══██╗██║  ██║╚██╗██╔╝",
        "██████╔╝██████╔╝███████║ ╚███╔╝ ",
        "██╔══██╗██╔══██╗██╔══██║ ██╔██╗ ",
        "██████╔╝██████╔╝██║  ██║██╔╝ ██╗",
        "╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝",
    ]


def bbhx_skull_lines() -> list[list[list[str]]]:
    return [
        [["R", "        ▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄"]],
        [["R", "      ▄██████████████████████████████████▄"]],
        [["R", "     ██████████████████████████████████████"]],
        [["R", "     ██████  "], ["blood", "▄▄▄▄▄"], ["R", "  ██████  "], ["blood", "▄▄▄▄▄"], ["R", "  ██████"]],
        [["R", "     ██████  "], ["eye", "█████"], ["R", "  ██████  "], ["eye", "█████"], ["R", "  ██████"]],
        [["R", "     ██████  "], ["blood", "▀▀▀▀▀"], ["R", "  ██████  "], ["blood", "▀▀▀▀▀"], ["R", "  ██████"]],
        [["R", "      ████████████████▄▄▄▄████████████████"]],
        [["R", "       ██████████████████████████████████"]],
        [["R", "        ████▀█▀█▀█▀████▀█▀█▀█▀████████"]],
        [["R", "         ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀"]],
    ]


def bbhx_banner(skull: bool = False) -> str:
    if G.get("json"):
        return ""
    o = "\n"
    if skull:
        for segs in bbhx_skull_lines():
            o += "  "
            for c, t in segs:
                o += col(t, c)
            o += "\n"
        o += "\n"
    for i, l in enumerate(bbhx_logo_lines()):
        o += "          " + col(l, "blood" if i == 5 else "r") + "\n"
    o += ("          " + col("▓▒░ ", "R")
          + col("W O R D P R E S S  /  P H P 2 S H E L L  T O O L K I T", "toxic")
          + col(" ░▒▓", "R") + "\n")
    o += ("          " + col("v" + BBHX_VERSION + " ", "y")
          + col("// no trace. just root.", "br") + "\n\n")
    return o


def bbhx_box_text(title: Any, rows: Any = None, c: str = "g") -> str:
    if rows is None:
        rows = []
    inner = 76

    def fit(txt: Any) -> str:
        txt = _php_str(txt)
        if _strlen_bytes(txt) > inner - 2:
            b = txt.encode("utf-8", errors="replace")
            txt = b[: inner - 6].decode("utf-8", errors="ignore") + "..."
        pad = max(0, inner - 2 - _strlen_bytes(txt))
        return txt + " " * pad

    out = "\n" + col("  ╔" + "═" * inner + "╗", c) + "\n"
    tp = ">> " + _php_str(title).upper()
    out += col("  ║ ", c) + col(fit(tp), "toxic") + col(" ║", c) + "\n"
    out += col("  ╟" + "─" * inner + "╢", c) + "\n"
    items = rows.items() if isinstance(rows, dict) else list(enumerate(rows))
    for k, v in items:
        if isinstance(k, int):
            txt = _php_str(v)
        else:
            txt = f"{_php_str(k):<8} : {_php_str(v)}"
        out += col("  ║ ", c) + col(fit(txt), "bone") + col(" ║", c) + "\n"
    out += col("  ╚" + "═" * inner + "╝", c) + "\n"
    return out


def bbhx_box(title: Any, rows: Any = None, c: str = "g") -> None:
    if G.get("json"):
        return
    _out(bbhx_box_text(title, rows if rows is not None else [], c))
