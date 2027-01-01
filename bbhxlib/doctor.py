"""bbhx — hybrid doctor: cek kesehatan Python + engine PHP (stdlib-only)."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
from typing import Any

from .core import BBHX_VERSION, G, _out, bad, col, head, ok, warn

REQUIRED_EXT = ("curl", "openssl", "zip", "simplexml")
MIN_PY = (3, 8)
MIN_PHP = (8, 1)


def _ver_tuple(s: str) -> tuple[int, ...]:
    parts = []
    for p in s.split("."):
        m = re.match(r"^\d+", p)
        if not m:
            break
        parts.append(int(m.group(0)))
    return tuple(parts) if parts else (0,)


def _ver_ge(have: tuple[int, ...], need: tuple[int, ...]) -> bool:
    n = max(len(have), len(need))
    a = have + (0,) * (n - len(have))
    b = need + (0,) * (n - len(need))
    return a >= b


def find_php() -> str | None:
    env = os.environ.get("BBHX_PHP")
    if env:
        return env
    return shutil.which("php")


def _run(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(cmd, capture_output=True, timeout=timeout)
        out = (cp.stdout or b"").decode("utf-8", errors="replace")
        err = (cp.stderr or b"").decode("utf-8", errors="replace")
        return int(cp.returncode), out, err
    except Exception as e:
        return 127, "", str(e)


def doctor_probe(engine_dir: str) -> dict[str, Any]:
    """Kumpulin data kesehatan tanpa print apa-apa (gampang dites)."""
    py_ver = platform.python_version()
    py_t = _ver_tuple(py_ver)
    py_ok = _ver_ge(py_t, MIN_PY)

    entry = os.path.join(engine_dir, "bbhx.php")
    entry_ok = os.path.isfile(entry)
    lib_dir = os.path.join(engine_dir, "lib")
    lib_php = 0
    if os.path.isdir(lib_dir):
        try:
            lib_php = sum(1 for f in os.listdir(lib_dir) if f.endswith(".php"))
        except OSError:
            lib_php = 0

    php = find_php()
    php_info: dict[str, Any] = {
        "found": bool(php), "path": php, "version": None, "ok": False,
    }
    exts_present: dict[str, bool] = {e: False for e in REQUIRED_EXT}
    int_size = 0
    if php:
        code = ("echo PHP_VERSION, '|', PHP_INT_SIZE, '|', implode(',', get_loaded_extensions());")
        rc, out, err = _run([php, "-r", code])
        if rc == 0 and "|" in out:
            parts = out.split("|", 2)
            php_info["version"] = parts[0].strip()
            php_info["ok"] = _ver_ge(_ver_tuple(php_info["version"] or "0"), MIN_PHP)
            try:
                int_size = int(parts[1].strip())
            except ValueError:
                int_size = 0
            loaded = {x.strip().lower() for x in (parts[2] if len(parts) > 2 else "").split(",") if x.strip()}
            exts_present = {e: (e.lower() in loaded) for e in REQUIRED_EXT}
        elif err:
            php_info["error"] = err.strip().splitlines()[0][:200]

    missing = [e for e, okk in exts_present.items() if not okk]
    all_ok = bool(py_ok and entry_ok and lib_php > 0 and php_info["ok"] and not missing)
    return {
        "tool": {"name": "bbhx", "version": BBHX_VERSION},
        "ok": all_ok,
        "action": "doctor",
        "python": {"version": py_ver, "min": "3.8", "ok": py_ok},
        "engine": {"dir": engine_dir, "entry": entry, "entry_ok": entry_ok, "lib_php": lib_php},
        "php": php_info,
        "extensions": {"required": list(REQUIRED_EXT), "present": exts_present, "missing": missing},
        "arch": {"int_size": int_size, "ok_64bit": int_size >= 8},
    }


def run_doctor(argv: list[str], engine_dir: str) -> int:
    flags = [a for a in argv if a.startswith("-")]
    json_mode = "--json" in flags
    G["json"] = json_mode
    G["color"] = ("--no-color" not in flags) and ("NO_COLOR" not in os.environ)
    G["debug"] = "--debug" in flags

    res = doctor_probe(engine_dir)
    if json_mode:
        _out(json.dumps(res, indent=4, ensure_ascii=False) + "\n")
        return 0 if res["ok"] else 1

    head("HYBRID DOCTOR (Python + engine PHP)")
    py = res["python"]
    if py["ok"]:
        ok(f"Python {py['version']} OK (>= {py['min']})")
    else:
        bad(f"Python {py['version']} terlalu tua (butuh >= {py['min']})")

    eng = res["engine"]
    if eng["entry_ok"] and eng["lib_php"] > 0:
        ok(f"engine PHP ketemu: {eng['entry']} (+ lib/ {eng['lib_php']} file .php)")
    else:
        bad(f"engine PHP gak lengkap di {eng['dir']} (bbhx.php={eng['entry_ok']}, lib/*.php={eng['lib_php']})")

    ph = res["php"]
    if not ph["found"]:
        bad("PHP gak ketemu di PATH (install PHP 8.1+ atau set BBHX_PHP=/path/ke/php)")
    elif ph["ok"]:
        ok(f"PHP {ph['version']} OK (>= 8.1) — {ph['path']}")
    else:
        extra = (" — " + ph["error"]) if ph.get("error") else ""
        bad(f"PHP {ph.get('version') or '?'} gak memenuhi (butuh >= 8.1){extra}")

    exts = res["extensions"]
    if not exts["missing"]:
        ok("ekstensi PHP lengkap: " + ", ".join(exts["required"]))
    else:
        bad("ekstensi PHP kurang: " + ", ".join(exts["missing"]) + " (wajib: " + ", ".join(exts["required"]) + ")")

    arch = res["arch"]
    if arch["ok_64bit"]:
        ok(f"arsitektur 64-bit (PHP_INT_SIZE={arch['int_size']}) — php2shell siap")
    else:
        warn(f"PHP bukan 64-bit (PHP_INT_SIZE={arch['int_size']}) — lane wp tetap jalan, php2shell butuh 64-bit")

    if res["ok"]:
        ok("hasil: SIAP — engine PHP siap dipakai lewat python bbhx.py maupun php bbhx.php")
    else:
        bad("hasil: BELUM SIAP — benerin item [-] di atas dulu")
    return 0 if res["ok"] else 1
