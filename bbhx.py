#!/usr/bin/env python3
"""
bbhx — hybrid launcher (Python).

Script pembuka (opening): banner, menu interaktif pilih lane wp / php2shell,
lalu perintah diteruskan ke engine PHP (bbhx.php + lib/*.php) yang berisi
semua action, modul exploit, payload, dan selftest.

Pemakaian:
    python bbhx.py                                   # menu interaktif (Python)
    python bbhx.py wp -u http://site.com scan        # diteruskan ke PHP
    python bbhx.py php2shell -u http://host --probe  # diteruskan ke PHP
    python bbhx.py doctor                            # cek Python + engine PHP (--json opsional)
    python bbhx.py swarm -f targets.txt -a auto --workers 8 --jsonl out.jsonl
                                                     # multi-target paralel (resume, proxy pool, auto-lane)
    python bbhx.py tty -u http://site.com [--shell URL]  # terminal interaktif lewat HTTP shell (cd, upload/download)
    python bbhx.py report hasil.jsonl -o report.html # laporan HTML mandiri dari JSONL swarm/engine
    python bbhx.py wp --help                         # bantuan (dari PHP)

Env:
    BBHX_PHP=/path/ke/php   override binary PHP (default: `php` di PATH)
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from typing import Any

# Pastikan package bbhxlib kebaca walau dijalankan dari direktori lain
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from bbhxlib import core, menu  # noqa: E402

UI_FLAGS = ("--no-color", "--debug")
LANE_TOKENS = ("wp", "php2shell")
PHP_ENTRY = os.path.join(_HERE, "bbhx.php")


def find_php() -> str | None:
    env = os.environ.get("BBHX_PHP")
    if env:
        return env
    return shutil.which("php")


def is_doctor(argv: list[str]) -> bool:
    """`python bbhx.py doctor [--json]` (boleh + flag UI) -> cek kesehatan hybrid."""
    rest = [a for a in argv if a not in UI_FLAGS]
    if not rest or rest[0] != "doctor":
        return False
    return all(a == "--json" for a in rest[1:])


def is_swarm(argv: list[str]) -> bool:
    """`python bbhx.py [--no-color] swarm ...` -> runner multi-target Python."""
    rest = [a for a in argv if a not in UI_FLAGS]
    return bool(rest) and rest[0] == "swarm"


def is_tty(argv: list[str]) -> bool:
    """`python bbhx.py [--no-color] tty ...` -> terminal interaktif Python lewat HTTP shell."""
    rest = [a for a in argv if a not in UI_FLAGS]
    return bool(rest) and rest[0] == "tty"


def is_report(argv: list[str]) -> bool:
    """`python bbhx.py [--no-color] report ...` -> laporan HTML mandiri dari JSONL/JSON."""
    rest = [a for a in argv if a not in UI_FLAGS]
    return bool(rest) and rest[0] == "report"


def interactive_target(argv: list[str]) -> tuple[bool, str | None]:
    """Tentukan apakah perintah masuk menu pembuka Python, dan lane-nya (kalau ada).

    Aturan sama dengan bbhx.php:
      - `--help` / `-h` / `--json` -> langsung ke PHP
      - tanpa argumen / cuma flag UI (`--no-color`, `--debug`) -> menu
      - cuma token lane (`wp` atau `php2shell`, boleh + flag UI) -> menu lane itu
      - token lane campur (`wp php2shell`) -> ke PHP biar error lane-nya konsisten
      - selain itu (ada URL/action/opsi lain) -> langsung ke PHP
    """
    if any(a in ("-h", "--help", "--json") for a in argv):
        return False, None
    rest = [a for a in argv if a not in UI_FLAGS]
    if not rest:
        return True, None
    if all(a in LANE_TOKENS for a in rest):
        lanes = set(rest)
        if len(lanes) == 1:
            return True, rest[0]
        return False, None
    return False, None


def opts_to_argv(opts: dict[str, Any], passthru: list[str] | None = None) -> list[str]:
    """Terjemahkan opts hasil menu Python -> argv CLI untuk engine PHP."""
    args: list[str] = []
    lane = opts.get("lane")
    if lane:
        args.append(str(lane))
    args += ["-u", str(opts.get("url") or "")]
    action = opts.get("action")
    if action:
        args.append(str(action))
    if opts.get("cmd") is not None:
        args += ["--cmd", str(opts["cmd"])]
    if opts.get("cwd") is not None:
        args += ["--cwd", str(opts["cwd"])]
    users = opts.get("users")
    if users:
        args += ["-U", ",".join(users) if isinstance(users, list) else str(users)]
    pw = opts.get("pass")
    if pw:
        args += ["-P", ",".join(pw) if isinstance(pw, list) else str(pw)]
    if opts.get("auto_cmd") is not None:
        args += ["--auto-cmd", str(opts["auto_cmd"])]
    if opts.get("dry_run"):
        args.append("--dry-run")
    if opts.get("auto_full"):
        args.append("--auto-full")
    if opts.get("auto_cleanup"):
        args.append("--auto-cleanup")
    if opts.get("auto_wipe"):
        args.append("--auto-wipe")
    if opts.get("no_fallback"):
        args.append("--no-fallback")
    if opts.get("shell_url") is not None:
        args += ["--shell-url", str(opts["shell_url"])]
    if opts.get("only") is not None:
        args += ["--only", str(opts["only"])]
    if opts.get("skip") is not None:
        args += ["--skip", str(opts["skip"])]
    if opts.get("profile") is not None:
        args += ["--profile", str(opts["profile"])]
    if opts.get("workers") is not None:
        args += ["--workers", str(opts["workers"])]
    if opts.get("retries") is not None:
        args += ["--retries", str(opts["retries"])]
    if opts.get("probe"):
        args.append("--probe")
    if opts.get("fetch") is not None:
        args += ["--fetch", str(opts["fetch"])]
    if opts.get("proxy") is not None:
        args += ["--proxy", str(opts["proxy"])]
    if opts.get("proxies") is not None:
        args += ["--proxies", str(opts["proxies"])]
    if opts.get("proxy_cooldown") is not None:
        args += ["--proxy-cooldown", str(opts["proxy_cooldown"])]
    if opts.get("waf_retries") is not None:
        args += ["--waf-retries", str(opts["waf_retries"])]
    if opts.get("waf_backoff") is not None:
        args += ["--waf-backoff", str(opts["waf_backoff"])]
    if opts.get("stealth"):
        args.append("--stealth")
    if opts.get("timeout") is not None:
        args += ["--timeout", str(opts["timeout"])]
    if opts.get("ua") is not None:
        args += ["--ua", str(opts["ua"])]
    for f in passthru or []:
        args.append(f)
    return args


def build_php_cmd(argv: list[str], php: str | None = None) -> list[str]:
    return [php or find_php() or "php", PHP_ENTRY] + list(argv)


def run_php(argv: list[str], extra_env: dict[str, str] | None = None) -> int:
    php = find_php()
    if not php:
        sys.stderr.write(
            "php gak ketemu di PATH (engine bbhx butuh PHP 8.1+). "
            "Install PHP atau set BBHX_PHP=/path/ke/php\n"
        )
        return 1
    if not os.path.isfile(PHP_ENTRY):
        sys.stderr.write(f"engine PHP gak ada: {PHP_ENTRY}\n")
        return 1
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    try:
        cp = subprocess.run(build_php_cmd(argv, php), env=env)
        return int(cp.returncode)
    except FileNotFoundError:
        sys.stderr.write(f"gagal jalanin PHP: {php}\n")
        return 1
    except KeyboardInterrupt:
        return 130


def _force_utf8_stdio() -> None:
    """Windows: stdout/stderr pipe/console sering cp1252 -> paksa UTF-8 (banner pakai blok/box-drawing)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main(argv: list[str] | None = None) -> int:
    _force_utf8_stdio()
    argv = list(sys.argv[1:] if argv is None else argv)

    if is_doctor(argv):
        from bbhxlib import doctor
        return doctor.run_doctor(argv, _HERE)

    if is_swarm(argv):
        from bbhxlib import swarm
        return swarm.run_swarm(argv, _HERE)

    if is_tty(argv):
        from bbhxlib import tty
        return tty.run_tty(argv, _HERE)

    if is_report(argv):
        from bbhxlib import report
        return report.run_report(argv, _HERE)

    is_menu, lane = interactive_target(argv)
    if not is_menu:
        return run_php(argv)

    # --- opening di Python: banner + menu interaktif -> argv buat PHP ---
    core.G["color"] = ("--no-color" not in argv) and ("NO_COLOR" not in os.environ)
    core.G["json"] = False
    core.G["debug"] = "--debug" in argv
    core._out(core.bbhx_banner(False))

    opts: dict[str, Any] = {}
    if lane is not None:
        opts["lane"] = lane
    try:
        opts = menu.bbhx_interactive(opts, lane)
    except SystemExit as e:
        code = e.code
        return int(code) if isinstance(code, int) else (0 if code is None else 1)
    except KeyboardInterrupt:
        core._out("\n")
        return 130

    passthru = [a for a in argv if a in UI_FLAGS]
    php_argv = opts_to_argv(opts, passthru)
    # banner udah dicetak Python -> PHP cuma cetak baris LANE/TARGET/ACTION + hasil
    return run_php(php_argv, {"BBHX_NO_BANNER": "1"})


if __name__ == "__main__":
    sys.exit(main())
