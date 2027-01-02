"""
bbhx — menu lane & UI interaktif (Python port of lib/menu.php).

Menu pembuka hybrid: pilih lane (wp / php2shell) -> URL -> action/opsi.
Hasilnya dict opts yang sama seperti `$opts` PHP; `bbhx.py` yang menerjemahkannya
jadi argumen CLI untuk engine PHP (bbhx.php).
"""

from __future__ import annotations

import re
import sys
from typing import Any

from .core import G, _out, arr, bbhx_box_text, col, warn


# ------------------------------------------------------------------ metadata lane
def bbhx_lane_info() -> dict[str, dict[str, str]]:
    return {
        "wp": {
            "label": "WP",
            "name": "WordPress Exploit Toolkit",
            "desc": "recon -> vuln -> shell -> admin -> cmd (WordPress + plugin/tema/core)",
        },
        "php2shell": {
            "label": "PHP2SHELL",
            "name": "php2shell (CVE-2026-109618 / CVE-2026-109619)",
            "desc": "PHP core unauth RCE: gate stack + chain A1/B1/A2/B2 (mod_php exact-build)",
        },
    }


def bbhx_wp_actions() -> dict[str, str]:
    return {
        "scan": "recon lengkap + ringkasan vuln (default)",
        "vuln": "scan kerentanan (DB CVE + generic)",
        "enum": "enumerasi plugin/theme/user/uploads",
        "stack": "fingerprint WP/PHP/server + DB CVE",
        "brute": "brute force login (xmlrpc / wp-login)",
        "shell": "cari & pasang webshell",
        "cmd": "jalankan command lewat webshell",
        "panel": "URL panel web shell v4",
        "info": "info server + wp-config via shell",
        "ls": "listing folder remote",
        "pull": "download file remote",
        "push": "upload file lokal ke remote",
        "sql": "query database via wp-config",
        "dump": "dump database ke file SQL",
        "wpadmin": "bikin user WP (default administrator)",
        "wpusers": "daftar user WP",
        "wpuserdel": "hapus user WP",
        "wpplugins": "daftar plugin WP + status",
        "wpplugin": "aktif/nonaktif/hapus/upload plugin",
        "wpthemes": "daftar theme WP + theme aktif",
        "wpposts": "daftar post/page/media WP",
        "wppost": "bikin/ubah/hapus post WP",
        "wpconfig": "lihat/ubah define wp-config.php",
        "wpcli": "jalankan WP-CLI di target",
        "upgrade": "upgrade shell lama ke shell v4",
        "ics": "ICS Calendar <= 12.3.2 unauth AJAX injection",
        "hfe": "probe read-only Header Footer Elementor <= 2.9.9",
        "auto": "FULL AUTO: scan -> plan -> inject -> cmd",
        "exploit": "alias auto",
    }


def bbhx_lane_resolve(opts: dict) -> dict[str, Any]:
    """Normalisasi + validasi lane/action tanpa exit."""
    lane = opts.get("lane")
    action = opts.get("action")
    if opts.get("lane_conflict"):
        return {
            "ok": False,
            "error": "lane 'wp' dan 'php2shell' gak bisa digabung dalam satu perintah. "
                     "Contoh: php bbhx.php wp -u URL scan | php bbhx.php php2shell -u URL --probe",
        }
    if action == "php2shell":
        if lane == "wp":
            return {
                "ok": False,
                "error": "action php2shell ada di lane php2shell, bukan lane wp. "
                         "Contoh: php bbhx.php php2shell -u URL --probe",
            }
        lane = "php2shell"
    if lane is None:
        lane = "php2shell" if action == "php2shell" else "wp"
    if action is None:
        action = "php2shell" if lane == "php2shell" else "scan"
    if lane == "php2shell" and action not in ("php2shell", "selftest"):
        return {
            "ok": False,
            "error": f"action '{action}' ada di lane wp, bukan php2shell. "
                     f"Contoh: php bbhx.php wp -u URL {action}",
        }
    if lane not in ("wp", "php2shell"):
        return {"ok": False, "error": f"lane gak dikenal: {lane} (pilih wp atau php2shell)"}
    return {"ok": True, "lane": lane, "action": action, "error": ""}


# ------------------------------------------------------------------ helper prompt (testable)
def bbhx_menu_proof_cmd(cmd: Any, path: Any) -> str:
    """Gabungin cmd + path file proof; kalau cmd udah punya redirect '>' biarin apa adanya."""
    cmd = str(cmd if cmd is not None else "").strip()
    if cmd == "":
        cmd = "id"
    path = str(path if path is not None else "").strip()
    if path == "" or path == "-":
        return cmd
    if ">" in cmd:
        return cmd
    return cmd + ">" + path


def bbhx_menu_proof_fetch(path: Any) -> str | None:
    """URL fetch default dari path proof absolut (/var/www/html/p1 -> /p1); '-' / kosong = None."""
    path = str(path if path is not None else "").strip()
    if path == "" or path == "-":
        return None
    if path.endswith("/"):
        path += "p1"
    return "/" + path.replace("\\", "/").rsplit("/", 1)[-1]


# ------------------------------------------------------------------ interaktif
def bbhx_menu_prompt(label: Any) -> str | None:
    """Baca satu baris dari STDIN; None kalau EOF."""
    _out(col(label, "bone"))
    line = sys.stdin.readline()
    if line == "":
        return None
    return line.rstrip("\r\n")


def bbhx_menu_eof() -> None:
    _out("\n" + col("  [!] stdin habis — menu dibatalkan (pakai CLI: php bbhx.php --help)", "y") + "\n")
    raise SystemExit(1)


def bbhx_menu_ask_int(label: Any, default: Any = None) -> int | None:
    while True:
        inp = bbhx_menu_prompt(label)
        if inp is None:
            bbhx_menu_eof()
        inp = inp.strip()
        if inp == "":
            return default
        if re.match(r"^[0-9]+$", inp) and int(inp) >= 1:
            return int(inp)
        warn("angka gak valid: " + inp)


def bbhx_menu_choose_wp(opts: dict, url: str) -> dict | None:
    actions = bbhx_wp_actions()
    _out(bbhx_box_text("ACTION WP", [
        "[1] scan      recon + ringkasan vuln (default)",
        "[2] vuln      scan kerentanan (DB CVE + generic)",
        "[3] enum      enumerasi plugin/theme/user/uploads",
        "[4] stack     fingerprint WP/PHP/server + DB CVE",
        "[5] brute     brute force login (xmlrpc / wp-login)",
        "[6] shell     cari & pasang webshell",
        "[7] auto      FULL AUTO: scan -> plan -> inject -> cmd",
        "[8] aksi lain  ketik nama action (cmd, panel, ls, sql, ...)",
        "[0] balik",
    ], "g"))
    mapping = {"1": "scan", "2": "vuln", "3": "enum", "4": "stack", "5": "brute", "6": "shell", "7": "auto"}
    action = None
    while action is None:
        inp = bbhx_menu_prompt("  pilih action [1-8, default 1=scan, 0=balik]: ")
        if inp is None:
            bbhx_menu_eof()
        k = inp.strip().lower()
        if k == "0" or k == "q":
            return None
        if k == "":
            action = "scan"
            break
        if k in mapping:
            action = mapping[k]
            break
        if k == "8":
            free = bbhx_menu_prompt("  nama action WP (mis. cmd, panel, info, ls, sql, wpadmin): ")
            if free is None:
                bbhx_menu_eof()
            free = free.strip().lower()
            if free == "":
                continue
            if free in actions:
                action = free
            else:
                warn(f"action WP gak dikenal: {free} (lihat daftar di --help)")
            continue
        if k in actions:
            action = k
            break
        warn(f"pilihan gak dikenal: {k} (ketik angka 1-8 atau nama action WP)")

    opts["url"] = url
    opts["lane"] = "wp"
    opts["action"] = action
    if action == "cmd":
        c = bbhx_menu_prompt("  Command [whoami]: ")
        if c is None:
            bbhx_menu_eof()
        opts["cmd"] = "whoami" if c.strip() == "" else c.strip()
        cw = bbhx_menu_prompt("  Working dir (opsional, Enter = default): ")
        if cw is None:
            bbhx_menu_eof()
        if cw.strip() != "":
            opts["cwd"] = cw.strip()
    elif action in ("brute", "shell"):
        u = bbhx_menu_prompt("  Username (opsional, mis. admin; Enter = skip): ")
        if u is None:
            bbhx_menu_eof()
        if u.strip() != "":
            opts["users"] = arr(u.strip())
        p = bbhx_menu_prompt("  Password (opsional; @file.txt buat wordlist; Enter = skip): ")
        if p is None:
            bbhx_menu_eof()
        if p.strip() != "":
            opts["pass"] = arr(p.strip())
    elif action in ("auto", "exploit"):
        c = bbhx_menu_prompt("  Command setelah shell dapat [whoami]: ")
        if c is None:
            bbhx_menu_eof()
        opts["auto_cmd"] = "whoami" if c.strip() == "" else c.strip()
        o = bbhx_menu_prompt("  Hanya vektor --only (opsional, Enter = semua): ")
        if o is None:
            bbhx_menu_eof()
        if o.strip() != "":
            opts["only"] = o.strip()
        s = bbhx_menu_prompt("  Lewati vektor --skip (opsional, Enter = tidak ada): ")
        if s is None:
            bbhx_menu_eof()
        if s.strip() != "":
            opts["skip"] = s.strip()
        for key, label in (
            ("auto_full", "Mode galak --auto-full (kandidat shell, upgrade v4, harvest, wpadmin, persist)? [y/N]: "),
            ("auto_cleanup", "Cleanup jejak di akhir --auto-cleanup? [y/N]: "),
            ("auto_wipe", "Wipe shell + jejak di akhir --auto-wipe? [y/N]: "),
        ):
            ans = bbhx_menu_prompt("  " + label)
            if ans is None:
                bbhx_menu_eof()
            if ans.strip().lower() in ("y", "ya", "yes", "1"):
                opts[key] = True
    return opts


def bbhx_menu_choose_php2shell(opts: dict, url: str) -> dict | None:
    _out(bbhx_box_text("MODE PHP2SHELL", [
        "[1] probe     gate + OOM + OOB leak saja (tanpa RCE)",
        "[2] exploit   chain penuh + proof file (RCE terkonfirmasi)",
        "[3] blind     chain penuh tanpa proof (cmd dikirim, tidak dicek)",
        "[0] balik",
    ], "g"))
    mode = None
    while mode is None:
        inp = bbhx_menu_prompt("  pilih mode [1-3, default 2=exploit, 0=balik]: ")
        if inp is None:
            bbhx_menu_eof()
        k = inp.strip().lower()
        if k == "0" or k == "q":
            return None
        if k == "" or k == "2" or k == "exploit":
            mode = "exploit"
            break
        if k == "1" or k == "probe":
            mode = "probe"
            break
        if k == "3" or k == "blind":
            mode = "blind"
            break
        warn(f"pilihan gak dikenal: {k} (ketik 1, 2, 3, atau 0)")

    opts["url"] = url
    opts["lane"] = "php2shell"
    opts["action"] = "php2shell"
    opts["probe"] = (mode == "probe")

    pf = bbhx_menu_prompt("  Profil exact-build (kosong = auto dari versi PHP + Apache): ")
    if pf is None:
        bbhx_menu_eof()
    if pf.strip() != "":
        opts["profile"] = pf.strip()

    wk = bbhx_menu_ask_int("  MaxRequestWorkers prefork [150 = default profil; 1 = tanpa pin]: ", None)
    if wk is not None:
        opts["workers"] = wk
    rt = bbhx_menu_ask_int("  Retries [3]: ", 3)
    opts["retries"] = rt

    if mode == "probe":
        opts["cmd"] = None
        opts["fetch"] = None
        return opts

    while True:
        c = bbhx_menu_prompt("  Command remote [id]: ")
        if c is None:
            bbhx_menu_eof()
        cmd = "id" if c.strip() == "" else c.strip()
        if len(cmd.encode("utf-8")) <= 200:
            break
        warn(f"cmd {len(cmd.encode('utf-8'))} byte > 200 byte (batas modul) — coba lagi")
    if mode == "blind":
        opts["cmd"] = cmd
        opts["fetch"] = None
        return opts

    path = bbhx_menu_prompt("  Path file proof di webroot [default /var/www/html/p1; \"-\" = tanpa proof]: ")
    if path is None:
        bbhx_menu_eof()
    path = path.strip()
    if path == "":
        path = "/var/www/html/p1"
    if path == "-":
        opts["cmd"] = cmd
        opts["fetch"] = None
        return opts
    cmd_full = bbhx_menu_proof_cmd(cmd, path)
    if len(cmd_full.encode("utf-8")) > 200:
        warn(f"cmd + path proof = {len(cmd_full.encode('utf-8'))} byte > 200 byte (batas modul) — pakai path lebih pendek")
        opts["cmd"] = cmd
        opts["fetch"] = None
        return opts
    def_fetch = bbhx_menu_proof_fetch(path)
    f = bbhx_menu_prompt(f"  URL fetch proof [default {def_fetch}]: ")
    if f is None:
        bbhx_menu_eof()
    opts["cmd"] = cmd_full
    opts["fetch"] = def_fetch if f.strip() == "" else f.strip()
    return opts


def bbhx_menu_choose_advanced(opts: dict) -> dict:
    """Opsi HTTP opsional (hybrid): proxy / stealth / timeout / ua — Enter = default."""
    p = bbhx_menu_prompt("  Proxy (opsional, mis. http://127.0.0.1:8080 / socks5://127.0.0.1:1080 / @pool.txt; Enter = tanpa): ")
    if p is None:
        bbhx_menu_eof()
    p = p.strip()
    if p != "":
        opts["proxy"] = p

    s = bbhx_menu_prompt("  Stealth (delay+jitter+rotate UA+header browser)? [y/N]: ")
    if s is None:
        bbhx_menu_eof()
    if s.strip().lower() in ("y", "ya", "yes", "1"):
        opts["stealth"] = True

    t = bbhx_menu_ask_int("  Timeout detik [20 = default]: ", None)
    if t is not None:
        opts["timeout"] = t

    u = bbhx_menu_prompt("  User-Agent khusus (opsional; Enter = default): ")
    if u is None:
        bbhx_menu_eof()
    u = u.strip()
    if u != "":
        opts["ua"] = u
    return opts


def bbhx_interactive(opts: dict, lane: str | None = None) -> dict:
    """Menu interaktif: pilih lane -> URL -> action/opsi -> return opts."""
    fixed = lane is not None
    chooser = lane
    info = bbhx_lane_info()
    while True:
        if chooser is None:
            _out(bbhx_box_text("PILIH LANE", [
                "[1] WP         - WordPress: recon -> vuln -> shell -> admin -> cmd",
                "[2] PHP2SHELL  - PHP core unauth RCE (CVE-2026-109618 / 109619)",
                "[0] Keluar",
            ], "g"))
            inp = bbhx_menu_prompt("  pilih lane [1/2/0]: ")
            if inp is None:
                bbhx_menu_eof()
            k = inp.strip().lower()
            if k in ("0", "q", "quit", "exit"):
                raise SystemExit(0)
            if k == "1" or k == "wp":
                chooser = "wp"
            elif k in ("2", "php2shell", "p2s"):
                chooser = "php2shell"
            else:
                warn("pilihan gak dikenal: " + inp.strip() + " (ketik 1, 2, atau 0)")
                continue
        li = info[chooser]
        _out("\n" + col("  ▓▒░ ", "R") + col("LANE " + li["label"], "toxic") + col(" ░▒▓ ", "R")
             + col(li["name"], "ash") + "\n")
        _out(col("    " + li["desc"], "br") + "\n")

        url = bbhx_menu_prompt("  URL target (mis. http://site.com; 0 = " + ("batal" if fixed else "balik") + "): ")
        if url is None:
            bbhx_menu_eof()
        url = url.strip()
        if url == "0" or url == "q":
            if fixed:
                raise SystemExit(0)
            chooser = None
            continue
        if url == "":
            continue

        res = bbhx_menu_choose_wp(opts, url) if chooser == "wp" else bbhx_menu_choose_php2shell(opts, url)
        if res is None:
            if fixed:
                raise SystemExit(0)
            chooser = None
            continue
        _out("\n" + col("  ▓▒░ ", "R") + col("OPSI LANJUTAN", "toxic") + col(" ░▒▓ ", "R")
             + col("HTTP (Enter = default)", "ash") + "\n")
        res = bbhx_menu_choose_advanced(res)
        return res
