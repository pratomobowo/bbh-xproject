# bbhx — Ide Pengembangan ("biar galak")

Dokumen ini nyatet ide-ide pengembangan bbhx (branch `hybrid`, engine PHP + opener Python).
Urutan prioritas = urutan pembahasan; status ditandai biar kelihatan mana yang udah jalan.

Status: `[ ]` belum, `[~]` jalan sebagian, `[x]` selesai.

---

## 1. Swarm / multi-target di Python

`[x]` selesai di branch `hybrid` (`bbhxlib/swarm.py`, tes 8a–8h di `tools/hybrid_regression.py`)

- `python bbhx.py swarm -f targets.txt -a auto --workers 8 --jsonl hasil.jsonl`
- Tiap worker spawn engine PHP (`--json`), ada **resume** (skip target yang sudah `ok=true`), timeout, retry, dan **proxy pool** (`--proxies proxies.txt`, rotasi per target/attempt).
- Auto-pilih lane per target: `stack` dulu → kalau PHP 8.4.26/Apache kena `php2shell`, jalan `php2shell`; kalau WordPress pakai lane `wp` + action `auto`; fallback cross-lane kalau lane `wp` gagal di target yang cocok php2shell.
- Ringkasan akhir: target mana yang dapat shell/admin/vuln, berapa lama, plus rekap pemakaian proxy (`ok`/`gagal`/`attempt` per proxy; belum ada klaim "mati" otomatis).
- Engine PHP gak diubah → risiko regresi kecil.

## 2. Auto full-chain (PHP)

`[ ]`

- `auto` sekarang: scan → plan → `acquire_shell` (berhenti di sukses pertama) → info → 1 command.
- **Fallback cross-lane**: lane `wp` gagal total → cek stack PHP → otomatis coba `php2shell`.
- **Lanjut setelah shell**: `upgrade` ke shell v4 → `persist` (mu-plugin) → `wpadmin` admin cadangan → `harvest` wp-config/DB → `cmd`/`dump`.
- Coba semua vektor yang relevan (kumpulin semua shell/akun yang berhasil, pilih yang terbaik) alih-alih berhenti di satu.
- Tambah opsi `--auto-full` / `--auto-cleanup` biar bisa sekalian bersih-bersih jejak.

## 3. Post-exploit lebih galak (aksi baru shell v4 + CLI)

`[x]` selesai di branch `hybrid` (`lib/shell.php`, `lib/commands.php`, `bbhx.php`, `lib/core.php`, `bbhxlib/tty.py`; selftest 76 cek, regression 38 cek)

- **Payload shell v4** (`lib/shell.php`): helper + aksi baru `harvest`, `privesc`, `pivot`, `persist` (diperkuat), `cleanup`, `wipe` (butuh `confirm=1`; cleanup/wipe gak pernah jalan tanpa konfirmasi).
- **CLI** (`bbhx.php`): action `harvest`, `privesc`, `pivot [--hosts h1,h2] [--ports p1,p2] [--no-meta]`, `persist [--op mu,dropin,ini,cron] [--dir PATH]`, `cleanup|wipe --force [--paths f1,f2]`; semua masuk JSON seragam.
- `harvest`: wp-config (define + secrets), `wp_users` hash + tipe, `wp_options` sensitif (pass/secret/token/api key/license/smtp/webhook/aws/private), `.env`, `.git/config` (kredensial di-mask), private key, backup/log, env var sensitif; scan file dibatasi docroot/cwd/folder shell (skip `wp-admin`/`wp-includes`/`.git`/`node_modules`, maks 3000 file, depth 4).
- `privesc`: user/uid/gid, `whoami /groups` (Windows) atau `id` (POSIX), `sudo -n -l`, SUID/SGID, `getcap`, cron writable, `wp-config.php` writable, docker/podman socket, `/etc/shadow` readable, env secrets → daftar `potentials`.
- `pivot`: portscan TCP loopback + `SERVER_ADDR` + hostname + gateway (`/proc/net/route`) + `--hosts`, banner grab (HEAD utk port HTTP), metadata cloud (AWS IMDSv1+IMDSv2, GCP, Azure, DO, Alibaba, OpenStack; timeout 0.8s), `/proc/1/cgroup` + `/.dockerenv`, env secrets.
- `persist` diperkuat: mu-plugin (default `wp-content/mu-plugins/bbhx-persist.php` atau `--dir`), drop-in `wp-content/advanced-cache.php`, `.user.ini` (`auto_prepend_file`), cron `BBHX_CRON` tiap menit (POSIX); file asing **tidak ditimpa** (dilaporkan `skipped`).
- `cleanup`: hapus drop-in/`.user.ini`/mu-plugin bertanda bbhx, entry cron bbhx, restore `wp-config.php` dari `.bbhx-bak`, hapus user `bbhx_*`/`bbhx-ap*`/`wp_svc_*` + usermeta, komentar `bbhx*` + commentmeta, file ekstra `--paths`; `wipe` = cleanup + `unlink` file shell sendiri.
- **Terminal interaktif Python**: `python bbhx.py tty -u URL [--shell URL] [--key K] [--cmd CMD]` — cwd persisten (`cd`, `pwd`), history (`~/.bbhx_tty_history`), builtin download/upload (multipart), auto-reconnect/retry, raw line editor (msvcrt/termios, fallback `input()`), shell URL dari `--shell` atau state file engine (`bbhx_state_<md5(base)>.json` → `shell.url`).
- **Belum**: auto-`--auto-full` yang manggil harvest/persist dari `auto` (poin 2), pivot ke seluruh RFC1918 (sekarang loopback/local + `--hosts`), cache/user session cleanup selain yang disebut di atas.

## 4. Vektor baru

`[ ]`

- **Gravity Forms**: tambah CVE-2026-121566 (`copy_post_image`) dan CVE-2026-118130 (`upload_tmp_file`) di luar 19513 yang sudah ada → nambah jalur file write/polyglot.
- **Generic config/backup scanner**: `.env`, `wp-config.php.bak/.old/~`, `.git/`, `debug.log`, `*.sql`, xmlrpc pingback SSRF, REST user enum → hasilnya bisa jadi kredensial/vektor di `auto_plan()`.
- Update `vuln_db()` + `auto_plan()` tiap modul baru.

## 5. Proxy pool + WAF adaptive

`[ ]`

- `--proxy @proxies.txt` di PHP `Http` (rotasi per request, cooldown kalau 403/429), deteksi Cloudflare/Wordfence lalu backoff/ganti proxy.
- Opsional `curl_cffi` buat impersonate TLS/JA3 kalau target pakai WAF ketat (belum terinstall, jadi optional).

## 6. Report / evidence

`[ ]`

- `python bbhx.py report hasil.jsonl -o report.html` — ringkasan per target: vuln, shell URL, proof, admin dibuat, timeline, rekomendasi. Cocok dipasangkan sama swarm.

---

## Catatan eksekusi

- Prioritas yang dipilih: **1 (swarm + proxy pool)** dulu, lalu **3 (post-exploit: harvest/privesc/pivot/persist/cleanup + tty Python)** — dua-duanya sudah selesai di branch `hybrid`.
- Semua fitur buat pengujian ke sistem yang lo punya sendiri atau yang lo punya izin tertulis buat dites.
