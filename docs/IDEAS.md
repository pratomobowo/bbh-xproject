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

`[x]` selesai di branch `hybrid` (`lib/auto.php`, `lib/acquire.php`, `lib/commands.php`, `lib/core.php`, `bbhx.php`; selftest 79 cek, regression 47 cek)

- `auto` default tetap **aman/non-destruktif**: scan → plan → inject (berhenti di shell pertama) → info → cmd.
- **Fallback cross-lane**:
  - `wp` gagal total → cek `stack` PHP + Apache vs profil php2shell. Chain p2s cuma dijalankan kalau ada bukti eksplisit (`--probe`, atau `--cmd` + `--fetch`); tanpa itu dicatat `fallback skipped` (profil cocok, alasan butuh flag). Hasil masuk record `auto.fallback` + stage `fallback_php2shell`.
  - `php2shell` gagal di gate/profile/chain + target WordPress → jalanin `auto` lane wp (record `auto` + `fallback` from php2shell). `--no-fallback` matiin dua arah.
- **Mode galak (opt-in `--auto-full`)**: `acquire_shell()` mode koleksi ngumpulin semua kandidat shell terverifikasi (maks 6, vektor payload-server berat di-skip kalau sudah ada kandidat) → `auto_pick_shell()` pilih terbaik (versi shell tertinggi, exec_engine sebagai nilai tambah) → upgrade ke v4 bila perlu → `harvest` → `wpadmin` (admin cadangan) → `persist` (default `mu`; `--op` buat mode lain) → `dump` (cuma kalau `--out`/`--tables`) → `cmd`. Semua tahap ada di `auto.stages` + record masing-masing; stage yang gagal di tengah nggak membatalkan tahap lain (soft mode `_soft`).
- **Bersih-bersih (opt-in)**: `--auto-cleanup` = `cleanup --force` (persist/user/komentar bbhx*/`--paths`) di akhir; `--auto-wipe` = `wipe --force` + best-effort wipe kandidat shell lain (self-delete masing-masing).
- `--shell-url URL` yang terverifikasi dipakai langsung sebagai kandidat tunggal (tanpa acquire) — berguna buat reuse shell / tes deterministik.
- JSON: `ok` buat `auto`/`exploit` = `dry_run` || `shell` non-kosong || `ics_inject.ok` || `fallback.ok`; buat `php2shell` = `php2shell.ok` || `auto.ok` (fallback).
- **Terverifikasi live di lab** (WP 7.2 SQLite + GF 3.2.2 + mu-plugin simulasi `upload_mimes` php, `php -S 127.0.0.1:8080`, 2027-01-03):
  - `auto --only gravityforms --auto-full --auto-wipe --timeout 90 --json` → `ok=true`, stages `scan ok → inject ok (uploads/2027/01/bbhx.php, copy_post_image .php) → info ok (shell v4, shell_exec) → upgrade skip → harvest ok (wp-config ketemu) → wpadmin ok (bbhx_* administrator) → persist ok (mu) → dump skip → cmd ok (whoami) → wipe ok (self_deleted=ya)`; setelah wipe: shell media + mu-plugin persist + state lokal (`bbhx_state_*.json`) hilang. Catatan: item `db` wipe di lab `skipped` (lab SQLite; `mysqli` gak bisa connect ke MySQL root) → user `bbhx_*` di DB lab dibersihkan manual saat bersih-bersih.
  - **Upgrade v3 → v4 di dalam `--auto-full`**: shell v3 disimulasikan dari kode shell v4 dgn `'shell_version' => 3` (`uploads/2027/01/oldshell-v3.php`) + `--shell-url` → `info shell v3` → stage `upgrade ok v3 -> v4 in-place` → `harvest/wpadmin/persist/cmd/wipe` semua ok, shell self-deleted. Shell v2 asli (tanpa aksi `info` JSON) tetap gak bisa di-upgrade lewat `write` (harus pasang ulang).
  - **Fix dari temuan live**: `try_gravityforms()` kini probe kandidat `gf_cpi_landing_urls()` (media dir) DULU kalau form punya `post_image_field` — sebelumnya submit sync pertama udah memicu `create_post` → `copy_post_image` (shell media dir jadi) tapi gak dicek, lalu `gf_try_copy_post_image()` submit lagi → file kembar `bbhx1.php` yang lolos dari wipe. Setelah fix: 1 submit, `gravityforms` + `gravityforms_cpi` sama-sama nunjuk `uploads/2027/01/bbhx.php`, wipe bersih tanpa sisa. `cmd_cleanup_wipe()` juga hapus state lokal setelah `self_deleted`.
  - **Belum dites live**: wipe kandidat shell lain (>1 kandidat dalam satu run, mis. multi-vektor) — baru lewat kode + unit.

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
- **Belum**: pivot ke seluruh RFC1918 (sekarang loopback/local + `--hosts`), cache/user session cleanup selain yang disebut di atas.

## 4. Vektor baru

`[x]` selesai di branch `hybrid` (`lib/mod-gravityforms.php`, `lib/recon.php`, `lib/acquire.php`, `lib/commands.php`, `lib/auto.php`; selftest 88 cek, regression 51 cek)

- **Gravity Forms CVE-2026-121566 (`copy_post_image`)** — jalur unauth baru lewat form GF yang punya field **post_image** (+ post fields). `gf_try_copy_post_image()` submit sync multipart (input file post_image = shell `.php`); file mendarat di `uploads/gravity_forms/<form>-<hash>/<y>/<m>/`, lalu `create_post` → `media_handle_upload` → **`copy_post_image`** nge-copy ke `wp_upload_dir()` (`uploads/<Y>/<M>/`) **tanpa validasi ekstensi** → `.php` mendarat di media dir + **DIEKSEKUSI** (shell v4). Prasyarat (jujur): GF ≤ 3.2.2, form post publik, `allowedExtensions` field memuat ekstensi payload (atau site buang ekstensi itu dari deny-list GF), dan mimes/finfo site kenal ekstensi (php → `text/x-php`) — selainya polyglot image statis (ke-copy, gak dieksekusi).
  - **Oracle `wp_hash()`** (`gf_oracle_keys()` + `gf_oracle_state_url()`): admin-ajax `gform_submit_form` (nopriv) + `current_page_url` → `state_<form>.url` bocorin `wp_hash(site_url)` (dasar **public key** REST v1, 10 char) dan `wp_hash(admin_email)` (dasar **private key**, 15 char). Triik `email?/?a:b`: `/?` sebelum `:` bikin `wp_kses_bad_protocol_once` skip strip protocol, dan `esc_url` gak prepend `http://` karena string udah ada `:`. `gf_rest_signed_url()` = HMAC-SHA1 `"pub:METHOD:path:expires"` → REST v1 (`gfapi_route`) tertanda tangan.
- **Gravity Forms CVE-2026-118130 (`upload_tmp_file`)** — modul exploit `gf_try_upload_tmp_file()` (jalur pertama entri `gravityforms`). Riset diff + live: fix sebenarnya di **3.2.2** (advisory Wordfence/CVE record nyebut ≤ 3.2.2 fixed 3.2.3 → off-by-one; 3.2.1→3.2.2 ngubah `clean_extensions()`/`match_file_extension()`/`upload_tmp_file()`/`upload_submission_tmp_files()`/`is_invalid_file()`/`check_type_and_ext()`, 3.2.2→3.2.3.1→3.3.0 gak nyentuh upload). Mekanika: field File Upload **hidden** (`gfield_visibility_hidden` → `is_field_validation_supported()` false → `validate()` skip → `upload_submission_tmp_files()` jalan) + allow-list punya **segmen kosong** (`allowedExtensions="jpg,"` → render `Accepted file types: jpg, ,`; `gf_rules_parse()` deteksi token kosong) + nama mentah `<base>.php?.` (`pathinfo` ext `''` lolos deny-list raw + allow-list non-strict; `sanitize_file_name` → `<base>.php`; tmp filename `.php`) → POST sync multipart dgn required field dikosongkan → response re-render bocorin hidden `gform_uploaded_files` (`gf_parse_uploaded_files()`) → URL `<uploads>/gravity_forms/<form>-<wp_hash(form)>/tmp/<temp>` (`gf_tmp_landing_url()`, hash dari `state_<form>`) → `verify_shell_probe()` = RCE. **Terverifikasi lab** (WP 7.2 + GF 3.2.1 + `php -S`): `uploaded_filename:"bbhx.php"`, `temp_filename:"...php"`, GET tmp → 200 token probe; GF 3.2.2 nolak payload sama (gak ada `gform_uploaded_files`/file tmp), upload `ok.jpg` legit tetep sukses; 3.2.1 `allowedExtensions="jpg"` polos → ditolak. `vuln_db` 118130 max `3.2.1`.
- **Generic config/backup scanner** (`misc_checks()`): `.env`, `.git/HEAD` + `.git/config`, `*.sql` (dump/database/wordpress/wp/db/site/backup/data), plus `debug.log` + backup wp-config (sudah ada), dan **xmlrpc pingback SSRF** (`pingback.ping` → server fetch source URL). `enum_users()` sudah REST (`wp/v2/users`) + author archive. Temuan dicetak `scan`/`vuln` + direkam di `checks`.
- `vuln_db()`: nambah `gravityforms` **CVE-2026-121566** (`Post image copy -> RCE`) max `3.2.2` (fixed 3.2.3) + **CVE-2026-118130** (`Upload -> RCE`) max `3.2.1` (fix 3.2.2; advisory nyebut 3.2.3); 19513 tetap max 3.2.1. `auto_vector_map()['gravityforms']` = shell. Entri gravityforms `acquire_shell()` coba `gf_try_upload_tmp_file()` → `try_gravityforms()` → `gf_try_copy_post_image()`.
- **Terverifikasi lab** (WP 7.2 + GF 3.2.2, `php -S 127.0.0.1:8080`): `shell --only gravityforms` → `copy_post_image -> bbhx.php ke-copy ke media dir + DIEKSEKUSI -> uploads/2027/01/bbhx1.php` → ACCESS GRANTED shell v4. Mu-plugin lab `bbhx-gf-mimes.php` simulasi "site yang allow .php" (`upload_mimes`/`mime_types` php=`text/x-php` + buang php dari deny-list GF); tanpa itu yang mendarat polyglot image (dilapor jujur).
- **Belum / batas**: jalur REST v1 (`gf_oracle_keys`/`gf_rest_signed_url`) sudah unit-tested (parse state + signature) tapi **bukan** jalur utama post_image — submit file butuh sync multipart (`GFAPI::submit_form` REST v1 cuma terima JSON `input_values`, gak bisa multipart file). Rantai `--auto-full` penuh buat vektor ini belum dites live (baru `shell --only`). `gf_oracle_keys()` butuh nebak admin_email (kandidat) buat private key.

## 5. Proxy pool + WAF adaptive

`[x]` selesai di branch `hybrid` (`lib/core.php`, `bbhx.php`, `bbhx.py`, `lib/commands.php`; selftest 79 cek, regression 47 cek)

- **Proxy pool di engine PHP** (`Http`): `--proxies FILE` (file proxy satu per baris, `#` komentar, duplikat dibuang, baris invalid dihitung) atau `--proxy @FILE`; `--proxy URL` tetap jalan (pool 1). Rotasi round-robin per request, proxy yang kena WAF / konek gagal di-cooldown (`--proxy-cooldown SEC`, default 60, berlipat per streak) lalu pindah ke proxy berikutnya; kalau konek gagal, retry ke proxy lain (maks `waf_retries + 1`).
- **Deteksi WAF** (`bbhx_waf_detect`): Cloudflare (`cf-mitigated`, body challenge `Just a moment`/`Enable JavaScript and cookies`, 429/503/52x + `cf-ray`), Imunify360 (`imunify` di body/server), Wordfence, 429 umum (baca `Retry-After`).
- **Retry adaptif** (`--waf-retries N`, default 2; `--waf-backoff MS`, default 500): backoff eksponensial + jitter (+ `Retry-After`, maks 5 dtk), rotasi proxy + UA (bila `--rotate-ua`/`--stealth`), lalu lanjut. Statistik masuk `http.waf` di JSON: `events`, `kinds`, `retries`, `requests`, `proxies` (per proxy: `ok`/`waf`/`conn_fail`).
- **Catatan jujur**: deteksi & retry cuma jalan di request yang lewat `Http` (lane `wp`/`stack`; chain `php2shell` tetap socket mentah). Challenge JS Cloudflare yang butuh eksekusi JS gak bisa ditembus cuma dengan backoff/rotasi proxy — itu batasnya. `curl_cffi` (impersonate TLS/JA3) belum diintegrasikan; kandidat opsional berikutnya.

## 6. Report / evidence

`[x]` selesai di branch `hybrid` (`bbhxlib/report.py`, `bbhx.py`; regression 49 cek)

- `python bbhx.py report hasil.jsonl -o report.html` — laporan HTML **mandiri** (CSS inline, tanpa aset eksternal) dari JSONL swarm dan/atau dokumen JSON engine mentah (campuran boleh, baris invalid dihitung/dilewati).
- Isi: kartu ringkasan (target unik, ok/gagal, shell, admin, vuln, total elapsed), tabel shell ditemukan, akun admin dibuat/ditemukan, vuln terdeteksi, hasil per target (target, lane/action, badge OK/GAGAL, shell/admin, vuln, tahap `auto` `stage:status`, elapsed, proxy, error), rekap pemakaian proxy, dan lampiran JSON mentah per target (`<details>`).
- Keamanan: semua nilai di-escape (target/error berisi `<script>`/`<img onerror>` gak tereksekusi; dites di regression). Lampiran JSON mentah default **redaksi** nilai rahasia (`wp_pass`, `key`, `token`, `secret`, `password`, `nonce`, `cookie`, `*_key` dll. → `"***"`); opsi `--no-redact` matiin redaksi, `--no-raw` matiin lampiran. `--json` cetak ringkasan JSON ke stdout, `--title` atur judul.
- **Belum**: timeline berbasis timestamp (baris swarm belum menyimpan waktu mulai/selesai per target, cuma `elapsed_ms`), import temuan dari file eksternal (Nuclei/Nmap), atau rekomendasi otomatis per CVE.

---

## Catatan eksekusi

- Prioritas yang dipilih: **1 (swarm + proxy pool)** dulu, lalu **3 (post-exploit: harvest/privesc/pivot/persist/cleanup + tty Python)**, lalu **2 (auto full-chain: aman default, `--auto-full`, `--auto-cleanup`, `--auto-wipe`, fallback cross-lane)** - tiga-tiganya sudah selesai di branch `hybrid`.
- Poin 5 (**proxy pool + WAF adaptive**: deteksi Cloudflare/Imunify/Wordfence/429, backoff, rotasi proxy/UA, statistik `http.waf`) juga sudah selesai.
- Poin 6 (**report HTML mandiri** dari JSONL swarm/JSON engine, escape XSS, redaksi rahasia) juga sudah selesai.
- Poin 4 (**vektor baru: Gravity Forms CVE-2026-121566 `copy_post_image` / CVE-2026-118130 `upload_tmp_file`, generic config/backup scanner `.env`/`.git`/`*.sql`/pingback SSRF**) juga sudah selesai, dan chain `--auto-full` penuh untuk vektor `copy_post_image` (termasuk upgrade shell v3 → v4 in-place + wipe) sudah diverifikasi live di lab. Modul exploit `upload_tmp_file` (118130) selesai + terverifikasi live (GF 3.2.1 RCE, GF 3.2.2 tolak).
- Berikutnya: opsional `curl_cffi` buat impersonate TLS/JA3, atau vektor CVE baru dari plugin lab lain.
- Semua fitur buat pengujian ke sistem yang lo punya sendiri atau yang lo punya izin tertulis buat dites.
