<?php
/**
 * bbhx — mod-hfe
 * Header Footer Elementor / Ultimate Addons (slug: header-footer-elementor)
 *   WPSEC-2026-6703 (CVSS 5.6, CWE-94): unauth arbitrary shortcode execution via search query
 *   - affected 1.5.0 .. 2.9.9, fixed 2.9.10 (2026-12-28)
 *   - Search widget (value="get_search_query()") + Breadcrumbs widget ("Search results for:<query>")
 *     nyetak search term mentah ke output; output widget ikut di-cache Elemenor (_elementor_element_cache)
 *     dan lewat do_shortcode() di Document::print_elements() -> [shortcode] di query ikut dieksekusi.
 *   - 2.9.10: HFE_Helper::neutralize_shortcode_brackets() ([ -> &#x5B;, ] -> &#x5D;) di search + breadcrumbs.
 *
 * Probe di sini READ-ONLY (tanpa shell):
 *   1) versi plugin dari enum_plugins (readme.txt) + cek rentan
 *   2) marker widget di HTML halaman depan (hfe-search-form__input / hfe-breadcrumbs / ehf-header)
 *   3) GET /?s=[hfe_current_year] -> cari bracket mentah di value input / breadcrumb (raw_reflect)
 *      atau tahun sekarang sudah menggantikan shortcode (executed)
 *
 * Catatan lab (WP 7.2 + Elementor 4.4.4 + HFE 2.9.6, lab /opt/hfe-lab):
 *   - bracket mentah [hfe_current_year] NYANGKUT di output (input value + breadcrumb) & cache elemen;
 *   - eksekusi shortcode via do_shortcode() BELUM trigger di stack itu: shortcode di atribut <input>
 *     dibuang wp_kses_one_attr (input bukan tag allowed post), breadcrumb widget dynamic dirender
 *     setelah do_shortcode. Jadi raw_reflect = indikasi, executed = bukti eksekusi (kalau muncul).
 *   - tidak ada gadget file-write/eval di HFE; dampak info/XSS/exec shortcode terbatas, bukan jalur shell.
 */

/** true kalau versi rentan (1.5.0 <= v < 2.9.10); false kalau aman/terlalu tua; null kalau unknown */
function hfe_ver_vuln($version) {
    if ($version === null || $version === '') return null;
    $v = preg_replace('/[^0-9.].*$/', '', (string) $version);
    if ($v === '' || $v === null) return null;
    if (version_compare($v, '1.5.0', '<')) return false;
    return version_compare($v, '2.9.10', '<');
}

/** marker HFE di HTML: search widget, breadcrumbs widget, header/footer HFE */
function hfe_markers($html) {
    $html = (string) $html;
    return [
        'search'      => (bool) preg_match('/hfe-search-form__input|hfe-search-button-wrapper|hfe-search-icon-toggle/i', $html),
        'breadcrumbs' => (bool) preg_match('/hfe-breadcrumbs/i', $html),
        'header'      => (bool) preg_match('/ehf-header|ehf-footer|ehf-template-|hfe-header/i', $html),
    ];
}

/** cek output halaman search: bracket mentah (raw) atau shortcode ter-eksekusi (tahun muncul) */
function hfe_reflect_check($html, $year = null) {
    $html = (string) $html;
    $year = $year !== null ? (string) $year : date('Y');
    $res = ['raw' => false, 'executed' => false, 'evidence' => ''];
    $rawPatterns = [
        '/<input[^>]*hfe-search-form__input[^>]*value=["\']\s*\[hfe_current_year\]\s*["\']/i',
        '/hfe-breadcrumbs-text[^>]*>[^<]*\[hfe_current_year\]/i',
    ];
    foreach ($rawPatterns as $p) {
        if (preg_match($p, $html, $m)) {
            $res['raw'] = true;
            $res['evidence'] = trim(preg_replace('/\s+/', ' ', substr($m[0], 0, 160)));
            break;
        }
    }
    $execPatterns = [
        '/<input[^>]*hfe-search-form__input[^>]*value=["\']\s*' . preg_quote($year, '/') . '\s*["\']/i',
        '/hfe-breadcrumbs-text[^>]*>[^<\[]*(?<![0-9])' . preg_quote($year, '/') . '(?![0-9])/i',
    ];
    foreach ($execPatterns as $p) {
        if (preg_match($p, $html, $m)) {
            $res['executed'] = true;
            if ($res['evidence'] === '') $res['evidence'] = trim(preg_replace('/\s+/', ' ', substr($m[0], 0, 160)));
            break;
        }
    }
    return $res;
}

/** probe read-only HFE: versi + marker + refleksi /?s=[hfe_current_year] */
function hfe_probe(Http $h, array $plugins, $html = null) {
    $ver = $plugins['header-footer-elementor']['version'] ?? null;
    $installed = isset($plugins['header-footer-elementor']);
    if ($html === null) {
        $hp = $h->request($h->u('/'));
        $html = (string) ($hp['body'] ?? '');
    }
    $mk = hfe_markers($html);
    $res = [
        'plugin'      => $installed || $mk['search'] || $mk['breadcrumbs'] || $mk['header'],
        'version'     => $ver,
        'vuln'        => hfe_ver_vuln($ver),
        'markers'     => $mk,
        'queried'     => false,
        'query_url'   => '/?s=%5Bhfe_current_year%5D',
        'query_code'  => null,
        'raw_reflect' => false,
        'executed'    => false,
        'evidence'    => '',
    ];
    if (!$res['plugin']) return $res;
    if (!$mk['search'] && !$mk['breadcrumbs'] && !$installed) return $res;
    $q = $h->request($h->u('/?s=%5Bhfe_current_year%5D'));
    $res['queried'] = true;
    $res['query_code'] = $q['code'] ?? null;
    $chk = hfe_reflect_check($q['body'] ?? '');
    $res['raw_reflect'] = $chk['raw'];
    $res['executed'] = $chk['executed'];
    $res['evidence'] = $chk['evidence'];
    return $res;
}

/** tampilkan hasil probe HFE */
function print_hfe($res) {
    head('HFE (Ultimate Addons / Header Footer Elementor)');
    if (empty($res['plugin'])) {
        dim('plugin header-footer-elementor tidak terdeteksi');
        return;
    }
    $ver = $res['version'] ?? null;
    if ($ver !== null) {
        if (!empty($res['vuln'])) say(col('[x]', 'm'), 'header-footer-elementor ' . $ver . ' -> RENTAN WPSEC-2026-6703 (<= 2.9.9; fixed 2.9.10)', 'y');
        elseif ($res['vuln'] === false) ok('header-footer-elementor ' . $ver . ' -> sudah ditambal (>= 2.9.10)');
        else warn('header-footer-elementor ' . $ver . ' -> di luar rentang 1.5.0-2.9.9');
    } else {
        warn('header-footer-elementor terdeteksi, versi tidak diketahui (cek readme.txt manual)');
    }
    $mk = $res['markers'] ?? [];
    $on = [];
    foreach (['search' => 'search widget', 'breadcrumbs' => 'breadcrumbs widget', 'header' => 'markup ehf-header'] as $k => $lbl) {
        if (!empty($mk[$k])) $on[] = $lbl;
    }
    if ($on) ok('marker HFE: ' . implode(', ', $on) . ' (halaman render masih pakai HFE)');
    else dim('marker widget search/breadcrumbs tidak ketemu di halaman depan');
    if (!empty($res['queried'])) {
        if (!empty($res['executed'])) {
            say(col('[x]', 'm'), 'shortcode [hfe_current_year] TER-EKSEKUSI (tahun ' . date('Y') . ' muncul di output widget) -> WPSEC-2026-6703 aktif', 'y');
        } elseif (!empty($res['raw_reflect'])) {
            warn('bracket [hfe_current_year] mentah muncul di output (input value / breadcrumb) = tidak dinetralkan; eksekusi shortcode belum kebukti di stack ini (probe indikatif)');
        } else {
            dim('search term di output tidak tampil mentah / widget tidak render di halaman search (code ' . ($res['query_code'] ?? '?') . ')');
        }
        if (!empty($res['evidence'])) dim('evidence: ' . $res['evidence']);
    }
    if (!empty($res['vuln'])) dim('dampak: unauth shortcode exec via search query (CVSS 5.6, butuh konteks do_shortcode + cache; bukan jalur shell langsung)');
}
