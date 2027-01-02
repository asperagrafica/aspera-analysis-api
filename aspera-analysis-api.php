<?php
/**
 * Plugin Name: AsperAi Site Tools
 * Description: Server-side site-audit en herstel-acties voor Aspera-websites. Read-only REST-endpoints voor analyse (SCF, plugins, navigatie, cache, SMTP, beveiliging, database, site-health) plus deterministische fix-acties via wp-admin (orphaned meta, scheduled actions, restanten van Impreza en WPBakery).
 * Version: 4.5.0
 * Requires PHP: 8.0
 * Author: Aspera
 */

if ( ! defined( 'ABSPATH' ) ) exit;

if ( ! defined( 'ASPERA_ANALYSIS_API_VERSION' ) ) {
    define( 'ASPERA_ANALYSIS_API_VERSION', '4.5.0' );
}

// PHP-versiedrempels op een Aspera-site, in twee trappen:
//   < ASPERA_PHP_MINIMUM   critical  (niet meer ondersteund door PHP zelf)
//   < ASPERA_PHP_BASELINE  warning   (ondersteund, maar niet de Aspera-norm)
//   >= ASPERA_PHP_BASELINE geen violation, inclusief 8.4.x en 8.5+
// Verhogen = alleen deze twee regels aanpassen.
if ( ! defined( 'ASPERA_PHP_MINIMUM' ) ) {
    define( 'ASPERA_PHP_MINIMUM', '8.2' );
}
if ( ! defined( 'ASPERA_PHP_BASELINE' ) ) {
    define( 'ASPERA_PHP_BASELINE', '8.4' );
}

// ─── Plugin Update Checker ────────────────────────────────────────────────────
// Repo is public, geen authenticatie nodig.
require_once plugin_dir_path( __FILE__ ) . 'plugin-update-checker/plugin-update-checker.php';
use YahnisElsts\PluginUpdateChecker\v5\PucFactory;
$aspera_updater = PucFactory::buildUpdateChecker(
    'https://github.com/asperagrafica/aspera-analysis-api/',
    __FILE__,
    'aspera-analysis-api'
);
$aspera_updater->setBranch( 'main' );
// ─────────────────────────────────────────────────────────────────────────────

// ─── Secret key: genereer als die nog niet bestaat (activation + runtime) ────
register_activation_hook( __FILE__, 'aspera_ensure_secret_key' );
add_action( 'admin_init', 'aspera_ensure_secret_key' );
function aspera_ensure_secret_key(): void {
    // Als ASPERA_SECRET_KEY constant in wp-config.php staat: geen DB-fallback nodig.
    if ( defined( 'ASPERA_SECRET_KEY' ) && ASPERA_SECRET_KEY ) {
        return;
    }
    if ( ! get_option( 'aspera_secret_key' ) ) {
        update_option( 'aspera_secret_key', wp_generate_password( 48, false ), false );
    }
}
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Strips only empty strings and empty arrays recursively.
 * Preserves all theme-specific values including animation, color,
 * visibility, and hide_on_states — these are workflow-relevant.
 */
function aspera_strip_empty( array $data ): array {
    $result = [];
    foreach ( $data as $key => $value ) {
        if ( $value === '' || $value === [] ) continue;
        if ( is_array( $value ) ) {
            $value = aspera_strip_empty( $value );
            if ( $value === [] ) continue;
        }
        $result[ $key ] = $value;
    }
    return $result;
}

/**
 * True als er naast de Aspera-account geen andere users op de site zijn.
 * Regels die rechten of zichtbaarheid voor klant-rollen beperken, zijn dan
 * niet van toepassing: er is niemand voor wie iets afgeschermd hoeft te worden.
 */
function aspera_only_aspera_user(): bool {
    static $result = null;
    if ( $result === null ) {
        $result = count( get_users( [ 'number' => 2, 'fields' => 'ID' ] ) ) <= 1
            || empty( get_users( [ 'login__not_in' => [ 'aspera' ], 'number' => 1, 'fields' => 'ID' ] ) );
    }
    return $result;
}

/**
 * Detecteert of de huidige site op een subdomein draait (bv. dev.test.nl, staging.test.nl).
 * Strip leading "www." en houdt rekening met multi-part TLDs zoals co.uk en com.br
 * zodat example.co.uk niet onterecht als subdomein wordt aangemerkt.
 */
function aspera_host_is_subdomain(): bool {
    $host = wp_parse_url( home_url(), PHP_URL_HOST );
    if ( ! $host ) return false;
    $host = strtolower( $host );
    if ( strpos( $host, 'www.' ) === 0 ) {
        $host = substr( $host, 4 );
    }
    if ( filter_var( $host, FILTER_VALIDATE_IP ) || strpos( $host, '.' ) === false ) {
        return false;
    }
    $multi_part_tlds = [
        'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk',
        'co.nz', 'co.za', 'co.jp', 'co.kr', 'co.in', 'co.il',
        'com.br', 'com.au', 'com.mx', 'com.ar', 'com.tr', 'com.sg', 'com.hk',
        'id.au', 'net.au', 'org.au',
    ];
    foreach ( $multi_part_tlds as $tld ) {
        if ( substr( $host, -strlen( '.' . $tld ) ) === '.' . $tld ) {
            return substr_count( $host, '.' ) > 2;
        }
    }
    return substr_count( $host, '.' ) > 1;
}

/**
 * Geeft het SCF veldtype terug voor een gegeven veldslug.
 * Geeft null terug als de slug niet gevonden wordt.
 */
/**
 * Bepaalt of een postmeta-key legitiem hoort bij het SCF-veld waarnaar zijn
 * _-referentie wijst.
 *
 * Een bestaande field key is op zichzelf geen bewijs dat de meta-key klopt: bij een
 * hernoemd, verwijderd of gedupliceerd veld blijft de oude meta-rij staan met een
 * _-referentie die naar het overgebleven veld blijft wijzen. Zonder deze check telt
 * zo'n rij als geldig.
 *
 * Top-level veld: de meta-key moet exact gelijk zijn aan de veldslug.
 * Subveld van een repeater of flexible content: SCF slaat elke rij op als
 * {parent_slug}_{index}_{child_slug}, recursief bij nesting. Subveld van een
 * groepsveld: {parent_slug}_{child_slug}, zonder index. Het verwachte patroon
 * wordt opgebouwd uit de werkelijke parent-keten van het veld en niet uit een losse
 * regex, zodat een afwijkende naam niet toevallig als rij-key wordt gelezen.
 *
 * @param string $meta_key     Postmeta-key zonder underscore-prefix.
 * @param array  $field        Rij uit de acf-field lijst (ID, post_parent, field_slug).
 * @param array  $fields_by_id Alle acf-field rijen, geïndexeerd op ID.
 */
function aspera_acf_meta_key_matches_field( string $meta_key, array $field, array $fields_by_id ): bool {
    $slug = (string) ( $field['field_slug'] ?? '' );
    if ( $slug === '' ) {
        return false;
    }
    if ( $meta_key === $slug ) {
        return true;
    }

    // Parent-keten opbouwen zolang de parent zelf een acf-field is. Is de parent een
    // acf-field-group (of onbekend), dan is het veld top-level en is er geen rij-vorm.
    $chain  = [];
    $cursor = $field;
    $guard  = 0;
    while ( $guard++ < 20 ) {
        $parent_id = (int) ( $cursor['post_parent'] ?? 0 );
        if ( $parent_id === 0 || ! isset( $fields_by_id[ $parent_id ] ) ) {
            break;
        }
        $cursor      = $fields_by_id[ $parent_id ];
        $parent_slug = (string) ( $cursor['field_slug'] ?? '' );
        if ( $parent_slug === '' ) {
            return false;
        }
        // Een groepsveld slaat subvelden op als {parent}_{child}, zonder rij-index.
        $glue = ( $cursor['field_type'] ?? '' ) === 'group' ? '_' : '_\d+_';
        array_unshift( $chain, preg_quote( $parent_slug, '/' ) . $glue );
    }

    if ( empty( $chain ) ) {
        return false;
    }

    $pattern = '/^' . implode( '', $chain ) . preg_quote( $slug, '/' ) . '$/';

    return (bool) preg_match( $pattern, $meta_key );
}

/**
 * Alle actieve SCF-velden, uit de database én uit de local store (Local JSON en
 * acf_add_local_field_group() in PHP). Rijen in de vorm die
 * aspera_acf_meta_key_matches_field() verwacht: ID, post_parent, field_key, field_slug.
 *
 * Alleen de database lezen is niet genoeg: een site die zijn veldgroepen als Local
 * JSON vastlegt heeft geen acf-field posts, waardoor elke SCF-waarde als verweesd
 * zou gelden en de bijbehorende fix-actie de content zou wissen.
 *
 * Local velden krijgen een synthetische negatieve ID; hun parent (een field key bij
 * repeater-/flexible-subvelden, een group key bij top-level velden) wordt naar die ID
 * vertaald, zodat de parent-keten in de matcher ook voor local velden werkt.
 * Bestaat een field key zowel in de database als lokaal, dan wint de database.
 */
function aspera_acf_active_fields(): array {
    static $cached = null;
    if ( $cached !== null ) return $cached;

    global $wpdb;
    $rows = (array) $wpdb->get_results(
        "SELECT ID, post_parent, post_name AS field_key, post_excerpt AS field_slug, post_content
         FROM {$wpdb->posts}
         WHERE post_type = 'acf-field'
           AND post_status = 'publish'
           AND post_name LIKE 'field_%'",
        ARRAY_A
    );

    $key_to_id = [];
    foreach ( $rows as &$row_ref ) {
        $config = maybe_unserialize( $row_ref['post_content'] );
        $row_ref['field_type'] = is_array( $config ) ? (string) ( $config['type'] ?? '' ) : '';
        unset( $row_ref['post_content'] );
    }
    unset( $row_ref );
    foreach ( $rows as $row ) {
        if ( ! empty( $row['field_key'] ) ) {
            $key_to_id[ $row['field_key'] ] = (int) $row['ID'];
        }
    }

    if ( function_exists( 'acf_get_local_fields' ) ) {
        $local   = [];
        $next_id = -1;
        foreach ( (array) acf_get_local_fields() as $field ) {
            $key = (string) ( $field['key'] ?? '' );
            if ( strpos( $key, 'field_' ) !== 0 || isset( $key_to_id[ $key ] ) ) continue;
            $key_to_id[ $key ] = $next_id--;
            $local[]           = $field;
        }
        foreach ( $local as $field ) {
            $parent = $field['parent'] ?? 0;
            $rows[] = [
                'ID'          => $key_to_id[ $field['key'] ],
                'post_parent' => is_string( $parent ) ? ( $key_to_id[ $parent ] ?? 0 ) : 0,
                'field_key'   => (string) $field['key'],
                'field_slug'  => (string) ( $field['name'] ?? '' ),
                'field_type'  => (string) ( $field['type'] ?? '' ),
            ];
        }
    }

    return $cached = $rows;
}

/**
 * Menu-slugs van alle actieve SCF option pages: uit acf-ui-options-page posts én
 * in code geregistreerde pagina's (acf_add_options_page()).
 */
function aspera_acf_active_options_page_slugs(): array {
    global $wpdb;
    $slugs = [];
    $posts = $wpdb->get_col(
        "SELECT post_content FROM {$wpdb->posts}
         WHERE post_type = 'acf-ui-options-page'
           AND post_status = 'publish'"
    );
    foreach ( $posts as $content ) {
        $data = maybe_unserialize( $content );
        if ( is_array( $data ) && ! empty( $data['menu_slug'] ) ) {
            $slugs[] = $data['menu_slug'];
        }
    }
    if ( function_exists( 'acf_get_options_pages' ) ) {
        foreach ( (array) acf_get_options_pages() as $slug => $page ) {
            $slugs[] = (string) ( $page['menu_slug'] ?? $slug );
        }
    }
    return array_values( array_unique( array_filter( $slugs ) ) );
}

/**
 * Retourneert arrays met geïnstalleerde en actieve plugin slugs.
 * Gecached per request via static variabele.
 *
 * @return array{ installed: string[], active: string[] }
 */
function aspera_get_plugin_slugs(): array {
    static $cache = null;
    if ( $cache !== null ) return $cache;

    if ( ! function_exists( 'get_plugins' ) ) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }

    $active_files = (array) get_option( 'active_plugins', [] );
    $extract_slug = function ( string $file ): string {
        return strpos( $file, '/' ) !== false ? explode( '/', $file )[0] : str_replace( '.php', '', $file );
    };

    $cache = [
        'installed' => array_map( $extract_slug, array_keys( get_plugins() ) ),
        'active'    => array_map( $extract_slug, $active_files ),
    ];
    return $cache;
}

/**
 * Is Impreza (thema, child theme of UpSolution Core) op deze site geïnstalleerd?
 * Zolang dat zo is, is de data in de database in gebruik en dus geen restant; de
 * plugin meldt dan het thema en de plugin zelf.
 */
function aspera_impreza_installed(): bool {
    static $cache = null;
    if ( $cache !== null ) return $cache;
    $cache = false;
    foreach ( wp_get_themes() as $slug => $theme ) {
        if ( strtolower( (string) $slug ) === 'impreza' || strtolower( (string) $theme->get_template() ) === 'impreza' ) {
            $cache = true;
            break;
        }
    }
    if ( in_array( 'us-core', aspera_get_plugin_slugs()['installed'], true ) ) $cache = true;
    return $cache;
}

/**
 * Is WPBakery Page Builder op deze site geïnstalleerd (actief of inactief)?
 */
function aspera_wpbakery_installed(): bool {
    return in_array( 'js_composer', aspera_get_plugin_slugs()['installed'], true );
}

/**
 * Wat er achterblijft nadat Impreza, UpSolution Core of WPBakery van een site is
 * verwijderd: options (`patterns`), posts (`post_types`) en postmeta (`meta`). Een
 * groep geldt alleen als restant wanneer de installatiecheck false geeft. De
 * patronen staan alleen hier: detectie en fix-hercontrole lezen beide deze functie,
 * de fix neemt nooit patronen uit de POST-body aan.
 */
function aspera_impreza_leftover_option_groups(): array {
    return [
        'impreza'  => [
            'label'     => 'Impreza / UpSolution Core',
            'installed' => 'aspera_impreza_installed',
            'patterns'  => [ 'us\\_%', 'usof\\_%', '\\_us\\_%', '\\_transient\\_us\\_%', '\\_transient\\_timeout\\_us\\_%', '\\_site\\_transient\\_us\\_%', 'Impreza\\_%', 'theme\\_mods\\_Impreza', 'theme\\_mods\\_Impreza-child', 'widget\\_us\\_%' ],
            'post_types' => [ 'us\\_%' ],
            'meta'       => [ 'us\\_%', '\\_us\\_%', 'usof\\_%', 'usb\\_%', '\\_usb\\_%' ],
        ],
        'wpbakery' => [
            'label'     => 'WPBakery',
            'installed' => 'aspera_wpbakery_installed',
            'patterns'  => [ 'wpb\\_%', 'vc\\_%' ],
            'post_types' => [ 'vc\\_%', 'vc4\\_%' ],
            'meta'       => [ 'wpb\\_%', '\\_wpb\\_%', 'vc\\_%', '\\_vc\\_%' ],
        ],
    ];
}

/**
 * Option-namen van een restant-groep. Leeg wanneer de groep onbekend is of
 * het thema/de plugin nog geïnstalleerd is.
 */
function aspera_impreza_leftover_options( string $group ): array {
    global $wpdb;
    $groups = aspera_impreza_leftover_option_groups();
    if ( ! isset( $groups[ $group ] ) || call_user_func( $groups[ $group ]['installed'] ) ) return [];
    $where = implode( ' OR ', array_fill( 0, count( $groups[ $group ]['patterns'] ), 'option_name LIKE %s' ) );
    return $wpdb->get_col( $wpdb->prepare(
        "SELECT option_name FROM {$wpdb->options} WHERE {$where} ORDER BY option_name",
        $groups[ $group ]['patterns']
    ) );
}

/**
 * Post types van Impreza/WPBakery waarvan nog posts in de database staan.
 * Een geregistreerd post type is in gebruik (bv. door het maatwerkthema) en telt
 * niet als restant.
 *
 * @return array<string,array{group:string,label:string,count:int,has_content:bool}>
 */
function aspera_impreza_leftover_post_types(): array {
    global $wpdb;
    $found = [];
    foreach ( aspera_impreza_leftover_option_groups() as $group => $info ) {
        if ( call_user_func( $info['installed'] ) ) continue;
        $where = implode( ' OR ', array_fill( 0, count( $info['post_types'] ), 'post_type LIKE %s' ) );
        $rows  = $wpdb->get_results( $wpdb->prepare(
            "SELECT post_type, COUNT(*) AS n FROM {$wpdb->posts} WHERE {$where} GROUP BY post_type ORDER BY post_type",
            $info['post_types']
        ) );
        foreach ( $rows as $row ) {
            if ( post_type_exists( $row->post_type ) ) continue;
            $found[ $row->post_type ] = [
                'group'       => $group,
                'label'       => $info['label'],
                'count'       => (int) $row->n,
                // Portfolio, testimonials en formulierinzendingen zijn inhoud van de
                // klant, geen opmaak van het framework.
                'has_content' => in_array( $row->post_type, [ 'us_portfolio', 'us_testimonial', 'us_cform_inbound' ], true ),
            ];
        }
    }
    return $found;
}

/**
 * Postmeta-keys van een restant-groep met hun aantal rijen. SCF-velden die toevallig
 * hetzelfde voorvoegsel hebben vallen erbuiten, samen met hun _-referentie.
 *
 * @return array<string,int> meta_key => aantal rijen
 */
function aspera_impreza_leftover_meta( string $group ): array {
    global $wpdb;
    $groups = aspera_impreza_leftover_option_groups();
    if ( ! isset( $groups[ $group ] ) || call_user_func( $groups[ $group ]['installed'] ) ) return [];
    $where = implode( ' OR ', array_fill( 0, count( $groups[ $group ]['meta'] ), 'meta_key LIKE %s' ) );
    $rows  = $wpdb->get_results( $wpdb->prepare(
        "SELECT meta_key, COUNT(*) AS n FROM {$wpdb->postmeta} WHERE {$where} GROUP BY meta_key ORDER BY meta_key",
        $groups[ $group ]['meta']
    ) );
    $acf_refs = array_flip( $wpdb->get_col(
        "SELECT DISTINCT meta_key FROM {$wpdb->postmeta} WHERE meta_key LIKE '\\_%' AND meta_value LIKE 'field\\_%'"
    ) );
    $keys = [];
    foreach ( $rows as $row ) {
        if ( isset( $acf_refs[ $row->meta_key ] ) || isset( $acf_refs[ '_' . $row->meta_key ] ) ) continue;
        $keys[ $row->meta_key ] = (int) $row->n;
    }
    return $keys;
}

/**
 * Legt rijen vast in een eigen option (autoload uit) vóór een verwijderactie.
 * Boven 2 MB wordt niets bewaard, zodat de options-tabel niet volloopt.
 *
 * @return bool Of er een backup staat.
 */
function aspera_impreza_leftover_backup( string $option_name, array $data ): bool {
    if ( strlen( maybe_serialize( $data ) ) > 2 * MB_IN_BYTES ) return false;
    delete_option( $option_name );
    return add_option( $option_name, [ 'created' => current_time( 'mysql' ) ] + $data, '', false );
}

/**
 * Paden van mwai.log in het actieve thema en zijn parent. Detectie en fix lezen
 * beide deze functie; de fix neemt geen pad uit de request aan.
 *
 * @return string[]
 */
function aspera_theme_mwai_logs(): array {
    $paths = [];
    foreach ( array_unique( [ get_stylesheet_directory(), get_template_directory() ] ) as $dir ) {
        $path = $dir . '/mwai.log';
        if ( is_file( $path ) ) $paths[] = $path;
    }
    return $paths;
}

/**
 * Draait de site op een maatwerkthema?
 * Vuistregel: elk actief thema dat niet Impreza is en geen Impreza als parent
 * heeft (Impreza Child, Aspera Child). Alleen dan geldt de categorie
 * `security`: een deel van de AIOS-opties werkt niet of slecht samen met
 * Impreza, dus op Impreza-sites wordt de categorie overgeslagen.
 */
function aspera_custom_theme_active(): bool {
    return strtolower( (string) get_template() ) !== 'impreza';
}

/**
 * ─── AIOS-contract ───────────────────────────────────────────────────────────
 * De AIOS-specifieke namen van de categorie `security` op één plek.
 * Geverifieerd tegen All-In-One Security 5.5.1
 * (`classes/wp-security-configure-settings.php`).
 * `probe_key` moet in de config-array bestaan; ontbreekt hij, dan degradeert de
 * categorie naar één observation in plaats van onjuiste meldingen.
 */
const ASPERA_AIOS = [
    'verified_against' => 'AIOS 5.5.1',
    'slug'             => 'all-in-one-wp-security-and-firewall',
    'option'           => 'aio_wp_security_configs',
    'probe_key'        => 'aiowps_disable_file_editing',
    // Markeringen die AIOS in .htaccess zet (classes/wp-security-utility-htaccess.php).
    // Voor deze opties telt wat er in .htaccess staat, niet alleen de schakelaar.
    'htaccess_markers' => [
        'aiowps_enable_basic_firewall'       => '#AIOWPS_BASIC_HTACCESS_RULES_START',
        'aiowps_block_debug_log_file_access' => '#AIOWPS_DEBUG_LOG_BLOCK_HTACCESS_RULES_START',
        'aiowps_disable_index_views'         => '#AIOWPS_DISABLE_INDEX_VIEWS_START',
    ],
];

/**
 * Leest de PHP-firewallconfig van AIOS. Die staat niet in de database maar in
 * `{uploads}/aios/firewall-rules/settings.php` (een PHP-prefix gevolgd door JSON).
 * Eerst via het object dat AIOS zelf laadt, anders door het bestand te parsen.
 *
 * @return array{contents:?array,source:string}
 */
function aspera_aios_firewall_config(): array {
    $obj = $GLOBALS['aiowps_firewall_config'] ?? null;
    if ( is_object( $obj ) && method_exists( $obj, 'get_contents' ) ) {
        $c = $obj->get_contents();
        if ( is_array( $c ) ) {
            return [ 'contents' => $c, 'source' => 'AIOS firewall-object' ];
        }
    }
    $path = ( class_exists( 'AIOWPSecurity_Utility_Firewall' ) && method_exists( 'AIOWPSecurity_Utility_Firewall', 'get_firewall_rules_path' ) )
        ? AIOWPSecurity_Utility_Firewall::get_firewall_rules_path() . 'settings.php'
        : trailingslashit( wp_get_upload_dir()['basedir'] ) . 'aios/firewall-rules/settings.php';
    if ( ! is_readable( $path ) ) {
        return [ 'contents' => null, 'source' => $path . ' (niet leesbaar)' ];
    }
    $raw = (string) file_get_contents( $path );
    if ( preg_match( '/\{.*\}/s', $raw, $m ) ) {
        $c = json_decode( $m[0], true );
        if ( is_array( $c ) ) {
            return [ 'contents' => $c, 'source' => $path ];
        }
    }
    return [ 'contents' => null, 'source' => $path . ' (geen geldige JSON)' ];
}

/**
 * AIOS-baseline voor maatwerkthema's: instellingen van de Aspera-standaard
 * die nog geen eigen regel hebben. Referentiesite en werkwijze: zie handboek. Elke afwijking
 * geeft `security_baseline_setting_off`, met de sleutel voorop in de detail.
 * - `store`: `configs` (database, aio_wp_security_configs) of `firewall`
 *   (PHP-firewallconfig, zie aspera_aios_firewall_config()).
 * Nieuwe baseline-instelling: alleen hier toevoegen.
 *
 * @return array<string,array{store:string,label:string,tab:string}>
 */
function aspera_security_baseline(): array {
    return [
        'aiowps_enable_rename_login_redirect' => [ 'store' => 'configs', 'label' => 'Redirect van wp-admin en wp-login.php na hernoemde login', 'tab' => 'aiowpsec_brute_force&tab=rename-login' ],
        'aiowps_allow_unlock_requests'        => [ 'store' => 'configs', 'label' => 'Unlock requests toestaan bij login lockout',             'tab' => 'aiowpsec_usersec&tab=login-lockout' ],
        'aiowps_enable_email_notify'          => [ 'store' => 'configs', 'label' => 'Mail bij login lockout (Notify by email)',               'tab' => 'aiowpsec_usersec&tab=login-lockout' ],
        'aiowps_enable_pingback_firewall'     => [ 'store' => 'firewall', 'label' => 'XML-RPC volledig blokkeren (pingback firewall)',          'tab' => 'aiowpsec_firewall&tab=php-rules' ],
        'aiowps_deny_bad_query_strings'       => [ 'store' => 'firewall', 'label' => 'Verdachte query strings blokkeren',                       'tab' => 'aiowpsec_firewall&tab=php-rules' ],
        'aiowps_advanced_char_string_filter'  => [ 'store' => 'firewall', 'label' => 'Advanced character string filter (XSS-patronen blokkeren)', 'tab' => 'aiowpsec_firewall&tab=php-rules' ],
        'aiowps_forbid_proxy_comments'        => [ 'store' => 'firewall', 'label' => 'Reacties via proxyservers blokkeren',                      'tab' => 'aiowpsec_firewall&tab=php-rules' ],
    ];
}

/**
 * Regels van de categorie `security` (alleen op maatwerkthema's).
 * Eén bron voor detectie, severity, regelregister, uitleg en de locatieknop.
 * - `keys`: AIOS-instellingen waarvan er minstens één op '1' moet staan.
 *   Regels zonder `keys` worden apart gedetecteerd in `/site/audit`.
 * - `tab`:  AIOS-adminpagina voor de locatieknop (`admin.php?page=...`).
 *
 * @return array<string,array{severity:string,keys?:string[],tab:?string,label:string,explanation:string,action:string}>
 */
function aspera_security_rules(): array {
    return [
        'security_aios_inactive' => [
            'severity' => 'critical', 'tab' => null,
            'label' => 'AIOS niet actief',
            'explanation' => 'Op een maatwerkthema is All-In-One Security (AIOS) de beveiligingslaag van de site. Zonder actieve AIOS wordt geen enkele beveiligingsinstelling afgedwongen.',
            'action' => 'Plugins > All-In-One Security installeren en activeren, daarna de Aspera-standaard instellen.',
        ],
        'security_aios_config_unreadable' => [
            'severity' => 'observation', 'tab' => 'aiowpsec',
            'label' => 'AIOS-instellingen niet leesbaar',
            'explanation' => 'De optie aio_wp_security_configs ontbreekt of heeft een onverwachte opbouw. Mogelijk is AIOS gewijzigd sinds ' . ASPERA_AIOS['verified_against'] . '; de beveiligingsregels kunnen daardoor niets vaststellen.',
            'action' => 'AIOS-instellingen een keer opslaan. Blijft de melding staan, dan het AIOS-contract in de plugin bijwerken.',
        ],
        'security_file_editing_enabled' => [
            'severity' => 'critical', 'keys' => [ 'aiowps_disable_file_editing' ], 'tab' => 'aiowpsec_filesystem&tab=file-protection',
            'label' => 'PHP-bestanden bewerkbaar in wp-admin',
            'explanation' => 'Via de thema- en plugin-editor kan iedere beheerder code uitvoeren. Een aanvaller met een gestolen wachtwoord gebruikt dit als eerste.',
            'action' => 'AIOS > File security > File protection > "Disable ability to edit PHP files" aan. AIOS zet dan DISALLOW_FILE_EDIT in wp-config.php.',
        ],
        'security_default_wp_files_exposed' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_auto_delete_default_wp_files', 'aiowps_prevent_default_wp_file_access' ], 'tab' => 'aiowpsec_filesystem&tab=file-protection',
            'label' => 'Standaard WP-bestanden bereikbaar',
            'explanation' => 'readme.html, license.txt en wp-config-sample.php verraden de WordPress-versie.',
            'action' => 'AIOS > File security > File protection > standaardbestanden automatisch verwijderen of de toegang blokkeren.',
        ],
        'security_wp_version_visible' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_remove_wp_generator_meta_info' ], 'tab' => 'aiowpsec_settings&tab=wp-version-info',
            'label' => 'WordPress-versie zichtbaar',
            'explanation' => 'De generator-metatag toont de WordPress-versie, zodat bekende kwetsbaarheden gericht te proberen zijn.',
            'action' => 'AIOS > Settings > WP version info > "Remove WP generator meta info" aan.',
        ],
        'security_login_lockdown_disabled' => [
            'severity' => 'critical', 'keys' => [ 'aiowps_enable_login_lockdown' ], 'tab' => 'aiowpsec_usersec&tab=login-lockout',
            'label' => 'Login lockout uit',
            'explanation' => 'Zonder lockout kan een bot onbeperkt wachtwoorden proberen.',
            'action' => 'AIOS > User security > Login lockout > "Enable login lockout feature" aan.',
        ],
        'security_invalid_username_lockdown_disabled' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_enable_invalid_username_lockdown' ], 'tab' => 'aiowpsec_usersec&tab=login-lockout',
            'label' => 'Geen lockout bij onbekende gebruikersnaam',
            'explanation' => 'Pogingen met niet-bestaande gebruikersnamen worden niet direct geblokkeerd.',
            'action' => 'AIOS > User security > Login lockout > "Immediately lock invalid usernames" aan.',
        ],
        'security_login_honeypot_disabled' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_enable_login_honeypot' ], 'tab' => 'aiowpsec_brute_force&tab=honeypot',
            'label' => 'Login honeypot uit',
            'explanation' => 'Een verborgen veld op het loginformulier vangt bots af voordat ze een wachtwoord kunnen proberen.',
            'action' => 'AIOS > Brute force > Honeypot > honeypot op de loginpagina aan.',
        ],
        'security_login_page_not_renamed' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_enable_rename_login_page' ], 'tab' => 'aiowpsec_brute_force&tab=rename-login',
            'label' => 'Loginpagina niet hernoemd',
            'explanation' => 'wp-login.php is het standaardadres waar bots hun aanvallen op richten.',
            'action' => 'AIOS > Brute force > Rename login page aan, met een eigen slug.',
        ],
        'security_login_captcha_disabled' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_enable_login_captcha' ], 'tab' => 'aiowpsec_brute_force&tab=captcha-settings',
            'label' => 'Geen captcha op het loginformulier',
            'explanation' => 'Zonder captcha kunnen geautomatiseerde loginpogingen ongehinderd doorgaan.',
            'action' => 'AIOS > Brute force > CAPTCHA settings > captcha-type kiezen en "Enable CAPTCHA on login page" aan.',
        ],
        'security_xmlrpc_pingback_enabled' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_disable_xmlrpc_pingback_methods' ], 'tab' => 'aiowpsec_firewall&tab=php-rules',
            'label' => 'XML-RPC pingback open',
            'explanation' => 'Pingback via XML-RPC wordt misbruikt voor DDoS-aanvallen op andere sites en voor het aftasten van de server.',
            'action' => 'AIOS > Firewall > PHP rules > "Disable pingback functionality from XML-RPC" aan.',
        ],
        'security_rss_feeds_enabled' => [
            'severity' => 'observation', 'keys' => [ 'aiowps_disable_rss_and_atom_feeds' ], 'tab' => 'aiowpsec_firewall&tab=php-rules',
            'label' => 'RSS- en Atom-feeds open',
            'explanation' => 'Feeds worden gebruikt om content geautomatiseerd over te nemen. Alleen open laten als de site een feed bewust aanbiedt.',
            'action' => 'AIOS > Firewall > PHP rules > "Disable RSS and ATOM feeds" aan, of als uitzondering markeren.',
        ],
        'security_basic_firewall_disabled' => [
            'severity' => 'critical', 'keys' => [ 'aiowps_enable_basic_firewall' ], 'tab' => 'aiowpsec_firewall&tab=htaccess-rules',
            'label' => 'Basic firewall uit',
            'explanation' => 'De basisregels in .htaccess beschermen onder meer wp-config.php en blokkeren bekende kwaadaardige verzoeken.',
            'action' => 'AIOS > Firewall > .htaccess rules > Basic firewall settings aan. Opslaan via wp-admin, zodat AIOS de .htaccess bijwerkt.',
        ],
        'security_debug_log_accessible' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_block_debug_log_file_access' ], 'tab' => 'aiowpsec_firewall&tab=htaccess-rules',
            'label' => 'debug.log niet afgeschermd',
            'explanation' => 'Een debug.log kan paden, foutmeldingen en soms gegevens van bezoekers bevatten en is zonder blokkade via de browser op te vragen.',
            'action' => 'AIOS > Firewall > .htaccess rules > Block debug log > aan. Opslaan via wp-admin, zodat AIOS de .htaccess bijwerkt.',
        ],
        'security_index_views_enabled' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_disable_index_views' ], 'tab' => 'aiowpsec_firewall&tab=htaccess-rules',
            'label' => 'Directory listing mogelijk',
            'explanation' => 'Mappen zonder index-bestand tonen hun inhoud, bijvoorbeeld acf-json/ in het thema.',
            'action' => 'AIOS > Firewall > .htaccess rules > Listing directory content > "Disable index views" aan. Opslaan via wp-admin.',
        ],
        'security_iframe_allowed' => [
            'severity' => 'warning', 'keys' => [ 'aiowps_prevent_site_display_inside_frame' ], 'tab' => 'aiowpsec_filesystem&tab=frames',
            'label' => 'Site in iframe te tonen',
            'explanation' => 'Een andere site kan deze site in een iframe laden en bezoekers laten klikken op iets wat ze niet zien (clickjacking).',
            'action' => 'AIOS > File security > Frames > "Prevent showing site in iframe" aan.',
        ],
        'security_hotlinking_allowed' => [
            'severity' => 'observation', 'keys' => [ 'aiowps_prevent_hotlinking' ], 'tab' => 'aiowpsec_filesystem&tab=file-protection',
            'label' => 'Hotlinken van afbeeldingen toegestaan',
            'explanation' => 'Andere sites kunnen afbeeldingen rechtstreeks van deze server laden en zo bandbreedte verbruiken.',
            'action' => 'AIOS > File security > File protection > "Prevent image hotlinking" aan.',
        ],
        'security_baseline_setting_off' => [
            'severity' => 'warning', 'tab' => 'aiowpsec',
            'label' => 'AIOS-instelling wijkt af van de baseline',
            'explanation' => 'Deze AIOS-instelling hoort volgens de Aspera-standaard aan te staan op elke site met een maatwerkthema.',
            'action' => 'De genoemde instelling in AIOS aanzetten en opslaan via wp-admin, of als uitzondering markeren als de site hem bewust niet gebruikt.',
        ],
        'security_aios_firewall_unreadable' => [
            'severity' => 'observation', 'tab' => 'aiowpsec_firewall',
            'label' => 'AIOS-firewallconfig niet leesbaar',
            'explanation' => 'De PHP-firewallinstellingen van AIOS staan in uploads/aios/firewall-rules/settings.php. Dat bestand ontbreekt of is niet te lezen, waardoor de firewall-onderdelen van de baseline niet te controleren zijn.',
            'action' => 'AIOS > Firewall openen en de instellingen een keer opslaan, zodat AIOS het bestand opnieuw schrijft.',
        ],
    ];
}

/**
 * Bekende post_types van plugins die orphaned data achterlaten wanneer ze
 * gedeactiveerd/verwijderd worden. Gedeeld tussen /db/tables/validate en
 * /taxonomy/validate zodat beide dezelfde herkomst-herkenning gebruiken.
 *
 * @return array<string,array{plugin:string,slug:string}>
 */
function aspera_known_post_types(): array {
    return [
        'wppopups'          => [ 'plugin' => 'WP Popups',              'slug' => 'wp-popups-lite' ],
        'popup'             => [ 'plugin' => 'Popup Maker',             'slug' => 'popup-maker' ],
        'spu'               => [ 'plugin' => 'Popup by Supsystic',      'slug' => 'popup-by-supsystic' ],
        'cookielawinfo'     => [ 'plugin' => 'Cookie Law Info',         'slug' => 'cookie-law-info' ],
        'shortcoder'        => [ 'plugin' => 'Shortcoder',              'slug' => 'shortcoder' ],
        'wpcode'            => [ 'plugin' => 'WPCode',                  'slug' => 'insert-headers-and-footers' ],
        'wpforms'           => [ 'plugin' => 'WPForms',                 'slug' => 'wpforms-lite' ],
        'tribe_events'      => [ 'plugin' => 'The Events Calendar',     'slug' => 'the-events-calendar' ],
        'elementor_library' => [ 'plugin' => 'Elementor',               'slug' => 'elementor' ],
    ];
}

/**
 * Verwijdert alle posts van een post_type (hard delete — geen prullenbak).
 * wp_delete_post() met force_delete ruimt postmeta/comments automatisch mee op.
 *
 * @return int aantal verwijderde posts
 */
function aspera_delete_posts_by_type( string $post_type ): int {
    global $wpdb;
    $post_ids = $wpdb->get_col( $wpdb->prepare(
        "SELECT ID FROM {$wpdb->posts} WHERE post_type = %s", $post_type
    ) );
    $deleted = 0;
    foreach ( $post_ids as $pid ) {
        if ( wp_delete_post( (int) $pid, true ) ) $deleted++;
    }
    return $deleted;
}

/**
 * Maximum aantal rijen dat nog in een backup-option wordt vastgelegd voordat
 * een taxonomy wordt opgeruimd. Daarboven zou de option tientallen megabytes
 * worden; de opruiming gaat dan door zonder vangnet en meldt dat expliciet.
 */
if ( ! defined( 'ASPERA_TAXONOMY_SNAPSHOT_MAX_ROWS' ) ) {
    define( 'ASPERA_TAXONOMY_SNAPSHOT_MAX_ROWS', 20000 );
}

/**
 * Prefix van de backup-options. Vast punt voor drie plekken: het schrijven van
 * de snapshot, de detectie in /taxonomy/validate en de prefix-controle in de
 * fix-action delete_taxonomy_backup — die laatste is een veiligheidsgrens en
 * mag nooit een andere waarde hanteren dan de eerste.
 */
if ( ! defined( 'ASPERA_TAXONOMY_BACKUP_PREFIX' ) ) {
    define( 'ASPERA_TAXONOMY_BACKUP_PREFIX', 'aspera_taxonomy_backup_' );
}

/**
 * Bovengrens waarboven de audit de backup-payload niet meer uitleest om er
 * datum en rij-aantal uit te halen. De melding en de fix werken ook zonder die
 * metadata; een audit die megabytes inleest voor een bijzin niet.
 */
if ( ! defined( 'ASPERA_TAXONOMY_BACKUP_READ_MAX_BYTES' ) ) {
    define( 'ASPERA_TAXONOMY_BACKUP_READ_MAX_BYTES', 2097152 );
}

/**
 * Verzamelt alle plekken die naar een taxonomy-slug verwijzen: post_content,
 * us_grid_layout-excerpts, SCF field group-locatieregels, SCF taxonomy-velden,
 * nav menu items en themabestanden.
 *
 * Gedeeld tussen /taxonomy/validate (detectie) en de fix-action
 * 'delete_orphaned_taxonomy' (server-side hercontrole). Beide moeten exact
 * hetzelfde criterium hanteren: wordt de detectie hier aangepast en de
 * hercontrole niet, dan biedt de audit een Fix-knop aan die de handler
 * vervolgens weigert (zie handboek sectie 8).
 *
 * @param array<string,string|null>|null $theme_file_cache Vooraf ingelezen themabestanden
 *                                                        (bestandsnaam => inhoud of null).
 *                                                        Null: de functie leest ze zelf.
 * @return array<int,array<string,mixed>>
 */
function aspera_taxonomy_references( string $taxonomy, ?array $theme_file_cache = null ): array {
    global $wpdb;

    // SCF-interne post types leveren geen echte verwijzing op via post_content —
    // de veld- en groepsdefinities worden hieronder gericht gecontroleerd.
    $acf_internal_types = [
        'acf-taxonomy', 'acf-post-type', 'acf-field-group', 'acf-field',
        'acf-ui-options-page',
    ];

    if ( $theme_file_cache === null ) {
        $theme_dir        = get_stylesheet_directory();
        $theme_file_cache = [];
        foreach ( [ 'style.css', 'functions.php', 'custom.css' ] as $tf ) {
            $tf_path = $theme_dir . '/' . $tf;
            $theme_file_cache[ $tf ] = file_exists( $tf_path ) ? file_get_contents( $tf_path ) : null;
        }
    }

    $references = [];
    $like       = '%' . $wpdb->esc_like( $taxonomy ) . '%';

    // Check 1: post_content referenties (alle relevante post types)
    $content_refs = $wpdb->get_results( $wpdb->prepare(
        "SELECT ID, post_type, post_title FROM {$wpdb->posts}
         WHERE post_status IN ('publish','draft','private')
         AND post_content LIKE %s",
        $like
    ) );
    foreach ( $content_refs as $ref ) {
        if ( in_array( $ref->post_type, $acf_internal_types, true ) ) continue;
        $references[] = [
            'location'   => 'post_content',
            'post_id'    => (int) $ref->ID,
            'post_type'  => $ref->post_type,
            'post_title' => $ref->post_title,
        ];
    }

    // Check 2: post_excerpt (us_grid_layout)
    $excerpt_refs = $wpdb->get_results( $wpdb->prepare(
        "SELECT ID, post_title FROM {$wpdb->posts}
         WHERE post_type = 'us_grid_layout'
         AND post_excerpt LIKE %s",
        $like
    ) );
    foreach ( $excerpt_refs as $ref ) {
        $references[] = [
            'location'   => 'post_excerpt (grid layout)',
            'post_id'    => (int) $ref->ID,
            'post_title' => $ref->post_title,
        ];
    }

    // Check 3: SCF field group locatieregels
    $fg_refs = $wpdb->get_results( $wpdb->prepare(
        "SELECT ID, post_title FROM {$wpdb->posts}
         WHERE post_type = 'acf-field-group'
         AND post_content LIKE %s",
        $like
    ) );
    foreach ( $fg_refs as $ref ) {
        $references[] = [
            'location'   => 'acf-field-group (location rule)',
            'post_id'    => (int) $ref->ID,
            'post_title' => $ref->post_title,
        ];
    }

    // Check 4: SCF taxonomy-type velden
    $field_refs = $wpdb->get_results( $wpdb->prepare(
        "SELECT ID, post_title, post_excerpt FROM {$wpdb->posts}
         WHERE post_type = 'acf-field'
         AND post_content LIKE %s
         AND post_content LIKE '%%\"taxonomy\"%%'",
        $like
    ) );
    foreach ( $field_refs as $ref ) {
        $references[] = [
            'location'   => 'acf-field (taxonomy field type)',
            'post_id'    => (int) $ref->ID,
            'field_slug' => $ref->post_excerpt,
            'post_title' => $ref->post_title,
        ];
    }

    // Check 5: Nav menu items
    $nav_refs = $wpdb->get_results( $wpdb->prepare(
        "SELECT p.ID, p.post_title FROM {$wpdb->posts} p
         JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
         WHERE p.post_type = 'nav_menu_item'
         AND pm.meta_key = '_menu_item_object'
         AND pm.meta_value = %s",
        $taxonomy
    ) );
    foreach ( $nav_refs as $ref ) {
        $references[] = [
            'location'   => 'nav_menu_item',
            'post_id'    => (int) $ref->ID,
            'post_title' => $ref->post_title,
        ];
    }

    // Check 6: Theme bestanden (uit cache)
    $theme_files_hit = [];
    foreach ( $theme_file_cache as $file => $content ) {
        if ( $content !== null && strpos( $content, $taxonomy ) !== false ) {
            $theme_files_hit[] = $file;
        }
    }
    if ( ! empty( $theme_files_hit ) ) {
        $references[] = [
            'location' => 'theme_files',
            'files'    => $theme_files_hit,
        ];
    }

    return $references;
}

/**
 * Legt de rijen vast die bij het opruimen van een taxonomy verdwijnen, in een
 * option met autoload=no. De opruiming is daarmee met de hand terug te zetten;
 * zonder dit vangnet is hij definitief.
 *
 * @return string|null Optienaam, of null wanneer er niets vast te leggen viel
 *                     of de omvang boven ASPERA_TAXONOMY_SNAPSHOT_MAX_ROWS lag.
 */
function aspera_taxonomy_snapshot( string $taxonomy_slug, array $term_ids, array $tt_ids ): ?string {
    global $wpdb;

    if ( empty( $term_ids ) ) return null;

    $ids_in   = implode( ',', array_map( 'intval', $term_ids ) );
    $ttids_in = implode( ',', array_map( 'intval', $tt_ids ) );

    $rows = [
        'terms'              => $wpdb->get_results( "SELECT * FROM {$wpdb->terms} WHERE term_id IN ($ids_in)", ARRAY_A ),
        'term_taxonomy'      => $wpdb->get_results( "SELECT * FROM {$wpdb->term_taxonomy} WHERE term_taxonomy_id IN ($ttids_in)", ARRAY_A ),
        'termmeta'           => $wpdb->get_results( "SELECT * FROM {$wpdb->termmeta} WHERE term_id IN ($ids_in)", ARRAY_A ),
        'term_relationships' => $wpdb->get_results( "SELECT * FROM {$wpdb->term_relationships} WHERE term_taxonomy_id IN ($ttids_in)", ARRAY_A ),
    ];

    $total = 0;
    foreach ( $rows as $set ) {
        $total += count( (array) $set );
    }
    if ( $total > ASPERA_TAXONOMY_SNAPSHOT_MAX_ROWS ) return null;

    $option = ASPERA_TAXONOMY_BACKUP_PREFIX . $taxonomy_slug;
    update_option( $option, [
        'taxonomy'       => $taxonomy_slug,
        'created'        => current_time( 'mysql' ),
        'plugin_version' => ASPERA_ANALYSIS_API_VERSION,
        'row_count'      => $total,
        'rows'           => $rows,
    ], false );

    return $option;
}

/**
 * Verwijdert alle terms/term_taxonomy/termmeta/term_relationships voor een
 * niet-geregistreerde taxonomy (hard delete). Gedeeld tussen de fix-actions
 * 'delete_orphaned_taxonomy' en 'delete_orphaned_taxonomy_and_posts'.
 *
 * Legt vooraf een backup-option vast (zie aspera_taxonomy_snapshot()). Posts
 * blijven ongemoeid: alleen hun koppeling met deze taxonomy verdwijnt.
 *
 * @return array{terms:int,relationships:int,snapshot_option:string|null}
 */
function aspera_delete_taxonomy_data( string $taxonomy_slug ): array {
    global $wpdb;
    $rows = $wpdb->get_results( $wpdb->prepare(
        "SELECT term_id, term_taxonomy_id FROM {$wpdb->term_taxonomy} WHERE taxonomy = %s",
        $taxonomy_slug
    ) );
    $term_ids          = array_map( fn( $r ) => (int) $r->term_id, $rows );
    $term_taxonomy_ids = array_map( fn( $r ) => (int) $r->term_taxonomy_id, $rows );

    // Vangnet vóór de eerste DELETE: hierna is er niets meer om vast te leggen.
    $snapshot_option = aspera_taxonomy_snapshot( $taxonomy_slug, $term_ids, $term_taxonomy_ids );

    $relationships_deleted = 0;
    if ( ! empty( $term_taxonomy_ids ) ) {
        $ttids_in = implode( ',', $term_taxonomy_ids );
        $relationships_deleted = (int) $wpdb->query( "DELETE FROM {$wpdb->term_relationships} WHERE term_taxonomy_id IN ($ttids_in)" );
    }
    if ( ! empty( $term_ids ) ) {
        $ids_in = implode( ',', $term_ids );
        $wpdb->query( "DELETE FROM {$wpdb->termmeta} WHERE term_id IN ($ids_in)" );
    }
    $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->term_taxonomy} WHERE taxonomy = %s", $taxonomy_slug ) );
    if ( ! empty( $term_ids ) ) {
        $ids_in = implode( ',', $term_ids );
        $wpdb->query( "DELETE FROM {$wpdb->terms} WHERE term_id IN ($ids_in) AND term_id NOT IN (SELECT term_id FROM {$wpdb->term_taxonomy})" );
    }
    return [
        'terms'           => count( $term_ids ),
        'relationships'   => $relationships_deleted,
        'snapshot_option' => $snapshot_option,
    ];
}

/**
 * Geeft het post-ID terug wanneer een field group aantoonbaar precies één pagina bedient,
 * anders null. Alleen bij zo'n een-op-een-koppeling zegt een lege veldwaarde iets over het
 * veld zelf: er is dan geen tweede post die hem alsnog vult.
 *
 * Bewust strikt: alleen een locatie die uit één regel bestaat is eenduidig. Meerdere
 * OR-groepen of AND-regels verbreden de scope of maken hem onbepaald, en dan is niets
 * melden beter dan een veld ten onrechte deprecated noemen.
 */
function aspera_acf_group_single_post( int $group_id ): ?int {
    $group = get_post( $group_id );
    if ( ! $group ) return null;

    $config = maybe_unserialize( $group->post_content );
    if ( ! is_array( $config ) || empty( $config['location'] ) || ! is_array( $config['location'] ) ) return null;
    if ( count( $config['location'] ) !== 1 ) return null;

    $rules = reset( $config['location'] );
    if ( ! is_array( $rules ) || count( $rules ) !== 1 ) return null;

    $rule = reset( $rules );
    if ( ! is_array( $rule ) || ( $rule['operator'] ?? '' ) !== '==' ) return null;

    $param = $rule['param'] ?? '';
    $value = (string) ( $rule['value'] ?? '' );

    // Directe koppeling aan één pagina of post
    if ( in_array( $param, [ 'page', 'post' ], true ) && ctype_digit( $value ) ) {
        return get_post( (int) $value ) ? (int) $value : null;
    }

    // Koppeling via een taxonomy-term — op Aspera-sites het gangbare patroon (p_temps:home).
    // De group bedient dan de posts in die term; alleen bij precies één post is hij eenduidig.
    if ( $param === 'post_taxonomy' ) {
        $parts = explode( ':', $value, 2 );
        if ( count( $parts ) !== 2 ) return null;
        list( $taxonomy, $term_slug ) = $parts;
        if ( ! taxonomy_exists( $taxonomy ) ) return null;

        $post_ids = get_posts( [
            'post_type'        => 'any',
            'post_status'      => [ 'publish', 'draft', 'pending', 'private' ],
            'posts_per_page'   => 2,
            'fields'           => 'ids',
            'suppress_filters' => false,
            'tax_query'        => [ [ 'taxonomy' => $taxonomy, 'field' => 'slug', 'terms' => $term_slug ] ],
        ] );
        return ( count( $post_ids ) === 1 ) ? (int) $post_ids[0] : null;
    }

    return null;
}

/**
 * Bepaalt of een SCF-veldwaarde als niet-ingevuld geldt.
 * Let op: "0" telt als ingevuld — dat is de opgeslagen waarde van een uitgevinkt
 * true_false-veld en dus een bewuste keuze, geen leeg veld.
 */
function aspera_acf_value_is_empty( $value ): bool {
    if ( $value === null || $value === false ) return true;
    if ( is_string( $value ) ) return trim( $value ) === '';
    if ( is_array( $value ) )  return $value === [];
    return false;
}

/**
 * Zet een SCF-veldboom om naar een platte lijst, inclusief de velden binnen groepen,
 * repeaters en flexible content. Velden binnen een clone-veld worden overgeslagen: die
 * horen bij hun eigen field group en worden daar gecontroleerd.
 *
 * @return array<int,array{field:array,path:string,meta_key:?string}>
 *         path: labels van de bovenliggende velden, leeg op het hoogste niveau.
 *         meta_key: samengestelde meta_key, of null binnen repeater en flexible content.
 */
function aspera_flatten_acf_fields( array $fields, string $path = '', ?string $meta_prefix = '' ): array {
    $out = [];
    foreach ( $fields as $f ) {
        if ( ! is_array( $f ) ) continue;
        $name  = (string) ( $f['name'] ?? '' );
        $type  = (string) ( $f['type'] ?? '' );
        $out[] = [
            'field'    => $f,
            'path'     => $path,
            'meta_key' => $meta_prefix === null ? null : $meta_prefix . $name,
        ];
        if ( $type === 'clone' ) continue;

        $label = (string) ( $f['label'] ?? '' );
        $here  = $path . ( $label !== '' ? $label : $name ) . ' > ';
        if ( ! empty( $f['sub_fields'] ) && is_array( $f['sub_fields'] ) ) {
            $child_prefix = ( $type === 'group' && $meta_prefix !== null ) ? $meta_prefix . $name . '_' : null;
            $out          = array_merge( $out, aspera_flatten_acf_fields( $f['sub_fields'], $here, $child_prefix ) );
        }
        foreach ( (array) ( $f['layouts'] ?? [] ) as $layout ) {
            if ( empty( $layout['sub_fields'] ) || ! is_array( $layout['sub_fields'] ) ) continue;
            $layout_label = (string) ( $layout['label'] ?? $layout['name'] ?? '' );
            $out          = array_merge( $out, aspera_flatten_acf_fields( $layout['sub_fields'], $here . $layout_label . ' > ', null ) );
        }
    }
    return $out;
}

/**
 * Valideert een SCF field group op structuurfouten.
 * Gedeelde logica voor /acf/validate/{id} en /acf/validate/all.
 *
 * @param int|string $group_id Post-ID, of de group key bij een groep uit Local JSON/PHP.
 * @return array{ fields: array, issues: array }
 */
function aspera_validate_acf_group( $group_id ): array {
    $fields = acf_get_fields( $group_id );
    if ( ! $fields ) return [ 'fields' => [], 'issues' => [] ];
    $flat = aspera_flatten_acf_fields( $fields );

    // Bedient deze group precies één pagina? Dan is een leeg veld nergens anders in gebruik.
    // Alleen voor groepen uit de database: in Local JSON (maatwerkthema) is een leeg veld
    // doorgaans een optioneel veld, geen achterblijver.
    $single_post_id = is_int( $group_id ) ? aspera_acf_group_single_post( $group_id ) : null;

    $all_keys = [];
    foreach ( $flat as $item ) {
        // __key: oorspronkelijke key van een veld dat via een clone-veld binnenkomt
        foreach ( [ 'key', '__key' ] as $k ) {
            if ( ! empty( $item['field'][ $k ] ) ) $all_keys[] = $item['field'][ $k ];
        }
    }

    $issues = [];

    foreach ( $flat as $item ) {
        $f          = $item['field'];
        $path_label = $item['path'] . ( ( $f['label'] ?? '' ) !== '' ? $f['label'] : ( $f['name'] ?? '' ) );
        $path_name  = $item['path'] . ( $f['name'] ?? '' );
        $name = $f['name'] ?? '';
        $key  = $f['key']  ?? '';
        $type = $f['type'] ?? '';

        // Ontbrekende naam — tab, accordion en message zijn by design naamloos
        if ( ! in_array( $type, [ 'tab', 'accordion', 'message' ], true ) && empty( $name ) ) {
            $issues[] = [
                'type'  => 'missing_name',
                'key'   => $key,
                'label' => $path_label,
            ];
        }

        // Gebroken conditional logic references
        if ( ! empty( $f['conditional_logic'] ) && is_array( $f['conditional_logic'] ) ) {
            foreach ( $f['conditional_logic'] as $group ) {
                foreach ( $group as $rule ) {
                    if ( ! empty( $rule['field'] ) && ! in_array( $rule['field'], $all_keys, true ) ) {
                        $issues[] = [
                            'type'        => 'broken_conditional_reference',
                            'field_name'  => $path_name,
                            'field_key'   => $key,
                            'missing_ref' => $rule['field'],
                        ];
                    }
                }
            }
        }

        // Gemengde choice key types (int én string)
        if ( ! empty( $f['choices'] ) && is_array( $f['choices'] ) ) {
            $has_int    = false;
            $has_string = false;
            foreach ( array_keys( $f['choices'] ) as $choice_key ) {
                if ( is_int( $choice_key ) ) $has_int    = true;
                else                          $has_string = true;
            }
            if ( $has_int && $has_string ) {
                $issues[] = [
                    'type'    => 'mixed_choice_key_types',
                    'field'   => $path_name,
                    'choices' => array_keys( $f['choices'] ),
                ];
            }
        }

        // WYSIWYG veld met media upload buttons ingeschakeld
        if ( $type === 'wysiwyg' && (int) ( $f['media_upload'] ?? 1 ) !== 0 ) {
            $issues[] = [
                'type'        => 'wysiwyg_media_upload_enabled',
                'field_label' => $path_label,
                'field_slug'  => $name,
                'field_key'   => $key,
            ];
        }

        // page_link veld zonder allow_null — standaard moet "Sta null toe" aanstaan
        if ( $type === 'page_link' && (int) ( $f['allow_null'] ?? 0 ) !== 1 ) {
            $issues[] = [
                'type'        => 'page_link_missing_allow_null',
                'field_label' => $path_label,
                'field_slug'  => $name,
                'field_key'   => $key,
            ];
        }

        // Leeg veld in een group die maar één pagina bedient: aannemelijk deprecated.
        // tab, accordion, message, group en clone dragen zelf geen waarde en zijn dus
        // altijd "leeg". In een groepsveld telt de samengestelde meta_key; velden in een
        // repeater of flexible content (meta_key null) blijven buiten deze controle.
        if (
            $single_post_id !== null
            && $name !== ''
            && $item['meta_key'] !== null
            && ! in_array( $type, [ 'tab', 'accordion', 'message', 'group', 'clone' ], true )
            && aspera_acf_value_is_empty( get_post_meta( $single_post_id, $item['meta_key'], true ) )
        ) {
            $issues[] = [
                'type'        => 'unused_acf_field',
                'field_label' => $path_label,
                'field_slug'  => $name,
                'field_key'   => $key,
                'post_id'     => $single_post_id,
            ];
        }
    }

    return [ 'fields' => $fields, 'issues' => $issues, 'checked_count' => count( $flat ) ];
}

/**
 * Geheime sleutel ophalen — eerst constant in wp-config.php, anders DB-option.
 * Constant zetten: define( 'ASPERA_SECRET_KEY', '...' ); in wp-config.php.
 * Voorkomt dat een DB-leak directe API-toegang geeft.
 */
function aspera_get_secret_key(): string {
    if ( defined( 'ASPERA_SECRET_KEY' ) && ASPERA_SECRET_KEY ) {
        return (string) ASPERA_SECRET_KEY;
    }
    return (string) get_option( 'aspera_secret_key', '' );
}

/**
 * Mapt een audit-categorie naar de bijbehorende REST-endpoint die opnieuw
 * gecheckt kan worden voor een single-violation re-validatie.
 * Categorieën zonder dedicated endpoint (wp_settings, theme_check) returnen null.
 */
function aspera_get_endpoint_for_category( string $cat ): ?string {
    $map = [
        'plugins'          => 'plugins/validate',
        'cpt'              => 'cpt/validate',
        'db_tables'        => 'db/tables/validate',
        'nav'              => 'nav/validate',
        'taxonomy'         => 'taxonomy/validate',
        'acf_fields'       => 'acf/validate/all',
        'meta_orphaned'    => 'meta/validate',
        'options_orphaned' => 'options/validate',
        'cache'            => 'cache/validate',
    ];
    return $map[ $cat ] ?? null;
}

/**
 * Doorzoekt recursief de response van een validate-endpoint naar een
 * specifieke {rule, post_id} combinatie. Draagt context_post_id mee
 * vanuit wrapper-arrays (bv. forms-loop) zodat post_id niet altijd in
 * dezelfde node hoeft te zitten als rule.
 */
function aspera_walk_for_violation( $data, string $rule, $target_post_id, $context_post_id = null ): bool {
    if ( ! is_array( $data ) ) return false;
    if ( isset( $data['post_id'] ) && ( is_int( $data['post_id'] ) || ctype_digit( (string) $data['post_id'] ) ) ) {
        $context_post_id = $data['post_id'];
    }
    if ( ( $data['rule'] ?? null ) === $rule ) {
        $local_pid = $data['post_id'] ?? $context_post_id;
        if ( $target_post_id === null || $target_post_id === '' || (string) $local_pid === (string) $target_post_id ) {
            return true;
        }
    }
    foreach ( $data as $v ) {
        if ( is_array( $v ) && aspera_walk_for_violation( $v, $rule, $target_post_id, $context_post_id ) ) return true;
    }
    return false;
}

/**
 * Bereken delta tussen huidige summary en voorgaande snapshot.
 * Returnt array met: prev_date, total_diff, severity_diffs, score_diff, category_diffs.
 * Returnt null als er geen historie is.
 */
/**
 * Vertaalt een health-score (0-100) naar een level met titel, kleur, narratief
 * en risico-regel. Wordt zowel in de admin-UI als in de PDF-export gebruikt.
 *
 * Levels:
 *   100        — Perfect          (groen donker)
 *   80–99      — Bijna perfect    (groen)
 *   55–79      — Okay             (geel)
 *   40–54      — Dringend         (oranje)
 *   30–39      — Kritiek          (rood)
 *   0–29       — Zeer kritiek     (donkerrood)
 */
function aspera_score_level( int $score ): array {
    if ( $score >= 100 ) {
        return [
            'key'       => 'perfect',
            'title'     => 'Perfect',
            'color'     => '#0a5d22',
            'bg'        => '#dff5e6',
            'border'    => '#7dc89a',
            'narrative' => 'Deze website is volledig opgebouwd volgens de huidige standaarden van WordPress en het framework.',
            'risk'      => 'Lage onderhoudslast; klaar voor toekomstige WordPress-updates.',
        ];
    }
    if ( $score >= 80 ) {
        return [
            'key'       => 'almost-perfect',
            'title'     => 'Bijna perfect',
            'color'     => '#1f7a36',
            'bg'        => '#eaf7ee',
            'border'    => '#a7d8b3',
            'narrative' => 'Deze website voldoet goed aan de huidige standaarden van WordPress en het framework, maar er is ruimte voor verbetering.',
            'risk'      => 'Lage onderhoudslast; klaar voor toekomstige WordPress-updates.',
        ];
    }
    if ( $score >= 55 ) {
        return [
            'key'       => 'okay',
            'title'     => 'Okay',
            'color'     => '#7a5a00',
            'bg'        => '#fcf2d9',
            'border'    => '#ecd58a',
            'narrative' => 'De website kan stabiel draaien, maar is kandidaat voor een overhaul.',
            'risk'      => 'Verhoogd risico op visuele afwijkingen bij thema- of plugin-updates.',
        ];
    }
    if ( $score >= 40 ) {
        return [
            'key'       => 'urgent',
            'title'     => 'Dringend',
            'color'     => '#9c4a00',
            'bg'        => '#fdebd3',
            'border'    => '#f0b878',
            'narrative' => 'De website is dringend toe aan een overhaul om de werking te blijven garanderen.',
            'risk'      => 'Reëel risico op uitval bij eerstvolgende grote update.',
        ];
    }
    if ( $score >= 30 ) {
        return [
            'key'       => 'critical',
            'title'     => 'Kritiek',
            'color'     => '#a31c1f',
            'bg'        => '#fbe5e6',
            'border'    => '#e8a5a7',
            'narrative' => 'De website is in kritieke toestand. Een update is onmiddellijk noodzakelijk.',
            'risk'      => 'Acute kans op stuk-gaande functionaliteit; updates worden onveilig.',
        ];
    }
    return [
        'key'       => 'severe',
        'title'     => 'Zeer kritiek',
        'color'     => '#660607',
        'bg'        => '#f5cfd1',
        'border'    => '#c98083',
        'narrative' => 'De website is in zeer kritieke toestand. Onmiddellijk actie ondernemen.',
        'risk'      => 'Acute kans op stuk-gaande functionaliteit; updates worden onveilig.',
    ];
}

function aspera_get_audit_delta( array $current ): ?array {
    $history = get_option( 'aspera_audit_history', [] );
    if ( ! is_array( $history ) || empty( $history ) ) return null;
    $last = end( $history );
    if ( ! is_array( $last ) || empty( $last['summary'] ) ) return null;
    $prev = json_decode( $last['summary'], true );
    if ( ! is_array( $prev ) ) return null;

    $cur_total = (int) ( $current['total_violations'] ?? 0 );
    $pre_total = (int) ( $prev['total_violations'] ?? 0 );
    $cur_score = (int) ( $current['score'] ?? 0 );
    $pre_score = (int) ( $prev['score'] ?? 0 );

    $sev_diffs = [];
    foreach ( [ 'critical', 'error', 'warning', 'observation' ] as $s ) {
        $sev_diffs[ $s ] = (int) ( $current['severity_counts'][ $s ] ?? 0 ) - (int) ( $prev['severity_counts'][ $s ] ?? 0 );
    }

    $cat_diffs = [];
    $all_cats  = array_unique( array_merge(
        array_keys( $current['category_scores'] ?? [] ),
        array_keys( $prev['category_scores'] ?? [] )
    ) );
    foreach ( $all_cats as $c ) {
        $cur_v = (int) ( $current['category_scores'][ $c ]['violation_count'] ?? 0 );
        $pre_v = (int) ( $prev['category_scores'][ $c ]['violation_count'] ?? 0 );
        $diff  = $cur_v - $pre_v;
        if ( $diff !== 0 ) $cat_diffs[ $c ] = $diff;
    }

    return [
        'prev_date'      => $last['date'] ?? null,
        'total_diff'     => $cur_total - $pre_total,
        'score_diff'     => $cur_score - $pre_score,
        'severity_diffs' => $sev_diffs,
        'category_diffs' => $cat_diffs,
    ];
}

/**
 * Verifieert de geheime sleutel op elk REST-verzoek.
 * Sleutel wordt meegegeven als query-parameter: ?aspera_key=...
 */
function aspera_check_key( WP_REST_Request $req ): true|WP_Error {
    $stored = aspera_get_secret_key();
    if ( empty( $stored ) ) {
        return new WP_Error( 'no_key', 'Aspera secret key niet geconfigureerd.', [ 'status' => 500 ] );
    }
    // Voorkeur: header X-Aspera-Key of Authorization: Bearer.
    // Fallback: querystring/body-param aspera_key (backward compatible).
    $provided = (string) ( $req->get_header( 'x-aspera-key' ) ?? '' );
    if ( $provided === '' ) {
        $auth = (string) ( $req->get_header( 'authorization' ) ?? '' );
        if ( $auth !== '' && stripos( $auth, 'Bearer ' ) === 0 ) {
            $provided = trim( substr( $auth, 7 ) );
        }
    }
    if ( $provided === '' ) {
        $provided = (string) ( $req->get_param( 'aspera_key' ) ?? '' );
    }
    if ( ! hash_equals( $stored, $provided ) ) {
        // Alternatief: kortlevend, read-only sessietoken uit AsperAi → Dashboard.
        if ( aspera_session_token_valid( $provided, $req->get_method() ) ) {
            return true;
        }
        return new WP_Error( 'unauthorized', 'Ongeldige of ontbrekende aspera_key.', [ 'status' => 401 ] );
    }
    return true;
}

// ── Sessietoken ──────────────────────────────────────────────────────────────
// Kortlevend (1 uur), read-only alternatief voor de secret key, bedoeld om aan
// een AI-sessie door te geven zonder de blijvende key te delen. Alleen de hash
// staat in de database; het token zelf wordt eenmalig getoond na aanmaken.
// Het token geldt uitsluitend voor GET/HEAD, dus nooit voor fix-acties.

const ASPERA_SESSION_TOKEN_OPTION = 'aspera_session_token';
const ASPERA_SESSION_TOKEN_TTL    = HOUR_IN_SECONDS;

function aspera_session_token_valid( string $provided, string $method ): bool {
    if ( $provided === '' || ! in_array( strtoupper( $method ), [ 'GET', 'HEAD' ], true ) ) {
        return false;
    }
    $data = get_option( ASPERA_SESSION_TOKEN_OPTION );
    if ( ! is_array( $data ) || empty( $data['hash'] ) || empty( $data['expires'] ) ) {
        return false;
    }
    if ( time() > (int) $data['expires'] ) {
        delete_option( ASPERA_SESSION_TOKEN_OPTION );
        return false;
    }
    return hash_equals( (string) $data['hash'], hash( 'sha256', $provided ) );
}

add_action( 'admin_post_aspera_session_token_create', function () {
    if ( ! aspera_user_is_administrator() ) wp_die( 'Geen toegang.', 403 );
    check_admin_referer( 'aspera_session_token' );
    $token = wp_generate_password( 40, false );
    update_option( ASPERA_SESSION_TOKEN_OPTION, [
        'hash'    => hash( 'sha256', $token ),
        'expires' => time() + ASPERA_SESSION_TOKEN_TTL,
    ], false );
    set_transient( 'aspera_session_token_show_' . get_current_user_id(), $token, 300 );
    wp_safe_redirect( admin_url( 'admin.php?page=' . ASPERA_ADMIN_PAGE_SLUG ) );
    exit;
} );

add_action( 'admin_post_aspera_session_token_revoke', function () {
    if ( ! aspera_user_is_administrator() ) wp_die( 'Geen toegang.', 403 );
    check_admin_referer( 'aspera_session_token' );
    delete_option( ASPERA_SESSION_TOKEN_OPTION );
    wp_safe_redirect( admin_url( 'admin.php?page=' . ASPERA_ADMIN_PAGE_SLUG ) );
    exit;
} );

function aspera_session_token_render(): void {
    $uid   = get_current_user_id();
    $shown = get_transient( 'aspera_session_token_show_' . $uid );
    if ( $shown ) delete_transient( 'aspera_session_token_show_' . $uid );
    $data   = get_option( ASPERA_SESSION_TOKEN_OPTION );
    $active = is_array( $data ) && ! empty( $data['expires'] ) && time() <= (int) $data['expires'];
    echo '<div class="card" style="max-width:none;margin-top:16px"><h2>Sessietoken voor AI-sessie</h2>';
    echo '<p class="description">Kortlevend (1 uur), alleen lezen (GET). Geef dit token door in plaats van de secret key. Verstuur als header <code>X-Aspera-Key</code>.</p>';
    if ( $shown ) {
        echo '<p>Token (wordt maar één keer getoond):</p><p><input type="text" readonly class="large-text code" onclick="this.select()" value="' . esc_attr( $shown ) . '"></p>';
    }
    if ( $active ) {
        echo '<p>Actief tot ' . esc_html( wp_date( 'H:i', (int) $data['expires'] ) ) . '.</p>';
    }
    $action = esc_url( admin_url( 'admin-post.php' ) );
    echo '<form method="post" action="' . $action . '" style="display:inline-block;margin-right:8px">';
    echo '<input type="hidden" name="action" value="aspera_session_token_create">';
    wp_nonce_field( 'aspera_session_token' );
    echo '<button type="submit" class="button button-primary">' . ( $active ? 'Nieuw token genereren' : 'Sessietoken genereren' ) . '</button></form>';
    if ( $active ) {
        echo '<form method="post" action="' . $action . '" style="display:inline-block">';
        echo '<input type="hidden" name="action" value="aspera_session_token_revoke">';
        wp_nonce_field( 'aspera_session_token' );
        echo '<button type="submit" class="button">Intrekken</button></form>';
    }
    echo '</div>';
}

/**
 * Genereert het site-paspoort: een snapshot van field groups, custom post types en option pages.
 */
function aspera_generate_passport(): array {
    global $wpdb;

    $field_groups = [];
    if ( function_exists( 'acf_get_field_groups' ) ) {
        foreach ( acf_get_field_groups() as $group ) {
            $fields         = acf_get_fields( $group['key'] );
            $field_groups[] = [
                'id'          => $group['ID'],
                'title'       => $group['title'],
                'field_count' => $fields ? count( $fields ) : 0,
            ];
        }
    }

    $exclude = [ 'acf-field-group', 'acf-field', 'acf-ui-options-page', 'attachment' ];
    $cpts    = array_values( array_diff(
        array_keys( get_post_types( [ '_builtin' => false, 'public' => true ] ) ),
        $exclude
    ) );

    $option_pages = [];
    if ( function_exists( 'acf_get_options_pages' ) ) {
        foreach ( (array) acf_get_options_pages() as $slug => $page ) {
            $option_pages[] = [ 'slug' => $slug, 'title' => $page['page_title'] ?? $slug ];
        }
    }

    return [
        'format_version'     => 2,
        'generated_at'       => current_time( 'Y-m-d H:i:s' ),
        'site_url'           => get_option( 'siteurl' ),
        'table_prefix'       => $wpdb->prefix,
        'field_groups'       => $field_groups,
        'custom_post_types'  => $cpts,
        'option_pages'       => $option_pages,
    ];
}

// Stale-vlag zetten bij relevante wijzigingen — autoload: no om geen paginabelasting te veroorzaken
add_action( 'save_post', function ( int $post_id, WP_Post $post ) {
    if ( defined( 'DOING_AUTOSAVE' ) && DOING_AUTOSAVE ) return;
    static $watch = [ 'acf-field-group', 'acf-ui-options-page' ];
    if ( in_array( $post->post_type, $watch, true ) ) {
        update_option( 'aspera_passport_stale', '1', false );
    }
}, 10, 2 );

add_action( 'before_delete_post', function ( int $post_id ) {
    static $watch = [ 'acf-field-group', 'acf-ui-options-page' ];
    $type = get_post_type( $post_id );
    if ( $type && in_array( $type, $watch, true ) ) {
        update_option( 'aspera_passport_stale', '1', false );
    }
} );

// ── Site Health integratie ─────────────────────────────────────────────────
// Toont de Aspera audit score in WP Admin → Hulpmiddelen → Site Health.
// Leest de snapshot uit wp_options (gezet door /site/audit) — geen extra REST call.
add_filter( 'site_status_tests', function ( array $tests ): array {
    $tests['direct']['aspera_audit'] = [
        'label' => 'Aspera Site Audit',
        'test'  => 'aspera_site_health_test',
    ];
    return $tests;
} );

function aspera_site_health_test(): array {
    $score   = get_option( 'aspera_audit_score' );
    $date    = get_option( 'aspera_audit_date' );
    $summary = get_option( 'aspera_audit_summary' );

    // Nog geen audit gedraaid
    if ( $score === false || $date === false ) {
        return [
            'label'       => 'Aspera Audit: nog niet uitgevoerd',
            'status'      => 'recommended',
            'badge'       => [ 'label' => 'Aspera', 'color' => 'orange' ],
            'description' => '<p>Er is nog geen Aspera site-audit uitgevoerd. Roep <code>/wp-json/aspera/v1/site/audit</code> aan om de eerste audit te starten.</p>',
            'test'        => 'aspera_audit',
        ];
    }

    $score   = (int) $score;
    $data    = is_string( $summary ) ? json_decode( $summary, true ) : [];
    $counts  = $data['severity_counts'] ?? [];
    $cat_scores = $data['category_scores'] ?? [];

    // Status en kleur op basis van stoplicht
    if ( $score >= 80 ) {
        $status = 'good';
        $color  = 'green';
        $emoji  = '';
    } elseif ( $score >= 50 ) {
        $status = 'recommended';
        $color  = 'orange';
        $emoji  = '';
    } else {
        $status = 'critical';
        $color  = 'red';
        $emoji  = '';
    }

    // Categorie-overzicht opbouwen
    $cat_labels = [
        'plugins'       => 'Plugins',
        'cpt'           => 'Custom Post Types',
        'db_tables'     => 'Database Tabellen',
        'options_orphaned' => 'Verweesde Options',
        'theme_check'   => 'Thema\'s',
        'wp_settings'   => 'WP Core configuratie',
        'cache'         => 'Cache',
        'smtp'          => 'SMTP',
        'security'      => 'Beveiliging',
    ];

    $rows = '';
    foreach ( $cat_scores as $key => $cs ) {
        $label      = $cat_labels[ $key ] ?? $key;
        $v_count    = $cs['violation_count'] ?? 0;
        $deductions = $cs['deductions'] ?? 0;
        $cap        = $cs['cap'] ?? 0;
        $row_status = $v_count === 0 ? 'ok' : $deductions . '/' . $cap . ' aftrek';
        $rows      .= '<tr><td>' . esc_html( $label ) . '</td><td>' . $v_count . '</td><td>' . esc_html( $row_status ) . '</td></tr>';
    }

    $critical = $counts['critical'] ?? 0;
    $error    = $counts['error'] ?? 0;
    $warning  = $counts['warning'] ?? 0;
    $total    = $data['total_violations'] ?? 0;

    $severity_line = '';
    if ( $total > 0 ) {
        $parts = [];
        if ( $critical > 0 ) $parts[] = $critical . ' critical';
        if ( $error > 0 )    $parts[] = $error . ' error';
        if ( $warning > 0 )  $parts[] = $warning . ' warning';
        $severity_line = '<p><strong>Verdeling:</strong> ' . implode( ', ', $parts ) . '</p>';
    }

    $description = '<p><strong>Health score: ' . $score . '/100</strong> — '
        . $total . ' violation' . ( $total !== 1 ? 's' : '' ) . ' gevonden.</p>'
        . $severity_line
        . '<table class="widefat striped"><thead><tr><th>Categorie</th><th>Violations</th><th>Status</th></tr></thead><tbody>'
        . $rows
        . '</tbody></table>'
        . '<p><small>Laatste audit: ' . esc_html( $date ) . '</small></p>';

    return [
        'label'       => 'Aspera Audit: ' . $score . '/100',
        'status'      => $status,
        'badge'       => [ 'label' => 'Aspera', 'color' => $color ],
        'description' => $description,
        'test'        => 'aspera_audit',
    ];
}

// ── Dashboard Widget ──────────────────────────────────────────────────────────
// Toont de Aspera audit snapshot in WP Dashboard — alleen zichtbaar voor Administrators.
// Leest opgeslagen snapshots uit wp_options; refresh via AJAX triggert /site/audit opnieuw.

function aspera_user_is_administrator(): bool {
    $user = wp_get_current_user();
    return in_array( 'administrator', (array) $user->roles, true );
}

/**
 * Slug van de admin-pagina. Eén bron van waarheid voor menu, links en screen-id.
 */
const ASPERA_ADMIN_PAGE_SLUG = 'aspera-analysis-api';

/**
 * URL naar het Aspera-dashboard. Top-level menu, dus admin.php (niet tools.php).
 */
function aspera_admin_page_url(): string {
    return admin_url( 'admin.php?page=' . ASPERA_ADMIN_PAGE_SLUG );
}

// Top-level menu-item, onderaan het adminmenu (positie 100.7 om botsing met
// andere plugins op exact 100 te voorkomen). Submenu: Dashboard + Checklist.
add_action( 'admin_menu', function () {
    if ( ! aspera_user_is_administrator() ) return;
    add_menu_page(
        'AsperAi Site Tools',
        'AsperAi',
        'manage_options',
        ASPERA_ADMIN_PAGE_SLUG,
        'aspera_admin_page_render',
        'dashicons-rest-api',
        100.7
    );
    // Zelfde slug als de parent: hernoemt het eerste submenu-item naar "Dashboard".
    add_submenu_page(
        ASPERA_ADMIN_PAGE_SLUG,
        'AsperAi Site Tools',
        'Dashboard',
        'manage_options',
        ASPERA_ADMIN_PAGE_SLUG,
        'aspera_admin_page_render'
    );
    $hook = add_submenu_page(
        ASPERA_ADMIN_PAGE_SLUG,
        'AsperAi Lanceer-checklist',
        'Checklist',
        'manage_options',
        ASPERA_CHECKLIST_PAGE_SLUG,
        'aspera_checklist_page_render'
    );
    if ( $hook ) {
        $GLOBALS['aspera_checklist_hook'] = $hook;
    }
} );

add_action( 'admin_head', function () {
    $screen = get_current_screen();
    if ( ! $screen ) return;
    $own = [ 'toplevel_page_' . ASPERA_ADMIN_PAGE_SLUG ];
    if ( ! empty( $GLOBALS['aspera_checklist_hook'] ) ) {
        $own[] = $GLOBALS['aspera_checklist_hook'];
    }
    if ( in_array( $screen->id, $own, true ) ) {
        remove_all_actions( 'admin_notices' );
        remove_all_actions( 'all_admin_notices' );
    }
} );

// ── Snelkoppelingen: plugin-lijst en admin bar ───────────────────────────────

// "Dashboard"-link naast Deactivate op de plugins-pagina.
add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), function ( array $links ): array {
    if ( ! current_user_can( 'manage_options' ) ) return $links;
    array_unshift(
        $links,
        '<a href="' . esc_url( aspera_admin_page_url() ) . '">Dashboard</a>'
    );
    return $links;
} );

// Item in de WP-toolbar, ook zichtbaar op de front-end voor administrators.
add_action( 'admin_bar_menu', function ( $wp_admin_bar ) {
    if ( ! aspera_user_is_administrator() ) return;
    $wp_admin_bar->add_node( [
        'id'    => 'aspera-site-tools',
        'title' => 'AsperAi',
        'href'  => aspera_admin_page_url(),
        'meta'  => [ 'title' => 'AsperAi Site Tools: audit-dashboard' ],
    ] );
}, 100 );

function aspera_admin_page_render(): void {
    echo '<div class="wrap" id="aspera-audit-page">';
    echo '<h1>AsperAi Site Tools</h1>';
    echo '<p class="description">Diagnostisch hulpmiddel voor WordPress-sites</p>';
    aspera_pagespeed_render();
    aspera_monitor_render();
    aspera_dashboard_widget_render();
    aspera_session_token_render();
    aspera_admin_page_pdf_export();
    echo '</div>';
}

// ── Laadsnelheid (Lighthouse via PageSpeed Insights) ─────────────────────────
// Na een klik vraagt de browser van de beheerder de score rechtstreeks op bij
// Google. Daarnaast meet WP-cron één keer per week (zie Monitor hieronder).
// Niets op de voorkant. Telt niet mee in de health score, omdat
// Lighthouse-scores per meting schommelen.
// De repo is openbaar: de API-sleutel staat per site in een option (of in de
// constant ASPERA_PAGESPEED_KEY), nooit in deze code.

const ASPERA_PAGESPEED_OPTION     = 'aspera_pagespeed';
const ASPERA_PAGESPEED_KEY_OPTION = 'aspera_pagespeed_key';

function aspera_pagespeed_key(): string {
    if ( defined( 'ASPERA_PAGESPEED_KEY' ) && ASPERA_PAGESPEED_KEY ) {
        return (string) ASPERA_PAGESPEED_KEY;
    }
    return (string) get_option( ASPERA_PAGESPEED_KEY_OPTION, '' );
}

/**
 * Opgeslagen scores. Na een domeinwissel (dev naar live) vervallen ze vanzelf,
 * omdat de gemeten URL dan niet meer de homepage is.
 */
function aspera_pagespeed_scores(): array {
    $raw = get_option( ASPERA_PAGESPEED_OPTION, [] );
    if ( ! is_array( $raw ) || ( $raw['url'] ?? '' ) !== home_url( '/' ) ) return [];
    return $raw;
}

/**
 * Bewaart een score en geeft het tijdstip terug.
 */
function aspera_pagespeed_store( string $strategy, int $score ): int {
    $now               = time();
    $data              = aspera_pagespeed_scores();
    $data['url']       = home_url( '/' );
    $data[ $strategy ] = [ 'score' => $score, 'time' => $now ];
    update_option( ASPERA_PAGESPEED_OPTION, $data, false );
    return $now;
}

/**
 * Kleur bij een score, volgens de grenzen van Lighthouse zelf (90 en 50).
 */
function aspera_pagespeed_color( ?int $score ): string {
    if ( $score === null ) return '#72777c';
    if ( $score >= 90 ) return '#00a32a';
    return $score >= 50 ? '#dba617' : '#d63638';
}

function aspera_pagespeed_date( int $timestamp ): string {
    return $timestamp > 0 ? (string) wp_date( 'd-m-Y H:i', $timestamp ) : 'Nog niet gemeten';
}

add_action( 'wp_ajax_aspera_pagespeed_save', function () {
    if ( ! aspera_user_is_administrator() ) {
        wp_send_json_error( 'Onvoldoende rechten.' );
    }
    check_ajax_referer( 'aspera_pagespeed', 'nonce' );

    $strategy = sanitize_key( wp_unslash( $_POST['strategy'] ?? '' ) );
    $score    = filter_var( wp_unslash( $_POST['score'] ?? '' ), FILTER_VALIDATE_INT, [
        'options' => [ 'min_range' => 0, 'max_range' => 100 ],
    ] );
    if ( ! in_array( $strategy, [ 'mobile', 'desktop' ], true ) || $score === false ) {
        wp_send_json_error( 'Ongeldige score.' );
    }

    $now = aspera_pagespeed_store( $strategy, $score );
    aspera_monitor_report_soon();

    wp_send_json_success( [
        'score' => $score,
        'color' => aspera_pagespeed_color( $score ),
        'date'  => aspera_pagespeed_date( $now ),
    ] );
} );

add_action( 'admin_post_aspera_pagespeed_key', function () {
    if ( ! aspera_user_is_administrator() ) wp_die( 'Geen toegang.', 403 );
    check_admin_referer( 'aspera_pagespeed_key' );
    $key = trim( sanitize_text_field( wp_unslash( $_POST['pagespeed_key'] ?? '' ) ) );
    if ( preg_match( '/^[A-Za-z0-9_\-.]{20,200}$/', $key ) ) {
        update_option( ASPERA_PAGESPEED_KEY_OPTION, $key, false );
    }
    wp_safe_redirect( aspera_admin_page_url() );
    exit;
} );

function aspera_pagespeed_render(): void {
    $key    = aspera_pagespeed_key();
    $scores = aspera_pagespeed_scores();

    echo '<div class="card" id="aspera-pagespeed" style="max-width:none;margin:12px 0 16px;padding:12px 22px;">';
    echo '<div style="display:flex;align-items:center;gap:32px;flex-wrap:wrap;">';
    echo '<strong>Laadsnelheid homepage</strong>';
    foreach ( [ 'mobile' => 'Mobiel', 'desktop' => 'Desktop' ] as $strategy => $label ) {
        $score = isset( $scores[ $strategy ]['score'] ) ? (int) $scores[ $strategy ]['score'] : null;
        echo '<div data-strategy="' . esc_attr( $strategy ) . '" style="display:flex;align-items:center;gap:10px;">';
        echo '<span class="aspera-ps-score" style="font-size:2.2em;font-weight:800;line-height:1;color:' . esc_attr( aspera_pagespeed_color( $score ) ) . ';">' . esc_html( $score === null ? '?' : (string) $score ) . '</span>';
        echo '<span><strong>' . esc_html( $label ) . '</strong><br><small class="aspera-ps-date" style="color:#72777c;">' . esc_html( aspera_pagespeed_date( (int) ( $scores[ $strategy ]['time'] ?? 0 ) ) ) . '</small></span>';
        echo '</div>';
    }
    if ( $key !== '' ) {
        echo '<button type="button" class="button button-secondary" id="aspera-pagespeed-btn" style="margin-left:auto;">&#x21BA;&ensp;Snelheid meten</button>';
    }
    echo '</div>';
    echo '<p id="aspera-pagespeed-status" role="status" style="margin:8px 0 0;font-size:12px;color:#72777c;white-space:pre-line;"></p>';

    if ( ! defined( 'ASPERA_PAGESPEED_KEY' ) || ! ASPERA_PAGESPEED_KEY ) {
        echo '<details' . ( $key === '' ? ' open' : '' ) . '><summary style="cursor:pointer;font-size:12px;color:#72777c;">API-sleutel ' . ( $key === '' ? 'instellen' : 'wijzigen' ) . '</summary>';
        echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin-top:8px;">';
        echo '<input type="hidden" name="action" value="aspera_pagespeed_key">';
        wp_nonce_field( 'aspera_pagespeed_key' );
        echo '<input type="password" name="pagespeed_key" class="regular-text" autocomplete="new-password" required aria-label="PageSpeed API-sleutel" placeholder="PageSpeed API-sleutel"> ';
        echo '<button type="submit" class="button">Opslaan</button></form></details>';
    }
    echo '</div>';

    if ( $key === '' ) return;

    $config = [
        'key'   => $key,
        'url'   => home_url( '/' ),
        'ajax'  => admin_url( 'admin-ajax.php' ),
        'nonce' => wp_create_nonce( 'aspera_pagespeed' ),
    ];
    ?>
    <style>@media print { #aspera-pagespeed-btn, #aspera-pagespeed-status, #aspera-pagespeed details { display:none !important; } }</style>
    <script>
    (function () {
        var cfg    = <?php echo wp_json_encode( $config, JSON_HEX_TAG | JSON_HEX_AMP ); ?>;
        var box    = document.getElementById('aspera-pagespeed');
        var btn    = document.getElementById('aspera-pagespeed-btn');
        var status = document.getElementById('aspera-pagespeed-status');
        var labels = { mobile: 'Mobiel', desktop: 'Desktop' };

        async function fetchScore(strategy) {
            var query = new URLSearchParams({
                url: cfg.url, strategy: strategy, category: 'performance', key: cfg.key,
                fields: 'lighthouseResult(categories/performance/score,runtimeError)'
            });
            var ctrl  = new AbortController();
            var timer = setTimeout(function () { ctrl.abort(); }, 120000);
            var data;
            try {
                var res = await fetch('https://www.googleapis.com/pagespeedonline/v5/runPagespeed?' + query, {
                    signal: ctrl.signal, credentials: 'omit', referrerPolicy: 'no-referrer'
                });
                data = await res.json();
            } catch (e) {
                throw new Error(ctrl.signal.aborted ? 'geen antwoord van Google binnen 2 minuten.' : 'Google is niet bereikbaar.');
            } finally {
                clearTimeout(timer);
            }
            if (data.error) throw new Error(data.error.message || 'onbekende fout van Google.');
            var lh = data.lighthouseResult || {};
            if (lh.runtimeError && lh.runtimeError.code && lh.runtimeError.code !== 'NO_ERROR') {
                throw new Error(lh.runtimeError.message || lh.runtimeError.code);
            }
            var raw = lh.categories && lh.categories.performance ? lh.categories.performance.score : null;
            if (typeof raw !== 'number') throw new Error('Google gaf geen score terug.');
            return Math.round(raw * 100);
        }

        async function saveScore(strategy, value) {
            var saved;
            try {
                var post = await fetch(cfg.ajax, {
                    method: 'POST', credentials: 'same-origin',
                    body: new URLSearchParams({
                        action: 'aspera_pagespeed_save', nonce: cfg.nonce,
                        strategy: strategy, score: value
                    })
                });
                saved = await post.json();
            } catch (e) {
                saved = null;
            }
            if (!saved || !saved.success) throw new Error('opslaan van de score is mislukt. Herlaad de pagina en probeer het opnieuw.');

            var cell  = box.querySelector('[data-strategy="' + strategy + '"]');
            var score = cell.querySelector('.aspera-ps-score');
            score.textContent = saved.data.score;
            score.style.color = saved.data.color;
            cell.querySelector('.aspera-ps-date').textContent = saved.data.date;
        }

        btn.addEventListener('click', async function () {
            btn.disabled = true;
            status.style.color = '#72777c';
            status.textContent = 'Bezig met meten, dit duurt meestal 15 tot 60 seconden...';
            var errors = [];
            var strategies = ['mobile', 'desktop'];
            var results = await Promise.allSettled(strategies.map(fetchScore));
            // Na elkaar opslaan: gelijktijdige schrijfacties op dezelfde option overschrijven elkaar.
            for (var i = 0; i < strategies.length; i++) {
                try {
                    if (results[i].status === 'rejected') throw results[i].reason;
                    await saveScore(strategies[i], results[i].value);
                } catch (e) {
                    errors.push(labels[strategies[i]] + ': ' + e.message);
                }
            }
            status.style.color = errors.length ? '#d63638' : '#72777c';
            status.textContent = errors.length ? errors.join('\n') : 'Meting voltooid.';
            btn.disabled = false;
        });
    })();
    </script>
    <?php
}

// ── Monitor: dagelijkse melding aan factuur.asperagrafica.nl ─────────────────
// De site meldt zichzelf één keer per dag via WP-cron, op een eigen tijdstip in
// de nacht (afgeleid van het domein), zodat sites op dezelfde server niet
// tegelijk draaien. Lighthouse wordt één keer per week gemeten. Alles loopt in
// WP-cron of op verzoek van de ontvanger, nooit in een paginaweergave.
//
// De repo is openbaar: er staat geen gedeeld geheim in deze code. Elke site maakt
// een eigen token. De ontvanger vraagt bij een onbekend token of domein eerst aan
// het domein zelf of het token klopt (/monitor/verify) en bewaart het daarna.
// Is REST op de site afgeschermd, dan bewijst een tijdelijk tekstbestand in de
// uploads-map dat het domein van deze site is. Dat bevat alleen een hash.
// Uitzetten op een site: define( 'ASPERA_MONITOR', false ); in wp-config.php.

const ASPERA_MONITOR_HUB          = 'factuur.asperagrafica.nl';
const ASPERA_MONITOR_TOKEN_OPTION = 'aspera_monitor_token';
const ASPERA_MONITOR_LAST_OPTION  = 'aspera_monitor_last';
const ASPERA_MONITOR_MAIL_OPTION  = 'aspera_monitor_mail';
const ASPERA_MONITOR_SITE_OPTION  = 'aspera_monitor_site';
const ASPERA_MONITOR_HOOK         = 'aspera_monitor_report';
const ASPERA_LIGHTHOUSE_HOOK      = 'aspera_lighthouse_run';

/**
 * Domein van deze site, zonder www.
 */
function aspera_monitor_host(): string {
    $host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
    return (string) preg_replace( '/^www\./', '', $host );
}

/**
 * Ontwikkelomgevingen en de ontvanger zelf melden zich niet.
 */
function aspera_monitor_enabled(): bool {
    if ( defined( 'ASPERA_MONITOR' ) && ! ASPERA_MONITOR ) return false;
    if ( wp_get_environment_type() === 'local' ) return false;
    $host = aspera_monitor_host();
    return strpos( $host, '.' ) !== false
        && $host !== ASPERA_MONITOR_HUB
        && ! filter_var( $host, FILTER_VALIDATE_IP )
        && ! preg_match( '/(^|\.)aspera-demo\.nl$|\.(local|test|localhost)$/', $host );
}

/**
 * Token van deze site. Hoort bij het domein: een kopie van de database op een
 * ander domein krijgt een eigen token.
 */
function aspera_monitor_token( bool $create = true ): string {
    $data = get_option( ASPERA_MONITOR_TOKEN_OPTION );
    $host = aspera_monitor_host();
    if ( is_array( $data ) && ( $data['host'] ?? '' ) === $host && ! empty( $data['token'] ) ) {
        return (string) $data['token'];
    }
    if ( ! $create ) return '';
    $token = wp_generate_password( 48, false );
    update_option( ASPERA_MONITOR_TOKEN_OPTION, [ 'host' => $host, 'token' => $token ], false );
    return $token;
}

function aspera_monitor_check_token( WP_REST_Request $req ): bool {
    $token = aspera_monitor_token( false );
    return $token !== '' && hash_equals( $token, (string) $req->get_header( 'x-aspera-monitor' ) );
}

/**
 * Wat de ontvanger over deze site weet, of null zolang hij niets teruggemeld
 * heeft. Hoort bij het domein, net als het token.
 *
 * @return array{host:string,supportpakket:bool}|null
 */
function aspera_monitor_site(): ?array {
    $data = get_option( ASPERA_MONITOR_SITE_OPTION );
    return is_array( $data ) && ( $data['host'] ?? '' ) === aspera_monitor_host() ? $data : null;
}

/**
 * Bewaart het blok 'site' van de ontvanger. Een oudere ontvanger stuurt het niet
 * mee; dan blijft de laatst bekende stand staan.
 *
 * @param mixed $site Blok uit het antwoord of het verzoek.
 */
function aspera_monitor_site_store( $site ): void {
    if ( ! is_array( $site ) || ! isset( $site['supportpakket'] ) ) return;
    update_option( ASPERA_MONITOR_SITE_OPTION, [
        'host'          => aspera_monitor_host(),
        'supportpakket' => (bool) $site['supportpakket'],
    ], false );
}

/**
 * Stand van de checklist zoals die in de melding gaat.
 */
function aspera_monitor_checklist(): array {
    $state    = aspera_checklist_state();
    $progress = aspera_checklist_progress( $state );
    return [
        'saved'    => $state['saved_at'] !== '',
        'pct'      => $progress['pct'],
        'done'     => $progress['done'],
        'relevant' => $progress['relevant'],
    ];
}

/**
 * Beschikbare updates. Leest wat WordPress zelf al ophaalt en vraagt alleen
 * opnieuw op als dat ouder is dan $max_age, standaard een halve dag.
 */
function aspera_monitor_updates( int $max_age = 12 * HOUR_IN_SECONDS ): array {
    if ( ! function_exists( 'get_plugins' ) ) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $fresh = static fn( $t ): bool => is_object( $t ) && (int) ( $t->last_checked ?? 0 ) > time() - $max_age;

    $current = get_site_transient( 'update_plugins' );
    if ( ! $fresh( $current ) ) {
        // WordPress slaat een controle over als de vorige kort geleden was. Alleen het tijdstip wissen, niet
        // de lijst: is wordpress.org even niet bereikbaar, dan blijft de laatst bekende stand staan.
        if ( is_object( $current ) ) {
            $current->last_checked = 0;
            set_site_transient( 'update_plugins', $current );
        }
        wp_update_plugins();
    }
    if ( ! $fresh( get_site_transient( 'update_core' ) ) ) wp_version_check( [], true );

    $installed = get_plugins();
    $list      = [];
    $transient = get_site_transient( 'update_plugins' );
    foreach ( (array) ( $transient->response ?? [] ) as $file => $update ) {
        $new = (string) ( is_object( $update ) ? ( $update->new_version ?? '' ) : ( $update['new_version'] ?? '' ) );
        if ( ! isset( $installed[ $file ] ) || $new === '' || version_compare( $new, (string) $installed[ $file ]['Version'], '<=' ) ) continue;
        $list[] = [
            'name' => wp_strip_all_tags( (string) $installed[ $file ]['Name'] ),
            'from' => (string) $installed[ $file ]['Version'],
            'to'   => $new,
        ];
    }

    $core = '';
    foreach ( (array) ( get_site_transient( 'update_core' )->updates ?? [] ) as $offer ) {
        if ( ( $offer->response ?? '' ) === 'upgrade' && version_compare( (string) $offer->current, get_bloginfo( 'version' ), '>' ) ) {
            $core = (string) $offer->current;
            break;
        }
    }

    return [ 'plugins' => $list, 'core' => $core, 'total' => count( $installed ) ];
}

/**
 * Draait een verse audit en stelt de melding samen.
 */
function aspera_monitor_collect( int $updates_max_age = 12 * HOUR_IN_SECONDS ): array {
    $audit = null;
    try {
        aspera_ensure_secret_key();
        $GLOBALS['aspera_monitor_audit'] = true;
        $request = new WP_REST_Request( 'GET', '/aspera/v1/site/audit' );
        $request->set_param( 'aspera_key', aspera_get_secret_key() );
        $response = rest_do_request( $request );
        if ( ! $response->is_error() ) {
            $data  = (array) $response->get_data();
            $audit = [
                'score'  => (int) $data['health_score'],
                'total'  => (int) $data['total_violations'],
                'counts' => array_map( 'intval', (array) $data['severity_counts'] ),
            ];
        }
    } catch ( Throwable $e ) {
        $audit = null;
    }
    unset( $GLOBALS['aspera_monitor_audit'] );

    $updates    = aspera_monitor_updates( $updates_max_age );
    $scores     = aspera_pagespeed_scores();
    $lighthouse = [];
    foreach ( [ 'mobile', 'desktop' ] as $strategy ) {
        if ( isset( $scores[ $strategy ]['score'] ) ) {
            $lighthouse[ $strategy ] = [
                'score' => (int) $scores[ $strategy ]['score'],
                'time'  => (int) $scores[ $strategy ]['time'],
            ];
        }
    }

    return [
        'v'          => 1,
        'url'        => home_url( '/' ),
        'name'       => wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
        'plugin'     => ASPERA_ANALYSIS_API_VERSION,
        'wp'         => get_bloginfo( 'version' ),
        'wp_update'  => $updates['core'],
        'php'        => PHP_VERSION,
        'plugins'    => [ 'total' => $updates['total'], 'updates' => $updates['plugins'] ],
        'audit'      => $audit,
        'checklist'  => aspera_monitor_checklist(),
        'lighthouse'     => $lighthouse,
        'lighthouse_key' => aspera_pagespeed_key() !== '',
        'mail_active'    => function_exists( 'wp_mail_smtp' ),
        'mail'           => aspera_monitor_mail_state() ?: null,
    ];
}

/**
 * Tijdelijk controlebestand, op dezelfde manier als bij een SSL-certificaat.
 * Alleen op de standaardplek, want daar zoekt de ontvanger.
 */
function aspera_monitor_proof_file(): string {
    $dir = WP_CONTENT_DIR . '/uploads';
    return is_dir( $dir ) && wp_is_writable( $dir ) ? $dir . '/aspera-monitor.txt' : '';
}

function aspera_monitor_send( string $body, int $timeout = 30 ) {
    $response = wp_remote_post( 'https://' . ASPERA_MONITOR_HUB . '/wp-json/afa/v1/site-melding', [
        'timeout'     => $timeout,
        'redirection' => 0,
        'headers'     => [
            'Content-Type'     => 'application/json',
            'X-Aspera-Monitor' => aspera_monitor_token(),
        ],
        'body'        => $body,
    ] );
    if ( (int) wp_remote_retrieve_response_code( $response ) === 200 ) {
        $answer = json_decode( wp_remote_retrieve_body( $response ), true );
        aspera_monitor_site_store( $answer['site'] ?? null );
    }
    return $response;
}

/**
 * Stuurt de melding. Bij een fout volgt één nieuwe poging na een uur; daarna is
 * de melding van de volgende dag aan de beurt.
 */
function aspera_monitor_report( $reason = '' ): bool {
    if ( ! aspera_monitor_enabled() ) return false;
    $site     = aspera_monitor_site();
    $data     = aspera_monitor_collect();
    $body     = (string) wp_json_encode( $data );
    $response = aspera_monitor_send( $body );

    // De ontvanger kon het token niet via REST bevestigen: nog één keer, nu met het controlebestand.
    $proof = ! is_wp_error( $response ) && (int) wp_remote_retrieve_response_code( $response ) === 403 ? aspera_monitor_proof_file() : '';
    if ( $proof !== '' && file_put_contents( $proof, hash( 'sha256', aspera_monitor_token() . '|' . aspera_monitor_host() ) ) !== false ) {
        $response = aspera_monitor_send( $body );
        wp_delete_file( $proof );
    }

    $code  = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
    $ok    = $code === 200;
    // Het antwoord heeft automatische checklist-items gewijzigd: de verstuurde voortgang klopt niet meer.
    if ( $ok && aspera_monitor_site() !== $site ) {
        aspera_monitor_send( (string) wp_json_encode( [ 'checklist' => aspera_monitor_checklist() ] + $data ) );
    }
    $last  = get_option( ASPERA_MONITOR_LAST_OPTION );
    $error = '';
    if ( ! $ok ) {
        $body  = is_wp_error( $response ) ? [] : json_decode( wp_remote_retrieve_body( $response ), true );
        $error = is_wp_error( $response ) ? $response->get_error_message() : 'HTTP ' . $code . ' ' . (string) ( $body['message'] ?? '' );
    }
    update_option( ASPERA_MONITOR_LAST_OPTION, [
        'time'  => $ok ? time() : (int) ( $last['time'] ?? 0 ),
        'error' => sanitize_text_field( $error ),
    ], false );

    if ( ! $ok && $reason !== 'opnieuw' && wp_doing_cron() ) {
        wp_schedule_single_event( time() + HOUR_IN_SECONDS, ASPERA_MONITOR_HOOK, [ 'opnieuw' ] );
    }
    return $ok;
}
add_action( ASPERA_MONITOR_HOOK, 'aspera_monitor_report' );

/**
 * Na een wijziging of update: kort daarna één melding. Elke volgende wijziging
 * schuift hem op, zodat een reeks updates samen één melding geeft.
 */
function aspera_monitor_report_soon(): void {
    if ( ! aspera_monitor_enabled() ) return;
    wp_clear_scheduled_hook( ASPERA_MONITOR_HOOK, [ 'wijziging' ] );
    wp_schedule_single_event( time() + 2 * MINUTE_IN_SECONDS, ASPERA_MONITOR_HOOK, [ 'wijziging' ] );
}

// Updates van plugins en WordPress, via wp-admin, WP-CLI of automatisch.
add_action( 'upgrader_process_complete', function ( $upgrader, $extra ) {
    if ( in_array( $extra['type'] ?? '', [ 'plugin', 'core' ], true ) ) aspera_monitor_report_soon();
}, 20, 2 );
add_action( '_core_updated_successfully', 'aspera_monitor_report_soon', 20, 0 );
add_action( 'deleted_plugin', 'aspera_monitor_report_soon', 20, 0 );

/**
 * Rondt de paginaweergave af, zodat de bezoeker niet op een bericht wacht.
 */
function aspera_monitor_finish_request(): void {
    if ( defined( 'WP_CLI' ) && WP_CLI ) return;
    if ( function_exists( 'litespeed_finish_request' ) ) {
        litespeed_finish_request();
    } elseif ( function_exists( 'fastcgi_finish_request' ) ) {
        fastcgi_finish_request();
    }
}

/**
 * Kort bericht met alleen de WordPress-versie en de plugins, zonder audit.
 *
 * Gaat direct aan het eind van het verzoek uit, dus zonder op WP-cron en een
 * bezoeker te wachten, en alleen als er iets veranderd is ten opzichte van het
 * vorige bericht. De beheerder wacht er niet op: de pagina is dan al verstuurd.
 */
function aspera_monitor_versions_send(): void {
    try {
        require ABSPATH . WPINC . '/version.php'; // Na een core-update staat de oude versie nog in het geheugen.
        $updates = aspera_monitor_updates();
        $body    = (string) wp_json_encode( [
            'v'             => 1,
            'versions_only' => true,
            'url'           => home_url( '/' ),
            'wp'            => (string) $wp_version,
            'wp_update'     => version_compare( $updates['core'], (string) $wp_version, '>' ) ? $updates['core'] : '',
            'plugins'       => [ 'total' => $updates['total'], 'updates' => $updates['plugins'] ],
        ] );
        $hash = md5( $body );
        if ( $hash === get_option( 'aspera_monitor_versions' ) ) return;

        aspera_monitor_finish_request();
        $response = aspera_monitor_send( $body, 10 );
        if ( (int) wp_remote_retrieve_response_code( $response ) === 200 ) {
            update_option( 'aspera_monitor_versions', $hash, false );
        }
    } catch ( Throwable $e ) {
        return; // De volledige melding volgt sowieso.
    }
}

/**
 * Zet het korte bericht klaar voor het eind van dit verzoek, hoogstens één keer.
 */
function aspera_monitor_versions_queue(): void {
    static $queued = false;
    if ( $queued || ! aspera_monitor_enabled() || aspera_monitor_token( false ) === '' ) return;
    $queued = true;
    add_action( 'shutdown', 'aspera_monitor_versions_send', PHP_INT_MAX );
}
add_action( 'upgrader_process_complete', 'aspera_monitor_versions_queue', 20, 0 );
add_action( '_core_updated_successfully', 'aspera_monitor_versions_queue', 20, 0 );
add_action( 'deleted_plugin', 'aspera_monitor_versions_queue', 20, 0 );
// WordPress zoekt zelf twee keer per dag naar updates. Verandert de uitkomst, dan volgt een bericht.
add_action( 'set_site_transient_update_plugins', 'aspera_monitor_versions_queue', 20, 0 );
add_action( 'set_site_transient_update_core', 'aspera_monitor_versions_queue', 20, 0 );

/**
 * Lopende mailstoring volgens WP Mail SMTP, of een lege array.
 *
 * Bevat nooit ontvanger, onderwerp of inhoud. Zonder actieve WP Mail SMTP is er
 * niets te melden; dat de plugin ontbreekt, meldt de audit al.
 */
function aspera_monitor_mail_state(): array {
    $state = function_exists( 'wp_mail_smtp' ) ? get_option( ASPERA_MONITOR_MAIL_OPTION ) : [];
    return is_array( $state ) ? $state : [];
}

/**
 * Mislukte verzending vastleggen. Het eerste bericht gaat direct uit, daarna
 * hoogstens één per uur zolang het misgaat. De ontvanger bepaalt wanneer er een
 * mail volgt.
 */
function aspera_monitor_mail_failed( $message = '', $mailcatcher = null, $mailer = '', $code = '', $http = 0 ): void {
    try {
        if ( ! aspera_monitor_enabled() ) return;
        $GLOBALS['aspera_monitor_mail_failed'] = true;

        $text = html_entity_decode( (string) $message, ENT_QUOTES, 'UTF-8' );
        $text = (string) preg_replace( '/[^\s<>"\'(),;:]+@[^\s<>"\'(),;:]+/', '[e-mailadres]', $text );
        $old  = aspera_monitor_mail_state();
        $due  = (int) ( $old['sent'] ?? 0 ) < time() - HOUR_IN_SECONDS;
        update_option( ASPERA_MONITOR_MAIL_OPTION, [
            'since'  => (int) ( $old['since'] ?? time() ),
            'last'   => time(),
            'count'  => (int) ( $old['count'] ?? 0 ) + 1,
            'mailer' => sanitize_key( (string) $mailer ),
            'code'   => mb_substr( sanitize_text_field( (string) $code ), 0, 60 ),
            'http'   => (int) $http,
            'error'  => mb_substr( sanitize_text_field( $text ), 0, 300 ),
            'sent'   => $due ? time() : (int) $old['sent'],
        ], false );
        if ( $due ) aspera_monitor_mail_queue();
    } catch ( Throwable $e ) {
        return; // Een fout hier mag het verzenden nooit raken.
    }
}
add_action( 'wp_mail_smtp_mailcatcher_send_failed', 'aspera_monitor_mail_failed', 10, 5 );

/**
 * Geslaagde verzending: de storing is voorbij. Niet als in hetzelfde verzoek ook
 * een mail mislukte, want dan kwam bijvoorbeeld de bevestiging aan de bezoeker
 * wel aan en het formulierbericht niet.
 */
function aspera_monitor_mail_sent(): void {
    if ( ! empty( $GLOBALS['aspera_monitor_mail_failed'] ) || ! aspera_monitor_mail_state() ) return;
    delete_option( ASPERA_MONITOR_MAIL_OPTION );
    aspera_monitor_mail_queue();
}
// Other SMTP en PHP mail.
add_action( 'wp_mail_smtp_mailcatcher_smtp_send_after', function ( $is_sent = false ): void {
    if ( $is_sent === true ) aspera_monitor_mail_sent();
} );
// Brevo en andere API's: deze hook vuurt ook na een mislukte verzending.
add_action( 'wp_mail_smtp_mailcatcher_send_after', function ( $mailer = null ): void {
    if ( is_object( $mailer ) && method_exists( $mailer, 'is_email_sent' ) && $mailer->is_email_sent() === true ) aspera_monitor_mail_sent();
} );

/**
 * Kort bericht over de mail, aan het eind van het verzoek. Komt het niet aan,
 * dan gaat de stand mee met een volledige melding.
 */
function aspera_monitor_mail_send(): void {
    try {
        aspera_monitor_finish_request();
        $response = aspera_monitor_send( (string) wp_json_encode( [
            'v'         => 1,
            'mail_only' => true,
            'url'       => home_url( '/' ),
            'mail'      => aspera_monitor_mail_state() ?: null,
        ] ), 10 );
        if ( (int) wp_remote_retrieve_response_code( $response ) !== 200 ) aspera_monitor_report_soon();
    } catch ( Throwable $e ) {
        return; // De volledige melding volgt sowieso.
    }
}

function aspera_monitor_mail_queue(): void {
    static $queued = false;
    if ( $queued || ! aspera_monitor_enabled() ) return;
    $queued = true;
    add_action( 'shutdown', 'aspera_monitor_mail_send', PHP_INT_MAX );
}

/**
 * Meet één strategie via PageSpeed Insights. De sleutel gaat mee als header,
 * zodat hij niet in een URL of logbestand terechtkomt.
 *
 * @return int|WP_Error Score van 0 tot 100.
 */
function aspera_lighthouse_measure( string $strategy ) {
    $response = wp_remote_get( 'https://www.googleapis.com/pagespeedonline/v5/runPagespeed?' . http_build_query( [
        'url'      => home_url( '/' ),
        'strategy' => $strategy,
        'category' => 'performance',
        'fields'   => 'lighthouseResult(categories/performance/score,runtimeError)',
    ] ), [
        'timeout' => 120,
        'headers' => [ 'X-Goog-Api-Key' => aspera_pagespeed_key() ],
    ] );
    if ( is_wp_error( $response ) ) return $response;

    $data = json_decode( wp_remote_retrieve_body( $response ), true );
    if ( ! empty( $data['error'] ) ) {
        return new WP_Error( 'psi', (string) ( $data['error']['message'] ?? 'onbekende fout van Google' ) );
    }
    $runtime = $data['lighthouseResult']['runtimeError'] ?? [];
    if ( ! empty( $runtime['code'] ) && $runtime['code'] !== 'NO_ERROR' ) {
        return new WP_Error( 'psi', (string) ( $runtime['message'] ?? $runtime['code'] ) );
    }
    $score = $data['lighthouseResult']['categories']['performance']['score'] ?? null;
    return is_numeric( $score ) ? (int) round( $score * 100 ) : new WP_Error( 'psi', 'Google gaf geen score terug' );
}

/**
 * Meet mobiel en desktop na elkaar en meldt het resultaat.
 *
 * Reden: '' = wekelijks, 'nu' = op verzoek, 'eerste' = alleen als er nog geen
 * score is, 'opnieuw' = alleen wat het afgelopen uur niet gelukt is.
 */
function aspera_lighthouse_run( $reason = '' ): void {
    if ( ! aspera_monitor_enabled() || aspera_pagespeed_key() === '' ) return;
    if ( function_exists( 'set_time_limit' ) ) @set_time_limit( 300 );

    $max_age = [ 'eerste' => PHP_INT_MAX, 'opnieuw' => 2 * HOUR_IN_SECONDS ][ $reason ] ?? 0;
    $failed  = false;
    $done    = false;
    foreach ( [ 'mobile', 'desktop' ] as $strategy ) {
        $time = (int) ( aspera_pagespeed_scores()[ $strategy ]['time'] ?? 0 );
        if ( $time > 0 && $max_age > 0 && time() - $time < $max_age ) continue;
        $score = aspera_lighthouse_measure( $strategy );
        if ( is_wp_error( $score ) ) {
            $failed = true;
            continue;
        }
        aspera_pagespeed_store( $strategy, $score );
        $done = true;
    }
    if ( $failed && $reason !== 'opnieuw' ) {
        wp_schedule_single_event( time() + HOUR_IN_SECONDS, ASPERA_LIGHTHOUSE_HOOK, [ 'opnieuw' ] );
    }
    if ( $done ) aspera_monitor_report( 'lighthouse' );
}
add_action( ASPERA_LIGHTHOUSE_HOOK, 'aspera_lighthouse_run' );

/**
 * Plant de dagelijkse melding en de wekelijkse meting, elk op een vast eigen
 * moment tussen 01:00 en 06:00. Alleen in wp-admin, cron en WP-CLI, dus nooit
 * tijdens een bezoek aan de voorkant.
 */
function aspera_monitor_schedule(): void {
    if ( ! is_admin() && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) return;
    if ( ! aspera_monitor_enabled() ) {
        if ( wp_next_scheduled( ASPERA_MONITOR_HOOK ) ) aspera_monitor_unschedule();
        return;
    }
    $slot  = crc32( aspera_monitor_host() );
    $night = ( new DateTimeImmutable( 'today 01:00', wp_timezone() ) )->modify( '+' . ( $slot % 300 ) . ' minutes' );

    if ( ! wp_next_scheduled( ASPERA_MONITOR_HOOK ) ) {
        $first = $night->getTimestamp() > time() ? $night : $night->modify( '+1 day' );
        wp_schedule_event( $first->getTimestamp(), 'daily', ASPERA_MONITOR_HOOK );
        wp_schedule_single_event( time() + MINUTE_IN_SECONDS, ASPERA_MONITOR_HOOK, [ 'eerste' ] );
    }
    if ( ! wp_next_scheduled( ASPERA_LIGHTHOUSE_HOOK ) ) {
        // Een kwartier na de melding, zodat de twee elkaar niet raken.
        $first = $night->modify( '+' . ( 1 + intdiv( $slot, 300 ) % 7 ) . ' days +15 minutes' );
        wp_schedule_event( $first->getTimestamp(), 'weekly', ASPERA_LIGHTHOUSE_HOOK );
        wp_schedule_single_event( time() + wp_rand( 5, 120 ) * MINUTE_IN_SECONDS, ASPERA_LIGHTHOUSE_HOOK, [ 'eerste' ] );
    }
}
add_action( 'init', 'aspera_monitor_schedule', 20 );

function aspera_monitor_unschedule(): void {
    wp_unschedule_hook( ASPERA_MONITOR_HOOK );
    wp_unschedule_hook( ASPERA_LIGHTHOUSE_HOOK );
}
register_deactivation_hook( __FILE__, 'aspera_monitor_unschedule' );

add_action( 'rest_api_init', function () {
    // Bevestigt aan de ontvanger dat het token bij dit domein hoort.
    register_rest_route( 'aspera/v1', '/monitor/verify', [
        'methods'             => 'POST',
        'permission_callback' => 'aspera_monitor_check_token',
        'callback'            => fn() => [ 'ok' => true, 'host' => aspera_monitor_host() ],
    ] );
    // Knop op de ontvanger: verse stand teruggeven, optioneel Lighthouse starten.
    register_rest_route( 'aspera/v1', '/monitor/run', [
        'methods'             => 'POST',
        'permission_callback' => 'aspera_monitor_check_token',
        'callback'            => function ( WP_REST_Request $req ) {
            aspera_monitor_site_store( $req->get_param( 'site' ) );
            if ( $req->get_param( 'lighthouse' ) && aspera_pagespeed_key() !== '' ) {
                if ( ! wp_next_scheduled( ASPERA_LIGHTHOUSE_HOOK, [ 'nu' ] ) ) {
                    wp_schedule_single_event( time() - 1, ASPERA_LIGHTHOUSE_HOOK, [ 'nu' ] );
                }
                spawn_cron();
            }
            // Op verzoek hoort de stand van dit moment: ook de updates opnieuw controleren.
            return aspera_monitor_collect( 5 * MINUTE_IN_SECONDS );
        },
    ] );
} );

function aspera_monitor_render(): void {
    if ( ! aspera_monitor_enabled() ) return;
    $last  = get_option( ASPERA_MONITOR_LAST_OPTION );
    $time  = (int) ( $last['time'] ?? 0 );
    $error = (string) ( $last['error'] ?? '' );
    echo '<p class="description">Meldt zich dagelijks bij ' . esc_html( ASPERA_MONITOR_HUB ) . ' en meet wekelijks de laadsnelheid. Laatste melding: '
        . esc_html( $time > 0 ? (string) wp_date( 'd-m-Y H:i', $time ) : 'nog niet verstuurd' ) . '.';
    if ( $error !== '' ) echo ' <strong style="color:#d63638;">Laatste poging mislukt: ' . esc_html( $error ) . '</strong>';
    echo '</p>';
}

function aspera_admin_page_pdf_export(): void {
    ?>
    <style>
        #aspera-pdf-btn { margin-right: 6px; }
        @media print {
            #adminmenumain, #adminmenuback, #wpadminbar, #wpfooter,
            .update-nag, .notice, .update-message, #screen-meta, #screen-meta-links,
            #aspera-refresh-btn, #aspera-pdf-btn, #aspera-refresh-status { display: none !important; }
            html.wp-toolbar { padding-top: 0 !important; }
            #wpcontent, #wpbody-content { margin-left: 0 !important; padding-left: 0 !important; padding-top: 0 !important; }
            .wrap { margin: 0 !important; }
            details { page-break-inside: avoid; }
        }
    </style>
    <script>
    (function () {
        var refreshBtn = document.getElementById('aspera-refresh-btn');
        if (!refreshBtn || document.getElementById('aspera-pdf-btn')) return;
        var pdfBtn = document.createElement('button');
        pdfBtn.type = 'button';
        pdfBtn.id = 'aspera-pdf-btn';
        pdfBtn.className = 'button button-secondary';
        pdfBtn.innerHTML = '⤓&ensp;Exporteer als PDF';
        pdfBtn.addEventListener('click', function () { window.print(); });
        refreshBtn.parentNode.insertBefore(pdfBtn, refreshBtn);
    })();
    </script>
    <?php
}

// ── Lanceer-checklist ────────────────────────────────────────────────────────
// Handmatige opleveringschecklist. De gebruiker vinkt af; alleen de items in
// aspera_checklist_auto() volgen de stand op factuur.asperagrafica.nl en zijn
// niet handmatig te wijzigen. State staat in één option; de definitie hieronder is
// leidend, zodat nieuwe items bij een plugin-update automatisch ongevinkt
// bij de bestaande lijst verschijnen. Item-keys zijn permanent: nooit
// hernoemen of hergebruiken, anders verschuiven bestaande vinkjes.

const ASPERA_CHECKLIST_PAGE_SLUG = 'aspera-launch-checklist';
const ASPERA_CHECKLIST_VERSION   = '1.8.0';
const ASPERA_CHECKLIST_OPTION    = 'aspera_launch_checklist';

/**
 * Checklist-definitie: categorieën met items. Bij uitbreiding altijd een
 * nieuwe key toevoegen en de ASPERA_CHECKLIST_VERSION bumpen.
 */
function aspera_checklist_definition(): array {
    return [
        'Aspera' => [
            'aspera_full_audit' => 'Site-audit in AsperAi gedraaid met een score van 100%',
        ],
        'Formulieren' => [
            'wpf_verzending'    => 'Elk formulier getest: verzending lukt en e-mail komt aan',
            'wpf_instellingen'  => 'Ontvanger (adres klant), eventuele CC, reply-to en onderwerp per formulier kloppen en zijn instelbaar via een option page',
            'wpf_verplichte_velden' => 'Verplichte velden (zoals e-mailadres en onderwerp, verschilt per formulier) zijn ingesteld en zichtbaar gemarkeerd',
            'wpf_privacy'       => 'Privacytekst met link naar privacyverklaring onder elk formulier',
            'wpf_recaptcha'     => 'Google reCAPTCHA werkt op elk formulier',
            'wpf_notificatie'   => 'Na verzending verschijnt een bevestiging of bedanktpagina',
            'wpf_inzendingen'   => 'Per site beoordeeld of inzendingen in de database bewaard moeten worden, en zo ja ingesteld',
        ],
        'Cache' => [
            'cache_wpfc'  => 'WP Fastest Cache ingesteld volgens de audit',
            'cache_redis' => 'Plugin Redis Object Cache actief en verbonden',
        ],
        'SMTP' => [
            'smtp_brevo_domein' => 'Afzenderdomein toegevoegd en geverifieerd in Brevo',
            'smtp_instellen'    => 'WP Mail SMTP gekoppeld en testmail ontvangen',
        ],
        'Design' => [
            'design_widgets'          => 'Option pages volgen de opbouw van de website (header boven footer) en bevatten geen lege of vervallen velden',
            'design_fouten'           => 'Alle pagina’s nagelopen op fouten in design, links, knoppen en navigatie',
            'design_logo_link'        => 'Logo in de header linkt naar de homepage',
            'design_ongebruikte_css'  => 'Ongebruikte CSS uit het thema verwijderd',
            'design_cropping'         => 'Afbeeldingen in kaarten en overzichten hebben een goede uitsnede',
            'design_aspera_footer'    => 'Vermelding van Aspera Grafica met link in de footer',
            'design_copyright_footer' => 'Copyrightregel met bedrijfsnaam in de footer; het jaartal wordt elk jaar automatisch bijgewerkt',
            'design_snelheid' => 'Snelheidstest uitgevoerd op mobiel en desktop en pagina’s geoptimaliseerd volgens best practices voor een snelle laadtijd',
        ],
        'Thema' => [
            'thema_favicon'          => 'Favicon (site-icoon) ingesteld',
            'thema_404'              => '404-pagina werkt en heeft eigen tekst en navigatie',
            'thema_responsive'       => 'Weergave getest op mobiel, tablet en desktop',
            'thema_standaard_themas' => 'Ongebruikte thema’s verwijderd',
            'thema_optie_instellingen' => 'Option page aanwezig voor het bewerken van site-instellingen',
            'thema_optie_teksten' => 'Option page aanwezig voor vaste teksten',
        ],
        'Webhosting' => [
            'host_demo_verwijderen'          => 'Demosite op aspera-demo.nl verwijderd, inclusief database',
            'host_php_256m'                  => 'PHP memory_limit staat op minimaal 256M',
            'host_forceer_ssl'               => 'HTTP wordt doorgestuurd naar HTTPS',
            'host_ftp'                       => 'Via FTP gecontroleerd: geen mappen op de server die niet door WordPress gebruikt worden',
            'host_nieuwste_php'              => 'Site draait op de nieuwste PHP-versie die de hosting ondersteunt',
            'host_litespeed_flag'            => 'Bestand .litespeed_flag staat in de hoofdmap van de site, zodat de webhosting LiteSpeed Cache niet automatisch installeert',
            'host_acme_ssl'                  => 'SSL-certificaat via ACME actief, met automatische verlenging',
            'host_redis'                     => 'Redis aangezet bij de hosting en regel toegevoegd aan wp-config.php',
        ],
        'Content' => [
            'content_cross_browser'     => 'Site getest in Chrome, Safari, Firefox en Edge',
            'content_permalinks'        => 'Permalinks: /%category%/%postname%/ bij blogs en shops, anders /%postname%/',
            'content_je_u'              => 'Aanspreekvorm (je of u) overal gelijk',
            'content_prullenbak'        => 'Prullenbak van berichten, pagina’s en media geleegd',
            'content_vimeo'             => 'Vimeo-video’s tonen Aspera Grafica niet als auteur en de spelerkleur past bij de huisstijl van de klant',
            'content_ongebruikte_media' => 'Ongebruikte bestanden uit de mediabibliotheek verwijderd',
            'content_maintenance'       => 'Onderhoudsmodus staat uit',
            'content_post_categorie'    => 'Eigen standaardcategorie voor berichten ingesteld in plaats van "Geen categorie"',
            'content_privacy'           => 'Privacyverklaring en disclaimer aanwezig, met juiste bedrijfsgegevens',
        ],
        'SEO' => [
            'seo_titel_tagline'  => 'Sitetitel en ondertitel ingevuld',
            'seo_indexering'     => 'Instelling "Zoekmachines blokkeren" in WordPress staat uit',
            'seo_yoast'          => 'Algemene instellingen van Yoast SEO ingevuld',
            'seo_meta_uniek'     => 'Primaire pagina’s hebben een unieke metatitel en meta-omschrijving',
            'seo_noindex'        => 'Noindex op privacy-, voorwaarden- en bedanktpagina’s',
            'seo_search_console' => 'Domein toegevoegd en geverifieerd in Google Search Console',
            'seo_sitemap'        => 'Yoast-sitemap ingediend in Google Search Console',
            'seo_redirects'      => 'Oude URL’s verwijzen met een 301-redirect naar de nieuwe',
            'seo_burst'          => 'Burst Statistics geïnstalleerd en meet bezoeken',
            'seo_burst_console'  => 'Burst gekoppeld aan Google Search Console',
            'seo_schema_key'     => 'Yoast-schematype ingesteld voor belangrijke pagina’s',
            'seo_robots'         => 'robots.txt is bereikbaar, blokkeert geen pagina’s en verwijst naar de Yoast-sitemap',
        ],
        'Plugins' => [
            'plugins_deactiveren'     => 'Ongebruikte plugins gedeactiveerd en verwijderd',
            'plugins_licenties'       => 'Licenties van betaalde plugins geactiveerd',
            'plugins_media_converter' => 'Converter for Media ingesteld en bestaande afbeeldingen omgezet',
            'plugins_wp_optimize'     => 'WP-Optimize ingesteld met dagelijkse opschoning',
            'plugins_aios'            => 'All-In-One Security (AIOS) ingesteld volgens de audit',
            'plugins_auto_updates'    => 'Auto-updates aan voor alle plugins; mu-plugin van Installatron (oude hosting) verwijderd',
        ],
        'Cookies' => [
            'cookies_wpconsent' => 'Cookiemelding (WPConsent) ingesteld; tracking start pas na toestemming',
        ],
        'Aspera Grafica' => [
            'ag_website_dashboard' => 'Site toegevoegd aan website-dashboard',
            'ag_supportpakket'     => 'Supportpakket actief',
        ],
        'Gebruikersbeheer' => [
            'gb_admin_menu_editor' => 'Admin Menu Editor handmatig ingesteld voor deze site',
        ],
        'Optioneel' => [
            'opt_dns_forward'        => 'Bij een domein op een externe host: DNS verwijst volledig en getest naar de server van Aspera',
        ],
    ];
}

/**
 * Alle geldige item-keys, plat.
 */
function aspera_checklist_all_keys(): array {
    $keys = [];
    foreach ( aspera_checklist_definition() as $items ) {
        foreach ( $items as $key => $_label ) $keys[] = $key;
    }
    return $keys;
}

/**
 * Items die de stand op factuur.asperagrafica.nl volgen, met hun status.
 * Zonder terugmelding (demosite, nog niet aangemeld) staan ze open. Zonder
 * supportpakket telt dat item niet mee.
 *
 * @return array<string,string> key => checked, open of ignored.
 */
function aspera_checklist_auto(): array {
    $site = aspera_monitor_site();
    return [
        'ag_website_dashboard' => $site ? 'checked' : 'open',
        'ag_supportpakket'     => ! $site ? 'open' : ( $site['supportpakket'] ? 'checked' : 'ignored' ),
    ];
}

/**
 * Opgeslagen state, gefilterd op keys die nog in de definitie voorkomen.
 * Onbekende keys (verwijderde items) worden genegeerd, niet gewist. De
 * automatische items komen nooit uit de option.
 */
function aspera_checklist_state(): array {
    $raw = get_option( ASPERA_CHECKLIST_OPTION, [] );
    if ( ! is_array( $raw ) ) $raw = [];
    $auto  = aspera_checklist_auto();
    $valid = array_diff_key( array_flip( aspera_checklist_all_keys() ), $auto );

    $filter = function ( $list ) use ( $valid ): array {
        $out = [];
        foreach ( (array) $list as $k ) {
            $k = (string) $k;
            if ( isset( $valid[ $k ] ) ) $out[ $k ] = true;
        }
        return $out;
    };

    return [
        'checked'  => $filter( $raw['checked'] ?? [] ) + array_fill_keys( array_keys( $auto, 'checked', true ), true ),
        'ignored'  => $filter( $raw['ignored'] ?? [] ) + array_fill_keys( array_keys( $auto, 'ignored', true ), true ),
        'saved_at' => (string) ( $raw['saved_at'] ?? '' ),
        'version'  => (string) ( $raw['version'] ?? '' ),
    ];
}

/**
 * Telling en percentage bij een state uit aspera_checklist_state(). Genegeerde items
 * tellen niet mee. Gedeeld door de checklist-pagina en het /checklist-endpoint.
 */
function aspera_checklist_progress( array $state ): array {
    $total    = count( aspera_checklist_all_keys() );
    $ignored  = count( $state['ignored'] );
    $relevant = max( 0, $total - $ignored );
    $done     = count( array_diff_key( $state['checked'], $state['ignored'] ) );
    return [
        'total'    => $total,
        'ignored'  => $ignored,
        'relevant' => $relevant,
        'done'     => $done,
        'pct'      => $relevant > 0 ? (int) round( $done / $relevant * 100 ) : 100,
    ];
}

/**
 * Kleur + label bij een voortgangspercentage.
 */
function aspera_checklist_progress_style( int $pct ): array {
    if ( $pct >= 100 ) return [ '#14622a', 'Volledig afgerond' ];
    if ( $pct >= 80 )  return [ '#5cc46c', 'Bijna klaar' ];
    if ( $pct >= 60 )  return [ '#dba617', 'Op koers' ];
    if ( $pct >= 30 )  return [ '#e8801a', 'Halverwege' ];
    if ( $pct >= 20 )  return [ '#d63638', 'Net begonnen' ];
    return [ '#8a1f21', 'Nog nauwelijks begonnen' ];
}

// Opslaan: klassieke form-POST met redirect, zodat F5 niets opnieuw indient.
add_action( 'admin_post_aspera_save_checklist', function () {
    if ( ! aspera_user_is_administrator() ) wp_die( 'Onvoldoende rechten.' );
    check_admin_referer( 'aspera_save_checklist' );

    $redirect = function ( string $flag ) {
        wp_safe_redirect( add_query_arg(
            [ 'page' => ASPERA_CHECKLIST_PAGE_SLUG, $flag => '1' ],
            admin_url( 'admin.php' )
        ) );
        exit;
    };

    // Globale reset: wist alle vinkjes én alle negeer-keuzes, zodat de
    // volledige lijst weer zichtbaar en ongevinkt is.
    if ( isset( $_POST['aspera_reset'] ) ) {
        update_option( ASPERA_CHECKLIST_OPTION, [
            'checked'  => [],
            'ignored'  => [],
            'saved_at' => current_time( 'Y-m-d H:i' ),
            'version'  => ASPERA_CHECKLIST_VERSION,
        ], false );
        $redirect( 'reset' );
    }

    $valid   = array_diff_key( array_flip( aspera_checklist_all_keys() ), aspera_checklist_auto() );
    $sanit   = function ( $input ) use ( $valid ): array {
        $out = [];
        foreach ( (array) $input as $k ) {
            $k = sanitize_key( wp_unslash( $k ) );
            if ( isset( $valid[ $k ] ) ) $out[ $k ] = true;
        }
        return array_keys( $out );
    };

    $checked = $sanit( $_POST['aspera_check']   ?? [] );
    $ignored = $sanit( $_POST['aspera_ignored'] ?? [] );

    update_option( ASPERA_CHECKLIST_OPTION, [
        'checked'  => $checked,
        'ignored'  => $ignored,
        'saved_at' => current_time( 'Y-m-d H:i' ),
        'version'  => ASPERA_CHECKLIST_VERSION,
    ], false );
    aspera_monitor_report_soon();

    $redirect( 'saved' );
} );

function aspera_checklist_page_render(): void {
    if ( ! aspera_user_is_administrator() ) return;

    $definition = aspera_checklist_definition();
    $state      = aspera_checklist_state();
    $checked    = $state['checked'];
    $ignored    = $state['ignored'];
    $auto       = aspera_checklist_auto();

    [
        'total'    => $total_all,
        'ignored'  => $ignored_count,
        'relevant' => $relevant,
        'done'     => $done,
        'pct'      => $pct,
    ] = aspera_checklist_progress( $state );
    [ $pct_color, $pct_label ] = aspera_checklist_progress_style( $pct );

    echo '<div class="wrap" id="aspera-checklist-page">';
    echo '<h1>AsperAi Lanceer-checklist</h1>';
    echo '<p class="description">Controlepunten bij oplevering van een website. '
        . 'Checklist versie <strong>' . esc_html( ASPERA_CHECKLIST_VERSION ) . '</strong>'
        . ( $state['saved_at'] !== '' ? ' &middot; laatst opgeslagen ' . esc_html( $state['saved_at'] ) : '' )
        . '</p>';

    if ( isset( $_GET['saved'] ) ) {
        echo '<div class="notice notice-success is-dismissible"><p>Checklist opgeslagen.</p></div>';
    }
    if ( isset( $_GET['reset'] ) ) {
        echo '<div class="notice notice-success is-dismissible"><p>Checklist gereset: alle vinkjes gewist en alle genegeerde items weer zichtbaar.</p></div>';
    }

    ?>
    <style>
        #aspera-checklist-page .aspera-cl-hero { display:flex; align-items:center; gap:22px; padding:18px 22px; border:1px solid #dcdcde; border-left-width:6px; border-radius:6px; background:#fff; margin:14px 0 18px; flex-wrap:wrap; }
        #aspera-checklist-page .aspera-cl-pct { font-size:3em; font-weight:800; line-height:1; flex-shrink:0; }
        #aspera-checklist-page .aspera-cl-hero-meta { flex:1; min-width:220px; display:flex; flex-direction:column; gap:8px; }
        #aspera-checklist-page .aspera-cl-hero-label { font-size:13px; font-weight:700; }
        #aspera-checklist-page .aspera-cl-hero-total { font-size:13px; color:#50575e; }
        #aspera-checklist-page .aspera-cl-bar { height:10px; border-radius:5px; background:#e5e5e5; overflow:hidden; }
        #aspera-checklist-page .aspera-cl-bar-fill { height:100%; width:0; border-radius:5px; transition:width 0.25s ease, background-color 0.25s ease; }
        #aspera-checklist-page .aspera-cl-cat { border:1px solid #dcdcde; border-radius:4px; background:#fff; margin-bottom:12px; overflow:hidden; }
        #aspera-checklist-page .aspera-cl-cat-head { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:9px 14px; background:#f6f7f7; border-bottom:1px solid #dcdcde; }
        #aspera-checklist-page .aspera-cl-cat-head h2 { margin:0; font-size:14px; }
        #aspera-checklist-page .aspera-cl-cat-count { font-size:12px; color:#50575e; font-variant-numeric:tabular-nums; }
        #aspera-checklist-page .aspera-cl-item { display:flex; align-items:center; gap:10px; padding:7px 14px; border-bottom:1px solid #f0f0f1; }
        #aspera-checklist-page .aspera-cl-item:last-child { border-bottom:none; }
        #aspera-checklist-page .aspera-cl-item label { flex:1; cursor:pointer; font-size:13px; line-height:1.4; }
        #aspera-checklist-page .aspera-cl-item input[type="checkbox"] { margin:0; flex-shrink:0; }
        #aspera-checklist-page .aspera-cl-ignore { visibility:hidden; font-size:11px; background:none; border:1px solid #c3c4c7; border-radius:3px; padding:2px 8px; color:#50575e; cursor:pointer; flex-shrink:0; }
        #aspera-checklist-page .aspera-cl-item:hover .aspera-cl-ignore { visibility:visible; }
        #aspera-checklist-page .aspera-cl-auto { font-size:11px; color:#646970; flex-shrink:0; }
        #aspera-checklist-page .aspera-cl-ignore:hover { background:#f0f0f1; color:#1d2327; }
        #aspera-checklist-page .aspera-cl-item.is-ignored { display:none; }
        #aspera-checklist-page.show-ignored .aspera-cl-item.is-ignored { display:flex; opacity:0.45; background:#f6f7f7; }
        #aspera-checklist-page.show-ignored .aspera-cl-item.is-ignored label { color:#646970; text-decoration:line-through; }
        #aspera-checklist-page.show-ignored .aspera-cl-item.is-ignored .aspera-cl-ignore { visibility:visible; }
        #aspera-checklist-page .aspera-cl-cat.is-all-ignored { display:none; }
        #aspera-checklist-page.show-ignored .aspera-cl-cat.is-all-ignored { display:block; }
        #aspera-checklist-page .aspera-cl-sticky { position:sticky; bottom:0; left:0; right:0; background:#f0f0f1; border-top:1px solid #c3c4c7; padding:10px 16px; margin:24px -20px 0; display:flex; align-items:center; justify-content:flex-end; gap:8px; box-shadow:0 -2px 6px rgba(0,0,0,0.04); z-index:50; }
        #aspera-checklist-page .aspera-cl-sticky .aspera-cl-sticky-pct { margin-right:auto; font-size:13px; font-weight:700; order:1; }
        #aspera-checklist-page .aspera-cl-reset { order:2; margin-right:8px; }
        #aspera-checklist-page .aspera-cl-toggle-ignored { order:3; }
        #aspera-checklist-page .aspera-cl-save { order:4; }
        #aspera-checklist-page .aspera-cl-toggle-ignored.is-active { background:#1d2327; color:#fff; border-color:#1d2327; }
    </style>
    <?php

    echo '<div class="aspera-cl-hero" style="border-left-color:' . esc_attr( $pct_color ) . ';">';
    echo '<div class="aspera-cl-pct" style="color:' . esc_attr( $pct_color ) . ';">' . (int) $pct . '<span style="font-size:0.4em;font-weight:600;">%</span></div>';
    echo '<div class="aspera-cl-hero-meta">';
    echo '<div class="aspera-cl-hero-label" style="color:' . esc_attr( $pct_color ) . ';">' . esc_html( $pct_label ) . '</div>';
    echo '<div class="aspera-cl-bar"><div class="aspera-cl-bar-fill" style="width:' . (int) $pct . '%;background:' . esc_attr( $pct_color ) . ';"></div></div>';
    echo '<div class="aspera-cl-hero-total"><strong>' . (int) $done . '</strong> van <strong>' . (int) $relevant . '</strong> controlepunten afgerond'
        . ( $ignored_count > 0 ? ' &middot; ' . (int) $ignored_count . ' genegeerd (telt niet mee)' : '' )
        . '</div>';
    echo '</div></div>';

    echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="aspera-cl-form">';
    echo '<input type="hidden" name="action" value="aspera_save_checklist">';
    wp_nonce_field( 'aspera_save_checklist' );

    foreach ( $definition as $cat_label => $items ) {
        $cat_total   = count( $items );
        $cat_ignored = 0;
        $cat_done    = 0;
        foreach ( $items as $key => $_l ) {
            if ( isset( $ignored[ $key ] ) ) { $cat_ignored++; continue; }
            if ( isset( $checked[ $key ] ) ) $cat_done++;
        }
        $cat_relevant = $cat_total - $cat_ignored;

        echo '<div class="aspera-cl-cat' . ( $cat_relevant === 0 ? ' is-all-ignored' : '' ) . '">';
        echo '<div class="aspera-cl-cat-head"><h2>' . esc_html( $cat_label ) . '</h2>';
        echo '<span class="aspera-cl-cat-count">' . (int) $cat_done . '/' . (int) $cat_relevant . '</span>';
        echo '</div>';

        foreach ( $items as $key => $label ) {
            $is_ignored = isset( $ignored[ $key ] );
            $is_checked = isset( $checked[ $key ] );
            $is_auto    = isset( $auto[ $key ] );
            echo '<div class="aspera-cl-item' . ( $is_ignored ? ' is-ignored' : '' ) . '" data-key="' . esc_attr( $key ) . '">';
            echo '<input type="checkbox" id="cl-' . esc_attr( $key ) . '" name="aspera_check[]" value="' . esc_attr( $key ) . '"' . checked( $is_checked, true, false ) . disabled( $is_auto, true, false ) . '>';
            echo '<label for="cl-' . esc_attr( $key ) . '">' . esc_html( $label ) . '</label>';
            if ( $is_auto ) {
                echo '<span class="aspera-cl-auto">Automatisch via ' . esc_html( ASPERA_MONITOR_HUB ) . '</span>';
            } else {
                echo '<input type="hidden" class="aspera-cl-ignored-input" name="aspera_ignored[]" value="' . esc_attr( $key ) . '"' . ( $is_ignored ? '' : ' disabled' ) . '>';
                echo '<button type="button" class="aspera-cl-ignore">' . ( $is_ignored ? 'Meetellen' : 'Negeren' ) . '</button>';
            }
            echo '</div>';
        }
        echo '</div>';
    }

    // Volgorde in de DOM: Opslaan staat vóór Resetten, zodat Opslaan de
    // default submit blijft. De flex-order zet Resetten visueel links.
    echo '<div class="aspera-cl-sticky">';
    echo '<span class="aspera-cl-sticky-pct" style="color:' . esc_attr( $pct_color ) . ';">Voortgang: ' . (int) $pct . '%</span>';
    echo '<button type="button" class="button button-secondary aspera-cl-toggle-ignored"' . ( $ignored_count === 0 ? ' disabled' : '' ) . '>Toon genegeerd (<span class="aspera-cl-ignored-count">' . (int) $ignored_count . '</span>)</button>';
    echo '<button type="submit" class="button button-primary aspera-cl-save">Opslaan</button>';
    echo '<button type="submit" name="aspera_reset" value="1" class="button button-link-delete aspera-cl-reset" title="Wist alle vinkjes en maakt genegeerde items weer zichtbaar">Alles resetten</button>';
    echo '</div>';

    echo '</form>';
    echo '</div>'; // .wrap

    aspera_checklist_page_script();
}

function aspera_checklist_page_script(): void {
    ?>
    <script>
    (function () {
        var page = document.getElementById('aspera-checklist-page');
        if (!page) return;

        // Zelfde drempels als aspera_checklist_progress_style() in PHP.
        var STEPS = [
            [100, '#14622a', 'Volledig afgerond'],
            [80,  '#5cc46c', 'Bijna klaar'],
            [60,  '#dba617', 'Op koers'],
            [30,  '#e8801a', 'Halverwege'],
            [20,  '#d63638', 'Net begonnen'],
            [0,   '#8a1f21', 'Nog nauwelijks begonnen']
        ];

        var hero        = page.querySelector('.aspera-cl-hero');
        var pctEl       = page.querySelector('.aspera-cl-pct');
        var labelEl     = page.querySelector('.aspera-cl-hero-label');
        var fillEl      = page.querySelector('.aspera-cl-bar-fill');
        var totalEl     = page.querySelector('.aspera-cl-hero-total');
        var stickyPct   = page.querySelector('.aspera-cl-sticky-pct');
        var toggleBtn   = page.querySelector('.aspera-cl-toggle-ignored');
        var countEl     = page.querySelector('.aspera-cl-ignored-count');

        function recalc() {
            var total = 0, done = 0, ignored = 0;
            page.querySelectorAll('.aspera-cl-item').forEach(function (row) {
                var box = row.querySelector('input[type="checkbox"]');
                if (row.classList.contains('is-ignored')) { ignored++; return; }
                total++;
                if (box && box.checked) done++;
            });

            var pct = total > 0 ? Math.round(done / total * 100) : 100;
            var step = STEPS.find(function (s) { return pct >= s[0]; }) || STEPS[STEPS.length - 1];

            if (pctEl)     { pctEl.style.color = step[1]; pctEl.childNodes[0].nodeValue = pct; }
            if (labelEl)   { labelEl.style.color = step[1]; labelEl.textContent = step[2]; }
            if (fillEl)    { fillEl.style.width = pct + '%'; fillEl.style.backgroundColor = step[1]; }
            if (hero)      { hero.style.borderLeftColor = step[1]; }
            if (stickyPct) { stickyPct.style.color = step[1]; stickyPct.textContent = 'Voortgang: ' + pct + '%'; }
            if (totalEl) {
                totalEl.innerHTML = '<strong>' + done + '</strong> van <strong>' + total + '</strong> controlepunten afgerond'
                    + (ignored > 0 ? ' &middot; ' + ignored + ' genegeerd (telt niet mee)' : '');
            }
            if (countEl) { countEl.textContent = ignored; }
            if (toggleBtn) {
                var showing = page.classList.contains('show-ignored');
                toggleBtn.disabled = (ignored === 0 && !showing);
                toggleBtn.classList.toggle('is-active', showing && ignored > 0);
                toggleBtn.firstChild.nodeValue = showing ? 'Verberg genegeerd (' : 'Toon genegeerd (';
            }

            page.querySelectorAll('.aspera-cl-cat').forEach(function (cat) {
                var t = 0, d = 0;
                cat.querySelectorAll('.aspera-cl-item').forEach(function (row) {
                    if (row.classList.contains('is-ignored')) return;
                    t++;
                    var box = row.querySelector('input[type="checkbox"]');
                    if (box && box.checked) d++;
                });
                var c = cat.querySelector('.aspera-cl-cat-count');
                if (c) c.textContent = d + '/' + t;
                cat.classList.toggle('is-all-ignored', t === 0);
            });
        }

        page.addEventListener('change', function (e) {
            if (e.target.matches('.aspera-cl-item input[type="checkbox"]')) recalc();
        });

        page.addEventListener('click', function (e) {
            if (e.target.closest('.aspera-cl-reset')) {
                var msg = 'Alle vinkjes wissen en alle genegeerde items weer zichtbaar maken?\n\n'
                        + 'De hele checklist begint daarna opnieuw. Dit kan niet ongedaan gemaakt worden.';
                if (!window.confirm(msg)) e.preventDefault();
                return;
            }

            var btn = e.target.closest('.aspera-cl-ignore');
            if (btn) {
                var row = btn.closest('.aspera-cl-item');
                var on  = row.classList.toggle('is-ignored');
                var hid = row.querySelector('.aspera-cl-ignored-input');
                if (hid) hid.disabled = !on;
                btn.textContent = on ? 'Meetellen' : 'Negeren';
                if (on) page.classList.add('show-ignored');
                recalc();
                return;
            }
            if (e.target.closest('.aspera-cl-toggle-ignored')) {
                page.classList.toggle('show-ignored');
                recalc();
            }
        });

        recalc();
    })();
    </script>
    <?php
}

add_action( 'wp_dashboard_setup', function () {
    if ( ! aspera_user_is_administrator() ) return;
    wp_add_dashboard_widget(
        'aspera_audit_widget',
        'Aspera Site Audit',
        'aspera_dashboard_summary_render'
    );
} );

/**
 * Lighthouse-scores en checklist-link in de WP-dashboardwidget. Leest alleen de
 * opgeslagen scores; meten gebeurt op de AsperAi-pagina.
 */
function aspera_dashboard_summary_pagespeed(): void {
    $scores = aspera_pagespeed_scores();
    echo '<div style="display:flex;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:12px;">';
    echo '<span>Laadsnelheid</span>';
    foreach ( [ 'mobile' => 'Mobiel', 'desktop' => 'Desktop' ] as $strategy => $label ) {
        $score = isset( $scores[ $strategy ]['score'] ) ? (int) $scores[ $strategy ]['score'] : null;
        $title = aspera_pagespeed_date( (int) ( $scores[ $strategy ]['time'] ?? 0 ) );
        echo '<span title="' . esc_attr( $title ) . '">' . esc_html( $label ) . ' <strong style="font-size:1.4em;color:' . esc_attr( aspera_pagespeed_color( $score ) ) . ';">' . esc_html( $score === null ? '?' : (string) $score ) . '</strong></span>';
    }
    echo '</div>';
}

function aspera_dashboard_summary_checklist_link(): string {
    return ' <a href="' . esc_url( admin_url( 'admin.php?page=' . ASPERA_CHECKLIST_PAGE_SLUG ) ) . '" class="button">Checklist</a>';
}

function aspera_dashboard_summary_render(): void {
    $score    = get_option( 'aspera_audit_score' );
    $summary  = get_option( 'aspera_audit_summary' );
    $data     = is_string( $summary ) ? json_decode( $summary, true ) : [];

    if ( $score === false ) {
        echo '<p style="color:#72777c;margin:0;">Nog geen audit uitgevoerd.</p>';
        aspera_dashboard_summary_pagespeed();
        echo '<p style="margin:8px 0 0;"><a href="' . esc_url( aspera_admin_page_url() ) . '" class="button">Audit uitvoeren</a>' . aspera_dashboard_summary_checklist_link() . '</p>';
        return;
    }

    $score_int = (int) $score;
    $counts    = $data['severity_counts'] ?? [];
    $traffic   = $data['traffic_light'] ?? ( $score_int >= 80 ? 'green' : ( $score_int >= 50 ? 'yellow' : 'red' ) );

    $score_color_map = [ 'green' => '#00a32a', 'yellow' => '#dba617', 'red' => '#d63638' ];
    $score_color     = $score_color_map[ $traffic ] ?? '#72777c';
    $score_label_map = [ 'green' => 'Schoon', 'yellow' => 'Aandacht nodig', 'red' => 'Kritieke problemen' ];
    $score_label     = $score_label_map[ $traffic ] ?? '';

    $sev_colors = [
        'critical' => '#d63638', 'error' => '#d63638',
        'warning'  => '#dba617', 'observation' => '#2271b1',
    ];

    echo '<div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;">';
    echo '<span style="font-size:2.2em;font-weight:800;color:' . esc_attr( $score_color ) . ';line-height:1;">' . $score_int . '</span>';
    echo '<span style="font-size:1.1em;color:#72777c;font-weight:400;">/100</span>';
    echo '<span style="font-size:13px;font-weight:700;color:' . esc_attr( $score_color ) . ';padding:3px 9px;background:' . esc_attr( $score_color ) . '22;border-radius:3px;">' . esc_html( $score_label ) . '</span>';
    echo '</div>';

    echo '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;">';
    foreach ( [ 'critical' => 'Kritiek', 'error' => 'Fout', 'warning' => 'Waarschuwing', 'observation' => 'Opmerking' ] as $sev => $blabel ) {
        $cnt = (int) ( $counts[ $sev ] ?? 0 );
        $bg  = $cnt > 0 ? $sev_colors[ $sev ] : '#dcdcde';
        $fc  = $cnt > 0 ? '#fff' : '#50575e';
        echo '<span style="background:' . esc_attr( $bg ) . ';color:' . esc_attr( $fc ) . ';border-radius:3px;padding:2px 8px;font-size:12px;font-weight:700;">' . $cnt . '&nbsp;' . esc_html( $blabel ) . '</span>';
    }
    echo '</div>';

    aspera_dashboard_summary_pagespeed();

    echo '<a href="' . esc_url( aspera_admin_page_url() ) . '" class="button button-primary">Volledig rapport</a>' . aspera_dashboard_summary_checklist_link();
}

add_action( 'wp_ajax_aspera_refresh_audit', function () {
    if ( ! aspera_user_is_administrator() ) {
        wp_send_json_error( 'Onvoldoende rechten.' );
    }
    check_ajax_referer( 'aspera_refresh_nonce', 'nonce' );

    $key = aspera_get_secret_key();
    if ( ! $key ) {
        wp_send_json_error( 'Aspera secret key niet geconfigureerd (constant of option).' );
    }

    $request = new WP_REST_Request( 'GET', '/aspera/v1/site/audit' );
    $request->set_param( 'aspera_key', $key );
    $response = rest_do_request( $request );

    if ( $response->is_error() ) {
        wp_send_json_error( $response->as_error()->get_error_message() );
    }

    wp_send_json_success( [ 'reload' => true ] );
} );

/**
 * Categorieën die de beheerder in het dashboard heeft uitgezet. Ze worden in
 * /site/audit nog wel gecontroleerd, maar tellen niet mee in score en tellingen.
 */
function aspera_disabled_categories(): array {
    $raw = get_option( 'aspera_audit_disabled_categories', [] );
    if ( ! is_array( $raw ) ) return [];
    return array_values( array_unique( array_filter( array_map( 'sanitize_key', $raw ) ) ) );
}

add_action( 'wp_ajax_aspera_toggle_category', function () {
    if ( ! aspera_user_is_administrator() ) {
        wp_send_json_error( 'Onvoldoende rechten.' );
    }
    check_ajax_referer( 'aspera_refresh_nonce', 'nonce' );

    $cat     = sanitize_key( wp_unslash( $_POST['category'] ?? '' ) );
    $enabled = ( $_POST['enabled'] ?? '' ) === '1';

    // Alleen categorieën die in de laatste audit voorkwamen
    $snapshot = get_option( 'aspera_audit_snapshot' );
    $cats     = is_string( $snapshot ) ? json_decode( $snapshot, true ) : [];
    if ( $cat === '' || ! is_array( $cats ) || ! isset( $cats[ $cat ] ) ) {
        wp_send_json_error( 'Onbekende categorie.' );
    }

    $disabled = aspera_disabled_categories();
    if ( $enabled ) {
        $disabled = array_values( array_diff( $disabled, [ $cat ] ) );
    } elseif ( ! in_array( $cat, $disabled, true ) ) {
        $disabled[] = $cat;
    }
    update_option( 'aspera_audit_disabled_categories', $disabled, false );

    wp_send_json_success( [ 'disabled' => $disabled ] );
} );

add_action( 'wp_ajax_aspera_add_exception', function () {
    check_ajax_referer( 'aspera_refresh_nonce', 'nonce' );
    if ( ! aspera_user_is_administrator() ) wp_die( -1 );

    $items_json = wp_unslash( $_POST['items'] ?? '' );
    $items      = json_decode( $items_json, true );

    if ( ! is_array( $items ) || empty( $items ) ) {
        $exc_id   = sanitize_text_field( wp_unslash( $_POST['exception_id'] ?? '' ) );
        $category = sanitize_text_field( wp_unslash( $_POST['category'] ?? '' ) );
        $rule     = sanitize_text_field( wp_unslash( $_POST['rule']     ?? '' ) );
        $post_id  = intval( $_POST['post_id'] ?? 0 );
        if ( ! $exc_id ) wp_die( -1 );
        $items = [ [ 'id' => $exc_id, 'category' => $category, 'rule' => $rule, 'post_id' => $post_id ] ];
    }

    $exceptions = get_option( 'aspera_audit_exceptions', [] );
    if ( ! is_array( $exceptions ) ) $exceptions = [];
    $existing = [];
    foreach ( $exceptions as $e ) { $existing[ $e['id'] ] = true; }

    $added = [];
    foreach ( $items as $item ) {
        $id = sanitize_text_field( $item['id'] ?? '' );
        if ( ! $id || isset( $existing[ $id ] ) ) continue;
        $exceptions[] = [
            'id'         => $id,
            'category'   => sanitize_text_field( $item['category'] ?? '' ),
            'rule'       => sanitize_text_field( $item['rule'] ?? '' ),
            'post_id'    => intval( $item['post_id'] ?? 0 ),
            'created_at' => current_time( 'Y-m-d' ),
        ];
        $existing[ $id ] = true;
        $added[] = $id;
    }

    update_option( 'aspera_audit_exceptions', $exceptions );
    wp_send_json_success( [ 'added' => $added ] );
} );

add_action( 'wp_ajax_aspera_remove_exception', function () {
    check_ajax_referer( 'aspera_refresh_nonce', 'nonce' );
    if ( ! aspera_user_is_administrator() ) wp_die( -1 );

    $items_json = wp_unslash( $_POST['items'] ?? '' );
    $items      = json_decode( $items_json, true );

    if ( is_array( $items ) && ! empty( $items ) ) {
        $ids = array_flip( array_map( 'sanitize_text_field', $items ) );
    } else {
        $exc_id = sanitize_text_field( wp_unslash( $_POST['exception_id'] ?? '' ) );
        if ( ! $exc_id ) wp_die( -1 );
        $ids = [ $exc_id => true ];
    }

    $exceptions = get_option( 'aspera_audit_exceptions', [] );
    if ( ! is_array( $exceptions ) ) $exceptions = [];
    $exceptions = array_values( array_filter( $exceptions, fn( $e ) => ! isset( $ids[ $e['id'] ] ) ) );
    update_option( 'aspera_audit_exceptions', $exceptions );
    wp_send_json_success();
} );

add_action( 'wp_ajax_aspera_cleanup_exceptions', function () {
    check_ajax_referer( 'aspera_refresh_nonce', 'nonce' );
    if ( ! aspera_user_is_administrator() ) wp_die( -1 );

    // Verzamel alle exception_ids die voorkomen in de huidige audit-snapshot
    $snapshot = get_option( 'aspera_audit_snapshot' );
    $cats     = is_string( $snapshot ) ? json_decode( $snapshot, true ) : [];
    $active   = [];
    if ( is_array( $cats ) ) {
        foreach ( $cats as $cat_data ) {
            foreach ( $cat_data['violations'] ?? [] as $v ) {
                $eid = $v['exception_id'] ?? '';
                if ( $eid ) $active[ $eid ] = true;
            }
        }
    }

    // Bewaar alleen exceptions die matchen met een violation in de snapshot
    $exceptions = get_option( 'aspera_audit_exceptions', [] );
    if ( ! is_array( $exceptions ) ) $exceptions = [];
    $before     = count( $exceptions );
    $exceptions = array_values( array_filter( $exceptions, fn( $e ) => isset( $active[ $e['id'] ] ) ) );
    $removed    = $before - count( $exceptions );
    update_option( 'aspera_audit_exceptions', $exceptions );

    wp_send_json_success( [ 'removed' => $removed ] );
} );

add_action( 'wp_ajax_aspera_reset_exceptions', function () {
    check_ajax_referer( 'aspera_refresh_nonce', 'nonce' );
    if ( ! aspera_user_is_administrator() ) wp_die( -1 );

    $before = count( (array) get_option( 'aspera_audit_exceptions', [] ) );
    update_option( 'aspera_audit_exceptions', [] );
    wp_send_json_success( [ 'removed' => $before ] );
} );

add_action( 'wp_ajax_aspera_recheck_violation', function () {
    check_ajax_referer( 'aspera_refresh_nonce', 'nonce' );
    if ( ! aspera_user_is_administrator() ) wp_die( -1 );

    $rule    = sanitize_text_field( $_POST['rule'] ?? '' );
    $post_id = sanitize_text_field( $_POST['post_id'] ?? '' );
    $cat     = sanitize_text_field( $_POST['category'] ?? '' );
    if ( ! $rule ) wp_send_json_error( 'rule ontbreekt.' );

    // Categorie afleiden uit registry als niet meegegeven
    if ( ! $cat ) {
        foreach ( aspera_get_rules_per_category() as $c => $rules ) {
            if ( in_array( $rule, $rules, true ) ) { $cat = $c; break; }
        }
    }
    $endpoint = $cat ? aspera_get_endpoint_for_category( $cat ) : null;
    if ( ! $endpoint ) {
        wp_send_json_error( [ 'message' => 'Geen recheck-endpoint voor categorie "' . $cat . '". Gebruik Vernieuwen.', 'unsupported' => true ] );
    }

    $request = new WP_REST_Request( 'GET', '/aspera/v1/' . $endpoint );
    $request->set_param( 'aspera_key', aspera_get_secret_key() );
    $response = rest_do_request( $request );
    if ( $response->is_error() ) {
        wp_send_json_error( $response->as_error()->get_error_message() );
    }
    $data = $response->get_data();
    $still_present = aspera_walk_for_violation( $data, $rule, $post_id !== '' ? $post_id : null );
    wp_send_json_success( [ 'still_present' => $still_present, 'rule' => $rule, 'post_id' => $post_id ] );
} );

add_action( 'wp_ajax_aspera_apply_fix', function () {
    check_ajax_referer( 'aspera_refresh_nonce', 'nonce' );
    if ( ! aspera_user_is_administrator() ) wp_die( -1 );

    $action  = sanitize_text_field( $_POST['fix_action'] ?? '' );
    $post_id = intval( $_POST['post_id'] ?? 0 );

    $no_post_id_actions = [
        'delete_orphaned_meta', 'delete_orphaned_option', 'delete_wpforms_scheduled_actions',
        'drop_orphaned_table', 'delete_orphaned_taxonomy',
        'delete_taxonomy_backup',
        'delete_orphaned_taxonomy_and_posts', 'delete_orphaned_post_type_posts',
        'delete_orphaned_plugin_options', 'delete_orphaned_plugin_meta', 'delete_cptui_data',
        'delete_impreza_leftover_options', 'delete_impreza_leftover_posts', 'delete_impreza_leftover_meta',
        'delete_theme_mwai_log',
    ];
    if ( ! $action || ( ! $post_id && ! in_array( $action, $no_post_id_actions, true ) ) ) {
        wp_send_json_error( 'Ongeldige parameters.' );
    }

    switch ( $action ) {
        case 'delete_orphaned_meta':
            global $wpdb;
            $meta_key = sanitize_text_field( $_POST['meta_key'] ?? '' );
            if ( ! $meta_key ) {
                wp_send_json_error( 'meta_key ontbreekt.' );
            }
            // Re-verify: bevestig dat meta_key nergens meer legitiem in gebruik is.
            // Zelfde criterium als /meta/validate: een bestaande field key is op zichzelf
            // geen bewijs, want bij een slug-mismatch wijst de referentie naar een veld met
            // een andere slug. Doorslaggevend is of de meta_key bij dat veld hoort, als
            // exacte slug of als repeater-/flexible-rij ervan.
            //
            // Alle referenties worden gecontroleerd, niet alleen de eerste: dezelfde
            // meta_key kan op verschillende posts naar verschillende velden wijzen, en de
            // DELETE hieronder werkt site-breed op meta_key. Eén geldig gebruik blokkeert
            // de hele actie.
            $refs = $wpdb->get_col( $wpdb->prepare(
                "SELECT DISTINCT meta_value FROM {$wpdb->postmeta}
                 WHERE meta_key = %s AND meta_value LIKE 'field_%%'",
                '_' . $meta_key
            ) );
            if ( empty( $refs ) ) {
                wp_send_json_error( 'Verificatie mislukt: geen field_* referentie meer voor "' . $meta_key . '". Voer audit opnieuw uit.' );
            }
            $acf_fields   = aspera_acf_active_fields(); // DB + Local JSON/PHP, zelfde bron als /meta/validate
            $fields_by_key = [];
            $fields_by_id  = [];
            foreach ( $acf_fields as $af ) {
                if ( ! empty( $af['field_key'] ) ) {
                    $fields_by_key[ $af['field_key'] ] = $af;
                }
                $fields_by_id[ (int) $af['ID'] ] = $af;
            }
            foreach ( $refs as $ref ) {
                if ( ! isset( $fields_by_key[ $ref ] ) ) {
                    continue;
                }
                if ( aspera_acf_meta_key_matches_field( $meta_key, $fields_by_key[ $ref ], $fields_by_id ) ) {
                    wp_send_json_error(
                        'Verificatie mislukt: meta_key "' . $meta_key . '" hoort bij het actieve SCF-veld "'
                        . $fields_by_key[ $ref ]['field_slug'] . '". Verwijdering geannuleerd.'
                    );
                }
            }
            $del_data = (int) $wpdb->query( $wpdb->prepare(
                "DELETE FROM {$wpdb->postmeta} WHERE meta_key = %s", $meta_key
            ) );
            $del_ref = (int) $wpdb->query( $wpdb->prepare(
                "DELETE FROM {$wpdb->postmeta} WHERE meta_key = %s", '_' . $meta_key
            ) );
            wp_send_json_success( [
                'message' => 'Meta key "' . $meta_key . '" verwijderd (' . ( $del_data + $del_ref ) . ' rijen).',
            ] );
            break;

        case 'delete_orphaned_option':
            global $wpdb;
            $option_prefix = sanitize_text_field( $_POST['option_prefix'] ?? '' );
            if ( ! $option_prefix ) {
                wp_send_json_error( 'option_prefix ontbreekt.' );
            }
            // Re-verify: actieve SCF field keys, DB + Local JSON/PHP (zelfde bron als /options/validate)
            $active_field_keys = array_column( aspera_acf_active_fields(), 'field_key' );
            // Haal alle _options_* refs op met field_* waarden (zelfde query als options/validate)
            $refs = $wpdb->get_results(
                "SELECT option_name, option_value FROM {$wpdb->options}
                 WHERE option_name LIKE '\\_options\\_%'
                   AND option_value LIKE 'field_%'",
                ARRAY_A
            );
            // Filter op prefix (zelfde extractielogica als options/validate)
            $to_delete = [];
            foreach ( $refs as $ref ) {
                $field_key  = $ref['option_value'];
                $value_name = substr( $ref['option_name'], 1 ); // strip leading _
                // Sla over als field_key nu actief is
                if ( in_array( $field_key, $active_field_keys, true ) ) continue;
                $bare   = preg_replace( '/^options_/', '', $value_name );
                $prefix = 'unknown';
                if ( preg_match( '/^(opt_[a-z]+)/', $bare, $m ) ) {
                    $prefix = $m[1];
                } elseif ( preg_match( '/_(opt_[a-z]+)(?:_\d+)?$/', $bare, $m ) ) {
                    $prefix = $m[1];
                } elseif ( preg_match( '/_(core|header|footer)(?:_[a-z0-9]+)?$/', $bare, $m ) ) {
                    $prefix = $m[1];
                }
                if ( $prefix !== $option_prefix ) continue;
                $to_delete[] = $value_name; // options_... (zonder _)
            }
            if ( empty( $to_delete ) ) {
                wp_send_json_error( 'Geen verweesde options gevonden voor prefix "' . $option_prefix . '". Voer audit opnieuw uit.' );
            }
            $deleted = 0;
            foreach ( $to_delete as $name ) {
                $deleted += (int) $wpdb->query( $wpdb->prepare(
                    "DELETE FROM {$wpdb->options} WHERE option_name = %s OR option_name = %s",
                    '_' . $name, $name
                ) );
            }
            wp_send_json_success( [
                'message' => 'Options voor prefix "' . $option_prefix . '" verwijderd (' . $deleted . ' rijen).',
            ] );
            break;

        case 'delete_wpforms_scheduled_actions':
            global $wpdb;
            $wpforms_active = false;
            foreach ( (array) get_option( 'active_plugins', [] ) as $p ) {
                if ( stripos( $p, 'wpforms' ) !== false ) { $wpforms_active = true; break; }
            }
            if ( $wpforms_active ) {
                wp_send_json_error( 'WPForms is actief — scheduled actions worden niet verwijderd.' );
            }
            $as_table  = $wpdb->prefix . 'actionscheduler_actions';
            $log_table = $wpdb->prefix . 'actionscheduler_logs';
            $table_exists = $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $as_table ) );
            if ( ! $table_exists ) {
                wp_send_json_error( 'actionscheduler_actions tabel niet gevonden.' );
            }
            $action_ids = $wpdb->get_col( "SELECT action_id FROM {$as_table} WHERE hook LIKE 'wpforms%'" );
            $deleted_logs    = 0;
            $deleted_actions = 0;
            if ( ! empty( $action_ids ) ) {
                $placeholders = implode( ',', array_fill( 0, count( $action_ids ), '%d' ) );
                $deleted_logs    = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$log_table} WHERE action_id IN ($placeholders)", $action_ids ) );
                $deleted_actions = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$as_table} WHERE action_id IN ($placeholders)", $action_ids ) );
            }
            wp_send_json_success( [
                'message' => $deleted_actions . ' WPForms scheduled action(s) verwijderd, ' . $deleted_logs . ' loggegevens.',
            ] );
            break;

        case 'enable_page_link_allow_null':
            if ( ! function_exists( 'acf_get_field' ) || ! function_exists( 'acf_update_field' ) ) {
                wp_send_json_error( 'SCF is niet actief.' );
            }
            $field_key = sanitize_text_field( $_POST['field_key'] ?? '' );
            if ( ! $field_key ) {
                wp_send_json_error( 'field_key ontbreekt.' );
            }
            $field = acf_get_field( $field_key );
            if ( ! $field || ( $field['type'] ?? '' ) !== 'page_link' ) {
                wp_send_json_error( 'Veld niet gevonden of is geen page-link — mogelijk al gewijzigd.' );
            }
            if ( (int) ( $field['allow_null'] ?? 0 ) === 1 ) {
                wp_send_json_success( [ 'message' => 'Allow null stond al aan voor "' . ( $field['label'] ?? $field_key ) . '".' ] );
            }
            $field['allow_null'] = 1;
            acf_update_field( $field );
            wp_send_json_success( [ 'message' => 'Allow null ingeschakeld voor page-link "' . ( $field['label'] ?? $field_key ) . '".' ] );
            break;

        case 'drop_orphaned_table':
            global $wpdb;
            $table       = sanitize_key( $_POST['table'] ?? '' );
            $plugin_slug = sanitize_key( $_POST['plugin_slug'] ?? '' );

            if ( ! $table ) {
                wp_send_json_error( 'Tabelnaam ontbreekt.' );
            }
            // Strikte identifier-validatie: alleen alfanumeriek + underscore.
            if ( ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
                wp_send_json_error( 'Ongeldige tabelnaam.' );
            }
            // Prefix-check: tabel moet bij deze WP-installatie horen.
            if ( strpos( $table, $wpdb->prefix ) !== 0 ) {
                wp_send_json_error( 'Tabel buiten huidige wp-prefix — geweigerd.' );
            }
            // Re-verify: bijbehorende plugin mag niet (weer) actief zijn.
            if ( $plugin_slug ) {
                $active = (array) get_option( 'active_plugins', [] );
                foreach ( $active as $p ) {
                    if ( stripos( $p, $plugin_slug ) !== false ) {
                        wp_send_json_error( 'Plugin "' . $plugin_slug . '" is weer actief — tabel "' . $table . '" wordt niet gedropt.' );
                    }
                }
            }
            // Tabel-bestaan
            $exists = $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $table ) );
            if ( ! $exists ) {
                wp_send_json_error( 'Tabel "' . $table . '" bestaat niet (al opgeruimd?).' );
            }
            $dropped = $wpdb->query( "DROP TABLE `" . esc_sql( $table ) . "`" );
            if ( $dropped === false ) {
                wp_send_json_error( 'DROP TABLE mislukt: ' . $wpdb->last_error );
            }
            wp_send_json_success( [ 'message' => 'Tabel "' . $table . '" gedropt.' ] );
            break;

        case 'delete_orphaned_taxonomy':
            $taxonomy_slug = sanitize_key( $_POST['taxonomy_slug'] ?? '' );
            if ( ! $taxonomy_slug ) {
                wp_send_json_error( 'taxonomy_slug ontbreekt.' );
            }
            // Re-verify 1: taxonomy mag niet (weer) geregistreerd zijn.
            if ( taxonomy_exists( $taxonomy_slug ) ) {
                wp_send_json_error( 'Taxonomy "' . $taxonomy_slug . '" is weer geregistreerd — verwijdering geweigerd.' );
            }
            // Re-verify 2: dezelfde referentie-check als /taxonomy/validate.
            // De fix wordt sinds v3.6.0 ook aangeboden wanneer er nog posts aan
            // hangen; dan is het ontbreken van verwijzingen de enige waarborg
            // dat er niets kapotgaat.
            $tax_refs = aspera_taxonomy_references( $taxonomy_slug );
            if ( ! empty( $tax_refs ) ) {
                $ref_locations = array_unique( array_map( fn( $r ) => $r['location'] ?? 'onbekend', $tax_refs ) );
                wp_send_json_error(
                    'Taxonomy "' . $taxonomy_slug . '" wordt nog gerefereerd op ' . count( $tax_refs )
                    . ' plek(ken) (' . implode( ', ', $ref_locations ) . ') — verwijdering geweigerd.'
                );
            }
            $tax_result = aspera_delete_taxonomy_data( $taxonomy_slug );
            if ( $tax_result['terms'] === 0 ) {
                wp_send_json_success( [ 'message' => 'Taxonomy "' . $taxonomy_slug . '" had geen terms meer (al opgeruimd?).' ] );
            }
            $tax_message = 'Taxonomy "' . $taxonomy_slug . '" opgeruimd: ' . $tax_result['terms']
                           . ' terms en ' . $tax_result['relationships'] . ' koppeling(en) verwijderd, posts ongemoeid.';
            $tax_message .= $tax_result['snapshot_option']
                ? ' Backup in option "' . $tax_result['snapshot_option'] . '".'
                : ' Let op: geen backup vastgelegd (te veel rijen).';
            wp_send_json_success( [ 'message' => $tax_message ] );
            break;

        case 'delete_taxonomy_backup':
            $backup_option = sanitize_text_field( $_POST['option_name'] ?? '' );
            if ( ! $backup_option ) {
                wp_send_json_error( 'option_name ontbreekt.' );
            }
            // Veiligheidsgrens: deze actie mag uitsluitend onze eigen backups
            // raken. Zonder deze check zou elke option-naam via de POST-body
            // verwijderbaar zijn.
            if ( strpos( $backup_option, ASPERA_TAXONOMY_BACKUP_PREFIX ) !== 0 ) {
                wp_send_json_error( 'Option "' . $backup_option . '" is geen taxonomy-backup — verwijdering geweigerd.' );
            }
            if ( get_option( $backup_option, null ) === null ) {
                wp_send_json_success( [ 'message' => 'Backup "' . $backup_option . '" bestond niet meer (al opgeruimd?).' ] );
            }
            if ( ! delete_option( $backup_option ) ) {
                wp_send_json_error( 'Verwijderen van "' . $backup_option . '" mislukt.' );
            }
            wp_send_json_success( [ 'message' => 'Backup "' . $backup_option . '" verwijderd.' ] );
            break;

        case 'delete_orphaned_taxonomy_and_posts':
            $taxonomy_slug = sanitize_key( $_POST['taxonomy_slug'] ?? '' );
            $dep_post_type = sanitize_key( $_POST['post_type'] ?? '' );
            $plugin_slug   = sanitize_text_field( $_POST['plugin_slug'] ?? '' );
            if ( ! $taxonomy_slug || ! $dep_post_type ) {
                wp_send_json_error( 'taxonomy_slug of post_type ontbreekt.' );
            }
            // Re-verify: taxonomy en post_type mogen niet (weer) geregistreerd zijn,
            // en de bronplugin mag niet (weer) actief zijn.
            if ( taxonomy_exists( $taxonomy_slug ) ) {
                wp_send_json_error( 'Taxonomy "' . $taxonomy_slug . '" is weer geregistreerd — verwijdering geweigerd.' );
            }
            if ( post_type_exists( $dep_post_type ) ) {
                wp_send_json_error( 'Post type "' . $dep_post_type . '" is weer geregistreerd — verwijdering geweigerd.' );
            }
            if ( $plugin_slug ) {
                foreach ( (array) get_option( 'active_plugins', [] ) as $p ) {
                    if ( stripos( $p, $plugin_slug ) !== false ) {
                        wp_send_json_error( 'Plugin "' . $plugin_slug . '" is weer actief — verwijdering geweigerd.' );
                    }
                }
            }
            $deleted_posts = aspera_delete_posts_by_type( $dep_post_type );
            $tax_result    = aspera_delete_taxonomy_data( $taxonomy_slug );
            wp_send_json_success( [
                'message' => $deleted_posts . ' post(s) van type "' . $dep_post_type . '" en taxonomy "' . $taxonomy_slug . '" (' . $tax_result['terms'] . ' terms) verwijderd.',
            ] );
            break;

        case 'delete_orphaned_post_type_posts':
            $del_post_type = sanitize_key( $_POST['post_type'] ?? '' );
            $plugin_slug    = sanitize_text_field( $_POST['plugin_slug'] ?? '' );
            if ( ! $del_post_type ) {
                wp_send_json_error( 'post_type ontbreekt.' );
            }
            if ( post_type_exists( $del_post_type ) ) {
                wp_send_json_error( 'Post type "' . $del_post_type . '" is weer geregistreerd — verwijdering geweigerd.' );
            }
            if ( $plugin_slug ) {
                foreach ( (array) get_option( 'active_plugins', [] ) as $p ) {
                    if ( stripos( $p, $plugin_slug ) !== false ) {
                        wp_send_json_error( 'Plugin "' . $plugin_slug . '" is weer actief — verwijdering geweigerd.' );
                    }
                }
            }
            $deleted = aspera_delete_posts_by_type( $del_post_type );
            wp_send_json_success( [ 'message' => $deleted . ' post(s) van type "' . $del_post_type . '" verwijderd.' ] );
            break;

        case 'delete_orphaned_plugin_options':
            global $wpdb;
            $opt_prefix  = sanitize_text_field( $_POST['prefix'] ?? '' );
            $plugin_slug = sanitize_text_field( $_POST['plugin_slug'] ?? '' );
            if ( ! $opt_prefix ) {
                wp_send_json_error( 'prefix ontbreekt.' );
            }
            if ( $plugin_slug ) {
                foreach ( (array) get_option( 'active_plugins', [] ) as $p ) {
                    if ( stripos( $p, $plugin_slug ) !== false ) {
                        wp_send_json_error( 'Plugin "' . $plugin_slug . '" is weer actief — verwijdering geweigerd.' );
                    }
                }
            }
            $like    = $wpdb->esc_like( $opt_prefix ) . '%';
            $deleted = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $like ) );
            wp_send_json_success( [ 'message' => $deleted . ' option(s) met prefix "' . $opt_prefix . '" verwijderd.' ] );
            break;

        case 'delete_impreza_leftover_options':
            global $wpdb;
            $il_group  = sanitize_key( $_POST['group'] ?? '' );
            $il_groups = aspera_impreza_leftover_option_groups();
            if ( ! isset( $il_groups[ $il_group ] ) ) {
                wp_send_json_error( 'Onbekende groep.' );
            }
            if ( call_user_func( $il_groups[ $il_group ]['installed'] ) ) {
                wp_send_json_error( $il_groups[ $il_group ]['label'] . ' is weer geïnstalleerd: verwijdering geweigerd.' );
            }
            $il_names = aspera_impreza_leftover_options( $il_group );
            if ( empty( $il_names ) ) {
                wp_send_json_error( 'Geen restant-options meer gevonden.' );
            }
            // Vangnet: ruwe waarden + autoload vastleggen vóór verwijderen (max 2 MB).
            $il_backup = [];
            $il_size   = 0;
            foreach ( $il_names as $il_name ) {
                $il_row = $wpdb->get_row( $wpdb->prepare( "SELECT option_value, autoload FROM {$wpdb->options} WHERE option_name = %s", $il_name ) );
                if ( ! $il_row ) continue;
                $il_size += strlen( $il_row->option_value );
                $il_backup[ $il_name ] = [ 'value' => $il_row->option_value, 'autoload' => $il_row->autoload ];
            }
            $il_backup_name = 'aspera_impreza_options_backup_' . $il_group;
            $il_has_backup  = $il_size <= 2 * MB_IN_BYTES;
            if ( $il_has_backup ) {
                delete_option( $il_backup_name );
                add_option( $il_backup_name, [ 'created' => current_time( 'mysql' ), 'options' => $il_backup ], '', false );
            }
            $il_deleted = 0;
            foreach ( $il_names as $il_name ) {
                if ( delete_option( $il_name ) ) $il_deleted++;
            }
            $il_msg = $il_deleted . ' van ' . count( $il_names ) . ' option(s) van ' . $il_groups[ $il_group ]['label'] . ' verwijderd.';
            $il_msg .= $il_has_backup
                ? ' Backup staat in option "' . $il_backup_name . '" (autoload uit); verwijder die na controle.'
                : ' LET OP: geen backup gemaakt, de waarden samen zijn groter dan 2 MB.';
            wp_send_json_success( [ 'message' => $il_msg ] );
            break;

        case 'delete_impreza_leftover_posts':
            global $wpdb;
            $ip_type  = sanitize_key( $_POST['post_type'] ?? '' );
            $ip_types = aspera_impreza_leftover_post_types();
            if ( ! isset( $ip_types[ $ip_type ] ) ) {
                wp_send_json_error( 'Post type "' . $ip_type . '" is geen restant van Impreza of WPBakery (meer). Voer audit opnieuw uit.' );
            }
            $ip_backup_name = 'aspera_impreza_posts_backup_' . $ip_type;
            $ip_has_backup  = aspera_impreza_leftover_backup( $ip_backup_name, [
                'posts'    => $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->posts} WHERE post_type = %s", $ip_type ), ARRAY_A ),
                'postmeta' => $wpdb->get_results( $wpdb->prepare(
                    "SELECT pm.* FROM {$wpdb->postmeta} pm JOIN {$wpdb->posts} p ON p.ID = pm.post_id WHERE p.post_type = %s", $ip_type
                ), ARRAY_A ),
            ] );
            $ip_deleted = aspera_delete_posts_by_type( $ip_type );
            wp_send_json_success( [ 'message' => $ip_deleted . ' van ' . $ip_types[ $ip_type ]['count'] . ' post(s) van type "' . $ip_type . '" verwijderd.'
                . ( $ip_has_backup
                    ? ' Backup staat in option "' . $ip_backup_name . '" (autoload uit); verwijder die na controle.'
                    : ' LET OP: geen backup gemaakt, de data is groter dan 2 MB.' ) ] );
            break;

        case 'delete_impreza_leftover_meta':
            global $wpdb;
            $im_group = sanitize_key( $_POST['group'] ?? '' );
            $im_keys  = array_map( 'strval', array_keys( aspera_impreza_leftover_meta( $im_group ) ) );
            if ( empty( $im_keys ) ) {
                wp_send_json_error( 'Geen restant-postmeta meer gevonden voor deze groep.' );
            }
            $im_in          = implode( ',', array_fill( 0, count( $im_keys ), '%s' ) );
            $im_backup_name = 'aspera_impreza_meta_backup_' . $im_group;
            $im_has_backup  = aspera_impreza_leftover_backup( $im_backup_name, [
                'postmeta' => $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->postmeta} WHERE meta_key IN ($im_in)", $im_keys ), ARRAY_A ),
            ] );
            $im_deleted = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->postmeta} WHERE meta_key IN ($im_in)", $im_keys ) );
            wp_cache_flush();
            wp_send_json_success( [ 'message' => $im_deleted . ' postmeta-rij(en) verwijderd.'
                . ( $im_has_backup
                    ? ' Backup staat in option "' . $im_backup_name . '" (autoload uit); verwijder die na controle.'
                    : ' LET OP: geen backup gemaakt, de data is groter dan 2 MB.' ) ] );
            break;

        case 'delete_theme_mwai_log':
            $log_paths = aspera_theme_mwai_logs();
            if ( empty( $log_paths ) ) {
                wp_send_json_success( [ 'message' => 'mwai.log was al verwijderd.' ] );
            }
            foreach ( $log_paths as $log_path ) {
                wp_delete_file( $log_path );
                clearstatcache( true, $log_path );
                if ( is_file( $log_path ) ) {
                    wp_send_json_error( 'Verwijderen van ' . basename( dirname( $log_path ) ) . '/mwai.log is mislukt (bestandsrechten?).' );
                }
            }
            wp_send_json_success( [ 'message' => 'mwai.log verwijderd uit de themamap.' ] );
            break;

        case 'delete_orphaned_plugin_meta':
            global $wpdb;
            $meta_prefix = sanitize_text_field( $_POST['prefix'] ?? '' );
            $plugin_slug = sanitize_text_field( $_POST['plugin_slug'] ?? '' );
            if ( ! $meta_prefix ) {
                wp_send_json_error( 'prefix ontbreekt.' );
            }
            if ( $plugin_slug ) {
                foreach ( (array) get_option( 'active_plugins', [] ) as $p ) {
                    if ( stripos( $p, $plugin_slug ) !== false ) {
                        wp_send_json_error( 'Plugin "' . $plugin_slug . '" is weer actief — verwijdering geweigerd.' );
                    }
                }
            }
            $like    = $wpdb->esc_like( $meta_prefix ) . '%';
            $deleted = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->postmeta} WHERE meta_key LIKE %s", $like ) );
            wp_send_json_success( [ 'message' => $deleted . ' postmeta-rij(en) met prefix "' . $meta_prefix . '" verwijderd.' ] );
            break;

        case 'delete_cptui_data':
            $plugin_slug = sanitize_text_field( $_POST['plugin_slug'] ?? 'custom-post-type-ui' );
            foreach ( (array) get_option( 'active_plugins', [] ) as $p ) {
                if ( stripos( $p, $plugin_slug ) !== false ) {
                    wp_send_json_error( 'Plugin "' . $plugin_slug . '" is weer actief — verwijdering geweigerd.' );
                }
            }
            if ( empty( get_option( 'cptui_post_types', null ) ) ) {
                wp_send_json_success( [ 'message' => 'CPTUI-data was al verwijderd (al opgeruimd?).' ] );
            }
            delete_option( 'cptui_post_types' );
            wp_send_json_success( [ 'message' => 'CPTUI post_types-data verwijderd uit wp_options.' ] );
            break;

        default:
            wp_send_json_error( 'Onbekende fix-actie: ' . $action );
    }
} );

function aspera_humanize_rule( string $rule ): string {
    return ucwords( str_replace( '_', ' ', $rule ) );
}

/**
 * Bepaal admin-deeplink voor het oogje per violation.
 * Retourneert null wanneer er geen logische bestemming is.
 *
 * @return array{url:string,title:string}|null
 */
function aspera_get_violation_admin_link( string $category, string $rule, $post_id, string $detail = '' ) {
    // Eerst: post_id leidend voor categorieën die altijd een post bewerken
    $pid = (int) $post_id;
    if ( $pid > 0 ) {
        switch ( $category ) {
            case 'acf_fields':
                $url = get_edit_post_link( $pid, 'raw' );
                if ( $url ) return [ 'url' => $url, 'title' => 'Open field group' ];
                break;
            case 'cpt':
                $url = get_edit_post_link( $pid, 'raw' );
                if ( $url ) return [ 'url' => $url, 'title' => 'Open post type' ];
                break;
        }
    }

    switch ( $category ) {
        case 'cpt':
            return [ 'url' => admin_url( 'edit.php?post_type=acf-post-type' ), 'title' => 'SCF Post Types' ];

        case 'taxonomy':
            return [ 'url' => admin_url( 'edit.php?post_type=acf-taxonomy' ), 'title' => 'SCF Taxonomies' ];

        case 'nav':
            return [ 'url' => admin_url( 'nav-menus.php' ), 'title' => "Menu's" ];

        case 'cache':
            return [ 'url' => admin_url( 'options-general.php?page=wpfastestcacheoptions' ), 'title' => 'WP Fastest Cache' ];

        case 'smtp':
            return [ 'url' => admin_url( 'admin.php?page=wp-mail-smtp' ), 'title' => 'WP Mail SMTP' ];

        case 'security':
            $sec_tab = aspera_security_rules()[ $rule ]['tab'] ?? null;
            if ( $rule === 'security_baseline_setting_off' ) {
                $bl_key  = strtok( $detail, ' ' );
                $sec_tab = aspera_security_baseline()[ $bl_key ]['tab'] ?? $sec_tab;
            }
            if ( $sec_tab === null ) {
                return [ 'url' => admin_url( 'plugins.php' ), 'title' => 'Plugins' ];
            }
            return [ 'url' => admin_url( 'admin.php?page=' . $sec_tab ), 'title' => 'All-In-One Security' ];

        case 'theme_check':
            return [ 'url' => admin_url( 'themes.php' ), 'title' => 'Themes' ];

        case 'wp_settings':
            switch ( $rule ) {
                case 'search_engine_noindex':
                case 'homepage_on_latest_posts':
                case 'homepage_missing':
                    return [ 'url' => admin_url( 'options-reading.php' ), 'title' => 'Reading settings' ];
                case 'permalink_structure_invalid':
                    return [ 'url' => admin_url( 'options-permalink.php' ), 'title' => 'Permalinks' ];
                case 'date_format_invalid':
                case 'timezone_invalid':
                case 'site_language_invalid':
                case 'start_of_week_invalid':
                case 'default_role_invalid':
                case 'users_can_register_enabled':
                case 'admin_email_invalid':
                    return [ 'url' => admin_url( 'options-general.php' ), 'title' => 'General settings' ];
                case 'missing_favicon':
                    return [ 'url' => admin_url( 'customize.php?autofocus[section]=title_tagline' ), 'title' => 'Site identity' ];
                case 'php_version_critical':
                case 'php_version_outdated':
                case 'php_memory_limit_low':
                    return [ 'url' => admin_url( 'site-health.php?tab=debug' ), 'title' => 'Site Health' ];
                case 'orphaned_wpforms_scheduled_actions':
                    return [ 'url' => admin_url( 'tools.php?page=action-scheduler' ), 'title' => 'Action Scheduler' ];
            }
            return null;
    }

    return null;
}

function aspera_get_rules_per_category(): array {
    static $reg = null;
    if ( $reg !== null ) return $reg;
    $reg = [
        'plugins' => [ 'impreza_component_installed','extra_plugin','maintenance_mode_active' ],
        'cpt' => [ 'empty_labels','missing_title_support','nav_menus_no_frontend','nav_menus_missing_frontend','custom_permissions','cptui_leftover' ],
        'db_tables' => [ 'orphaned_table','unknown_table','orphaned_post_type','orphaned_plugin_options','impreza_leftover_options','impreza_leftover_posts','impreza_leftover_meta','orphaned_plugin_meta','wpo_schedule_disabled','wpo_schedule_wrong_interval','wpo_cleanup_task_missing' ],
        'nav' => [ 'unused_nav_menu','external_link_no_target_blank' ],
        'taxonomy' => [ 'orphaned_taxonomy','orphaned_taxonomy_has_dependencies','taxonomy_backup_present' ],
        'acf_fields' => [ 'missing_name','broken_conditional_reference','mixed_choice_key_types','wysiwyg_media_upload_enabled','page_link_missing_allow_null','unused_acf_field' ],
        'meta_orphaned' => [ 'orphaned_meta','orphaned_meta_slug_mismatch','stale_meta_field_key' ],
        'options_orphaned' => [ 'orphaned_option' ],
        'theme_check' => [ 'unauthorized_installed_theme','theme_mwai_log_present' ],
        'wp_settings' => [ 'search_engine_noindex','missing_favicon','permalink_structure_invalid','homepage_on_latest_posts','homepage_missing','date_format_invalid','timezone_invalid','site_language_invalid','start_of_week_invalid','default_role_invalid','users_can_register_enabled','admin_email_invalid','php_version_critical','php_version_outdated','php_memory_limit_low','orphaned_wpforms_scheduled_actions' ],
        'smtp' => [ 'smtp_plugin_inactive','smtp_announcements_visible','smtp_dashboard_widget_visible','smtp_summary_email_enabled','smtp_brevo_api_key_missing','smtp_from_email_not_forced','smtp_from_name_not_forced','smtp_mailer_not_allowed','smtp_do_not_send_enabled','smtp_delivery_errors_hidden','smtp_usage_tracking_enabled','smtp_optimize_sending_enabled' ],
        'cache' => [ 'cache_disabled','cache_preload_disabled','cache_preload_homepage_missing','cache_preload_post_missing','cache_preload_page_missing','cache_preload_cpt_missing','cache_preload_threads_missing','cache_preload_restart_missing','cache_purge_on_new_post_missing','cache_purge_on_update_post_missing','cache_minify_html_disabled','cache_minify_css_disabled','cache_combine_css_disabled','cache_minify_js_enabled','cache_combine_js_enabled','cache_gzip_disabled','cache_browser_caching_disabled','cache_mobile_theme_enabled','cache_logged_in_user_enabled','cache_timeout_missing','cache_timeout_not_daily','cache_timeout_scope_partial','cache_language_not_english','cache_toolbar_admin_only_missing' ],
        'security' => array_keys( aspera_security_rules() ),
    ];
    return $reg;
}

function aspera_get_rule_context(): array {
    static $ctx = null;
    if ( $ctx !== null ) return $ctx;
    $ctx = [
        // ── Cache (WP Fastest Cache) ──────────────────────────────────────
        'cache_disabled' => [ 'label' => 'WP Fastest Cache hoofdstatus uit', 'explanation' => 'Master cache-toggle staat op off; geen enkele pagina wordt gecached.', 'action' => 'WP Fastest Cache > Settings > vink "Cache System" aan.' ],
        'cache_preload_disabled' => [ 'label' => 'Preload uit', 'explanation' => 'Cache-pages worden niet vooraf opgebouwd; eerste bezoeker krijgt langzame uncached response.', 'action' => 'WP Fastest Cache > Preload > activeer Preload + sub-opties (homepage, post, page, customposttypes).' ],
        'cache_preload_homepage_missing' => [ 'label' => 'Homepage niet in preload', 'explanation' => 'De homepage wordt niet vooraf gecached.', 'action' => 'WP Fastest Cache > Preload > vink Homepage aan.' ],
        'cache_preload_post_missing' => [ 'label' => 'Posts niet in preload', 'explanation' => 'Posts worden niet vooraf gecached.', 'action' => 'WP Fastest Cache > Preload > vink Posts aan.' ],
        'cache_preload_page_missing' => [ 'label' => 'Pages niet in preload', 'explanation' => 'Pages worden niet vooraf gecached.', 'action' => 'WP Fastest Cache > Preload > vink Pages aan.' ],
        'cache_preload_cpt_missing' => [ 'label' => 'Custom post types niet in preload', 'explanation' => 'CPT-posts worden niet vooraf gecached.', 'action' => 'WP Fastest Cache > Preload > vink Custom Post Types aan.' ],
        'cache_preload_threads_missing' => [ 'label' => 'Preload-threads niet ingesteld', 'explanation' => 'Aantal parallelle preload-threads is leeg.', 'action' => 'WP Fastest Cache > Preload > stel een waarde in (default 4).' ],
        'cache_preload_restart_missing' => [ 'label' => 'Preload herstart na cache-clear uit', 'explanation' => 'Na een cache-clear wordt preload niet opnieuw uitgevoerd; site blijft uncached tot bezoek.', 'action' => 'WP Fastest Cache > Preload > vink "Restart after completed" aan.' ],
        'cache_purge_on_new_post_missing' => [ 'label' => 'Cache wordt niet gewist bij nieuwe post', 'explanation' => 'Bij publicatie van nieuwe content blijft oude cache staan; nieuwe content niet zichtbaar voor bezoekers.', 'action' => 'WP Fastest Cache > Delete Cache > vink "Clear cache when a post is published" aan.' ],
        'cache_purge_on_update_post_missing' => [ 'label' => 'Cache wordt niet gewist bij update post', 'explanation' => 'Bij content-update blijft oude cache staan; wijzigingen niet zichtbaar.', 'action' => 'WP Fastest Cache > Delete Cache > vink "Clear cache when a post is updated" aan.' ],
        'cache_minify_html_disabled' => [ 'label' => 'Minify HTML uit', 'explanation' => 'HTML-output wordt niet gecomprimeerd; gemiste performance-winst.', 'action' => 'WP Fastest Cache > Settings > vink "Minify HTML" aan.' ],
        'cache_minify_css_disabled' => [ 'label' => 'Minify CSS uit', 'explanation' => 'CSS wordt niet gecomprimeerd.', 'action' => 'WP Fastest Cache > Settings > vink "Minify CSS" aan.' ],
        'cache_combine_css_disabled' => [ 'label' => 'Combine CSS uit', 'explanation' => 'Meerdere CSS-bestanden worden niet samengevoegd; meer HTTP-requests.', 'action' => 'WP Fastest Cache > Settings > vink "Combine CSS" aan.' ],
        'cache_minify_js_enabled' => [ 'label' => 'Minify JS staat aan (moet uit)', 'explanation' => 'Minify JS breekt vaak reCAPTCHA en formulier-scripts; voor Aspera-sites bewust uit.', 'action' => 'WP Fastest Cache > Settings > Minify JS uitvinken.' ],
        'cache_combine_js_enabled' => [ 'label' => 'Combine JS staat aan (moet uit)', 'explanation' => 'Combine JS breekt vaak reCAPTCHA en formulier-scripts; voor Aspera-sites bewust uit.', 'action' => 'WP Fastest Cache > Settings > Combine JS uitvinken.' ],
        'cache_gzip_disabled' => [ 'label' => 'Gzip-compressie uit', 'explanation' => 'Server-output wordt niet gecomprimeerd; tragere transfer.', 'action' => 'WP Fastest Cache > Settings > vink "Gzip" aan.' ],
        'cache_browser_caching_disabled' => [ 'label' => 'Browser caching uit', 'explanation' => 'Browsers krijgen geen cache-headers; statics moeten elke keer opnieuw geladen.', 'action' => 'WP Fastest Cache > Settings > vink "Leverage Browser Caching" aan.' ],
        'cache_mobile_theme_enabled' => [ 'label' => 'Aparte mobiele cache aan (moet uit)', 'explanation' => 'Aparte mobile cache is voor sites met aparte mobiele theme; niet van toepassing bij responsive design.', 'action' => 'WP Fastest Cache > Settings > "Mobile Theme" uitvinken.' ],
        'cache_logged_in_user_enabled' => [ 'label' => 'Cache voor ingelogde users aan', 'explanation' => 'Cachen voor ingelogde users veroorzaakt cross-user-leaks (mini-cart, account-data, nonces) en is een privacy/security-risico, vooral bij WooCommerce.', 'action' => 'WP Fastest Cache > Settings > "Logged-in Users" uitvinken.' ],
        'cache_timeout_missing' => [ 'label' => 'Geen cache-timeout ingesteld', 'explanation' => 'Zonder timeout-rule blijft cache oneindig staan; stale content op stille content-mutaties (widgets, menu).', 'action' => 'WP Fastest Cache > Delete Cache > Timeout Rules > voeg dagelijkse "all/all" rule toe op 00:00.' ],
        'cache_timeout_not_daily' => [ 'label' => 'Cache-timeout niet dagelijks', 'explanation' => 'Standaard is 1× per dag (onceaday/86400). Vaker = onnodig veel preload-werk; zelden = stale content.', 'action' => 'WP Fastest Cache > Delete Cache > Timeout Rules > stel "Once a Day" in.' ],
        'cache_timeout_scope_partial' => [ 'label' => 'Timeout-rule purge-scope onvolledig', 'explanation' => 'Timeout-rule wist niet alle cache; sommige content blijft stale.', 'action' => 'WP Fastest Cache > Delete Cache > Timeout Rules > zet prefix=all en content=all.' ],
        'cache_language_not_english' => [ 'label' => 'Plugin-taal niet Engels', 'explanation' => 'Admin-interface van WP Fastest Cache is niet op Engels gezet; visueel inconsistent met overige Aspera-conventie.', 'action' => 'WP Fastest Cache > Languages > kies English (US) of English (UK).' ],
        'cache_toolbar_admin_only_missing' => [ 'label' => 'Admin-toolbar niet beperkt tot beheerder', 'explanation' => 'Cache-toolbar is voor andere user-rollen zichtbaar; klanten zien admin-tooling.', 'action' => 'WP Fastest Cache > Toolbar > activeer "Admin only".' ],

        // ── SCF slugs / cross-context ─────────────────────────────────────
        'missing_name' => [ 'label' => 'SCF-veld zonder naam', 'explanation' => 'Field heeft geen naam-attribuut.', 'action' => 'Open de field group in SCF en geef het veld een naam.' ],
        'broken_conditional_reference' => [ 'label' => 'SCF conditional logic verwijst naar niet-bestaand veld', 'explanation' => 'Een veld heeft conditional-logic die wijst naar een veld dat niet (meer) bestaat.', 'action' => 'Open de field group, los de conditional logic op (verwijder of pas aan).' ],
        'mixed_choice_key_types' => [ 'label' => 'SCF select-veld met gemixte key-types', 'explanation' => 'Choices in een select hebben deels numerieke deels string-keys; lastig te queryen.', 'action' => 'Standaardiseer choice-keys (alle string of alle numeriek).' ],
        'wysiwyg_media_upload_enabled' => [ 'label' => 'SCF wysiwyg met media-upload aan', 'explanation' => 'Een wysiwyg-veld laat media-upload toe; klanten kunnen ongecontroleerd images plaatsen.', 'action' => 'SCF veld > Toolbar > zet "Media Upload" uit.' ],
        'page_link_missing_allow_null' => [ 'label' => 'SCF page-link zonder allow null', 'explanation' => 'Een page-link-veld heeft "Sta null toe" uitgeschakeld; het veld kan dan niet leeggelaten worden.', 'action' => 'SCF veld > zet "Sta null toe" aan (of gebruik de Fix-knop).' ],

        // ── Orphaned ─────────────────────────────────────────────────────
        'orphaned_meta' => [ 'label' => 'Verweesde post-meta', 'explanation' => 'Een meta_key wordt nergens meer in field groups, templates of code gerefereerd; alleen historische data in postmeta.', 'action' => 'Beoordeel of de meta verwijderd kan; gebruik fix-button om alle rijen te verwijderen.' ],
        'orphaned_meta_slug_mismatch' => [ 'label' => 'Meta-key hoort niet bij zijn veld', 'explanation' => 'De _-referentie wijst naar een bestaand SCF-veld, maar de meta_key komt niet overeen met de slug van dat veld en is ook geen repeater-, flexible- of groepsrij ervan. Ontstaat bij een hernoemd, verwijderd of gedupliceerd veld: de oude meta-rij blijft achter met een referentie naar het overgebleven veld.', 'action' => 'Controleer of de data nog ergens gebruikt wordt; gebruik de fix-button om de rijen en de _-referentie te verwijderen.' ],
        'stale_meta_field_key' => [ 'label' => 'Verouderde field key referentie', 'explanation' => 'Een veld met deze slug bestaat nog, maar de _-referentie wijst naar een field key die niet meer bestaat. SCF valt dan terug op naam-lookup, waardoor het veld meestal blijft werken maar de koppeling niet meer expliciet is.', 'action' => 'Werk de _-referentie bij naar de actuele field key van het veld met deze slug.' ],
        'orphaned_table' => [ 'label' => 'Verweesde database-tabel', 'explanation' => 'Een tabel hoort bij een plugin/feature die niet meer actief is.', 'action' => 'Bevestig dat de tabel niet meer nodig is en drop hem.' ],
        'wpo_schedule_disabled' => [ 'label' => 'WP-Optimize opschoning staat uit', 'explanation' => 'De geplande opschoning van WP-Optimize is uitgeschakeld. Revisies, auto-drafts en verlopen transients blijven zich dan opstapelen in de database.', 'action' => 'Zet in WP-Optimize onder Settings de optie "Enable scheduled clean-up and optimization" aan.' ],
        'wpo_schedule_wrong_interval' => [ 'label' => 'WP-Optimize met afwijkend interval', 'explanation' => 'De geplande opschoning draait op een ander interval dan dagelijks. Bij een lagere frequentie loopt de database tussen twee runs verder vol.', 'action' => 'Zet het interval in WP-Optimize op Daily.' ],
        'wpo_cleanup_task_missing' => [ 'label' => 'WP-Optimize mist opschoontaken', 'explanation' => 'Een of meer van de vier standaardtaken staan niet aangevinkt: database optimize, clean post revisions, remove auto draft posts en remove expired transient options.', 'action' => 'Vink de ontbrekende taken aan in WP-Optimize onder Settings.' ],
        'unknown_table' => [ 'label' => 'Onbekende database-tabel', 'explanation' => 'Een tabel is niet herkend uit de Aspera-whitelist; mogelijk onbekende plugin of legacy.', 'action' => 'Onderzoek herkomst en classificeer (governed/orphaned).' ],
        'orphaned_post_type' => [ 'label' => 'Verweesde posts van inactief post-type', 'explanation' => 'Posts in een post-type dat niet meer geregistreerd is.', 'action' => 'Onderzoek herkomst; verwijderen of post-type herregistreren.' ],
        'impreza_leftover_options' => [ 'label' => 'Impreza-restanten in options', 'explanation' => 'Impreza (of het meegeleverde WPBakery) is niet meer geïnstalleerd, maar de options ervan staan nog in de database. Ze worden niet meer gelezen; een deel laadt wel bij elke request mee (autoload).', 'action' => 'Verwijder de options met de fix-button. Vooraf wordt een backup in een eigen option gezet.' ],
        'impreza_leftover_posts' => [ 'label' => 'Impreza-restanten in posts', 'explanation' => 'Impreza, UpSolution Core of WPBakery is niet meer geïnstalleerd, maar templates, headers, page blocks of andere posts ervan staan nog in de database. Ze zijn in wp-admin niet meer zichtbaar.', 'action' => 'Verwijder de posts met de fix-button. Vooraf wordt een backup in een eigen option gezet. Controleer bij portfolio, testimonials en formulierinzendingen eerst of de inhoud is overgezet.' ],
        'impreza_leftover_meta' => [ 'label' => 'Impreza-restanten in postmeta', 'explanation' => 'Pagina- en afbeeldingsinstellingen van Impreza of WPBakery staan nog bij de posts, terwijl niets ze nog leest.', 'action' => 'Verwijder de rijen met de fix-button. Vooraf wordt een backup in een eigen option gezet.' ],
        'impreza_component_installed' => [ 'label' => 'UpSolution Core of WPBakery aanwezig', 'explanation' => 'Deze plugin hoort bij Impreza en wordt op elke site vervangen door een maatwerkthema met SCF.', 'action' => 'Migreer de site naar een maatwerkthema en verwijder daarna de plugin.' ],
        'orphaned_plugin_options' => [ 'label' => 'Options van inactieve plugin', 'explanation' => 'wp_options-rijen van een plugin die niet meer actief is.', 'action' => 'Beoordeel of options nog nodig (deactivatie tijdelijk?) en verwijder anders.' ],
        'orphaned_plugin_meta' => [ 'label' => 'Postmeta van inactieve plugin', 'explanation' => 'Postmeta-rijen van een plugin die niet meer actief is.', 'action' => 'Beoordeel en verwijder.' ],
        'orphaned_taxonomy' => [ 'label' => 'Verweesde taxonomy', 'explanation' => 'Een taxonomy is niet meer geregistreerd maar terms en relaties bestaan nog.', 'action' => 'Verwijder ongebruikte terms of herregistreer de taxonomy.' ],
        'orphaned_taxonomy_has_dependencies' => [ 'label' => 'Verweesde taxonomy met dependencies', 'explanation' => 'Taxonomy is verdwenen maar er zijn nog posts/term-relations gekoppeld; opruimen vereist eerst dependency-resolutie.', 'action' => 'Identificeer afhankelijke posts; verwijder relaties voor je de taxonomy laat staan.' ],
        'taxonomy_backup_present' => [ 'label' => 'Backup van opgeruimde taxonomy aanwezig', 'explanation' => 'Bij het opruimen van een verweesde taxonomy zijn de verwijderde rijen vastgelegd in een option, zodat de actie terug te draaien is.', 'action' => 'Controleer of er niets ontbreekt en verwijder de backup daarna.' ],
        'orphaned_option' => [ 'label' => 'Verweesde wp_option', 'explanation' => 'Een wp_options-key matcht geen actieve plugin/theme.', 'action' => 'Beoordeel en verwijder indien legacy.' ],
        'orphaned_wpforms_scheduled_actions' => [ 'label' => 'WPForms scheduled actions terwijl plugin inactief', 'explanation' => 'In de actionscheduler-tabellen staan WPForms-hooks terwijl WPForms niet (meer) actief is. Deze blijven failen en groeien onbeperkt.', 'action' => 'Gebruik de fix-button om alle WPForms scheduled actions en logs op te ruimen.' ],

        // ── Hardcoded content ─────────────────────────────────────────────

        // ── Forms / reCAPTCHA / Cookies ───────────────────────────────────

        // ── WPBakery / Modules / Widgets ──────────────────────────────────

        // ── Theme / Header / Permalinks / Settings ────────────────────────
        'unauthorized_installed_theme' => [ 'label' => 'Geïnstalleerd thema niet toegestaan', 'explanation' => 'Alleen het actieve maatwerkthema en een eventuele parent horen geïnstalleerd te zijn. Impreza en child themes daarvan worden altijd gemeld.', 'action' => 'Verwijder ongebruikte themas via Appearance > Themes; vervang Impreza door een maatwerkthema.' ],
        'theme_mwai_log_present' => [ 'label' => 'AI Engine-log openbaar in themamap', 'explanation' => 'AI Engine houdt in mwai.log bij welke themabestanden gewijzigd zijn. Het bestand is via de thema-URL doorgaans voor iedereen te openen en toont de opbouw van het thema en de wijzigingstijden.', 'action' => 'Verwijder het bestand met de fix-button. AI Engine maakt het opnieuw aan bij een volgende themawijziging via MCP; blokkeer *.log in .htaccess om dat af te vangen.' ],
        'smtp_plugin_inactive' => [ 'label' => 'WP Mail SMTP niet actief', 'explanation' => 'Zonder WP Mail SMTP verstuurt WordPress via de PHP mail-functie van de server, zonder authenticatie en zonder verzendlog.', 'action' => 'Installeer en activeer WP Mail SMTP en configureer een mailer.' ],
        'smtp_announcements_visible' => [ 'label' => 'WP Mail SMTP announcements zichtbaar', 'explanation' => 'De plugin toont aankondigingen en promotieblokken in wp-admin.', 'action' => 'WP Mail SMTP > Settings > General > zet "Hide Announcements" aan.' ],
        'smtp_dashboard_widget_visible' => [ 'label' => 'WP Mail SMTP dashboard widget zichtbaar', 'explanation' => 'De plugin plaatst een eigen widget op het WordPress-dashboard.', 'action' => 'WP Mail SMTP > Settings > General > zet "Hide Dashboard Widget" aan.' ],
        'smtp_summary_email_enabled' => [ 'label' => 'WP Mail SMTP weekmail actief', 'explanation' => 'De plugin mailt wekelijks een verzendoverzicht naar de beheerder.', 'action' => 'WP Mail SMTP > Settings > General > zet "Disable Email Summaries" aan.' ],
        'smtp_do_not_send_enabled' => [ 'label' => 'Do Not Send staat aan', 'explanation' => 'WP Mail SMTP blokkeert alle uitgaande mail. Formulierinzendingen, bestellingen en wachtwoordherstel komen niet aan, zonder zichtbare fout op de site.', 'action' => 'WP Mail SMTP > Settings > General > zet "Do Not Send" uit.' ],
        'smtp_delivery_errors_hidden' => [ 'label' => 'Email delivery errors verborgen', 'explanation' => 'Verzendfouten worden niet meer in wp-admin getoond; een kapotte mailconfiguratie blijft daardoor onopgemerkt.', 'action' => 'WP Mail SMTP > Settings > General > zet "Hide Email Delivery Errors" uit.' ],
        'smtp_usage_tracking_enabled' => [ 'label' => 'Usage tracking aan', 'explanation' => 'De plugin stuurt gebruiksgegevens over deze site naar de maker.', 'action' => 'WP Mail SMTP > Settings > General > zet "Allow Usage Tracking" uit.' ],
        'smtp_optimize_sending_enabled' => [ 'label' => 'Optimize Email Sending aan', 'explanation' => 'E-mail wordt asynchroon via een wachtrij verstuurd in plaats van direct. Bij een haperende cron blijft mail in de wachtrij staan zonder foutmelding.', 'action' => 'WP Mail SMTP > Settings > General > zet "Optimize Email Sending" uit.' ],
        'smtp_mailer_not_allowed' => [ 'label' => 'Niet-toegestane mailer', 'explanation' => 'Alleen Brevo en Other SMTP zijn toegestaan. Een andere mailer betekent een niet-ondersteund verzendpad, of bij de PHP mail-functie helemaal geen authenticatie.', 'action' => 'WP Mail SMTP > Settings > Mail > kies Brevo of Other SMTP.' ],
        'smtp_brevo_api_key_missing' => [ 'label' => 'Brevo API-key ontbreekt', 'explanation' => 'De mailer staat op Brevo maar het API-key-veld is leeg; uitgaande mail kan niet verstuurd worden.', 'action' => 'WP Mail SMTP > Settings > Brevo > vul de API-key in.' ],
        'smtp_from_email_not_forced' => [ 'label' => 'From Email niet geforceerd', 'explanation' => 'Zonder Force From Email mogen plugins een eigen afzenderadres meesturen, wat de afleverbaarheid en SPF/DKIM-uitlijning ondermijnt.', 'action' => 'WP Mail SMTP > Settings > Mail > zet "Force From Email" aan.' ],
        'smtp_from_name_not_forced' => [ 'label' => 'From Name niet geforceerd', 'explanation' => 'Zonder Force From Name bepaalt elke plugin zelf de afzendernaam, wat inconsistente afzenders in de inbox oplevert.', 'action' => 'WP Mail SMTP > Settings > Mail > zet "Force From Name" aan.' ],
        'permalink_structure_invalid' => [ 'label' => 'Permalink-structuur niet conform', 'explanation' => 'Permalink-structure is iets anders dan /%postname%/ of /%category%/%postname%/.', 'action' => 'Settings > Permalinks > kies "Post name".' ],
        'homepage_on_latest_posts' => [ 'label' => 'Homepage staat op latest posts', 'explanation' => 'Voorpagina toont laatste posts in plaats van static page.', 'action' => 'Settings > Reading > kies "A static page".' ],
        'homepage_missing' => [ 'label' => 'Static homepage ontbreekt of unpublished', 'explanation' => 'Voorpagina is op static page gezet maar de pagina bestaat niet of is niet gepubliceerd.', 'action' => 'Settings > Reading > selecteer een gepubliceerde page als front page.' ],
        'date_format_invalid' => [ 'label' => 'Datum-format afwijkend', 'explanation' => 'Settings > General > Date Format ≠ "j F Y".', 'action' => 'Settings > General > Custom > j F Y.' ],
        'timezone_invalid' => [ 'label' => 'Tijdzone afwijkend', 'explanation' => 'Site-tijdzone ≠ Europe/Amsterdam.', 'action' => 'Settings > General > Timezone > Amsterdam.' ],
        'site_language_invalid' => [ 'label' => 'Site-taal afwijkend', 'explanation' => 'get_locale() niet in [nl_NL, en_US, en_GB].', 'action' => 'Settings > General > Site Language > Nederlands of English.' ],
        'start_of_week_invalid' => [ 'label' => 'Eerste dag van de week niet maandag', 'explanation' => 'start_of_week ≠ 1 (maandag).', 'action' => 'Settings > General > Week Starts On > Monday.' ],
        'default_role_invalid' => [ 'label' => 'Default user-rol niet subscriber', 'explanation' => 'New User Default Role ≠ subscriber.', 'action' => 'Settings > General > New User Default Role > Subscriber.' ],
        'users_can_register_enabled' => [ 'label' => 'Membership-registratie aan', 'explanation' => 'Anyone can register staat aan; ongewenste user-creatie mogelijk.', 'action' => 'Settings > General > Membership > vink uit.' ],
        'admin_email_invalid' => [ 'label' => 'Admin-email afwijkend', 'explanation' => 'admin_email ≠ wp@asperagrafica.nl.', 'action' => 'Settings > General > Administration Email Address > wp@asperagrafica.nl.' ],
        'php_version_critical' => [ 'label' => 'PHP-versie kritiek verouderd', 'explanation' => 'PHP < ' . ASPERA_PHP_MINIMUM . '; security-risico en compatibiliteitsproblemen.', 'action' => 'Hosting > PHP-versie naar ' . ASPERA_PHP_BASELINE . ' of hoger.' ],
        'php_version_outdated' => [ 'label' => 'PHP-versie onder norm', 'explanation' => 'PHP < ' . ASPERA_PHP_BASELINE . '; nog ondersteund, maar niet de Aspera-norm.', 'action' => 'Hosting > PHP-versie naar ' . ASPERA_PHP_BASELINE . ' of hoger.' ],
        'php_memory_limit_low' => [ 'label' => 'PHP memory limit te laag', 'explanation' => 'memory_limit < 128M; complexe pagina\'s kunnen crashen.', 'action' => 'Hosting > verhoog memory_limit naar 256M.' ],
        'search_engine_noindex' => [ 'label' => 'Site geblokkeerd voor zoekmachines', 'explanation' => 'blog_public=0; site indexeert niet. Severity is critical op hoofddomein en warning op subdomein (subdomeinen worden vaak voor dev/test ingezet).', 'action' => 'Settings > Reading > "Discourage search engines" uitvinken.' ],
        'missing_favicon' => [ 'label' => 'Favicon ontbreekt', 'explanation' => 'Site Icon is niet ingesteld.', 'action' => 'Settings > General > Site Icon > upload.' ],

        // ── Header / Breakpoints ──────────────────────────────────────────

        // ── Naming ────────────────────────────────────────────────────────

        // ── Options config ────────────────────────────────────────────────

        // ── Colors ────────────────────────────────────────────────────────

        // ── Plugins ───────────────────────────────────────────────────────
        'extra_plugin' => [ 'label' => 'Extra plugin actief', 'explanation' => 'Plugin niet in Aspera-whitelist; bewust of legacy?', 'action' => 'Beoordeel of plugin nodig is, anders deactiveren/verwijderen.' ],
        'maintenance_mode_active' => [ 'label' => 'Maintenance mode staat aan', 'explanation' => 'Let op: maintenance mode staat nog aan. De site is niet publiek bereikbaar.', 'action' => 'Deactiveer Slim Maintenance Mode zodra de werkzaamheden klaar zijn.' ],

        // ── CPT ───────────────────────────────────────────────────────────
        'empty_labels' => [ 'label' => 'CPT zonder labels', 'explanation' => 'Labels-array is leeg of incomplete.', 'action' => 'Vul labels (singular_name, menu_name, etc.).' ],
        'missing_title_support' => [ 'label' => 'CPT zonder title-support', 'explanation' => 'CPT heeft geen "title" in supports; admin-edit broken.', 'action' => 'Voeg "title" toe.' ],
        'nav_menus_no_frontend' => [ 'label' => 'CPT zonder publicly_queryable', 'explanation' => 'CPT laat zich niet via menu naar frontend linken.', 'action' => 'Beoordeel; activeer publicly_queryable indien nodig.' ],
        'nav_menus_missing_frontend' => [ 'label' => 'CPT niet kiesbaar in menu\'s', 'explanation' => 'Het post type heeft een voorkant, maar show_in_nav_menus staat uit. Losse items zijn dan niet aan een menu toe te voegen.', 'action' => 'Beoordeel of dit bewust is; zet anders show_in_nav_menus aan in de CPT-registratie.' ],
        'custom_permissions' => [ 'label' => 'CPT met eigen gebruikersrechten', 'explanation' => 'rename_capabilities staat aan, waardoor het post type eigen rechten gebruikt. Rollen zonder die rechten zien het post type niet in wp-admin.', 'action' => 'Beoordeel of dit bewust is; zet anders de eigen rechten uit in de CPT-registratie.' ],
        'cptui_leftover' => [ 'label' => 'CPTUI-data nog aanwezig', 'explanation' => 'cptui_post_types option bestaat terwijl SCF leidend is.', 'action' => 'Verwijder CPTUI-data of migreer.' ],

        // ── Nav ──────────────────────────────────────────────────────────
        'unused_nav_menu' => [ 'label' => 'Ongebruikt navigatiemenu', 'explanation' => 'Menu bestaat maar is nergens aan een location toegewezen.', 'action' => 'Verwijder of wijs toe aan location.' ],
        'external_link_no_target_blank' => [ 'label' => 'Externe link zonder target=_blank', 'explanation' => 'Custom link in menu wijst naar externe URL maar opent in zelfde tab.', 'action' => 'Menu-item > zet "Open in new tab" aan.' ],

        // ── CSS ───────────────────────────────────────────────────────────

        // ── WPBakery shortcode-conventies ─────────────────────────────────
        'unused_acf_field' => [ 'label' => 'Leeg SCF-veld (aannemelijk deprecated)', 'explanation' => 'Het veld is leeg op de enige pagina waarvoor deze field group geldt. Er is geen tweede post die de waarde alsnog vult, dus het veld wordt nergens gebruikt en houdt onnodig ruimte bezet in de editor.', 'action' => 'Controleer of het veld nog nodig is; zo niet, verwijder het uit de field group en haal daarna de eventuele verwijzing uit het template.' ],

        // ── Grid (us_header / us_grid_layout) ─────────────────────────────

        // ── Header config ─────────────────────────────────────────────────

        // ── Forms (overig) ────────────────────────────────────────────────

        // ── Misc ─────────────────────────────────────────────────────────
    ];
    // Beveiliging: uitleg komt uit de centrale regeldefinitie.
    foreach ( aspera_security_rules() as $sec_rule => $sec_def ) {
        $ctx[ $sec_rule ] = [ 'label' => $sec_def['label'], 'explanation' => $sec_def['explanation'], 'action' => $sec_def['action'] ];
    }
    return $ctx;
}

function aspera_dashboard_widget_render(): void {
    $score    = get_option( 'aspera_audit_score' );
    $date_raw = get_option( 'aspera_audit_date' );
    $summary  = get_option( 'aspera_audit_summary' );
    $snapshot = get_option( 'aspera_audit_snapshot' );

    $data = is_string( $summary )  ? json_decode( $summary,  true ) : [];
    $cats = is_string( $snapshot ) ? json_decode( $snapshot, true ) : [];

    $cat_labels = [
        'plugins'          => 'Plugins',
        'cpt'              => 'Custom Post Types',
        'db_tables'        => 'Database Tabellen',
        'nav'              => 'Navigatiemenu\'s',
        'taxonomy'         => 'Taxonomieën',
        'acf_fields'       => 'SCF Field Groups',
        'meta_orphaned'    => 'Orphaned SCF Meta',
        'options_orphaned' => 'Verweesde Options',
        'theme_check'      => 'Thema\'s',
        'wp_settings'      => 'WP Core configuratie',
        'cache'            => 'Cache',
        'smtp'             => 'SMTP',
        'security'         => 'Beveiliging',
    ];

    $sev_colors = [
        'critical'    => '#d63638',
        'error'       => '#d63638',
        'warning'     => '#dba617',
        'observation' => '#5856d6',
    ];

    $nonce = wp_create_nonce( 'aspera_refresh_nonce' );

    // ── Uitzonderingen laden ───────────────────────────────────────────────────
    $exceptions_raw = get_option( 'aspera_audit_exceptions', [] );
    if ( ! is_array( $exceptions_raw ) ) $exceptions_raw = [];
    $exc_index = [];
    foreach ( $exceptions_raw as $e ) {
        $exc_index[ $e['id'] ] = true;
    }

    // ── Uitgeschakelde categorieën (huidige instelling, voor de toggles) ──────
    $disabled_setting = array_flip( aspera_disabled_categories() );

    // ── Inline stijlen (native WP admin kleuren) ──────────────────────────────
    echo '<style>
        #aspera-audit-page details > summary { list-style: none; user-select: none; }
        #aspera-audit-page details > summary::-webkit-details-marker { display: none; }
        #aspera-audit-page details[open] .aspera-chevron { transform: rotate(90deg); }
        #aspera-audit-page .aspera-chevron { display:inline-block; transition: transform 0.15s; margin-right:4px; color:#72777c; }
        #aspera-audit-page .aspera-viol-row:last-child { border-bottom: none !important; }
        #aspera-audit-page .aspera-exc-btn { background:none; border:none; padding:0; cursor:pointer; font-size:11px; color:#a7aaad; text-decoration:underline; flex-shrink:0; margin-left:auto; }
        #aspera-audit-page .aspera-exc-btn:hover { color:#d63638; }
        #aspera-audit-page .aspera-exc-btn.is-excepted { color:#a7aaad; }
        #aspera-audit-page .aspera-exc-btn.is-excepted:hover { color:#2271b1; }
        #aspera-audit-page .aspera-exc-cb { flex-shrink:0; margin:3px 0 0; cursor:pointer; }
        #aspera-audit-page .aspera-bulk-bar { display:flex; align-items:center; gap:8px; padding:6px 0; }
        #aspera-audit-page .aspera-bulk-bar .aspera-select-all-lbl { display:flex; align-items:center; font-size:12px; color:#50575e; cursor:pointer; user-select:none; }
        #aspera-audit-page .aspera-bulk-bar .aspera-select-all-lbl input { margin:0; cursor:pointer; }
        #aspera-audit-page .aspera-bulk-bar .aspera-bulk-btn { display:none; }
        #aspera-audit-page .aspera-bulk-bar.has-selection .aspera-bulk-btn { display:inline-block; }
        #aspera-audit-page .aspera-bulk-btn { font-size:12px; cursor:pointer; background:#f0f0f0; border:1px solid #c3c4c7; border-radius:3px; padding:2px 10px; }
        #aspera-audit-page .aspera-bulk-btn:hover { background:#e0e0e0; }
        #aspera-audit-page .aspera-bulk-bar-ignored { display:none; align-items:center; gap:8px; padding:6px 0; }
        #aspera-audit-page .aspera-bulk-bar-ignored.has-selection { display:flex; }
        #aspera-audit-page .aspera-bulk-btn-ignored { font-size:12px; cursor:pointer; background:#f0f0f0; border:1px solid #c3c4c7; border-radius:3px; padding:2px 10px; }
        #aspera-audit-page .aspera-bulk-btn-ignored:hover { background:#e0e0e0; }
        #aspera-audit-page .aspera-ignored { opacity:0.45; }
        #aspera-audit-page .aspera-sev-filter-btn { transition: opacity 0.15s, transform 0.1s; }
        #aspera-audit-page .aspera-sev-filter-btn:not(:disabled):hover { opacity: 0.85; }
        #aspera-audit-page .aspera-sev-filter-btn.is-active { box-shadow: 0 0 0 2px #1d2327; }
        #aspera-audit-page.is-filtering .aspera-viol-row { display: none !important; }
        #aspera-audit-page.is-filtering-critical    .aspera-viol-row.aspera-sev-critical    { display: flex !important; }
        #aspera-audit-page.is-filtering-error       .aspera-viol-row.aspera-sev-error       { display: flex !important; }
        #aspera-audit-page.is-filtering-warning     .aspera-viol-row.aspera-sev-warning     { display: flex !important; }
        #aspera-audit-page.is-filtering-observation .aspera-viol-row.aspera-sev-observation { display: flex !important; }
        #aspera-audit-page.is-filtering-ignored     .aspera-viol-row.aspera-ignored         { display: flex !important; }
        #aspera-audit-page.is-filtering-fixable     .aspera-viol-row.aspera-is-fixable      { display: flex !important; }
        #aspera-audit-page.is-filtering .aspera-cat-details.aspera-cat-empty { display: none; }
        #aspera-audit-page.is-searching .aspera-viol-row.aspera-no-search-match { display: none !important; }
        #aspera-audit-page.is-searching .aspera-cat-details.aspera-cat-search-empty { display: none; }
        #aspera-audit-page #aspera-search-input { width:240px; padding:4px 8px; font-size:13px; border:1px solid #c3c4c7; border-radius:3px; }
        #aspera-audit-page .aspera-row-tools { display:flex; gap:4px; align-items:center; flex-shrink:0; margin-left:auto; }
        #aspera-audit-page .aspera-row-tool { font-size:11px; cursor:pointer; background:#f0f0f0; color:#50575e; border:1px solid #c3c4c7; border-radius:3px; padding:2px 7px; line-height:1.4; }
        #aspera-audit-page a.aspera-row-tool { text-decoration:none; display:inline-block; }
        #aspera-audit-page .aspera-row-tool:hover { background:#e0e0e0; }
        #aspera-audit-page .aspera-row-tool.is-flash { background:#00a32a; color:#fff; border-color:#00a32a; }
        #aspera-audit-page .aspera-viol-row.is-resolved { background:#e6f6ea; transition:opacity 0.4s, max-height 0.4s, padding 0.4s; }
        #aspera-audit-page .aspera-viol-row.is-fading { opacity:0; max-height:0; padding-top:0 !important; padding-bottom:0 !important; overflow:hidden; }
        #aspera-audit-page #aspera-group-toggle { font-size:12px; cursor:pointer; background:#f6f7f7; border:1px solid #c3c4c7; border-radius:3px; padding:4px 10px; }
        #aspera-audit-page #aspera-group-toggle.is-active { background:#1d2327; color:#fff; border-color:#1d2327; }
        #aspera-audit-page.is-grouped .aspera-tab-content[data-tab-content="issues"] > div:not(#aspera-grouped-view) { display:none; }
        #aspera-audit-page #aspera-grouped-view { display:none; border:1px solid #dcdcde; border-radius:4px; overflow:hidden; margin-bottom:12px; }
        #aspera-audit-page.is-grouped #aspera-grouped-view { display:block; }
        #aspera-audit-page #aspera-grouped-view .aspera-group-post { border-bottom:1px solid #dcdcde; }
        #aspera-audit-page #aspera-grouped-view .aspera-group-post:last-child { border-bottom:none; }
        #aspera-audit-page #aspera-grouped-view summary { display:flex; align-items:center; justify-content:space-between; padding:7px 12px; cursor:pointer; background:#f6f7f7; }
        #aspera-audit-page #aspera-grouped-view .aspera-group-body { padding:8px 12px; background:#fff; }
        #aspera-audit-page .aspera-fix-btn { font-size:11px; cursor:pointer; background:#00a32a; color:#fff; border:none; border-radius:3px; padding:2px 8px; flex-shrink:0; margin-left:auto; font-weight:600; }
        #aspera-audit-page .aspera-fix-btn:hover { background:#00831f; }
        #aspera-audit-page .aspera-bulk-fix-btn { font-size:12px; cursor:pointer; background:#00a32a; color:#fff; border:none; border-radius:3px; padding:2px 10px; font-weight:600; }
        #aspera-audit-page .aspera-bulk-fix-btn:hover { background:#00831f; }
        #aspera-audit-toolbar { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; padding:8px 0 12px; border-bottom:1px solid #dcdcde; margin-bottom:12px; }
        #aspera-audit-sticky-bar { position:sticky; bottom:0; left:0; right:0; background:#f0f0f1; border-top:1px solid #c3c4c7; padding:10px 16px; margin:24px -20px 0; display:flex; align-items:center; justify-content:flex-end; gap:8px; box-shadow:0 -2px 6px rgba(0,0,0,0.04); z-index:50; }
        @media print { #aspera-audit-sticky-bar { display:none !important; } }
        #aspera-hero { display:flex; align-items:center; gap:24px; padding:18px 22px; border-radius:6px; margin-bottom:14px; flex-wrap:wrap; }
        #aspera-hero.is-green  { background:linear-gradient(135deg, #e6f6ea 0%, #f6fbf7 100%); border:1px solid #b7e0c2; }
        #aspera-hero.is-yellow { background:linear-gradient(135deg, #fcf2d9 0%, #fdfaf0 100%); border:1px solid #ecd58a; }
        #aspera-hero.is-red    { background:linear-gradient(135deg, #fbe5e6 0%, #fdf3f3 100%); border:1px solid #e8a5a7; }
        #aspera-hero .aspera-hero-score { display:flex; align-items:center; gap:4px; flex-shrink:0; }
        #aspera-hero .aspera-hero-num { font-size:3em; font-weight:800; line-height:1; }
        #aspera-hero .aspera-hero-100 { font-size:1em; color:#72777c; font-weight:400; align-self:center; }
        #aspera-hero .aspera-hero-label { display:inline-block; font-size:12px; font-weight:700; padding:4px 10px; border-radius:3px; cursor:default; }
        #aspera-hero .aspera-hero-divider { width:1px; align-self:stretch; background:rgba(0,0,0,0.08); }
        #aspera-hero .aspera-hero-meta { display:flex; flex-direction:column; gap:6px; flex:1; min-width:200px; }
        #aspera-hero .aspera-hero-total { font-size:13px; color:#50575e; }
        #aspera-hero .aspera-hero-total strong { color:#1d2327; font-size:15px; }
        #aspera-hero .aspera-sev-grid { display:flex; gap:6px; flex-wrap:wrap; }
        #aspera-audit-page .aspera-viol-panel { margin-top:6px; padding:6px 9px; border-radius:0 3px 3px 0; font-size:12px; line-height:1.4; color:#1d2327; }
        #aspera-audit-page .aspera-viol-panel-label { display:block; font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.5px; margin-bottom:2px; }
        #aspera-audit-page .aspera-viol-panel-problem  { background:#f6f7f7; border-left:3px solid #646970; }
        #aspera-audit-page .aspera-viol-panel-problem  .aspera-viol-panel-label { color:#646970; }
        #aspera-audit-page .aspera-viol-panel-location { background:#fcf9e8; border-left:3px solid #dba617; }
        #aspera-audit-page .aspera-viol-panel-location .aspera-viol-panel-label { color:#996800; }
        #aspera-audit-page .aspera-viol-panel-location code { background:rgba(255,255,255,0.6); padding:1px 4px; border-radius:2px; font-size:11px; color:#1d2327; }
        #aspera-audit-page .aspera-viol-panel-solution { background:#f0f6fc; border-left:3px solid #2271b1; }
        #aspera-audit-page .aspera-viol-panel-solution .aspera-viol-panel-label { color:#0073aa; }
        #aspera-audit-page .aspera-viol-fix-preview { display:block; margin-top:4px; padding-top:4px; border-top:1px dashed #c5d9ed; font-size:11px; color:#50575e; }
        #aspera-audit-page .aspera-viol-fix-preview code { font-size:11px; }
        @media print {
            html, body, body.wp-admin, #wpwrap, #wpcontent, #wpbody, #wpbody-content { background:#fff !important; }
            #aspera-audit-page .aspera-viol-panel { background:transparent !important; }
            #aspera-audit-toolbar,
            #aspera-audit-sticky-bar,
            .aspera-toggle-all-bar,
            .aspera-fix-btn,
            #aspera-refresh-status { display:none !important; }
        }
        #aspera-audit-page .aspera-tab-content[hidden] { display:none !important; }
        #aspera-audit-page .aspera-cat-passed[open] .aspera-chevron { transform: rotate(90deg); }
        #aspera-audit-page .aspera-passed-toggle-btn.is-active { box-shadow: 0 0 0 2px #1d2327; }
        #aspera-audit-page .aspera-passed-toggle-btn:not(:disabled):hover { opacity: 0.85; }
        #aspera-audit-page .aspera-ignored-toggle-btn.is-active { box-shadow: 0 0 0 2px #1d2327; }
        #aspera-audit-page .aspera-ignored-toggle-btn:not(:disabled):hover { opacity: 0.85; }
        #aspera-audit-page .aspera-toggle-all-bar { display:flex; justify-content:flex-end; margin:0 0 8px; }
        #aspera-audit-page .aspera-toggle-all-btn { background:none; border:1px solid #c3c4c7; border-radius:3px; padding:3px 9px; font-size:12px; color:#50575e; cursor:pointer; }
        #aspera-audit-page .aspera-toggle-all-btn:hover { background:#f0f0f1; color:#1d2327; }
        #aspera-audit-page .aspera-cat-switch { position:relative; display:inline-block; width:30px; height:16px; padding:0; margin-left:6px; border:none; border-radius:8px; background:#2271b1; cursor:pointer; flex-shrink:0; vertical-align:middle; transition:background 0.15s; }
        #aspera-audit-page .aspera-cat-switch::after { content:""; position:absolute; top:2px; left:16px; width:12px; height:12px; border-radius:50%; background:#fff; transition:left 0.15s; }
        #aspera-audit-page .aspera-cat-switch[aria-checked="false"] { background:#a7aaad; }
        #aspera-audit-page .aspera-cat-switch[aria-checked="false"]::after { left:2px; }
        #aspera-audit-page .aspera-cat-switch:focus-visible { outline:2px solid #1d2327; outline-offset:2px; }
        #aspera-audit-page .aspera-cat-switch:disabled { opacity:0.5; cursor:wait; }
        #aspera-audit-page .aspera-cat-disabled .aspera-cat-label,
        #aspera-audit-page .aspera-cat-disabled .aspera-cat-badges > span { opacity:0.45; }
        #aspera-audit-page .aspera-cat-off-label { font-size:11px; color:#646970; font-style:italic; }
        #aspera-audit-page.is-filtering .aspera-cat-details.aspera-cat-disabled { display:none; }
        @media print { #aspera-audit-page .aspera-cat-switch { display:none !important; } }
    </style>';

    // ── Nog geen audit ─────────────────────────────────────────────────────────
    if ( $score === false || $date_raw === false ) {
        echo '<p style="color:#72777c;margin:0 0 10px;">Nog geen audit uitgevoerd.</p>';
        echo '<button class="button" id="aspera-refresh-btn" data-nonce="' . esc_attr( $nonce ) . '">Audit uitvoeren</button>';
        echo '<span id="aspera-refresh-status" style="display:inline-block;margin-left:8px;font-size:12px;color:#72777c;vertical-align:middle;"></span>';
        aspera_dashboard_widget_script();
        return;
    }

    $score_int = (int) $score;
    $traffic   = $data['traffic_light'] ?? ( $score_int >= 80 ? 'green' : ( $score_int >= 50 ? 'yellow' : 'red' ) );
    $counts    = $data['severity_counts'] ?? [];
    $total     = (int) ( $data['total_violations'] ?? 0 );

    $ts       = $date_raw ? strtotime( $date_raw ) : false;
    $date_fmt = $ts ? date_i18n( 'd-m-Y H:i', $ts ) : esc_html( $date_raw );

    $score_color_map = [ 'green' => '#00a32a', 'yellow' => '#dba617', 'red' => '#d63638' ];
    $score_color     = $score_color_map[ $traffic ] ?? '#72777c';
    $score_label_map = [ 'green' => 'Schoon', 'yellow' => 'Aandacht nodig', 'red' => 'Kritieke problemen' ];
    $score_label     = $score_label_map[ $traffic ] ?? '';

    // ── Tel exceptions die matchen met huidige violations ─────────────────────
    $ignored_total = 0;
    foreach ( $cats as $cat_data ) {
        foreach ( $cat_data['violations'] ?? [] as $_v ) {
            $eid = $_v['exception_id'] ?? '';
            if ( $eid && isset( $exc_index[ $eid ] ) ) {
                $ignored_total++;
            }
        }
    }
    $stale_count = count( $exceptions_raw ) - $ignored_total;

    // ── Tel fixable violations (alle, niet alleen bulk-safe) ──────────────────
    $fixable_total = 0;
    foreach ( $cats as $cat_data ) {
        if ( ! empty( $cat_data['disabled'] ) ) continue;
        foreach ( $cat_data['violations'] ?? [] as $_v ) {
            $eid = $_v['exception_id'] ?? '';
            if ( $eid && isset( $exc_index[ $eid ] ) ) continue;
            $f = $_v['proposed_fix'] ?? null;
            if ( is_array( $f ) && ( $f['fixable'] ?? false ) ) {
                $fixable_total++;
            }
        }
    }

    // ── Bereken passed rules per categorie ────────────────────────────────────
    $rules_registry = aspera_get_rules_per_category();
    $passed_per_cat = [];
    $passed_total   = 0;
    foreach ( $cats as $cat_key => $cat_data ) {
        if ( ! empty( $cat_data['disabled'] ) ) continue;
        $registry_rules = $rules_registry[ $cat_key ] ?? [];
        if ( empty( $registry_rules ) ) continue;
        $violation_rules = [];
        foreach ( $cat_data['violations'] ?? [] as $_v ) {
            $violation_rules[ $_v['rule'] ?? '' ] = true;
        }
        // Categorie niet-toepasselijk skip-conditie
        $cache_inactive = ( $cat_key === 'cache' && empty( $cat_data['violations'] ) && empty( $cat_data['error'] ) );
        if ( $cache_inactive ) continue;
        $passed = [];
        foreach ( $registry_rules as $r ) {
            if ( ! isset( $violation_rules[ $r ] ) ) {
                $passed[] = $r;
            }
        }
        if ( ! empty( $passed ) ) {
            $passed_per_cat[ $cat_key ] = $passed;
            $passed_total += count( $passed );
        }
    }

    // ── Top toolbar: datum + Search + Fix-all + Vernieuwen ─────────────────────
    echo '<div id="aspera-audit-toolbar">';
    echo '<small style="color:#72777c;">Laatste audit: ' . $date_fmt . '</small>';
    echo '<span style="display:flex;align-items:center;gap:8px;">';
    echo '<input type="search" id="aspera-search-input" placeholder="Zoek in meldingen..." />';
    echo '<button type="button" id="aspera-group-toggle" title="Groepeer alle meldingen per pagina i.p.v. per categorie">Groepeer per pagina</button>';
    echo '<button class="button button-secondary" id="aspera-refresh-btn" data-nonce="' . esc_attr( $nonce ) . '">&#x21BA;&ensp;Vernieuwen</button>';
    if ( $ignored_total > 0 ) {
        echo '<button class="button button-secondary aspera-reset-exc-btn" data-nonce="' . esc_attr( $nonce ) . '" title="Toon alle ' . (int) $ignored_total . ' genegeerde meldingen weer">Toon genegeerd (' . (int) $ignored_total . ')</button>';
    }
    echo '</span>';
    echo '</div>';
    echo '<span id="aspera-refresh-status" style="display:block;margin-bottom:10px;font-size:12px;color:#72777c;min-height:16px;"></span>';

    // ── Hero: score + traffic-light + severity badges ─────────────────────────
    echo '<div id="aspera-hero" class="is-' . esc_attr( $traffic ) . '">';
    echo '<div class="aspera-hero-score">';
    echo '<span class="aspera-hero-num" style="color:' . esc_attr( $score_color ) . ';">' . $score_int . '</span>';
    echo '<span class="aspera-hero-100">/100</span>';
    echo '</div>';
    echo '<span class="aspera-hero-label" style="color:' . esc_attr( $score_color ) . ';background:' . esc_attr( $score_color ) . '22;">' . esc_html( $score_label ) . '</span>';
    echo '<div class="aspera-hero-divider"></div>';
    echo '<div class="aspera-hero-meta">';
    // Delta vs vorige snapshot
    $delta = aspera_get_audit_delta( is_array( $data ) ? $data : [] );
    $delta_html = '';
    if ( $delta && ( $delta['total_diff'] !== 0 || $delta['score_diff'] !== 0 ) ) {
        $diff_total = $delta['total_diff'];
        $diff_score = $delta['score_diff'];
        $prev_ts    = $delta['prev_date'] ? strtotime( $delta['prev_date'] ) : false;
        $prev_fmt   = $prev_ts ? date_i18n( 'd-m-Y H:i', $prev_ts ) : '?';
        $parts = [];
        if ( $diff_total !== 0 ) {
            $sign = $diff_total > 0 ? '+' : '';
            $col  = $diff_total > 0 ? '#d63638' : '#00a32a';
            $parts[] = '<span style="color:' . $col . ';font-weight:700;">' . $sign . $diff_total . ' meldingen</span>';
        }
        if ( $diff_score !== 0 ) {
            $sign = $diff_score > 0 ? '+' : '';
            $col  = $diff_score > 0 ? '#00a32a' : '#d63638';
            $parts[] = '<span style="color:' . $col . ';font-weight:700;">score ' . $sign . $diff_score . '</span>';
        }
        $delta_html = ' &middot; <span style="font-size:12px;color:#50575e;" title="vorige run: ' . esc_attr( $prev_fmt ) . '">sinds vorige run: ' . implode( ', ', $parts ) . '</span>';
    }
    echo '<div class="aspera-hero-total"><strong>' . (int) $total . '</strong> meldingen totaal' . ( $ignored_total > 0 ? ' &middot; ' . $ignored_total . ' genegeerd' : '' ) . ( $stale_count > 0 ? ' &middot; <button id="aspera-cleanup-btn" data-nonce="' . esc_attr( $nonce ) . '" style="font-size:11px;cursor:pointer;background:none;border:1px solid #c3c4c7;border-radius:3px;padding:1px 7px;color:#72777c;vertical-align:baseline;" title="' . esc_attr( $stale_count . ' opgeslagen uitzonderingen matchen geen huidige melding' ) . '">&#x1F9F9;&nbsp;' . $stale_count . '&nbsp;stale</button>' : '' ) . $delta_html . '</div>';
    echo '<div id="aspera-sev-bar" class="aspera-sev-grid">';
    foreach ( [ 'critical' => 'Kritiek', 'error' => 'Fout', 'warning' => 'Waarschuwing', 'observation' => 'Opmerking' ] as $sev => $blabel ) {
        $cnt = (int) ( $counts[ $sev ] ?? 0 );
        $bg  = $cnt > 0 ? ( $sev_colors[ $sev ] ) : '#dcdcde';
        $fc  = $cnt > 0 ? '#fff' : '#50575e';
        $cursor = $cnt > 0 ? 'pointer' : 'default';
        echo '<button type="button" class="aspera-sev-filter-btn" data-sev="' . esc_attr( $sev ) . '" ' . ( $cnt === 0 ? 'disabled' : '' ) . ' style="background:' . esc_attr( $bg ) . ';color:' . esc_attr( $fc ) . ';border:none;border-radius:3px;padding:4px 10px;font-size:12px;font-weight:700;cursor:' . $cursor . ';">' . $cnt . '&nbsp;' . esc_html( $blabel ) . '</button>';
    }
    $passed_disabled = $passed_total === 0;
    $passed_bg = $passed_disabled ? '#dcdcde' : '#00a32a';
    $passed_fc = $passed_disabled ? '#50575e' : '#fff';
    $passed_cursor = $passed_disabled ? 'default' : 'pointer';
    echo '<button type="button" class="aspera-passed-toggle-btn" ' . ( $passed_disabled ? 'disabled' : '' ) . ' style="background:' . $passed_bg . ';color:' . $passed_fc . ';border:none;border-radius:3px;padding:4px 10px;font-size:12px;font-weight:700;cursor:' . $passed_cursor . ';">' . (int) $passed_total . '&nbsp;Geslaagd</button>';
    $ignored_disabled = $ignored_total === 0;
    $ignored_bg = $ignored_disabled ? '#dcdcde' : '#646970';
    $ignored_fc = $ignored_disabled ? '#50575e' : '#fff';
    $ignored_cursor = $ignored_disabled ? 'default' : 'pointer';
    echo '<button type="button" class="aspera-ignored-toggle-btn" ' . ( $ignored_disabled ? 'disabled' : '' ) . ' style="background:' . $ignored_bg . ';color:' . $ignored_fc . ';border:none;border-radius:3px;padding:4px 10px;font-size:12px;font-weight:700;cursor:' . $ignored_cursor . ';">' . (int) $ignored_total . '&nbsp;Genegeerd</button>';
    $fixable_disabled = $fixable_total === 0;
    $fixable_bg = $fixable_disabled ? '#dcdcde' : '#2271b1';
    $fixable_fc = $fixable_disabled ? '#50575e' : '#fff';
    $fixable_cursor = $fixable_disabled ? 'default' : 'pointer';
    echo '<button type="button" class="aspera-fixable-toggle-btn" ' . ( $fixable_disabled ? 'disabled' : '' ) . ' style="background:' . $fixable_bg . ';color:' . $fixable_fc . ';border:none;border-radius:3px;padding:4px 10px;font-size:12px;font-weight:700;cursor:' . $fixable_cursor . ';">' . (int) $fixable_total . '&nbsp;Fixable</button>';
    echo '</div>';
    echo '</div>';
    echo '</div>';

    // ── Level-box (score-range): titel, narratief, risico-regel ───────────────
    $level = aspera_score_level( $score_int );
    $delta_in_box = '';
    if ( $delta && $delta['score_diff'] !== 0 ) {
        $ds = $delta['score_diff'];
        $sign = $ds > 0 ? '+' : '';
        $col  = $ds > 0 ? '#00a32a' : '#d63638';
        $prev_score = $score_int - $ds;
        $delta_in_box = ' <span style="font-size:13px;font-weight:400;color:#50575e;">(vorige meting: ' . (int) $prev_score . ', <span style="color:' . $col . ';font-weight:700;">' . $sign . $ds . '</span>)</span>';
    }
    echo '<div id="aspera-level-box" style="margin:0 0 14px 0;padding:14px 18px;border-radius:6px;background:' . esc_attr( $level['bg'] ) . ';border:1px solid ' . esc_attr( $level['border'] ) . ';color:' . esc_attr( $level['color'] ) . ';-webkit-print-color-adjust:exact;print-color-adjust:exact;">';
    echo '<div style="font-size:15px;font-weight:800;margin-bottom:4px;">' . esc_html( $level['title'] ) . ' &middot; ' . (int) $score_int . '/100' . $delta_in_box . '</div>';
    echo '<div style="font-size:13px;line-height:1.5;color:#1d2327;">' . esc_html( $level['narrative'] ) . '</div>';
    echo '<div style="font-size:12px;line-height:1.5;margin-top:6px;color:#50575e;font-style:italic;"><strong>Risico:</strong> ' . esc_html( $level['risk'] ) . '</div>';
    echo '</div>';

    // ── Per-categorie accordion (Issues tab) ──────────────────────────────────
    echo '<div class="aspera-tab-content" data-tab-content="issues">';
    $na_cats = get_option( 'aspera_audit_not_applicable', [] );
    if ( is_array( $na_cats ) && ! empty( $na_cats ) ) {
        $na_by_reason = [];
        foreach ( $na_cats as $na_key => $na_reason ) {
            $na_by_reason[ $na_reason ][] = $cat_labels[ $na_key ] ?? $na_key;
        }
        $na_parts = [];
        foreach ( $na_by_reason as $na_reason => $na_labels ) {
            $na_parts[] = esc_html( implode( ', ', $na_labels ) ) . ' <em>(' . esc_html( $na_reason ) . ')</em>';
        }
        echo '<p style="margin:0 0 10px;font-size:12px;color:#50575e;">Niet van toepassing: ' . implode( '; ', $na_parts ) . '</p>';
    }
    echo '<div id="aspera-grouped-view"></div>';
    echo '<div class="aspera-toggle-all-bar"><button type="button" class="aspera-toggle-all-btn" data-state="mixed">&#x2195;&nbsp;Alles uit-/inklappen</button></div>';
    echo '<div style="border:1px solid #dcdcde;border-radius:4px;overflow:hidden;margin-bottom:12px;">';

    foreach ( $cat_labels as $key => $label ) {
        if ( ! isset( $cats[ $key ] ) ) continue;

        $cat     = $cats[ $key ];
        $v_count = (int) ( $cat['violation_count'] ?? 0 );
        $viols   = $cat['violations'] ?? [];
        $cat_err = $cat['error'] ?? null;
        $is_open = ''; // wordt hieronder opnieuw bepaald na splits

        // Splits violations in actief en genegeerd op basis van exception_id
        $active_viols  = [];
        $ignored_viols = [];
        foreach ( $viols as $_v ) {
            $eid   = $_v['exception_id'] ?? '';
            $_v['_exc_id'] = $eid;
            if ( isset( $exc_index[ $eid ] ) ) {
                $ignored_viols[] = $_v;
            } else {
                $active_viols[] = $_v;
            }
        }
        $active_count  = count( $active_viols );
        $ignored_count = count( $ignored_viols );

        // Badge kleur op basis van ergste severity in actieve violations
        $sev_prio = [ 'critical' => 0, 'error' => 1, 'warning' => 2, 'observation' => 3 ];
        $sev_breakdown = [ 'critical' => 0, 'error' => 0, 'warning' => 0, 'observation' => 0 ];
        if ( $active_count === 0 ) {
            $badge_bg = '#00a32a';
            $worst    = null;
        } else {
            $worst = 'observation';
            foreach ( $active_viols as $_v ) {
                $_s = $_v['severity'] ?? 'observation';
                if ( isset( $sev_breakdown[ $_s ] ) ) $sev_breakdown[ $_s ]++;
                if ( ( $sev_prio[ $_s ] ?? 3 ) < ( $sev_prio[ $worst ] ?? 3 ) ) {
                    $worst = $_s;
                }
            }
            $badge_bg = $sev_colors[ $worst ] ?? '#d63638';
        }

        // Categorie met uitsluitend observations — niet highlighten
        $obs_only = ( $active_count > 0 && $worst === 'observation' );

        // Uitgeschakeld in de laatste audit (telt niet mee) vs. huidige instelling
        $cat_disabled = ! empty( $cat['disabled'] );
        $cat_enabled_setting = ! isset( $disabled_setting[ $key ] );
        $highlight = ( $active_count > 0 && ! $obs_only && ! $cat_disabled );

        $is_open  = ( ! $cat_disabled && ( $active_count > 0 && ! $obs_only || $cat_err ) ) ? ' open' : '';
        $row_bg   = $highlight ? '#fff8f8' : '#f6f7f7';
        $font_w   = $highlight ? '600' : '400';

        echo '<details' . $is_open . ' class="aspera-cat-details' . ( $cat_disabled ? ' aspera-cat-disabled' : '' ) . '" data-cat="' . esc_attr( $key ) . '" style="border-bottom:1px solid #dcdcde;">';
        echo '<summary style="display:flex;align-items:center;justify-content:space-between;padding:7px 12px;cursor:pointer;background:' . esc_attr( $row_bg ) . ';">';
        echo '<span style="font-size:13px;font-weight:' . $font_w . ';color:#1d2327;">';
        echo '<span class="aspera-chevron">▶</span><span class="aspera-cat-label">' . esc_html( $label ) . '</span>';
        if ( $cat_disabled ) {
            echo ' <span class="aspera-cat-off-label">Uitgeschakeld, telt niet mee in de score</span>';
        }
        echo '</span>';
        echo '<span style="display:flex;align-items:center;gap:5px;">';
        echo '<span class="aspera-cat-badges" style="display:flex;align-items:center;gap:5px;">';
        // Uitgeschakelde categorie: geen badges, de aantallen tellen niet mee
        if ( ! $cat_disabled ) {
        if ( $active_count === 0 ) {
            echo '<span style="background:' . esc_attr( $badge_bg ) . ';color:#fff;border-radius:10px;padding:1px 8px;font-size:11px;font-weight:700;min-width:20px;text-align:center;">0</span>';
        } else {
            $sev_titles = [ 'critical' => 'Kritiek', 'error' => 'Fout', 'warning' => 'Waarschuwing', 'observation' => 'Opmerking' ];
            foreach ( [ 'critical', 'error', 'warning', 'observation' ] as $_sev ) {
                $_n = $sev_breakdown[ $_sev ] ?? 0;
                if ( $_n === 0 ) continue;
                $_bg = $sev_colors[ $_sev ] ?? '#72777c';
                echo '<span title="' . esc_attr( $_n . ' ' . ( $sev_titles[ $_sev ] ?? $_sev ) ) . '" style="background:' . esc_attr( $_bg ) . ';color:#fff;border-radius:10px;padding:1px 8px;font-size:11px;font-weight:700;min-width:20px;text-align:center;">' . $_n . '</span>';
            }
        }
        if ( $ignored_count > 0 ) {
            echo '<span style="background:#dcdcde;color:#50575e;border-radius:10px;padding:1px 7px;font-size:11px;font-weight:700;" title="Genegeerde violations">' . $ignored_count . ' &#x1F6AB;</span>';
        }
        // Delta-badge per categorie
        if ( ! empty( $delta['category_diffs'][ $key ] ) ) {
            $cd   = (int) $delta['category_diffs'][ $key ];
            $sign = $cd > 0 ? '+' : '';
            $bg   = $cd > 0 ? '#fde7e7' : '#e6f6ea';
            $col  = $cd > 0 ? '#d63638' : '#00a32a';
            echo '<span style="background:' . $bg . ';color:' . $col . ';border-radius:10px;padding:1px 7px;font-size:11px;font-weight:700;" title="Verschil sinds vorige run">' . $sign . $cd . '</span>';
        }
        } // end ! $cat_disabled
        echo '</span>'; // end badges
        $switch_title = $cat_enabled_setting
            ? 'Categorie telt mee in de score. Klik om uit te schakelen.'
            : 'Categorie telt niet mee in de score. Klik om in te schakelen.';
        echo '<button type="button" class="aspera-cat-switch" role="switch" aria-checked="' . ( $cat_enabled_setting ? 'true' : 'false' ) . '" aria-label="' . esc_attr( $label . ' meetellen in de score' ) . '" title="' . esc_attr( $switch_title ) . '" data-cat="' . esc_attr( $key ) . '" data-nonce="' . esc_attr( $nonce ) . '"></button>';
        echo '</span>';
        echo '</summary>';

        echo '<div style="padding:8px 12px;background:#fff;font-size:13px;">';

        if ( $cat_err ) {
            echo '<p style="color:#d63638;margin:4px 0;">⚠ Endpoint fout: ' . esc_html( $cat_err ) . '</p>';
        } elseif ( empty( $active_viols ) && empty( $ignored_viols ) ) {
            echo '<p style="color:#00a32a;margin:4px 0;">✓ Geen meldingen gevonden.</p>';
        } else {
            $sev_order = [ 'critical' => 0, 'error' => 1, 'warning' => 2, 'observation' => 3 ];

            // ── Actieve violations ────────────────────────────────────────
            if ( empty( $active_viols ) && $ignored_count > 0 ) {
                echo '<p style="color:#00a32a;margin:4px 0 6px;">✓ Geen actieve issues.</p>';
            } else {
                usort( $active_viols, function ( $a, $b ) use ( $sev_order ) {
                    return ( $sev_order[ $a['severity'] ?? 'warning' ] ?? 2 ) <=> ( $sev_order[ $b['severity'] ?? 'warning' ] ?? 2 );
                } );
                echo '<div class="aspera-bulk-bar" data-cat="' . esc_attr( $key ) . '">';
                echo '<label class="aspera-select-all-lbl"><input type="checkbox" class="aspera-select-all-cb">&ensp;Bulk-select</label>';
                echo '<button class="aspera-bulk-btn" data-nonce="' . esc_attr( $nonce ) . '">Negeer geselecteerde</button>';
                echo '<button class="aspera-bulk-fix-btn" data-nonce="' . esc_attr( $nonce ) . '" style="display:none;">Fix geselecteerde</button>';
                echo '<span class="aspera-bulk-count" style="font-size:12px;color:#50575e;"></span>';
                echo '</div>';
                $rule_context = aspera_get_rule_context();
                foreach ( $active_viols as $v ) {
                    $sev     = $v['severity'] ?? 'warning';
                    $rule_raw= (string) ( $v['rule'] ?? '' );
                    $rule    = esc_html( $rule_raw );
                    $detail  = esc_html( $v['detail'] ?? '' );
                    $post_id = isset( $v['post_id'] ) ? (int) $v['post_id'] : null;
                    $dot_col = $sev_colors[ $sev ] ?? '#72777c';
                    $eid     = esc_attr( $v['_exc_id'] ?? '' );
                    $cat_key_attr = esc_attr( $key );
                    $rule_attr    = esc_attr( $rule_raw );
                    $pid_attr     = esc_attr( (string) ( $post_id ?? 0 ) );

                    $rctx        = $rule_context[ $rule_raw ] ?? null;
                    $rule_label  = $rctx['label']       ?? aspera_humanize_rule( $rule_raw );
                    $rule_expl   = $rctx['explanation'] ?? '';
                    $rule_action = $rctx['action']      ?? '';

                    $fix = $v['proposed_fix'] ?? null;
                    $has_fix = is_array( $fix ) && ( $fix['fixable'] ?? false );
                    $fix_json = $has_fix ? esc_attr( wp_json_encode( $fix ) ) : '';

                    // Zoekstring voor clipboard: 'before' van fix, anders detail, anders rule
                    $search_str = '';
                    if ( $has_fix && ! empty( $fix['before'] ) ) $search_str = (string) $fix['before'];
                    elseif ( $detail )                            $search_str = wp_strip_all_tags( (string) $detail );
                    else                                          $search_str = $rule_raw;
                    $search_str = mb_substr( trim( $search_str ), 0, 80 );

                    echo '<div class="aspera-viol-row aspera-sev-' . esc_attr( $sev ) . ( $has_fix ? ' aspera-is-fixable' : '' ) . '" data-sev="' . esc_attr( $sev ) . '" data-rule="' . $rule_attr . '" data-post-id="' . $pid_attr . '" data-category="' . $cat_key_attr . '" data-search="' . esc_attr( $search_str ) . '" style="display:flex;align-items:flex-start;gap:8px;padding:7px 0;border-bottom:1px solid #f0f0f0;">';
                    echo '<input type="checkbox" class="aspera-exc-cb" data-exc-id="' . $eid . '" data-category="' . $cat_key_attr . '" data-rule="' . $rule_attr . '" data-post-id="' . $pid_attr . '"' . ( $has_fix ? ' data-fix="' . $fix_json . '"' : '' ) . '>';
                    echo '<span style="color:' . esc_attr( $dot_col ) . ';font-weight:700;flex-shrink:0;font-size:14px;margin-top:1px;">&#x25CF;</span>';
                    echo '<div style="flex:1;min-width:0;">';
                    echo '<div style="font-weight:600;color:#1d2327;font-size:13px;margin-bottom:1px;">' . esc_html( $rule_label ) . '</div>';
                    echo '<code style="background:#f6f7f7;padding:1px 5px;border-radius:2px;font-size:11px;color:#50575e;">' . $rule . '</code>';
                    echo '&ensp;<span style="font-size:10px;color:' . esc_attr( $dot_col ) . ';font-weight:700;text-transform:uppercase;letter-spacing:0.4px;">' . esc_html( $sev ) . '</span>';
                    if ( $post_id ) {
                        $edit_url   = get_edit_post_link( $post_id );
                        $post_title = get_the_title( $post_id );
                        $link_label = $post_title ?: ( 'Post #' . $post_id );
                        echo ' &mdash; <a href="' . esc_url( (string) $edit_url ) . '" style="font-size:12px;" target="_blank">' . esc_html( $link_label ) . '</a>';
                    }
                    $loc = $v['location'] ?? null;
                    if ( is_array( $loc ) && ! empty( $loc['breadcrumb'] ) ) {
                        echo ' &mdash; <span style="font-size:11px;color:#72777c;">' . esc_html( $loc['breadcrumb'] ) . '</span>';
                    }
                    // ── Paneel 1: Probleem ───────────────────────────────
                    if ( $rule_expl ) {
                        echo '<div class="aspera-viol-panel aspera-viol-panel-problem">';
                        echo '<span class="aspera-viol-panel-label">Probleem</span>';
                        echo esc_html( $rule_expl );
                        echo '</div>';
                    }
                    // ── Paneel 2: Locatie ────────────────────────────────
                    if ( $detail ) {
                        echo '<div class="aspera-viol-panel aspera-viol-panel-location">';
                        echo '<span class="aspera-viol-panel-label">Locatie</span>';
                        echo $detail; // detail is reeds esc_html op regel 2293
                        echo '</div>';
                    }
                    // ── Paneel 3: Oplossing (actie + fix-preview) ────────
                    if ( $rule_action || $has_fix ) {
                        echo '<div class="aspera-viol-panel aspera-viol-panel-solution">';
                        echo '<span class="aspera-viol-panel-label">Oplossing</span>';
                        if ( $rule_action ) {
                            echo esc_html( $rule_action );
                        }
                        if ( $has_fix ) {
                            $fa = $fix['action'] ?? '';
                            echo '<span class="aspera-viol-fix-preview"><strong>Fix-preview:</strong> ';
                            if ( $fa === 'delete_orphaned_meta' ) {
                                echo 'meta key <code>' . esc_html( $fix['meta_key'] ?? '' ) . '</code> verwijderen (' . (int) ( $fix['rows'] ?? 0 ) . ' rijen)';
                            } elseif ( $fa === 'delete_wpforms_scheduled_actions' ) {
                                echo (int) ( $fix['count'] ?? 0 ) . ' WPForms scheduled action(s) verwijderen';
                            } elseif ( $fa === 'drop_orphaned_table' ) {
                                echo 'tabel <code>' . esc_html( $fix['table'] ?? '' ) . '</code> droppen (DROP TABLE)';
                            } elseif ( $fa === 'enable_page_link_allow_null' ) {
                                echo 'allow null inschakelen op page-link <code>' . esc_html( $fix['label'] ?? $fix['field_key'] ?? '' ) . '</code>';
                            } elseif ( $fa === 'delete_orphaned_taxonomy' ) {
                                echo 'taxonomy <code>' . esc_html( $fix['taxonomy_slug'] ?? '' ) . '</code> opruimen';
                                if ( ! empty( $fix['keep_posts'] ) ) {
                                    echo ' (' . (int) ( $fix['terms'] ?? 0 ) . ' terms, ' . (int) ( $fix['relationships'] ?? 0 )
                                         . ' koppelingen; ' . (int) ( $fix['linked_posts_count'] ?? 0 ) . ' posts blijven bestaan)';
                                }
                            } elseif ( $fa === 'delete_taxonomy_backup' ) {
                                echo 'backup-option <code>' . esc_html( $fix['option_name'] ?? '' ) . '</code> verwijderen';
                            } elseif ( $fa === 'delete_orphaned_taxonomy_and_posts' ) {
                                echo 'taxonomy <code>' . esc_html( $fix['taxonomy_slug'] ?? '' ) . '</code> + posts van type <code>' . esc_html( $fix['post_type'] ?? '' ) . '</code> verwijderen';
                            } elseif ( $fa === 'delete_orphaned_post_type_posts' ) {
                                echo (int) ( $fix['count'] ?? 0 ) . ' post(s) van type <code>' . esc_html( $fix['post_type'] ?? '' ) . '</code> verwijderen';
                            } elseif ( $fa === 'delete_orphaned_plugin_options' ) {
                                echo (int) ( $fix['count'] ?? 0 ) . ' option(s) met prefix <code>' . esc_html( $fix['prefix'] ?? '' ) . '</code> verwijderen';
                            } elseif ( $fa === 'delete_impreza_leftover_options' ) {
                                echo (int) ( $fix['count'] ?? 0 ) . ' restant-option(s) van ' . esc_html( $fix['label'] ?? '' ) . ' verwijderen (met backup)';
                            } elseif ( $fa === 'delete_impreza_leftover_posts' ) {
                                echo (int) ( $fix['count'] ?? 0 ) . ' restant-post(s) van type <code>' . esc_html( $fix['post_type'] ?? '' ) . '</code> verwijderen (met backup)';
                            } elseif ( $fa === 'delete_impreza_leftover_meta' ) {
                                echo (int) ( $fix['count'] ?? 0 ) . ' restant-postmeta-rij(en) van ' . esc_html( $fix['label'] ?? '' ) . ' verwijderen (met backup)';
                            } elseif ( $fa === 'delete_theme_mwai_log' ) {
                                echo '<code>mwai.log</code> uit de themamap verwijderen';
                            } elseif ( $fa === 'delete_orphaned_plugin_meta' ) {
                                echo (int) ( $fix['count'] ?? 0 ) . ' postmeta-rij(en) met prefix <code>' . esc_html( $fix['prefix'] ?? '' ) . '</code> verwijderen';
                            } elseif ( $fa === 'delete_cptui_data' ) {
                                echo 'option <code>cptui_post_types</code> verwijderen';
                            } else {
                                $before_short = esc_html( mb_strimwidth( $fix['before'] ?? '', 0, 80, '...' ) );
                                $after_short  = esc_html( mb_strimwidth( $fix['after'] ?? '', 0, 80, '...' ) );
                                echo '<code style="text-decoration:line-through;color:#d63638;">' . $before_short . '</code> &rarr; <code style="color:#00a32a;">' . $after_short . '</code>';
                            }
                            echo '</span>';
                        }
                        echo '</div>';
                    }
                    echo '</div>';
                    // Tools cluster: locatie + clipboard + recheck + fix
                    echo '<div class="aspera-row-tools">';
                    $eye = aspera_get_violation_admin_link( $key, $rule_raw, $post_id, (string) ( $v['detail'] ?? '' ) );
                    if ( $eye ) {
                        echo '<a href="' . esc_url( $eye['url'] ) . '" target="_blank" class="aspera-row-tool aspera-eye-btn" title="' . esc_attr( $eye['title'] ) . '">&#x1F441;</a>';
                    }
                    if ( $search_str !== '' ) {
                        echo '<button type="button" class="aspera-row-tool aspera-clip-btn" title="Kopieer zoekstring naar klembord">&#x1F4CB;</button>';
                    }
                    echo '<button type="button" class="aspera-row-tool aspera-recheck-btn" data-nonce="' . esc_attr( $nonce ) . '" title="Hervalideer alleen deze regel">&#x21BB;</button>';
                    if ( $has_fix ) {
                        echo '<button class="aspera-fix-btn" data-fix="' . $fix_json . '" data-post-id="' . $pid_attr . '" data-nonce="' . esc_attr( $nonce ) . '">Fix</button>';
                    }
                    echo '</div>';
                    echo '</div>';
                }
            }

            // ── Genegeerde violations ─────────────────────────────────────
            if ( ! empty( $ignored_viols ) ) {
                echo '<div style="margin-top:4px;border-top:1px dashed #dcdcde;padding-top:4px;">';
                echo '<div class="aspera-bulk-bar-ignored" data-cat="' . esc_attr( $key ) . '">';
                echo '<button class="aspera-bulk-btn-ignored" data-nonce="' . esc_attr( $nonce ) . '">Herstel geselecteerde</button>';
                echo '<span class="aspera-bulk-count-ignored" style="font-size:12px;color:#50575e;"></span>';
                echo '</div>';
                foreach ( $ignored_viols as $v ) {
                    $sev     = $v['severity'] ?? 'warning';
                    $rule    = esc_html( $v['rule'] ?? '' );
                    $detail  = esc_html( $v['detail'] ?? '' );
                    $post_id = isset( $v['post_id'] ) ? (int) $v['post_id'] : null;
                    $eid     = esc_attr( $v['_exc_id'] ?? '' );

                    echo '<div class="aspera-viol-row aspera-ignored aspera-sev-' . esc_attr( $sev ) . '" data-sev="' . esc_attr( $sev ) . '" style="display:flex;align-items:flex-start;gap:8px;padding:5px 0;border-bottom:1px solid #f0f0f0;">';
                    echo '<input type="checkbox" class="aspera-unexc-cb" data-exc-id="' . $eid . '">';
                    echo '<span style="color:#a7aaad;font-weight:700;flex-shrink:0;font-size:14px;margin-top:1px;">●</span>';
                    echo '<div style="flex:1;min-width:0;">';
                    echo '<code style="background:#f6f7f7;padding:1px 5px;border-radius:2px;font-size:12px;text-decoration:line-through;color:#a7aaad;">' . $rule . '</code>';
                    echo '&ensp;<span style="font-size:11px;color:#a7aaad;font-weight:700;text-transform:uppercase;">' . esc_html( $sev ) . '</span>';
                    if ( $post_id ) {
                        $post_title = get_the_title( $post_id );
                        $link_label = $post_title ?: ( 'Post #' . $post_id );
                        echo ' &mdash; <span style="font-size:12px;color:#a7aaad;">' . esc_html( $link_label ) . '</span>';
                    }
                    if ( $detail ) {
                        echo '<br><span style="color:#a7aaad;font-size:12px;word-break:break-word;">' . $detail . '</span>';
                    }
                    echo '</div>';
                    echo '<button class="aspera-exc-btn is-excepted" data-action="remove" data-nonce="' . esc_attr( $nonce ) . '" data-exc-id="' . $eid . '" title="Herstel deze violation">Herstel</button>';
                    echo '</div>';
                }
                echo '</div>';
            }
        }

        echo '</div>';
        echo '</details>';
    }

    echo '</div>'; // end accordion border-wrap
    echo '</div>'; // end tab-content issues

    // ── Per-categorie accordion (Passed tab) ──────────────────────────────────
    echo '<div class="aspera-tab-content" data-tab-content="passed" hidden>';
    if ( empty( $passed_per_cat ) ) {
        echo '<p style="color:#72777c;margin:8px 0;">Geen passed checks om te tonen.</p>';
    } else {
        $rule_context = aspera_get_rule_context();
        echo '<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 0 10px;flex-wrap:wrap;">';
        echo '<p style="color:#50575e;margin:0;font-size:12px;flex:1;min-width:200px;">Deze checks zijn uitgevoerd en goedgekeurd. Categorieen die niet van toepassing zijn (bv. cache-plugin inactief) worden weggelaten.</p>';
        echo '<button type="button" class="aspera-toggle-all-btn" data-state="mixed">&#x2195;&nbsp;Alles uit-/inklappen</button>';
        echo '</div>';
        echo '<div style="border:1px solid #dcdcde;border-radius:4px;overflow:hidden;">';
        foreach ( $cat_labels as $key => $label ) {
            if ( empty( $passed_per_cat[ $key ] ) ) continue;
            $passed_rules = $passed_per_cat[ $key ];
            $count = count( $passed_rules );
            echo '<details open class="aspera-cat-passed" style="border-bottom:1px solid #dcdcde;">';
            echo '<summary style="display:flex;align-items:center;justify-content:space-between;padding:7px 12px;cursor:pointer;background:#f6fbf7;">';
            echo '<span style="font-size:13px;font-weight:600;color:#1d2327;"><span class="aspera-chevron">&#x25B6;</span>' . esc_html( $label ) . '</span>';
            echo '<span style="background:#00a32a;color:#fff;border-radius:10px;padding:1px 8px;font-size:11px;font-weight:700;min-width:20px;text-align:center;">' . $count . '</span>';
            echo '</summary>';
            echo '<div style="padding:8px 12px;background:#fff;font-size:13px;">';
            foreach ( $passed_rules as $r ) {
                $rctx       = $rule_context[ $r ] ?? null;
                $rule_label = $rctx['label'] ?? aspera_humanize_rule( $r );
                $rule_expl  = $rctx['explanation'] ?? '';
                echo '<div style="display:flex;align-items:flex-start;gap:8px;padding:5px 0;border-bottom:1px solid #f0f0f0;">';
                echo '<span style="color:#00a32a;font-weight:700;flex-shrink:0;font-size:14px;margin-top:1px;">&#x2713;</span>';
                echo '<div style="flex:1;min-width:0;">';
                echo '<div style="font-weight:600;color:#1d2327;font-size:13px;">' . esc_html( $rule_label ) . '</div>';
                echo '<code style="background:#f6f7f7;padding:1px 5px;border-radius:2px;font-size:11px;color:#50575e;">' . esc_html( $r ) . '</code>';
                if ( $rule_expl ) {
                    echo '<div style="margin-top:3px;font-size:11px;color:#72777c;line-height:1.4;">' . esc_html( $rule_expl ) . '</div>';
                }
                echo '</div></div>';
            }
            echo '</div>';
            echo '</details>';
        }
        echo '</div>';
    }
    echo '</div>'; // end tab-content passed

    // ── Sticky bottom bar: tweede Vernieuwen-trigger ──────────────────────────
    echo '<div id="aspera-audit-sticky-bar">';
    if ( $ignored_total > 0 ) {
        echo '<button class="button button-secondary aspera-reset-exc-btn" data-nonce="' . esc_attr( $nonce ) . '" title="Toon alle ' . (int) $ignored_total . ' genegeerde meldingen weer">Toon genegeerd (' . (int) $ignored_total . ')</button>';
    }
    echo '<button class="button button-primary aspera-refresh-btn-sticky" data-nonce="' . esc_attr( $nonce ) . '">&#x21BA;&ensp;Vernieuwen</button>';
    echo '</div>';

    aspera_dashboard_widget_script();
}

function aspera_dashboard_widget_script(): void {
    ?>
    <script>
    (function () {
        var refreshBtn = document.getElementById('aspera-refresh-btn');
        var status     = document.getElementById('aspera-refresh-status');
        document.querySelectorAll('.aspera-refresh-btn-sticky').forEach(function (b) {
            b.addEventListener('click', function () {
                if (refreshBtn) refreshBtn.click();
            });
        });

        // ── Severity-filter ──────────────────────────────────────────────
        var auditPage = document.getElementById('aspera-audit-page');
        if (auditPage) {
            var sevButtons   = auditPage.querySelectorAll('.aspera-sev-filter-btn');
            var ignoredBtn   = auditPage.querySelector('.aspera-ignored-toggle-btn');
            var activeSev    = null;
            var ignoredActive = false;
            function applyFilter(sev) {
                ['critical','error','warning','observation','ignored','fixable'].forEach(function (s) {
                    auditPage.classList.remove('is-filtering-' + s);
                });
                sevButtons.forEach(function (b) { b.classList.remove('is-active'); });
                if (ignoredBtn) ignoredBtn.classList.remove('is-active');
                if (!sev) {
                    auditPage.classList.remove('is-filtering');
                    auditPage.querySelectorAll('.aspera-cat-details').forEach(function (d) {
                        d.classList.remove('aspera-cat-empty');
                    });
                    return;
                }
                auditPage.classList.add('is-filtering');
                auditPage.classList.add('is-filtering-' + sev);
                if (sev === 'ignored') {
                    if (ignoredBtn) ignoredBtn.classList.add('is-active');
                } else {
                    var btn = auditPage.querySelector('.aspera-sev-filter-btn[data-sev="' + sev + '"]');
                    if (btn) btn.classList.add('is-active');
                }
                var rowSelector = (sev === 'ignored')
                    ? '.aspera-viol-row.aspera-ignored'
                    : (sev === 'fixable')
                    ? '.aspera-viol-row.aspera-is-fixable'
                    : '.aspera-viol-row.aspera-sev-' + sev;
                auditPage.querySelectorAll('.aspera-cat-details').forEach(function (d) {
                    var has = d.querySelector(rowSelector);
                    if (has) {
                        d.classList.remove('aspera-cat-empty');
                        d.setAttribute('open', '');
                    } else {
                        d.classList.add('aspera-cat-empty');
                    }
                });
            }
            sevButtons.forEach(function (btn) {
                btn.addEventListener('click', function () {
                    if (btn.disabled) return;
                    var sev = btn.dataset.sev;
                    activeSev     = (activeSev === sev) ? null : sev;
                    ignoredActive = false;
                    fixableActive = false;
                    if (fixableBtn) fixableBtn.classList.remove('is-active');
                    applyFilter(activeSev);
                });
            });
            if (ignoredBtn) {
                ignoredBtn.addEventListener('click', function () {
                    if (ignoredBtn.disabled) return;
                    ignoredActive = !ignoredActive;
                    activeSev = null;
                    fixableActive = false;
                    applyFilter(ignoredActive ? 'ignored' : null);
                });
            }
            var fixableBtn  = auditPage.querySelector('.aspera-fixable-toggle-btn');
            var fixableActive = false;
            if (fixableBtn) {
                fixableBtn.addEventListener('click', function () {
                    if (fixableBtn.disabled) return;
                    fixableActive = !fixableActive;
                    activeSev     = null;
                    ignoredActive = false;
                    applyFilter(fixableActive ? 'fixable' : null);
                    fixableBtn.classList.toggle('is-active', fixableActive);
                });
            }

            // ── Passed-toggle (mode switch) ──────────────────────────────
            var passedBtn   = auditPage.querySelector('.aspera-passed-toggle-btn');
            var tabContents = auditPage.querySelectorAll('.aspera-tab-content');
            function showTab(name) {
                tabContents.forEach(function (c) {
                    if (c.dataset.tabContent === name) {
                        c.removeAttribute('hidden');
                    } else {
                        c.setAttribute('hidden', '');
                    }
                });
            }
            var passedActive = false;
            if (passedBtn) {
                passedBtn.addEventListener('click', function () {
                    if (passedBtn.disabled) return;
                    passedActive = !passedActive;
                    if (passedActive) {
                        passedBtn.classList.add('is-active');
                        // Severity- of ignored-filter uitzetten als die actief was
                        if (activeSev || ignoredActive) {
                            activeSev = null;
                            ignoredActive = false;
                            applyFilter(null);
                        }
                        showTab('passed');
                    } else {
                        passedBtn.classList.remove('is-active');
                        showTab('issues');
                    }
                });
            }
            // Wanneer een severity-filter wordt aangezet en passed is actief, switch naar issues
            sevButtons.forEach(function (btn) {
                btn.addEventListener('click', function () {
                    if (passedActive && passedBtn) {
                        passedActive = false;
                        passedBtn.classList.remove('is-active');
                        showTab('issues');
                    }
                });
            });
            // Wanneer ignored-filter wordt aangezet en passed is actief, switch naar issues
            if (ignoredBtn) {
                ignoredBtn.addEventListener('click', function () {
                    if (passedActive && passedBtn) {
                        passedActive = false;
                        passedBtn.classList.remove('is-active');
                        showTab('issues');
                    }
                });
            }

            // ── Toggle alle accordions in zichtbare tab ──────────────────
            auditPage.querySelectorAll('.aspera-toggle-all-btn').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var visibleTab = Array.prototype.find.call(tabContents, function (c) { return !c.hasAttribute('hidden'); });
                    if (!visibleTab) return;
                    var details = visibleTab.querySelectorAll('details');
                    var allOpen = Array.prototype.every.call(details, function (d) { return d.hasAttribute('open'); });
                    details.forEach(function (d) {
                        if (allOpen) { d.removeAttribute('open'); }
                        else         { d.setAttribute('open', ''); }
                    });
                });
            });
        }

        function runAudit(statusMsg) {
            if (!refreshBtn) return;
            refreshBtn.disabled = true;
            if (status) {
                status.style.color   = '#72777c';
                status.textContent   = statusMsg || 'Audit wordt uitgevoerd\u2026 (dit kan 5\u201320 seconden duren)';
            }
            fetch(ajaxurl, {
                method:  'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body:    'action=aspera_refresh_audit&nonce=' + encodeURIComponent(refreshBtn.dataset.nonce)
            })
            .then(function (r) { return r.json(); })
            .then(function (data) {
                if (data.success) {
                    if (status) {
                        status.style.color  = '#00a32a';
                        status.textContent  = 'Klaar \u2014 pagina herlaadt\u2026';
                    }
                    setTimeout(function () { location.reload(); }, 800);
                } else {
                    if (status) {
                        status.style.color = '#d63638';
                        status.textContent = 'Fout: ' + (data.data || 'onbekend');
                    }
                    refreshBtn.disabled = false;
                }
            })
            .catch(function () {
                if (status) {
                    status.style.color = '#d63638';
                    status.textContent = 'Netwerkfout \u2014 probeer opnieuw.';
                }
                refreshBtn.disabled = false;
            });
        }

        if (refreshBtn) {
            refreshBtn.addEventListener('click', function () { runAudit(); });
        }

        // ── Categorie aan/uit (telt mee in score) ────────────────────────────
        document.querySelectorAll('.aspera-cat-switch').forEach(function (sw) {
            sw.addEventListener('click', function (e) {
                // Voorkom dat de klik de <details> open- of dichtklapt
                e.preventDefault();
                e.stopPropagation();
                if (sw.disabled) return;
                var enable = sw.getAttribute('aria-checked') !== 'true';
                sw.setAttribute('aria-checked', enable ? 'true' : 'false');
                document.querySelectorAll('.aspera-cat-switch').forEach(function (b) { b.disabled = true; });
                fetch(ajaxurl, {
                    method:  'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body:    'action=aspera_toggle_category&nonce=' + encodeURIComponent(sw.dataset.nonce)
                           + '&category=' + encodeURIComponent(sw.dataset.cat)
                           + '&enabled=' + (enable ? '1' : '0')
                })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (!data.success) throw new Error(data.data || 'onbekend');
                    runAudit(enable
                        ? 'Categorie ingeschakeld, audit wordt opnieuw uitgevoerd\u2026'
                        : 'Categorie uitgeschakeld, audit wordt opnieuw uitgevoerd\u2026');
                })
                .catch(function (err) {
                    sw.setAttribute('aria-checked', enable ? 'false' : 'true');
                    document.querySelectorAll('.aspera-cat-switch').forEach(function (b) { b.disabled = false; });
                    if (status) {
                        status.style.color = '#d63638';
                        status.textContent = 'Fout bij opslaan: ' + err.message;
                    }
                });
            });
        });

        // ── Ont-negeer alles ─────────────────────────────────────────────────
        document.querySelectorAll('.aspera-reset-exc-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
                btn.disabled = true;
                btn.textContent = 'Bezig…';
                fetch(ajaxurl, {
                    method:  'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body:    'action=aspera_reset_exceptions&nonce=' + encodeURIComponent(btn.dataset.nonce)
                })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.success) {
                        location.reload();
                    } else {
                        btn.disabled = false;
                        btn.textContent = 'Fout — probeer opnieuw';
                    }
                })
                .catch(function () {
                    btn.disabled = false;
                    btn.textContent = 'Netwerkfout — probeer opnieuw';
                });
            });
        });

        // ── Checkboxes: bulk-bar tonen/verbergen ─────────────────────────────
        function updateBulkBars() {
            document.querySelectorAll('.aspera-bulk-bar').forEach(function (bar) {
                var container = bar.parentElement;
                var all     = container.querySelectorAll('.aspera-exc-cb');
                var checked = container.querySelectorAll('.aspera-exc-cb:checked');
                var count   = checked.length;
                bar.classList.toggle('has-selection', count > 0);
                var lbl = bar.querySelector('.aspera-bulk-count');
                if (lbl) lbl.textContent = count > 0 ? count + ' geselecteerd' : '';
                var fixBtn = bar.querySelector('.aspera-bulk-fix-btn');
                if (fixBtn) {
                    var fixable = 0;
                    checked.forEach(function (cb) { if (cb.dataset.fix) fixable++; });
                    fixBtn.style.display = fixable > 0 ? 'inline-block' : 'none';
                }
                var selectAllCb = bar.querySelector('.aspera-select-all-cb');
                if (selectAllCb) {
                    selectAllCb.checked       = all.length > 0 && count === all.length;
                    selectAllCb.indeterminate = count > 0 && count < all.length;
                }
            });
            document.querySelectorAll('.aspera-bulk-bar-ignored').forEach(function (bar) {
                var container = bar.parentElement;
                var checked = container.querySelectorAll('.aspera-unexc-cb:checked');
                var count = checked.length;
                bar.classList.toggle('has-selection', count > 0);
                var lbl = bar.querySelector('.aspera-bulk-count-ignored');
                if (lbl) lbl.textContent = count > 0 ? count + ' geselecteerd' : '';
            });
        }
        document.querySelectorAll('.aspera-exc-cb').forEach(function (cb) {
            cb.addEventListener('change', updateBulkBars);
        });
        document.querySelectorAll('.aspera-unexc-cb').forEach(function (cb) {
            cb.addEventListener('change', updateBulkBars);
        });

        // ── Selecteer alles per categorie ────────────────────────────────────
        document.querySelectorAll('.aspera-select-all-cb').forEach(function (selectAllCb) {
            selectAllCb.addEventListener('change', function () {
                var container = selectAllCb.closest('.aspera-bulk-bar').parentElement;
                container.querySelectorAll('.aspera-exc-cb').forEach(function (cb) {
                    cb.checked = selectAllCb.checked;
                });
                updateBulkBars();
            });
        });

        // ── Bulk negeer ──────────────────────────────────────────────────────
        document.querySelectorAll('.aspera-bulk-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var container = btn.closest('.aspera-bulk-bar').parentElement;
                var checked   = container.querySelectorAll('.aspera-exc-cb:checked');
                if (!checked.length) return;

                var items = [];
                checked.forEach(function (cb) {
                    items.push({
                        id:       cb.dataset.excId,
                        category: cb.dataset.category,
                        rule:     cb.dataset.rule,
                        post_id:  cb.dataset.postId || '0'
                    });
                });

                btn.disabled    = true;
                btn.textContent = '\u2026';

                fetch(ajaxurl, {
                    method:  'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body:    'action=aspera_add_exception&nonce=' + encodeURIComponent(btn.dataset.nonce)
                            + '&items=' + encodeURIComponent(JSON.stringify(items))
                })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.success) {
                        runAudit('Uitzonderingen opgeslagen \u2014 audit wordt bijgewerkt\u2026');
                    } else {
                        btn.disabled    = false;
                        btn.textContent = 'Negeer geselecteerde';
                    }
                })
                .catch(function () {
                    btn.disabled    = false;
                    btn.textContent = 'Negeer geselecteerde';
                });
            });
        });

        // ── Bulk fix ─────────────────────────────────────────────────────────
        document.querySelectorAll('.aspera-bulk-fix-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var container = btn.closest('.aspera-bulk-bar').parentElement;
                var checked   = container.querySelectorAll('.aspera-exc-cb:checked');
                var fixes = [];
                checked.forEach(function (cb) {
                    if (!cb.dataset.fix) return;
                    fixes.push({ fix: JSON.parse(cb.dataset.fix), postId: cb.dataset.postId });
                });
                if (!fixes.length) return;

                var delMeta = 0, delOpt = 0, other = 0;
                fixes.forEach(function (f) {
                    if (f.fix.action === 'delete_orphaned_meta') delMeta++;
                    else if (f.fix.action === 'delete_orphaned_option') delOpt++;
                    else other++;
                });
                var parts = [];
                if (other > 0) parts.push(other + ' overige fix' + (other > 1 ? 'es' : '') + ' (kan verwijderen)');
                if (delMeta > 0) parts.push(delMeta + ' meta-verwijdering' + (delMeta > 1 ? 'en' : ''));
                if (delOpt > 0) parts.push(delOpt + ' options-verwijdering' + (delOpt > 1 ? 'en' : ''));
                if (!confirm(fixes.length + ' fixes toepassen?\n\n' + parts.join(' + '))) return;

                btn.disabled    = true;
                btn.textContent = '0/' + fixes.length + '...';
                var done = 0, failed = 0;

                function runNext() {
                    if (done + failed >= fixes.length) {
                        if (failed > 0) {
                            btn.textContent = failed + ' mislukt';
                            btn.style.background = '#d63638';
                        }
                        runAudit('Bulk fix voltooid (' + done + '/' + fixes.length + ') — audit wordt vernieuwd…');
                        return;
                    }
                    var f = fixes[done + failed];
                    var body = 'action=aspera_apply_fix&nonce=' + encodeURIComponent(btn.dataset.nonce)
                        + '&fix_action=' + encodeURIComponent(f.fix.action)
                        + '&post_id=' + encodeURIComponent(f.postId);
                    if (f.fix.meta_key) body += '&meta_key=' + encodeURIComponent(f.fix.meta_key);
                    if (f.fix.option_prefix) body += '&option_prefix=' + encodeURIComponent(f.fix.option_prefix);
                    if (f.fix.option_name) body += '&option_name=' + encodeURIComponent(f.fix.option_name);
                    if (f.fix.taxonomy_slug) body += '&taxonomy_slug=' + encodeURIComponent(f.fix.taxonomy_slug);
                    if (f.fix.before) body += '&before=' + encodeURIComponent(f.fix.before);
                    if (f.fix.after !== undefined) body += '&after=' + encodeURIComponent(f.fix.after);
                    if (f.fix.field_key) body += '&field_key=' + encodeURIComponent(f.fix.field_key);
                    if (f.fix.table) body += '&table=' + encodeURIComponent(f.fix.table);
                    if (f.fix.plugin_slug) body += '&plugin_slug=' + encodeURIComponent(f.fix.plugin_slug);
                    if (f.fix.post_type) body += '&post_type=' + encodeURIComponent(f.fix.post_type);
                    if (f.fix.prefix) body += '&prefix=' + encodeURIComponent(f.fix.prefix);
                    if (f.fix.group) body += '&group=' + encodeURIComponent(f.fix.group);
                    if (f.fix.element) body += '&element=' + encodeURIComponent(f.fix.element);
                    if (f.fix.attribute) body += '&attribute=' + encodeURIComponent(f.fix.attribute);
                    if (f.fix.value !== undefined) body += '&value=' + encodeURIComponent(f.fix.value);

                    fetch(ajaxurl, {
                        method:  'POST',
                        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                        body:    body
                    })
                    .then(function (r) { return r.json(); })
                    .then(function (data) {
                        if (data.success) { done++; } else { failed++; }
                        btn.textContent = (done + failed) + '/' + fixes.length + '...';
                        runNext();
                    })
                    .catch(function () { failed++; btn.textContent = (done + failed) + '/' + fixes.length + '...'; runNext(); });
                }
                runNext();
            });
        });

        // ── Bulk herstel ─────────────────────────────────────────────────────
        document.querySelectorAll('.aspera-bulk-btn-ignored').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var container = btn.closest('.aspera-bulk-bar-ignored').parentElement;
                var checked   = container.querySelectorAll('.aspera-unexc-cb:checked');
                if (!checked.length) return;

                var ids = [];
                checked.forEach(function (cb) { ids.push(cb.dataset.excId); });

                btn.disabled    = true;
                btn.textContent = '…';

                fetch(ajaxurl, {
                    method:  'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body:    'action=aspera_remove_exception&nonce=' + encodeURIComponent(btn.dataset.nonce)
                            + '&items=' + encodeURIComponent(JSON.stringify(ids))
                })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.success) {
                        runAudit('Uitzonderingen hersteld — audit wordt bijgewerkt…');
                    } else {
                        btn.disabled    = false;
                        btn.textContent = 'Herstel geselecteerde';
                    }
                })
                .catch(function () {
                    btn.disabled    = false;
                    btn.textContent = 'Herstel geselecteerde';
                });
            });
        });

        // ── Herstel knoppen (individueel) ─────────────────────────────────────
        document.querySelectorAll('.aspera-exc-btn.is-excepted').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var nonce = btn.dataset.nonce;
                var excId = btn.dataset.excId;
                btn.disabled    = true;
                btn.textContent = '\u2026';
                fetch(ajaxurl, {
                    method:  'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body:    'action=aspera_remove_exception&nonce=' + encodeURIComponent(nonce)
                            + '&exception_id=' + encodeURIComponent(excId)
                })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.success) {
                        runAudit('Uitzondering hersteld \u2014 audit wordt bijgewerkt\u2026');
                    } else {
                        btn.disabled    = false;
                        btn.textContent = 'Herstel';
                    }
                })
                .catch(function () {
                    btn.disabled    = false;
                    btn.textContent = 'Herstel';
                });
            });
        });
        // ── Stale exceptions opruimen ─────────────────────────────────────────
        var cleanupBtn = document.getElementById('aspera-cleanup-btn');
        if (cleanupBtn) {
            cleanupBtn.addEventListener('click', function () {
                cleanupBtn.disabled    = true;
                cleanupBtn.textContent = '…';
                fetch(ajaxurl, {
                    method:  'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body:    'action=aspera_cleanup_exceptions&nonce=' + encodeURIComponent(cleanupBtn.dataset.nonce)
                })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.success) {
                        location.reload();
                    } else {
                        cleanupBtn.disabled    = false;
                        cleanupBtn.textContent = '🧹 stale';
                    }
                })
                .catch(function () {
                    cleanupBtn.disabled    = false;
                    cleanupBtn.textContent = '🧹 stale';
                });
            });
        }

        // ── Fix-knoppen ──────────────────────────────────────────────────────
        document.querySelectorAll('.aspera-fix-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var fix    = JSON.parse(btn.dataset.fix);
                var postId = btn.dataset.postId;
                var msg    = 'Fix toepassen?\n\n';
                if (fix.action === 'delete_orphaned_meta') {
                    msg += 'Meta key "' + fix.meta_key + '" verwijderen (' + fix.rows + ' rijen + referenties).';
                } else if (fix.action === 'delete_orphaned_option') {
                    msg += 'Options voor prefix "' + fix.option_prefix + '" verwijderen (' + fix.rows + ' rijen).\n\nAlleen verweesde rijen worden verwijderd (re-verificatie server-side).';
                } else if (fix.action === 'delete_wpforms_scheduled_actions') {
                    msg += fix.count + ' WPForms scheduled action(s) en bijbehorende logs verwijderen uit actionscheduler tabellen.';
                } else if (fix.action === 'drop_orphaned_table') {
                    msg += 'Tabel "' + fix.table + '" wordt onomkeerbaar gedropt (DROP TABLE).\n\nPlugin: ' + (fix.plugin_slug || 'onbekend') + '\n\nDeze actie is NIET terug te draaien.';
                } else if (fix.action === 'delete_orphaned_taxonomy') {
                    if (fix.keep_posts) {
                        msg += 'Taxonomy "' + fix.taxonomy_slug + '" opruimen.\n\n'
                             + fix.terms + ' terms en ' + fix.relationships + ' koppeling(en) worden verwijderd.\n'
                             + 'De ' + fix.linked_posts_count + ' gekoppelde post(s) blijven bestaan; alleen hun koppeling met deze taxonomy verdwijnt.\n\n'
                             + 'Er wordt vooraf een backup weggeschreven naar de option "aspera_taxonomy_backup_' + fix.taxonomy_slug + '".';
                    } else {
                        msg += 'Taxonomy "' + fix.taxonomy_slug + '" verwijderen: alle terms, termmeta en relaties worden verwijderd.\n\n'
                             + 'Er wordt vooraf een backup weggeschreven naar de option "aspera_taxonomy_backup_' + fix.taxonomy_slug + '".';
                    }
                } else if (fix.action === 'enable_page_link_allow_null') {
                    msg += 'Allow null inschakelen op page-link "' + (fix.label || fix.field_key) + '".\n\nHet veld kan daarna leeggelaten worden.';
                } else if (fix.action === 'delete_taxonomy_backup') {
                    msg += 'Backup-option "' + fix.option_name + '" verwijderen';
                    if (fix.row_count) msg += ' (' + fix.row_count + ' vastgelegde rijen';
                    if (fix.row_count && fix.created) msg += ' van ' + fix.created;
                    if (fix.row_count) msg += ')';
                    msg += '.\n\nDoe dit pas nadat je hebt vastgesteld dat de opruiming goed is gegaan: hierna is de taxonomy-data niet meer terug te zetten.';
                } else if (fix.action === 'delete_orphaned_taxonomy_and_posts') {
                    msg += 'Taxonomy "' + fix.taxonomy_slug + '" EN alle posts van type "' + fix.post_type + '" worden onomkeerbaar verwijderd (herkomst: ' + (fix.plugin_slug || 'onbekend') + ', plugin inactief).\n\nDeze actie is NIET terug te draaien.';
                } else if (fix.action === 'delete_orphaned_post_type_posts') {
                    msg += fix.count + ' post(s) van type "' + fix.post_type + '" worden onomkeerbaar verwijderd (herkomst: ' + (fix.plugin_slug || 'onbekend') + ', plugin inactief).\n\nDeze actie is NIET terug te draaien.';
                } else if (fix.action === 'delete_orphaned_plugin_options') {
                    msg += fix.count + ' option(s) met prefix "' + fix.prefix + '" worden verwijderd (herkomst: ' + (fix.plugin_slug || 'onbekend') + ', plugin inactief).';
                } else if (fix.action === 'delete_impreza_leftover_options') {
                    msg += fix.count + ' option(s) van ' + fix.label + ' worden verwijderd (thema/plugin niet meer geïnstalleerd).\n\nVooraf wordt een backup gemaakt in een eigen option, zodat de waarden met de hand terug te zetten zijn.';
                } else if (fix.action === 'delete_impreza_leftover_posts') {
                    msg += fix.count + ' post(s) van type "' + fix.post_type + '" (' + fix.label + ') worden definitief verwijderd, inclusief revisies en postmeta.\n\nVooraf wordt een backup gemaakt in een eigen option.';
                    if (fix.has_content) msg += '\n\nLET OP: dit type bevat eigen inhoud van de site. Controleer eerst of die is overgezet.';
                } else if (fix.action === 'delete_impreza_leftover_meta') {
                    msg += fix.count + ' postmeta-rij(en) van ' + fix.label + ' worden verwijderd.\n\nVooraf wordt een backup gemaakt in een eigen option.';
                } else if (fix.action === 'delete_theme_mwai_log') {
                    msg += 'mwai.log wordt uit de themamap verwijderd.\n\nAI Engine maakt het bestand opnieuw aan bij een volgende themawijziging via MCP.';
                } else if (fix.action === 'delete_orphaned_plugin_meta') {
                    msg += fix.count + ' postmeta-rij(en) met prefix "' + fix.prefix + '" worden verwijderd (herkomst: ' + (fix.plugin_slug || 'onbekend') + ', plugin inactief).';
                } else if (fix.action === 'delete_cptui_data') {
                    msg += (fix.description || 'Option "cptui_post_types" wordt verwijderd uit wp_options.') + '\n\nCPTUI-plugin is inactief; SCF blijft leidend voor de post type-registratie.';
                } else {
                    msg += 'Actie: ' + fix.action + '\nAttribuut: ' + fix.attribute;
                    if (fix.value) msg += '\nWaarde: ' + fix.value;
                }
                if (!confirm(msg)) return;

                var body = 'action=aspera_apply_fix&nonce=' + encodeURIComponent(btn.dataset.nonce)
                    + '&fix_action=' + encodeURIComponent(fix.action)
                    + '&post_id=' + encodeURIComponent(postId);
                if (fix.meta_key) body += '&meta_key=' + encodeURIComponent(fix.meta_key);
                if (fix.option_prefix) body += '&option_prefix=' + encodeURIComponent(fix.option_prefix);
                if (fix.option_name) body += '&option_name=' + encodeURIComponent(fix.option_name);
                if (fix.taxonomy_slug) body += '&taxonomy_slug=' + encodeURIComponent(fix.taxonomy_slug);
                if (fix.before) body += '&before=' + encodeURIComponent(fix.before);
                if (fix.after !== undefined) body += '&after=' + encodeURIComponent(fix.after);
                if (fix.table) body += '&table=' + encodeURIComponent(fix.table);
                if (fix.plugin_slug) body += '&plugin_slug=' + encodeURIComponent(fix.plugin_slug);
                if (fix.field_key) body += '&field_key=' + encodeURIComponent(fix.field_key);
                if (fix.post_type) body += '&post_type=' + encodeURIComponent(fix.post_type);
                if (fix.prefix) body += '&prefix=' + encodeURIComponent(fix.prefix);
                if (fix.group) body += '&group=' + encodeURIComponent(fix.group);
                if (fix.element) body += '&element=' + encodeURIComponent(fix.element);
                if (fix.attribute) body += '&attribute=' + encodeURIComponent(fix.attribute);
                if (fix.value !== undefined) body += '&value=' + encodeURIComponent(fix.value);

                btn.disabled    = true;
                btn.textContent = '...';

                fetch(ajaxurl, {
                    method:  'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body:    body
                })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.success) {
                        btn.textContent   = '✓';
                        btn.style.background = '#00a32a';
                        runAudit('Fix toegepast — audit wordt vernieuwd…');
                    } else {
                        alert('Fix mislukt: ' + (data.data || 'onbekend'));
                        btn.disabled    = false;
                        btn.textContent = 'Fix';
                        btn.style.background = '';
                    }
                })
                .catch(function () {
                    btn.disabled    = false;
                    btn.textContent = 'Fix';
                    btn.style.background = '';
                });
            });
        });

        // ── Live search filter ────────────────────────────────────────────
        var searchInput = document.getElementById('aspera-search-input');
        if (searchInput) {
            var page = document.getElementById('aspera-audit-page');
            function applySearch() {
                var q = (searchInput.value || '').trim().toLowerCase();
                if (!q) {
                    if (page) page.classList.remove('is-searching');
                    document.querySelectorAll('.aspera-viol-row.aspera-no-search-match').forEach(function (r) { r.classList.remove('aspera-no-search-match'); });
                    document.querySelectorAll('.aspera-cat-details.aspera-cat-search-empty').forEach(function (d) { d.classList.remove('aspera-cat-search-empty'); });
                    return;
                }
                if (page) page.classList.add('is-searching');
                document.querySelectorAll('.aspera-cat-details').forEach(function (det) {
                    var anyMatch = false;
                    det.querySelectorAll('.aspera-viol-row').forEach(function (row) {
                        var txt = (row.textContent || '').toLowerCase();
                        if (txt.indexOf(q) === -1) {
                            row.classList.add('aspera-no-search-match');
                        } else {
                            row.classList.remove('aspera-no-search-match');
                            anyMatch = true;
                        }
                    });
                    if (anyMatch) {
                        det.classList.remove('aspera-cat-search-empty');
                        if (!det.open) det.open = true;
                    } else {
                        det.classList.add('aspera-cat-search-empty');
                    }
                });
            }
            var searchTimer;
            searchInput.addEventListener('input', function () {
                clearTimeout(searchTimer);
                searchTimer = setTimeout(applySearch, 120);
            });
            searchInput.addEventListener('keydown', function (e) {
                if (e.key === 'Escape') { searchInput.value = ''; applySearch(); }
            });
        }

        // ── Clipboard search-bridge ────────────────────────────────────────
        document.querySelectorAll('.aspera-clip-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var row = btn.closest('.aspera-viol-row');
                if (!row) return;
                var str = row.dataset.search || '';
                if (!str) return;
                var done = function () {
                    btn.classList.add('is-flash');
                    var orig = btn.innerHTML;
                    btn.innerHTML = '✓';
                    setTimeout(function () { btn.classList.remove('is-flash'); btn.innerHTML = orig; }, 900);
                };
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(str).then(done).catch(function () { window.prompt('Kopieer handmatig:', str); });
                } else {
                    window.prompt('Kopieer handmatig:', str);
                }
            });
        });

        // ── Surgical re-validation per row ────────────────────────────────
        document.querySelectorAll('.aspera-recheck-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var row = btn.closest('.aspera-viol-row');
                if (!row) return;
                var rule = row.dataset.rule || '';
                var pid  = row.dataset.postId || '';
                var cat  = row.dataset.category || '';
                btn.disabled = true;
                var orig = btn.innerHTML;
                btn.innerHTML = '…';
                var body = 'action=aspera_recheck_violation&nonce=' + encodeURIComponent(btn.dataset.nonce)
                    + '&rule=' + encodeURIComponent(rule)
                    + '&post_id=' + encodeURIComponent(pid)
                    + '&category=' + encodeURIComponent(cat);
                fetch(ajaxurl, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body })
                    .then(function (r) { return r.json(); })
                    .then(function (data) {
                        if (data && data.success) {
                            if (data.data && data.data.still_present === false) {
                                row.classList.add('is-resolved');
                                btn.innerHTML = '✓';
                                setTimeout(function () {
                                    row.classList.add('is-fading');
                                    setTimeout(function () { row.remove(); }, 400);
                                }, 600);
                            } else {
                                btn.innerHTML = orig;
                                btn.disabled = false;
                                btn.title = 'Nog steeds aanwezig';
                                btn.style.borderColor = '#d63638';
                                setTimeout(function () { btn.style.borderColor = ''; }, 1200);
                            }
                        } else {
                            btn.innerHTML = orig;
                            btn.disabled = false;
                            var msg = (data && data.data && data.data.message) ? data.data.message : 'Recheck mislukt — gebruik Vernieuwen.';
                            btn.title = msg;
                        }
                    })
                    .catch(function () { btn.innerHTML = orig; btn.disabled = false; });
            });
        });

        // ── Groepeer per pagina ────────────────────────────────────────────
        var groupBtn = document.getElementById('aspera-group-toggle');
        var groupedView = document.getElementById('aspera-grouped-view');
        if (groupBtn && groupedView) {
            groupBtn.addEventListener('click', function () {
                var pageEl = document.getElementById('aspera-audit-page');
                var active = pageEl.classList.toggle('is-grouped');
                groupBtn.classList.toggle('is-active', active);
                if (!active) { groupedView.innerHTML = ''; return; }
                var byPost = {};
                document.querySelectorAll('.aspera-tab-content[data-tab-content="issues"] .aspera-viol-row').forEach(function (row) {
                    if (row.classList.contains('aspera-ignored')) return;
                    if (row.closest('.aspera-cat-disabled')) return;
                    var pid = row.dataset.postId || '0';
                    if (!byPost[pid]) byPost[pid] = [];
                    byPost[pid].push(row);
                });
                var html = '';
                var pids = Object.keys(byPost).sort(function (a, b) { return byPost[b].length - byPost[a].length; });
                pids.forEach(function (pid) {
                    var rows = byPost[pid];
                    var titleLink = '';
                    if (pid && pid !== '0') {
                        var first = rows[0];
                        var a = first.querySelector('a[href*="post.php"]');
                        titleLink = a ? a.outerHTML : 'Post #' + pid;
                    } else {
                        titleLink = '<em>Site-breed (geen post)</em>';
                    }
                    html += '<details open class="aspera-group-post">';
                    html += '<summary><span style="font-weight:600;">' + titleLink + '</span><span style="background:#d63638;color:#fff;border-radius:10px;padding:1px 8px;font-size:11px;font-weight:700;">' + rows.length + '</span></summary>';
                    html += '<div class="aspera-group-body" data-pid="' + pid + '"></div>';
                    html += '</details>';
                });
                groupedView.innerHTML = html;
                pids.forEach(function (pid) {
                    var body = groupedView.querySelector('.aspera-group-body[data-pid="' + pid + '"]');
                    if (!body) return;
                    byPost[pid].forEach(function (row) { body.appendChild(row.cloneNode(true)); });
                });
                // Re-bind handlers in cloned rows
                groupedView.querySelectorAll('.aspera-clip-btn').forEach(function (btn) {
                    if (btn.dataset.bound) return; btn.dataset.bound = '1';
                    btn.addEventListener('click', function () {
                        var row = btn.closest('.aspera-viol-row');
                        var str = row && row.dataset.search ? row.dataset.search : '';
                        if (!str) return;
                        var orig = btn.innerHTML;
                        var done = function () { btn.classList.add('is-flash'); btn.innerHTML = '✓'; setTimeout(function () { btn.classList.remove('is-flash'); btn.innerHTML = orig; }, 900); };
                        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(str).then(done).catch(function () { window.prompt('Kopieer handmatig:', str); });
                        else window.prompt('Kopieer handmatig:', str);
                    });
                });
            });
        }

    })();
    </script>
    <?php
}

// ── Dashboard Widget — einde ──────────────────────────────────────────────────

add_action( 'rest_api_init', function () {

    /**
     * GET /wp-json/aspera/v1/acf/group/{id}
     * Geeft SCF field group terug als schone JSON:
     * naam, key, type, choices en conditional_logic per veld.
     */
    register_rest_route( 'aspera/v1', '/acf/group/(?P<id>\d+)', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            if ( ! function_exists( 'acf_get_fields' ) ) {
                return new WP_Error( 'acf_missing', 'SCF is niet actief.', [ 'status' => 500 ] );
            }

            $fields = acf_get_fields( (int) $req['id'] );

            if ( ! $fields ) {
                return new WP_Error( 'not_found', 'Field group niet gevonden of leeg.', [ 'status' => 404 ] );
            }

            return array_map( function ( $f ) {
                return array_filter( [
                    'name'              => $f['name'] ?? null,
                    'key'               => $f['key'] ?? null,
                    'type'              => $f['type'] ?? null,
                    'choices'           => ! empty( $f['choices'] ) ? $f['choices'] : null,
                    'conditional_logic' => ! empty( $f['conditional_logic'] ) ? $f['conditional_logic'] : false,
                ] );
            }, $fields );
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/acf/validate/{id}
     * Valideert een SCF field group op veelvoorkomende structuurfouten:
     * - Gebroken conditional logic references (verwijzing naar niet-bestaande field key)
     * - Gemengde choice key types (int én string in dezelfde choices-array)
     * - Ontbrekende veldnamen (exclusief tab-velden)
     * - WYSIWYG veld met media upload buttons ingeschakeld (wysiwyg_media_upload_enabled)
     */
    register_rest_route( 'aspera/v1', '/acf/validate/(?P<id>\d+)', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            if ( ! function_exists( 'acf_get_fields' ) ) {
                return new WP_Error( 'acf_missing', 'SCF is niet actief.', [ 'status' => 500 ] );
            }

            $result = aspera_validate_acf_group( (int) $req['id'] );

            if ( empty( $result['fields'] ) ) {
                return new WP_Error( 'not_found', 'Field group niet gevonden of leeg.', [ 'status' => 404 ] );
            }

            if ( empty( $result['issues'] ) ) {
                return [ 'status' => 'ok', 'field_count' => count( $result['fields'] ), 'checked_count' => $result['checked_count'] ];
            }

            return [
                'status'      => 'issues_found',
                'field_count' => count( $result['fields'] ),
                'checked_count' => $result['checked_count'],
                'issues'      => $result['issues'],
            ];
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/acf/validate/all
     * Aggregeert /acf/validate/{id} over alle actieve SCF field groups.
     * Geeft violations terug per group met post_id voor directe navigatie naar de editor.
     */
    register_rest_route( 'aspera/v1', '/acf/validate/all', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            if ( ! function_exists( 'acf_get_fields' ) ) {
                return new WP_Error( 'acf_missing', 'SCF is niet actief.', [ 'status' => 500 ] );
            }

            $groups = get_posts( [
                'post_type'      => 'acf-field-group',
                'post_status'    => 'publish',
                'posts_per_page' => -1,
            ] );

            // Groepen die alleen in Local JSON of PHP bestaan hebben geen post.
            $db_keys     = wp_list_pluck( $groups, 'post_name' );
            $local_count = 0;
            $field_count = 0;
            foreach ( acf_get_field_groups() as $lg ) {
                if ( empty( $lg['active'] ) || ! empty( $lg['ID'] ) || in_array( $lg['key'], $db_keys, true ) ) continue;
                $groups[] = (object) [ 'ID' => 0, 'post_title' => $lg['title'], 'post_content' => '', 'group_key' => $lg['key'] ];
                $local_count++;
            }

            $violations  = [];
            $group_count = count( $groups );
            $sev_map     = [
                'missing_name'                 => 'error',
                'broken_conditional_reference' => 'error',
                'mixed_choice_key_types'       => 'warning',
                'wysiwyg_media_upload_enabled' => 'warning',
                'page_link_missing_allow_null' => 'warning',
            ];

            foreach ( $groups as $group ) {
                $result = aspera_validate_acf_group( $group->ID ?: $group->group_key );
                if ( empty( $result['fields'] ) ) continue;
                $field_count += $result['checked_count'];

                foreach ( $result['issues'] as $issue ) {
                    $t     = $issue['type'];
                    $name  = $issue['field_name'] ?? $issue['field'] ?? $issue['field_slug'] ?? '';
                    $key   = $issue['key'] ?? $issue['field_key'] ?? '';
                    $label = $issue['label'] ?? $issue['field_label'] ?? $name;

                    switch ( $t ) {
                        case 'missing_name':
                            $detail = $group->post_title . ': veld zonder naam (key: ' . $key . ', label: ' . $label . ')';
                            break;
                        case 'broken_conditional_reference':
                            $detail = $group->post_title . ': "' . $name . '" verwijst naar niet-bestaande field key ' . $issue['missing_ref'];
                            break;
                        case 'mixed_choice_key_types':
                            $detail = $group->post_title . ': "' . $name . '" heeft gemengde choice key types';
                            break;
                        case 'wysiwyg_media_upload_enabled':
                            $detail = $group->post_title . ': WYSIWYG "' . ( $label ?: $name ) . '" heeft media upload ingeschakeld';
                            break;
                        case 'page_link_missing_allow_null':
                            $detail = $group->post_title . ': page-link "' . ( $label ?: $name ) . '" heeft allow null niet ingeschakeld';
                            break;
                        case 'unused_acf_field':
                            $detail = $group->post_title . ': veld "' . ( $label ?: $name ) . '" (' . $name . ') is leeg op de enige pagina die deze group bedient (#' . ( $issue['post_id'] ?? '?' ) . ') — aannemelijk deprecated';
                            break;
                        default:
                            $detail = $group->post_title . ': ' . $t;
                    }

                    $entry = [
                        'rule'     => $t,
                        'severity' => $sev_map[ $t ] ?? 'warning',
                        'post_id'  => $group->ID,
                        'detail'   => $detail,
                    ];

                    // Deterministische fix: allow_null aanzetten op het page_link-veld
                    // Een groep uit Local JSON hoort in het themabestand aangepast te worden.
                    if ( $t === 'page_link_missing_allow_null' && $key !== '' && $group->ID ) {
                        $entry['proposed_fix'] = [
                            'fixable'   => true,
                            'action'    => 'enable_page_link_allow_null',
                            'field_key' => $key,
                            'label'     => $label ?: $name,
                        ];
                    }

                    $violations[] = $entry;
                }
            }

            return [
                'status'      => empty( $violations ) ? 'ok' : 'issues_found',
                'violations'  => $violations,
                'group_count' => $group_count,
                'local_group_count' => $local_count,
                'checked_field_count' => $field_count,
            ];
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/acf/post/{id}
     * Geeft alle SCF-veldwaarden van een post terug.
     * Compact alternatief voor wp_get_post_snapshot.
     */
    register_rest_route( 'aspera/v1', '/acf/post/(?P<id>\d+)', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            if ( ! function_exists( 'get_fields' ) ) {
                return new WP_Error( 'acf_missing', 'SCF is niet actief.', [ 'status' => 500 ] );
            }

            $fields = get_fields( (int) $req['id'] );

            if ( $fields === false || $fields === null ) {
                return new WP_Error( 'not_found', 'Post niet gevonden of geen SCF-velden.', [ 'status' => 404 ] );
            }

            return $fields ?: new WP_REST_Response( [], 200 );
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/site/passport
     * Geeft het site-paspoort terug. Genereert opnieuw als de stale-vlag gezet is.
     * Slaat het resultaat op in wp_options (autoload: no).
     */
    register_rest_route( 'aspera/v1', '/site/passport', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {
            $stale = get_option( 'aspera_passport_stale', '1' );
            if ( $stale === '1' ) {
                $passport = aspera_generate_passport();
                update_option( 'aspera_passport', wp_json_encode( $passport ), false );
                update_option( 'aspera_passport_stale', '0', false );
                return $passport;
            }
            $cached = get_option( 'aspera_passport', '' );
            if ( $cached ) {
                $decoded = json_decode( $cached, true );
                if ( is_array( $decoded ) ) return $decoded;
            }
            // Fallback: cache ontbreekt ondanks stale=0 — alsnog genereren
            $passport = aspera_generate_passport();
            update_option( 'aspera_passport', wp_json_encode( $passport ), false );
            return $passport;
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/site/passport/refresh
     * Forceert een volledige regeneratie van het paspoort, ongeacht de stale-vlag.
     */
    register_rest_route( 'aspera/v1', '/site/passport/refresh', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {
            $passport = aspera_generate_passport();
            update_option( 'aspera_passport', wp_json_encode( $passport ), false );
            update_option( 'aspera_passport_stale', '0', false );
            return $passport;
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/checklist
     * Stand van de lanceer-checklist, alleen-lezen. Afvinken gebeurt uitsluitend in wp-admin,
     * behalve items met automatic = true; het endpoint telt niet mee in /site/audit.
     *
     * Parameter status (optioneel): checked, open of ignored. Filtert alleen de items;
     * de samenvatting gaat altijd over de hele lijst.
     */
    register_rest_route( 'aspera/v1', '/checklist', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'args'                => [
            'status' => [
                'type'              => 'string',
                'enum'              => [ 'checked', 'open', 'ignored' ],
                'validate_callback' => 'rest_validate_request_arg',
            ],
        ],
        'callback'            => function ( WP_REST_Request $req ) {
            $state    = aspera_checklist_state();
            $progress = aspera_checklist_progress( $state );
            $filter   = (string) $req->get_param( 'status' );
            $auto     = aspera_checklist_auto();

            $items = [];
            foreach ( aspera_checklist_definition() as $category => $cat_items ) {
                foreach ( $cat_items as $key => $label ) {
                    // Genegeerd gaat voor aangevinkt, net als in de telling op de pagina.
                    $status = isset( $state['ignored'][ $key ] ) ? 'ignored'
                        : ( isset( $state['checked'][ $key ] ) ? 'checked' : 'open' );
                    if ( $filter !== '' && $status !== $filter ) continue;
                    $items[] = [
                        'key'       => $key,
                        'label'     => $label,
                        'category'  => $category,
                        'status'    => $status,
                        'automatic' => isset( $auto[ $key ] ),
                    ];
                }
            }

            return [
                'ever_saved'        => $state['saved_at'] !== '',
                'saved_at'          => $state['saved_at'] !== '' ? $state['saved_at'] : null,
                'saved_version'     => $state['version'] !== '' ? $state['version'] : null,
                'checklist_version' => ASPERA_CHECKLIST_VERSION,
                'progress_percent'  => $progress['pct'],
                'counts'            => [
                    'total'   => $progress['total'],
                    'checked' => $progress['done'],
                    'open'    => $progress['relevant'] - $progress['done'],
                    'ignored' => $progress['ignored'],
                ],
                'filter'            => $filter !== '' ? $filter : null,
                'items'             => $items,
            ];
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/plugins/validate
     * Controleert of alle essentiële plugins aanwezig en actief zijn.
     * Rapporteert ontbrekende/inactieve essentiële plugins, extra plugins
     * en WooCommerce-specifieke vereisten.
     */
    register_rest_route( 'aspera/v1', '/plugins/validate', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            if ( ! function_exists( 'get_plugins' ) ) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }

            $all_plugins    = get_plugins();
            $active_plugins = (array) get_option( 'active_plugins', [] );

            // Slug uit plugin-bestandspad extraheren
            $installed = [];
            foreach ( $all_plugins as $file => $data ) {
                $slug              = strpos( $file, '/' ) !== false ? explode( '/', $file )[0] : str_replace( '.php', '', $file );
                $installed[ $slug ] = [
                    'name'    => $data['Name'],
                    'version' => $data['Version'],
                    'active'  => in_array( $file, $active_plugins, true ),
                    'file'    => $file,
                ];
            }

            // ─── Essentiële plugins ────────────────────────────────────────
            $essential = [
                'admin-menu-editor-pro'                  => 'Admin Menu Editor Pro',
                'advanced-custom-fields-pro'             => 'Advanced Custom Fields PRO',
                'ai-engine-pro'                          => 'AI Engine (Pro)',
                'mwai-content-parser'                    => 'Content Parser (AI Engine)',
                'all-in-one-wp-security-and-firewall'    => 'All-In-One Security (AIOS)',
                basename( dirname( __FILE__ ) )              => 'AsperAi Site Tools',
                'burst-pro'                              => 'Burst Pro',
                'webp-converter-for-media'               => 'Converter for Media',
                'disable-comments'                       => 'Disable Comments',
                'user-switching'                         => 'User Switching',
                'wp-fastest-cache'                       => 'WP Fastest Cache',
                'wp-mail-smtp'                           => 'WP Mail SMTP',
                'wp-optimize'                            => 'WP-Optimize - Clean, Compress, Cache',
                'redirection'                            => 'Redirection',
                'wpconsent-cookies-banner-privacy-suite' => 'WPConsent',
                'wordpress-seo'                          => 'Yoast SEO',
            ];

            // Whitelist: besproken plugins worden nooit geflagged (actief, inactief of afwezig)
            // Burst: gratis variant is ook acceptabel
            // Redis Object Cache: optioneel, hosting-afhankelijk, geen verplichting op elke site
            // Duplicator: migratie-/backuptool, situationeel ingezet, gratis en Pro-variant
            // Slim Maintenance Mode: bewust ingezet tijdens werkzaamheden; niet als extra plugin
            // flaggen, maar wel apart waarschuwen zodra hij actief is (maintenance_mode_active)
            $whitelist_slugs   = array_keys( $essential );
            $whitelist_slugs[] = 'burst-statistics';
            // Secure Custom Fields: gelijkwaardig alternatief voor ACF PRO (zelfde datamodel en functies)
            $whitelist_slugs[] = 'secure-custom-fields';
            $whitelist_slugs[] = 'redis-cache';
            $whitelist_slugs[] = 'duplicator';
            $whitelist_slugs[] = 'duplicator-pro';
            $whitelist_slugs[] = 'slim-maintenance-mode';
            // WP Consent API: standaard-API voor cookietoestemming, door consent- en statistiekplugins
            // (o.a. WPConsent, Burst) gebruikt om toestemming door te geven; ondersteunend, geen extra plugin
            $whitelist_slugs[] = 'wp-consent-api';
            // WPConsent: Pro staat in een eigen map (wpconsent-premium) en telt gelijk aan de gratis variant
            $whitelist_slugs[] = 'wpconsent-premium';

            $known_status = [];
            foreach ( $essential as $slug => $name ) {
                if ( $slug === 'burst-pro' ) {
                    $actual_slug = isset( $installed['burst-pro'] ) ? 'burst-pro'
                        : ( isset( $installed['burst-statistics'] ) ? 'burst-statistics' : null );
                    if ( $actual_slug ) {
                        $actual         = $installed[ $actual_slug ];
                        $known_status[] = [
                            'name'    => $actual['name'],
                            'slug'    => $actual_slug,
                            'version' => $actual['version'],
                            'status'  => $actual['active'] ? 'active' : 'inactive',
                        ];
                    } else {
                        $known_status[] = [ 'name' => $name, 'slug' => $slug, 'status' => 'not_installed' ];
                    }
                    continue;
                }

                // ACF PRO of Secure Custom Fields: één van beide volstaat. Rapporteer de actieve variant;
                // zijn beide inactief, dan ACF PRO (indien aanwezig), anders SCF. SCF deactiveert ACF PRO
                // bij activatie, dus tijdens een overstap staan ze naast elkaar met één actief.
                if ( $slug === 'advanced-custom-fields-pro' ) {
                    if ( ! empty( $installed['secure-custom-fields']['active'] ) ) {
                        $acf_slug = 'secure-custom-fields';
                    } elseif ( isset( $installed['advanced-custom-fields-pro'] ) ) {
                        $acf_slug = 'advanced-custom-fields-pro';
                    } else {
                        $acf_slug = isset( $installed['secure-custom-fields'] ) ? 'secure-custom-fields' : null;
                    }
                    if ( $acf_slug ) {
                        $actual         = $installed[ $acf_slug ];
                        $known_status[] = [
                            'name'    => $actual['name'],
                            'slug'    => $acf_slug,
                            'version' => $actual['version'],
                            'status'  => $actual['active'] ? 'active' : 'inactive',
                        ];
                    } else {
                        $known_status[] = [ 'name' => $name . ' of Secure Custom Fields', 'slug' => $slug, 'status' => 'not_installed' ];
                    }
                    continue;
                }

                // WPConsent: gratis of Pro volstaat. Rapporteer Pro zolang de gratis variant ontbreekt.
                if ( $slug === 'wpconsent-cookies-banner-privacy-suite' && ! isset( $installed[ $slug ] ) && isset( $installed['wpconsent-premium'] ) ) {
                    $slug = 'wpconsent-premium';
                }

                if ( ! isset( $installed[ $slug ] ) ) {
                    $known_status[] = [ 'name' => $name, 'slug' => $slug, 'status' => 'not_installed' ];
                } else {
                    $p              = $installed[ $slug ];
                    $known_status[] = [
                        'name'    => $p['name'],
                        'slug'    => $slug,
                        'version' => $p['version'],
                        'status'  => $p['active'] ? 'active' : 'inactive',
                    ];
                }
            }

            // ─── Extra plugins (niet op de whitelist) ─────────────────────────
            $woo_slugs  = [ 'woocommerce', 'mollie-payments-for-woocommerce', 'woocommerce-pdf-invoices-packing-slips' ];
            $skip_slugs = array_merge( $whitelist_slugs, $woo_slugs );

            // UpSolution Core en WPBakery worden op elke site vervangen: eigen melding.
            $impreza_components = [];
            foreach ( [ 'us-core', 'js_composer' ] as $slug ) {
                if ( ! isset( $installed[ $slug ] ) ) continue;
                $impreza_components[] = [
                    'name'   => $installed[ $slug ]['name'],
                    'slug'   => $slug,
                    'active' => $installed[ $slug ]['active'],
                ];
                $skip_slugs[] = $slug;
            }

            $extra = [];
            foreach ( $installed as $slug => $p ) {
                if ( in_array( $slug, $skip_slugs, true ) ) continue;
                $extra[] = [
                    'name'    => $p['name'],
                    'slug'    => $slug,
                    'version' => $p['version'],
                    'active'  => $p['active'],
                ];
            }

            // ─── WooCommerce ───────────────────────────────────────────────
            $woocommerce = null;
            if ( isset( $installed['woocommerce'] ) ) {
                $woo_required = [
                    'mollie-payments-for-woocommerce'          => 'Mollie Payments for WooCommerce',
                    'woocommerce-pdf-invoices-packing-slips'   => 'PDF Invoices & Packing Slips for WooCommerce',
                ];
                $woo_status = [];
                foreach ( $woo_required as $slug => $name ) {
                    if ( ! isset( $installed[ $slug ] ) ) {
                        $woo_status[] = [ 'name' => $name, 'slug' => $slug, 'status' => 'missing' ];
                    } else {
                        $p            = $installed[ $slug ];
                        $woo_status[] = [
                            'name'    => $p['name'],
                            'slug'    => $slug,
                            'version' => $p['version'],
                            'status'  => $p['active'] ? 'active' : 'inactive',
                        ];
                    }
                }
                $woocommerce = [
                    'version'          => $installed['woocommerce']['version'],
                    'active'           => $installed['woocommerce']['active'],
                    'required_plugins' => $woo_status,
                ];
            }

            // ─── Maintenance mode ──────────────────────────────────────────
            // Slim Maintenance Mode kent geen eigen instelling: actief = maintenance aan.
            // Geïnstalleerd maar inactief is de normale toestand en levert geen melding op.
            $maintenance_active = ! empty( $installed['slim-maintenance-mode']['active'] );

            $response = [
                'status'             => empty( $extra ) && empty( $impreza_components ) ? 'ok' : 'extra_plugins_found',
                'impreza_components' => $impreza_components,
                'known_plugins'      => $known_status,
                'extra_plugins'      => $extra,
                'maintenance_active' => $maintenance_active,
            ];

            if ( $woocommerce !== null ) {
                $response['woocommerce'] = $woocommerce;
            }

            return $response;
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/meta/validate
     * Detecteert verweesde SCF meta_key rijen in wp_postmeta.
     *
     * Scope: alleen meta_keys waarvan de bijbehorende _-referentie het patroon
     * 'field_*' volgt — dit garandeert SCF-herkomst. Meta van WPBakery, Impreza,
     * WooCommerce en andere plugins valt volledig buiten scope.
     *
     * Output per orphaned key:
     * - meta_key     : de veldslug
     * - field_key    : de SCF field key (field_xxx) die niet meer actief is
     * - rows         : aantal rijen in wp_postmeta
     * - advies       : 'verwijderen na akkoord'
     */
    register_rest_route( 'aspera/v1', '/meta/validate', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {
            global $wpdb;

            // 1. Actieve SCF field keys ophalen uit post_name van acf-field posts
            //    (post_name = field key zoals field_62c1766c295ed;
            //     post_excerpt = veldslug zoals bu_cpt_links_1)
            //    ID en post_parent zijn nodig om subvelden van repeaters en flexible
            //    content te herkennen, zie aspera_acf_meta_key_matches_field().
            //    Sinds v3.26.1 inclusief local velden (Local JSON / PHP), zie
            //    aspera_acf_active_fields().
            $active_fields = aspera_acf_active_fields();
            $active_field_keys  = array_column( $active_fields, 'field_key' );
            $active_field_slugs = array_flip( array_filter( array_column( $active_fields, 'field_slug' ) ) );
            $active_field_keys  = array_values( array_filter( $active_field_keys ) );

            $field_by_key = [];
            $field_by_id  = [];
            foreach ( $active_fields as $af ) {
                if ( ! empty( $af['field_key'] ) ) {
                    $field_by_key[ $af['field_key'] ] = $af;
                }
                $field_by_id[ (int) $af['ID'] ] = $af;
            }

            // 2. Alle meta_keys met SCF-herkomst ophalen:
            //    - niet _ prefixed
            //    - hebben een corresponderende _meta_key met waarde 'field_*'
            $rows = $wpdb->get_results(
                "SELECT DISTINCT pm1.meta_key, pm2.meta_value AS field_key
                 FROM {$wpdb->postmeta} pm1
                 INNER JOIN {$wpdb->postmeta} pm2
                     ON pm2.post_id    = pm1.post_id
                     AND pm2.meta_key  = CONCAT('_', pm1.meta_key)
                 WHERE pm1.meta_key NOT LIKE '\_%'
                   AND pm2.meta_value  LIKE 'field_%'
                 ORDER BY pm1.meta_key",
                ARRAY_A
            );

            // 3. Per key bepalen: geldig, slug-mismatch, stale referentie of orphaned
            $orphaned       = [];
            $mismatched     = [];
            $stale_refs     = [];
            $valid_count    = 0;
            $count_rows = static function ( string $key ) use ( $wpdb ): int {
                return (int) $wpdb->get_var( $wpdb->prepare(
                    "SELECT COUNT(*) FROM {$wpdb->postmeta} WHERE meta_key = %s",
                    $key
                ) );
            };

            foreach ( $rows as $row ) {
                $key       = $row['meta_key'];
                $field_key = $row['field_key'];

                if ( isset( $field_by_key[ $field_key ] ) ) {
                    // De referentie wijst naar een bestaand veld. Dat alleen is niet
                    // genoeg: de meta_key moet ook bij dát veld horen, als exacte slug
                    // of als repeater-/flexible-rij daarvan.
                    if ( aspera_acf_meta_key_matches_field( $key, $field_by_key[ $field_key ], $field_by_id ) ) {
                        $valid_count++;
                        continue;
                    }

                    $mismatched[] = [
                        'meta_key'      => $key,
                        'field_key'     => $field_key,
                        'expected_slug' => (string) ( $field_by_key[ $field_key ]['field_slug'] ?? '' ),
                        'rows'          => $count_rows( $key ),
                        'advies'        => 'verwijderen na akkoord',
                    ];
                    continue;
                }

                if ( isset( $active_field_slugs[ $key ] ) ) {
                    // Een veld met deze slug bestaat nog, maar de _-referentie wijst naar
                    // een field key die niet meer bestaat. De data is bruikbaar zolang SCF
                    // op naam terugvalt; de referentie zelf is verouderd.
                    $stale_refs[] = [
                        'meta_key'  => $key,
                        'field_key' => $field_key,
                        'rows'      => $count_rows( $key ),
                        'advies'    => 'referentie bijwerken naar de actuele field key',
                    ];
                    continue;
                }

                // Orphaned: field_key bestaat niet meer in actieve SCF velden
                $row_count = $count_rows( $key );

                $orphaned[] = [
                    'meta_key'     => $key,
                    'field_key'    => $field_key,
                    'rows'         => $row_count,
                    'advies'       => 'verwijderen na akkoord',
                ];
            }

            return [
                'status'     => ( empty( $orphaned ) && empty( $mismatched ) && empty( $stale_refs ) )
                    ? 'ok'
                    : 'issues_found',
                'orphaned'   => $orphaned,
                'mismatched' => $mismatched,
                'stale_refs' => $stale_refs,
                'summary'  => [
                    'orphaned_keys'    => count( $orphaned ),
                    'mismatched_keys'  => count( $mismatched ),
                    'stale_ref_keys'   => count( $stale_refs ),
                    'valid_keys'       => $valid_count,
                    'total_acf_fields' => count( $active_field_keys ),
                ],
            ];
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/options/validate
     * Detecteert verweesde SCF option page data in wp_options.
     *
     * Vergelijkt _options_opt_* referenties met actieve SCF field keys.
     * Keys waarvan de field_key niet meer bestaat zijn orphaned.
     * Groepeert per option page prefix en toont of de option page zelf nog actief is.
     */
    register_rest_route( 'aspera/v1', '/options/validate', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {
            global $wpdb;

            // 1. Actieve SCF field keys
            //    DB + Local JSON/PHP (v3.26.1), zie aspera_acf_active_fields().
            $active_field_keys = array_values( array_filter( array_column( aspera_acf_active_fields(), 'field_key' ) ) );

            // 2. Actieve option page slugs: acf-ui-options-page posts én
            //    acf_add_options_page() in code (v3.26.1)
            $active_slugs = aspera_acf_active_options_page_slugs();

            // 3. Alle _options_* referenties met field_* waarden.
            //    Filter op option_value LIKE 'field_%' garandeert SCF-herkomst,
            //    dus we hoeven het naam-patroon niet aan opt_-prefix te koppelen.
            //    Dat vangt ook suffix-stijl velden (bv. address_opt_contact)
            //    en _core/_header/_footer-velden buiten een opt_-prefix.
            $refs = $wpdb->get_results(
                "SELECT option_name, option_value FROM {$wpdb->options}
                 WHERE option_name LIKE '\\_options\\_%'
                   AND option_value LIKE 'field_%'
                 ORDER BY option_name",
                ARRAY_A
            );

            // 4. Per referentie: actief of orphaned
            $orphaned    = [];
            $valid_count = 0;

            foreach ( $refs as $ref ) {
                $field_key  = $ref['option_value'];
                $value_name = substr( $ref['option_name'], 1 ); // strip leading _

                if ( in_array( $field_key, $active_field_keys, true ) ) {
                    $valid_count++;
                    continue;
                }

                // Prefix extraheren voor groepering. Drie patronen:
                //  - opt_-prefix vooraan          : opt_faq, opt_forms       (options_opt_faq_2_0_text)
                //  - _opt_-suffix met optionele _N: opt_contact, opt_counters (options_address_opt_contact, options_number_opt_counters_4)
                //  - _core/_header/_footer-suffix : core, header, footer     (options_asperafooter_core, options_emailadres_core)
                $bare   = preg_replace( '/^options_/', '', $value_name );
                $prefix = 'unknown';
                if ( preg_match( '/^(opt_[a-z]+)/', $bare, $m ) ) {
                    $prefix = $m[1];
                } elseif ( preg_match( '/_(opt_[a-z]+)(?:_\d+)?$/', $bare, $m ) ) {
                    $prefix = $m[1];
                } elseif ( preg_match( '/_(core|header|footer)(?:_[a-z0-9]+)?$/', $bare, $m ) ) {
                    $prefix = $m[1];
                }

                $orphaned[] = [
                    'option_name' => $value_name,
                    'field_key'   => $field_key,
                    'prefix'      => $prefix,
                ];
            }

            // 5. Groeperen per prefix
            $groups = [];
            foreach ( $orphaned as $o ) {
                $pfx = $o['prefix'];
                if ( ! isset( $groups[ $pfx ] ) ) {
                    $groups[ $pfx ] = [
                        'prefix'             => $pfx,
                        'option_page_active' => in_array( $pfx, $active_slugs, true ),
                        'keys'               => 0,
                        'total_rows'         => 0,
                    ];
                }
                $groups[ $pfx ]['keys']++;
                $groups[ $pfx ]['total_rows'] += 2; // waarde + _referentie
            }

            return [
                'status'   => empty( $orphaned ) ? 'ok' : 'issues_found',
                'orphaned' => array_values( $groups ),
                'detail'   => $orphaned,
                'summary'  => [
                    'orphaned_keys'       => count( $orphaned ),
                    'orphaned_rows'       => count( $orphaned ) * 2,
                    'valid_keys'          => $valid_count,
                    'active_option_pages' => $active_slugs,
                ],
            ];
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/db/tables/validate
     * Detecteert databasetabellen van plugins die niet meer actief zijn.
     *
     * Bekende plugin-patronen:
     * - wpforms_*        → WPForms
     * - revslider_*      → Revolution Slider
     * - cf7dbplugin_*    → CF7 Database Plugin
     *
     * Onbekende tabellen (niet WordPress core, niet actieve plugin) worden
     * apart gerapporteerd voor analyse door de gebruiker.
     */
    register_rest_route( 'aspera/v1', '/db/tables/validate', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            global $wpdb;

            // Bekende plugin-tabelpatronen (orphaned — plugin niet in standaardinstallatie)
            $known_patterns = [
                'wpforms'     => [ 'plugin' => 'WPForms',            'slug' => 'wpforms-lite' ],
                'revslider'   => [ 'plugin' => 'Revolution Slider',   'slug' => 'revslider' ],
                'cf7dbplugin' => [ 'plugin' => 'CF7 Database Plugin', 'slug' => 'contact-form-7-to-database-extension' ],
                'cky'         => [ 'plugin' => 'CookieYes',           'slug' => 'cookieyes-cookie-consent' ],
                'cli'         => [ 'plugin' => 'Cookie Law Info',     'slug' => 'cookie-law-info' ],
                'tribe'       => [ 'plugin' => 'The Events Calendar',              'slug' => 'the-events-calendar' ],
                'mollie'      => [ 'plugin' => 'Mollie Payments for WooCommerce',  'slug' => 'mollie-payments-for-woocommerce' ],
                'wcpdf'       => [ 'plugin' => 'PDF Invoices & Packing Slips',     'slug' => 'woocommerce-pdf-invoices-packing-slips' ],
                'spu'         => [ 'plugin' => 'Popup by Supsystic',               'slug' => 'popup-by-supsystic' ],
                'wppopups'    => [ 'plugin' => 'WP Popups',                        'slug' => 'wp-popups-lite' ],
                // UpSolution: filterindex en MCP-connector (OAuth clients/codes/tokens)
                'us_filter_'  => [ 'plugin' => 'UpSolution Core', 'slug' => 'us-core', 'installed_only' => true ],
                'us_mcp_'     => [ 'plugin' => 'UpSolution MCP',  'slug' => 'us-core', 'installed_only' => true ],
                // Duplicator: tabellen horen bij een actieve installatie; blijven ze achter
                // na deactivering, dan zijn ze wél orphaned. 'slug' mag een array zijn
                // (gratis + Pro-variant), de eerste slug is leidend voor de fix-actie.
                'duplicator'  => [ 'plugin' => 'Duplicator', 'slug' => [ 'duplicator', 'duplicator-pro' ] ],
                // installed_only: true — alleen flaggen als plugin volledig niet geïnstalleerd is (actief én inactief zijn OK)
                'wpconsent'   => [ 'plugin' => 'WPConsent', 'slug' => [ 'wpconsent-cookies-banner-privacy-suite', 'wpconsent-premium' ], 'installed_only' => true ],
            ];

            // Tabelpatronen van bekende essentiële of veelgebruikte plugins — niet flaggen
            $essentials_patterns = [
                'aiowps_', 'burst_', 'wpmailsmtp_', 'wpo_',
                'yoast_', 'redirection_', 'mwai_', 'tm_',
                'actionscheduler_',
                'wc_', // WooCommerce HPOS + analytics tabellen
            ];

            // WordPress core tabellen (zonder prefix)
            $core_tables = [
                'commentmeta', 'comments', 'links', 'options', 'postmeta',
                'posts', 'term_relationships', 'term_taxonomy', 'termmeta', 'terms',
                'usermeta', 'users', 'blogs', 'blog_versions', 'registration_log',
                'signups', 'site', 'sitemeta', 'acf_meta',
                // WooCommerce core
                'woocommerce_sessions', 'woocommerce_api_keys', 'woocommerce_attribute_taxonomies',
                'woocommerce_downloadable_product_permissions', 'woocommerce_order_items',
                'woocommerce_order_itemmeta', 'woocommerce_tax_rates', 'woocommerce_tax_rate_locations',
                'woocommerce_shipping_zones', 'woocommerce_shipping_zone_locations',
                'woocommerce_shipping_zone_methods', 'woocommerce_payment_tokens',
                'woocommerce_payment_tokenmeta', 'woocommerce_log',
            ];

            // Actieve en geïnstalleerde plugin slugs ophalen
            $plugin_slugs    = aspera_get_plugin_slugs();
            $active_slugs    = $plugin_slugs['active'];
            $installed_slugs = $plugin_slugs['installed'];

            $prefix   = $wpdb->prefix;
            $tables   = $wpdb->get_col( 'SHOW TABLES' );
            $orphaned = [];
            $unknown  = [];

            foreach ( $tables as $table ) {
                if ( strpos( $table, $prefix ) !== 0 ) continue;

                $bare = substr( $table, strlen( $prefix ) );

                if ( in_array( $bare, $core_tables, true ) ) continue;

                // Essentiële plugin-tabel? Overslaan.
                $is_essential = false;
                foreach ( $essentials_patterns as $ep ) {
                    if ( strpos( $bare, $ep ) === 0 ) { $is_essential = true; break; }
                }
                if ( $is_essential ) continue;

                $matched = false;
                foreach ( $known_patterns as $pattern => $info ) {
                    if ( strpos( $bare, $pattern ) === 0 ) {
                        $matched      = true;
                        $slug_list    = (array) $info['slug'];
                        $check_slugs  = ! empty( $info['installed_only'] ) ? $installed_slugs : $active_slugs;
                        if ( ! array_intersect( $slug_list, $check_slugs ) ) {
                            $orphaned[] = [
                                'table'         => $table,
                                'pattern'       => $pattern . '_*',
                                'plugin'        => $info['plugin'],
                                'plugin_active' => false,
                                'advies'        => 'verwijderen na akkoord',
                                'proposed_fix'  => [
                                    'fixable'     => true,
                                    'action'      => 'drop_orphaned_table',
                                    'table'       => $table,
                                    'plugin_slug' => $slug_list[0],
                                ],
                            ];
                        }
                        break;
                    }
                }

                if ( ! $matched ) {
                    $unknown[] = [
                        'table'  => $table,
                        'advies' => 'analyseer herkomst en vraag wat te doen',
                    ];
                }
            }

            // ── Bekende plugin post types — orphaned wanneer plugin inactief ──
            $known_post_types = aspera_known_post_types();

            // Post types die altijd veilig zijn — nooit flaggen
            $safe_post_types = [
                'shop_order_placehold', // WooCommerce HPOS legacy placeholders
                'wpconsent_cookie',     // WPConsent cookie-definities
            ];

            $orphaned_post_types = [];
            foreach ( $known_post_types as $post_type => $info ) {
                if ( in_array( $post_type, $safe_post_types, true ) ) continue;
                if ( in_array( $info['slug'], $active_slugs, true ) ) continue;
                $count = (int) $wpdb->get_var( $wpdb->prepare(
                    "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = %s",
                    $post_type
                ) );
                if ( $count > 0 ) {
                    $orphaned_post_types[] = [
                        'post_type'     => $post_type,
                        'plugin'        => $info['plugin'],
                        'plugin_active' => false,
                        'count'         => $count,
                        'advies'        => 'verwijderen na akkoord',
                        'proposed_fix'  => [
                            'fixable'     => true,
                            'action'      => 'delete_orphaned_post_type_posts',
                            'post_type'   => $post_type,
                            'plugin_slug' => $info['slug'],
                            'count'       => $count,
                        ],
                    ];
                }
            }

            // ── Bekende plugin option-prefixen — orphaned wanneer plugin inactief ──
            $known_option_prefixes = [
                'wppopups'      => [ 'plugin' => 'WP Popups',           'slug' => 'wp-popups-lite' ],
                'spu_'          => [ 'plugin' => 'Popup by Supsystic',  'slug' => 'popup-by-supsystic' ],
                'cookielawinfo_'=> [ 'plugin' => 'Cookie Law Info',      'slug' => 'cookie-law-info' ],
                'shortcoder_'   => [ 'plugin' => 'Shortcoder',           'slug' => 'shortcoder' ],
                'wpcode_'       => [ 'plugin' => 'WPCode',               'slug' => 'insert-headers-and-footers' ],
                'wpforms_'      => [ 'plugin' => 'WPForms',              'slug' => 'wpforms-lite' ],
                'tribe_'        => [ 'plugin' => 'The Events Calendar',  'slug' => 'the-events-calendar' ],
                'popup_maker_'  => [ 'plugin' => 'Popup Maker',          'slug' => 'popup-maker' ],
                'pys_'          => [ 'plugin' => 'PixelYourSite',       'slug' => 'pixelyoursite-pro' ],
            ];

            $orphaned_options = [];
            foreach ( $known_option_prefixes as $prefix => $info ) {
                if ( in_array( $info['slug'], $active_slugs, true ) ) continue;
                $like  = $wpdb->esc_like( $prefix ) . '%';
                $count = (int) $wpdb->get_var( $wpdb->prepare(
                    "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s", $like
                ) );
                if ( $count > 0 ) {
                    $examples = $wpdb->get_col( $wpdb->prepare(
                        "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s LIMIT 5", $like
                    ) );
                    $orphaned_options[] = [
                        'prefix'        => $prefix,
                        'plugin'        => $info['plugin'],
                        'plugin_active' => false,
                        'count'         => $count,
                        'examples'      => $examples,
                        'advies'        => 'verwijderen na akkoord',
                        'proposed_fix'  => [
                            'fixable'     => true,
                            'action'      => 'delete_orphaned_plugin_options',
                            'prefix'      => $prefix,
                            'plugin_slug' => $info['slug'],
                            'count'       => $count,
                        ],
                    ];
                }
            }

            // ── Bekende plugin postmeta-prefixen — orphaned wanneer plugin inactief ──
            $known_meta_prefixes = [
                '_pys_'         => [ 'plugin' => 'PixelYourSite',       'slug' => 'pixelyoursite-pro' ],
            ];

            $orphaned_meta = [];
            foreach ( $known_meta_prefixes as $meta_prefix => $info ) {
                if ( in_array( $info['slug'], $active_slugs, true ) ) continue;
                $like  = $wpdb->esc_like( $meta_prefix ) . '%';
                $count = (int) $wpdb->get_var( $wpdb->prepare(
                    "SELECT COUNT(*) FROM {$wpdb->postmeta} WHERE meta_key LIKE %s", $like
                ) );
                if ( $count > 0 ) {
                    $examples = $wpdb->get_col( $wpdb->prepare(
                        "SELECT DISTINCT meta_key FROM {$wpdb->postmeta} WHERE meta_key LIKE %s LIMIT 5", $like
                    ) );
                    $orphaned_meta[] = [
                        'prefix'        => $meta_prefix,
                        'plugin'        => $info['plugin'],
                        'plugin_active' => false,
                        'count'         => $count,
                        'examples'      => $examples,
                        'advies'        => 'verwijderen na akkoord',
                        'proposed_fix'  => [
                            'fixable'     => true,
                            'action'      => 'delete_orphaned_plugin_meta',
                            'prefix'      => $meta_prefix,
                            'plugin_slug' => $info['slug'],
                            'count'       => $count,
                        ],
                    ];
                }
            }

            // ── WP-Optimize: geplande opschoning ──────────────────────────
            // Aspera-standaard: schedule aan, interval daily, en de taken
            // optimize / revisions / drafts / transient aangevinkt. Staat de
            // plugin niet actief, dan nul violations; het ontbreken van de
            // plugin wordt al door /plugins/validate gemeld.
            // Let op: WP-Optimize slaat deze waarden op als de STRINGS
            // 'true'/'false', niet als booleans. Een vergelijking op === true
            // faalt daarom altijd.
            $wpo = [];
            if ( ! function_exists( 'is_plugin_active' ) ) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }
            if ( is_plugin_active( 'wp-optimize/wp-optimize.php' ) ) {
                $wpo_on = fn( $v ) => ( is_string( $v ) ? strtolower( $v ) === 'true' : (bool) $v );

                if ( ! $wpo_on( get_option( 'wp-optimize-schedule' ) ) ) {
                    $wpo[] = [
                        'rule'   => 'wpo_schedule_disabled',
                        'detail' => 'Geplande opschoning staat uit in WP-Optimize',
                    ];
                } else {
                    $wpo_interval = (string) get_option( 'wp-optimize-schedule-type', '' );
                    if ( $wpo_interval !== 'wpo_daily' ) {
                        $wpo[] = [
                            'rule'   => 'wpo_schedule_wrong_interval',
                            'detail' => 'Interval is "' . ( $wpo_interval !== '' ? $wpo_interval : 'niet ingesteld' ) . '" — verwacht wpo_daily',
                        ];
                    }

                    $wpo_auto     = get_option( 'wp-optimize-auto' );
                    $wpo_auto     = is_array( $wpo_auto ) ? $wpo_auto : [];
                    $wpo_required = [
                        'optimize'  => 'Database optimize',
                        'revisions' => 'Clean post revisions',
                        'drafts'    => 'Remove auto draft posts',
                        'transient' => 'Remove expired transient options',
                    ];
                    $wpo_missing = [];
                    foreach ( $wpo_required as $wpo_key => $wpo_label ) {
                        if ( ! $wpo_on( $wpo_auto[ $wpo_key ] ?? false ) ) {
                            $wpo_missing[] = $wpo_label;
                        }
                    }
                    if ( ! empty( $wpo_missing ) ) {
                        $wpo[] = [
                            'rule'   => 'wpo_cleanup_task_missing',
                            'detail' => 'Niet aangevinkt: ' . implode( ', ', $wpo_missing ),
                        ];
                    }
                }
            }

            // ── Impreza- en WPBakery-restanten — alleen als thema/plugin weg is ──
            $impreza_leftovers = [];
            foreach ( aspera_impreza_leftover_option_groups() as $group => $ginfo ) {
                $names = aspera_impreza_leftover_options( $group );
                if ( empty( $names ) ) continue;
                $impreza_leftovers[] = [
                    'group'        => $group,
                    'label'        => $ginfo['label'],
                    'count'        => count( $names ),
                    'examples'     => array_slice( $names, 0, 5 ),
                    'proposed_fix' => [
                        'fixable' => true,
                        'action'  => 'delete_impreza_leftover_options',
                        'group'   => $group,
                        'label'   => $ginfo['label'],
                        'count'   => count( $names ),
                    ],
                ];
            }

            $impreza_posts = [];
            foreach ( aspera_impreza_leftover_post_types() as $pt => $info ) {
                $impreza_posts[] = $info + [
                    'post_type'    => $pt,
                    'proposed_fix' => [
                        'fixable'     => true,
                        'action'      => 'delete_impreza_leftover_posts',
                        'post_type'   => $pt,
                        'label'       => $info['label'],
                        'count'       => $info['count'],
                        'has_content' => $info['has_content'],
                    ],
                ];
            }

            $impreza_meta = [];
            foreach ( aspera_impreza_leftover_option_groups() as $group => $ginfo ) {
                $keys = aspera_impreza_leftover_meta( $group );
                if ( empty( $keys ) ) continue;
                $impreza_meta[] = [
                    'group'        => $group,
                    'label'        => $ginfo['label'],
                    'keys'         => count( $keys ),
                    'count'        => array_sum( $keys ),
                    'examples'     => array_slice( array_keys( $keys ), 0, 5 ),
                    'proposed_fix' => [
                        'fixable' => true,
                        'action'  => 'delete_impreza_leftover_meta',
                        'group'   => $group,
                        'label'   => $ginfo['label'],
                        'count'   => array_sum( $keys ),
                    ],
                ];
            }

            return [
                'status'              => empty( $impreza_posts ) && empty( $impreza_meta ) && empty( $orphaned ) && empty( $unknown ) && empty( $orphaned_post_types ) && empty( $orphaned_options ) && empty( $orphaned_meta ) && empty( $wpo ) && empty( $impreza_leftovers ) ? 'ok' : 'issues_found',
                'impreza_leftover_options' => $impreza_leftovers,
                'impreza_leftover_posts'   => $impreza_posts,
                'impreza_leftover_meta'    => $impreza_meta,
                'orphaned_tables'     => $orphaned,
                'unknown_tables'      => $unknown,
                'orphaned_post_types' => $orphaned_post_types,
                'orphaned_options'    => $orphaned_options,
                'orphaned_meta'       => $orphaned_meta,
                'wp_optimize'         => $wpo,
                'summary'             => [
                    'orphaned_tables'     => count( $orphaned ),
                    'unknown_tables'      => count( $unknown ),
                    'orphaned_post_types' => count( $orphaned_post_types ),
                    'orphaned_options'    => count( $orphaned_options ),
                    'orphaned_meta'       => count( $orphaned_meta ),
                    'impreza_leftover_options' => count( $impreza_leftovers ),
                    'impreza_leftover_posts'   => array_sum( array_column( $impreza_posts, 'count' ) ),
                    'impreza_leftover_meta'    => array_sum( array_column( $impreza_meta, 'count' ) ),
                    'wp_optimize'         => count( $wpo ),
                ],
            ];
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/cpt/validate
     * Valideert SCF-geregistreerde custom post types:
     * - title-support, menu-instelling, rechten en labels
     * - CPTUI leftover data in wp_options
     */
    register_rest_route( 'aspera/v1', '/cpt/validate', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            $violations   = [];
            $observations = [];
            $cpt_overview = [];

            // ── 1. CPTUI leftover check ───────────────────────────────────
            $cptui_data           = get_option( 'cptui_post_types', null );
            $cptui_leftover       = ! empty( $cptui_data );
            $cptui_plugin_active  = in_array( 'custom-post-type-ui', aspera_get_plugin_slugs()['active'], true );

            // ── 2. SCF-geregistreerde CPTs ophalen ────────────────────────
            $acf_posts = get_posts( [
                'post_type'      => 'acf-post-type',
                'post_status'    => 'publish',
                'posts_per_page' => -1,
            ] );

            $acf_slugs    = [];

            foreach ( $acf_posts as $acf_post ) {
                $config = maybe_unserialize( $acf_post->post_content );

                if ( ! is_array( $config ) ) continue;

                $slug                = $config['post_type'] ?? $acf_post->post_excerpt;
                $publicly_queryable  = ! empty( $config['publicly_queryable'] );
                $supports            = (array) ( $config['supports'] ?? [] );
                $menu_icon_raw       = $config['menu_icon'] ?? [];
                $menu_icon           = is_array( $menu_icon_raw ) ? ( $menu_icon_raw['value'] ?? '' ) : (string) $menu_icon_raw;
                $show_in_rest        = ! empty( $config['show_in_rest'] );
                $show_in_nav_menus   = ! empty( $config['show_in_nav_menus'] );
                $rename_capabilities = ! empty( $config['rename_capabilities'] );

                $acf_slugs[]     = $slug;
                $post_violations  = [];
                $post_observations = [];

                // Regel: wél frontend → title altijd verplicht
                if ( $publicly_queryable && ! in_array( 'title', $supports, true ) ) {
                    $post_violations[] = [
                        'rule'   => 'missing_title_support',
                        'detail' => '"' . $slug . '" — publicly_queryable is true maar title ontbreekt in supports',
                    ];
                }

                // Regel: show_in_nav_menus inconsistent met frontend
                if ( ! $publicly_queryable && $show_in_nav_menus ) {
                    $post_violations[] = [
                        'rule'   => 'nav_menus_no_frontend',
                        'detail' => '"' . $slug . '" — show_in_nav_menus is aan maar publicly_queryable is false — CPT zonder frontend hoort niet in het nav menu',
                    ];
                }

                // Observatie: frontend aan maar nav_menus uit
                if ( $publicly_queryable && ! $show_in_nav_menus ) {
                    $post_observations[] = [
                        'rule'   => 'nav_menus_missing_frontend',
                        'detail' => 'show_in_nav_menus is uit terwijl publicly_queryable aan staat — controleer of dit bewust is',
                    ];
                }

                // Observatie: custom permissions ingeschakeld
                if ( $rename_capabilities ) {
                    $post_observations[] = [
                        'rule'   => 'custom_permissions',
                        'detail' => 'rename_capabilities is ingeschakeld — in 99% van de gevallen moet dit uit staan; controleer of dit bewust is',
                    ];
                }

                // ── Labels validatie ──────────────────────────────────────
                $labels   = $config['labels'] ?? [];
                $plural   = trim( $labels['name'] ?? '' );
                $singular = trim( $labels['singular_name'] ?? '' );

                // Regel: verplichte labels mogen niet leeg zijn
                $required_labels = [ 'name', 'singular_name', 'all_items', 'edit_item', 'view_item', 'add_new_item', 'search_items', 'not_found' ];
                $empty_labels    = [];
                foreach ( $required_labels as $lkey ) {
                    if ( empty( trim( $labels[ $lkey ] ?? '' ) ) ) {
                        $empty_labels[] = $lkey;
                    }
                }
                if ( ! empty( $empty_labels ) ) {
                    $post_violations[] = [
                        'rule'   => 'empty_labels',
                        'detail' => 'Verplichte labels zijn leeg: ' . implode( ', ', $empty_labels ) . ' — gebruik de SCF genereerknop',
                    ];
                }

                $cpt_entry = [
                    'slug'               => $slug,
                    'label'              => $config['labels']['name'] ?? $acf_post->post_title,
                    'publicly_queryable' => $publicly_queryable,
                    'supports'           => $supports,
                    'menu_icon'          => $menu_icon,
                    'show_in_rest'       => $show_in_rest,
                    'show_in_nav_menus'  => $show_in_nav_menus,
                ];

                if ( ! empty( $post_violations ) ) {
                    $cpt_entry['violations'] = $post_violations;
                    foreach ( $post_violations as $v ) {
                        $violations[] = array_merge( [ 'cpt' => $slug ], $v );
                    }
                }

                if ( ! empty( $post_observations ) ) {
                    $cpt_entry['observations'] = $post_observations;
                    foreach ( $post_observations as $o ) {
                        $observations[] = array_merge( [ 'cpt' => $slug ], $o );
                    }
                }

                $cpt_overview[] = $cpt_entry;
            }

            // ── 3. CPTUI-slugs die niet in SCF staan (echte leftover) ─────
            $cptui_orphans = [];
            if ( $cptui_leftover && is_array( $cptui_data ) ) {
                foreach ( array_keys( $cptui_data ) as $cptui_slug ) {
                    if ( ! in_array( $cptui_slug, $acf_slugs, true ) ) {
                        $cptui_orphans[] = $cptui_slug;
                    }
                }
            }

            // Fix alleen aanbieden als CPTUI zelf niet meer actief is — anders
            // registreert CPTUI zelf nog post_types via deze option (met name
            // de orphan-slugs die niet ook door SCF gedekt worden) en zou
            // verwijdering live functionaliteit kunnen deregistreren.
            $cptui_fix = null;
            if ( $cptui_leftover && ! $cptui_plugin_active ) {
                $cptui_fix = [
                    'fixable'     => true,
                    'action'      => 'delete_cptui_data',
                    'plugin_slug' => 'custom-post-type-ui',
                    'description' => 'Option "cptui_post_types" verwijderen uit wp_options'
                                      . ( ! empty( $cptui_orphans ) ? ' (' . count( $cptui_orphans ) . ' slug(s) niet in SCF: ' . implode( ', ', $cptui_orphans ) . ')' : '' ),
                ];
            }

            $error_count = count( $violations ) + ( $cptui_leftover ? 1 : 0 );

            return [
                'status'            => $error_count === 0 ? 'ok' : 'violations_found',
                'violation_count'   => $error_count,
                'observation_count' => count( $observations ),
                'cptui_leftover'    => $cptui_leftover,
                'cptui_orphans'     => $cptui_orphans,
                'cptui_fix'         => $cptui_fix,
                'cpt_count'         => count( $cpt_overview ),
                'cpts'              => $cpt_overview,
                'violations'        => $violations,
                'observations'      => $observations,
            ];
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/site/audit
     * Geconsolideerde site-audit: aggregeert alle validatie-endpoints, berekent health score.
     *
     * Gebruikt rest_do_request() voor interne REST-aanroepen (geen HTTP overhead).
     * Categorieën: zie aspera_get_rules_per_category().
     *
     * Health score: max(0, 100 - sum_of_deductions)
     * Severity tiers: critical (3pt), error (2pt), warning (1pt), observation (0pt)
     * Per-categorie cap voorkomt dat één probleemgebied de gehele score domineert.
     *
     * Slaat resultaat op in wp_options voor toekomstige delta-rapportage:
     * - aspera_audit_score  (int)
     * - aspera_audit_date   (ISO 8601)
     * - aspera_audit_summary (json)
     */

    /**
     * GET /wp-json/aspera/v1/nav/validate
     * Detecteert ongebruikte navigatiemenu's. Een menu is "in gebruik" als:
     *   1. De slug voorkomt in post_content van de 5 Impreza post types, OF
     *   2. Het menu is toegewezen aan een theme location (nav_menu_locations), OF
     *      een WPML-vertaling is van een menu op een theme location, OF
     *   3. Het menu is toegewezen aan een nav_menu widget, OF
     *   4. Het menu is het WPBakery-default (eerste alfabetisch) en er bestaan
     *      [us_additional_menu] shortcodes zonder source= attribuut.
     *      WPBakery slaat de default-keuze niet op als attribuut.
     */
    register_rest_route( 'aspera/v1', '/nav/validate', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function () {
            global $wpdb;

            $menus = wp_get_nav_menus();
            if ( empty( $menus ) ) {
                return [ 'status' => 'ok', 'menus' => [], 'unused' => [] ];
            }

            // 1. Theme locations
            $locations     = get_nav_menu_locations();
            $located_ids   = is_array( $locations ) ? array_values( array_filter( $locations ) ) : [];

            // 1b. Meertalig (WPML): per location staat alleen het menu van één taal
            // opgeslagen; op de andere talen toont WPML de vertaling daarvan. Een
            // vertaling van een menu op een location is dus ook in gebruik.
            $translated_ids = [];
            if ( $located_ids && has_filter( 'wpml_object_id' ) ) {
                $languages = apply_filters( 'wpml_active_languages', null, [ 'skip_missing' => 0 ] );
                if ( is_array( $languages ) ) {
                    foreach ( $located_ids as $located_id ) {
                        foreach ( array_keys( $languages ) as $code ) {
                            $translated_id = (int) apply_filters( 'wpml_object_id', (int) $located_id, 'nav_menu', false, $code );
                            if ( $translated_id && $translated_id !== (int) $located_id ) {
                                $translated_ids[ $translated_id ] = (int) $located_id;
                            }
                        }
                    }
                }
            }

            // 2. Widget toewijzingen
            $widget_data   = get_option( 'widget_nav_menu', [] );
            $widget_ids    = [];
            if ( is_array( $widget_data ) ) {
                foreach ( $widget_data as $w ) {
                    if ( is_array( $w ) && ! empty( $w['nav_menu'] ) ) {
                        $widget_ids[] = (int) $w['nav_menu'];
                    }
                }
            }

            $result  = [];
            $unused  = [];

            foreach ( $menus as $menu ) {
                $slug = $menu->slug;
                $id   = (int) $menu->term_id;
                $used_in = [];

                // Theme location?
                if ( in_array( $id, $located_ids, true ) ) {
                    $loc_name = array_search( $id, $locations, true );
                    $used_in[] = 'theme_location:' . $loc_name;
                } elseif ( isset( $translated_ids[ $id ] ) ) {
                    $loc_name = array_search( $translated_ids[ $id ], array_map( 'intval', $locations ), true );
                    $used_in[] = 'theme_location_translation:' . $loc_name;
                }

                // Widget?
                if ( in_array( $id, $widget_ids, true ) ) {
                    $used_in[] = 'widget';
                }

                $entry = [
                    'term_id' => $id,
                    'name'    => $menu->name,
                    'slug'    => $slug,
                    'count'   => (int) $menu->count,
                    'used_in' => $used_in,
                ];

                $result[] = $entry;

                if ( empty( $used_in ) ) {
                    $unused[] = [
                        'term_id' => $id,
                        'name'    => $menu->name,
                        'slug'    => $slug,
                        'count'   => (int) $menu->count,
                        'rule'    => 'unused_nav_menu',
                        'detail'  => 'Menu "' . $menu->name . '" (slug: ' . $slug . ', ' . $menu->count . ' items) wordt nergens gebruikt',
                    ];
                }
            }

            // ── Menu items cache (één keer ophalen, meerdere secties gebruiken)
            $menu_items_cache = [];
            foreach ( $menus as $menu ) {
                $items = wp_get_nav_menu_items( $menu->term_id );
                $menu_items_cache[ $menu->term_id ] = is_array( $items ) ? $items : [];
            }

            // ── Externe links zonder target _blank ────────────────────
            $link_issues = [];
            $site_host   = wp_parse_url( home_url(), PHP_URL_HOST );

            foreach ( $menus as $menu ) {
                foreach ( $menu_items_cache[ $menu->term_id ] as $item ) {
                    $url = $item->url ?? '';
                    if ( $url === '' || $url === '#' ) continue;

                    $link_host = wp_parse_url( $url, PHP_URL_HOST );
                    if ( $link_host === null || $link_host === $site_host ) continue;

                    // Extern domein — target moet _blank zijn
                    if ( $item->target !== '_blank' ) {
                        $link_issues[] = [
                            'menu'    => $menu->name,
                            'item_id' => (int) $item->ID,
                            'title'   => $item->title,
                            'url'     => $url,
                            'rule'    => 'external_link_no_target_blank',
                            'detail'  => 'Menu-item "' . $item->title . '" in "' . $menu->name . '" linkt naar extern domein (' . $link_host . ') maar opent niet in nieuw tabblad',
                        ];
                    }
                }
            }

            $has_issues = ! empty( $unused ) || ! empty( $link_issues );

            return [
                'status'           => $has_issues ? 'issues_found' : 'ok',
                'total_menus'      => count( $menus ),
                'unused'           => $unused,
                'link_issues'      => $link_issues,
                'menus'            => $result,
            ];
        },
    ] );

    /**
     * GET /wp-json/aspera/v1/taxonomy/validate
     * Detecteert verweesde taxonomieën: taxonomieën die in de database bestaan
     * maar niet meer geregistreerd zijn door een actieve plugin, theme of SCF.
     *
     * Per taxonomy wordt gecontroleerd:
     * 1. taxonomy_exists() — definitieve registratie-check via WordPress
     * 2. post_content referenties (templates, pages, blocks, headers, grids)
     * 3. post_excerpt referenties (us_grid_layout JSON)
     * 4. SCF field group locatieregels
     * 5. SCF taxonomy-type velden
     * 6. Nav menu items (links naar term archives)
     * 7. Theme bestanden (functions.php, style.css, custom.css)
     * 8. Term relationships → bestaan de gekoppelde posts nog?
     * 9. wp_termmeta (cleanup scope)
     *
     * Statussen:
     * - orphaned_safe: niet geregistreerd, geen referenties, geen bestaande posts
     * - orphaned_has_references: niet geregistreerd, maar ergens gerefereerd
     * - orphaned_has_posts: niet geregistreerd, maar gekoppelde posts bestaan nog
     */
    register_rest_route( 'aspera/v1', '/taxonomy/validate', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            global $wpdb;

            // ── Core/interne taxonomieën — altijd overslaan ──────────────
            $skip_taxonomies = [
                'category', 'post_tag', 'post_format', 'nav_menu',
                'wp_theme', 'wp_template_part_area', 'wp_pattern_category',
                'link_category',
            ];

            // ── Taxonomieën overslaan zolang plugin geïnstalleerd is (actief of inactief) ──
            // De waarde mag een array zijn (gratis + Pro-variant).
            $skip_if_installed = [
                'wpconsent_category' => [ 'wpconsent-cookies-banner-privacy-suite', 'wpconsent-premium' ],
            ];
            $tax_installed_slugs = aspera_get_plugin_slugs()['installed'];
            foreach ( $skip_if_installed as $tax => $plugin_slug ) {
                if ( array_intersect( (array) $plugin_slug, $tax_installed_slugs ) ) {
                    $skip_taxonomies[] = $tax;
                }
            }

            // ── Bekende plugin-herkomst voor rapportage ──────────────────
            $known_plugins = [
                'cookielawinfo-category' => 'Cookie Law Info',
                'tribe_events_cat'       => 'The Events Calendar',
                'nt_wmc_folder'          => 'Media Folder Plugin',
                'block_pos_tax'          => 'Onbekend (block positioning)',
                'wpconsent_category'     => 'WPConsent',
            ];

            // ── 1. Alle taxonomieën uit de database ──────────────────────
            $db_taxonomies = $wpdb->get_col(
                "SELECT DISTINCT taxonomy FROM {$wpdb->term_taxonomy}"
            );

            $results    = [];
            $violations = [];

            // Theme bestanden 1x inlezen voor referentie-checks (buiten de loop)
            $theme_dir          = get_stylesheet_directory();
            $theme_file_cache   = [];
            foreach ( [ 'style.css', 'functions.php', 'custom.css' ] as $tf ) {
                $tf_path = $theme_dir . '/' . $tf;
                $theme_file_cache[ $tf ] = file_exists( $tf_path ) ? file_get_contents( $tf_path ) : null;
            }

            foreach ( $db_taxonomies as $taxonomy ) {

                // Core overslaan
                if ( in_array( $taxonomy, $skip_taxonomies, true ) ) continue;

                // Actief geregistreerd? → geen probleem
                if ( taxonomy_exists( $taxonomy ) ) continue;

                // ── Taxonomy is NIET geregistreerd — referenties checken ─
                // Gedeelde helper: de fix-action delete_orphaned_taxonomy voert
                // exact dezelfde check uit als server-side hercontrole.
                $references = aspera_taxonomy_references( $taxonomy, $theme_file_cache );

                // ── Term info ophalen ────────────────────────────────────
                $terms = $wpdb->get_results( $wpdb->prepare(
                    "SELECT t.term_id, t.name, t.slug, tt.count, tt.term_taxonomy_id
                     FROM {$wpdb->term_taxonomy} tt
                     JOIN {$wpdb->terms} t ON tt.term_id = t.term_id
                     WHERE tt.taxonomy = %s",
                    $taxonomy
                ) );

                $term_count  = count( $terms );
                $unused      = 0;
                $term_ids    = [];
                $tt_ids      = [];
                $term_list   = [];

                foreach ( $terms as $term ) {
                    if ( (int) $term->count === 0 ) $unused++;
                    $term_ids[]  = (int) $term->term_id;
                    $tt_ids[]    = (int) $term->term_taxonomy_id;
                    $term_list[] = [
                        'name'  => $term->name,
                        'slug'  => $term->slug,
                        'count' => (int) $term->count,
                    ];
                }

                // ── Termmeta tellen ──────────────────────────────────────
                $termmeta_count = 0;
                if ( ! empty( $term_ids ) ) {
                    $ph = implode( ',', array_fill( 0, count( $term_ids ), '%d' ) );
                    $termmeta_count = (int) $wpdb->get_var(
                        $wpdb->prepare(
                            "SELECT COUNT(*) FROM {$wpdb->termmeta} WHERE term_id IN ($ph)",
                            ...$term_ids
                        )
                    );
                }

                // ── Term relationships — orphaned + bestaande posts ──────
                $orphaned_rels     = 0;
                $total_rels        = 0;
                $linked_posts      = [];

                if ( ! empty( $tt_ids ) ) {
                    $ph = implode( ',', array_fill( 0, count( $tt_ids ), '%d' ) );

                    $total_rels = (int) $wpdb->get_var(
                        $wpdb->prepare(
                            "SELECT COUNT(*) FROM {$wpdb->term_relationships}
                             WHERE term_taxonomy_id IN ($ph)",
                            ...$tt_ids
                        )
                    );

                    $orphaned_rels = (int) $wpdb->get_var(
                        $wpdb->prepare(
                            "SELECT COUNT(*) FROM {$wpdb->term_relationships} tr
                             LEFT JOIN {$wpdb->posts} p ON tr.object_id = p.ID
                             WHERE tr.term_taxonomy_id IN ($ph)
                             AND p.ID IS NULL",
                            ...$tt_ids
                        )
                    );

                    $linked_posts = $wpdb->get_results(
                        $wpdb->prepare(
                            "SELECT DISTINCT p.ID, p.post_title, p.post_type, p.post_status
                             FROM {$wpdb->term_relationships} tr
                             JOIN {$wpdb->posts} p ON tr.object_id = p.ID
                             WHERE tr.term_taxonomy_id IN ($ph)",
                            ...$tt_ids
                        )
                    );
                }

                // ── Status bepalen ───────────────────────────────────────
                $has_references  = ! empty( $references );
                $has_linked      = ! empty( $linked_posts );

                if ( $has_references ) {
                    $status = 'orphaned_has_references';
                } elseif ( $has_linked ) {
                    $status = 'orphaned_has_posts';
                } else {
                    $status = 'orphaned_safe';
                }

                // ── Entry opbouwen ───────────────────────────────────────
                $entry = [
                    'taxonomy'       => $taxonomy,
                    'registered'     => false,
                    'status'         => $status,
                    'probable_plugin'=> $known_plugins[ $taxonomy ] ?? null,
                    'terms'          => [
                        'count'  => $term_count,
                        'unused' => $unused,
                        'list'   => $term_list,
                    ],
                    'termmeta_rows'          => $termmeta_count,
                    'orphaned_relationships' => $orphaned_rels,
                    'cleanup_scope'          => [
                        'wp_terms'              => $term_count,
                        'wp_term_taxonomy'      => $term_count,
                        'wp_termmeta'           => $termmeta_count,
                        'wp_term_relationships' => $total_rels,
                    ],
                ];

                if ( $has_references ) {
                    $entry['references'] = $references;
                }

                if ( $has_linked ) {
                    $entry['linked_posts'] = array_map( function ( $p ) {
                        return [
                            'post_id'     => (int) $p->ID,
                            'post_type'   => $p->post_type,
                            'post_title'  => $p->post_title,
                            'post_status' => $p->post_status,
                        ];
                    }, $linked_posts );
                }

                $results[] = $entry;

                // Violation voor /site/audit integratie
                $violation_entry = [
                    'taxonomy' => $taxonomy,
                    'rule'     => $status === 'orphaned_safe'
                                    ? 'orphaned_taxonomy'
                                    : 'orphaned_taxonomy_has_dependencies',
                    'detail'   => $taxonomy . ': ' . $term_count . ' terms'
                                  . ( $termmeta_count > 0 ? ', ' . $termmeta_count . ' termmeta' : '' )
                                  . ( $has_linked ? ', posts bestaan nog' : '' )
                                  . ( $has_references ? ', referenties gevonden' : '' ),
                ];
                if ( $status === 'orphaned_safe' ) {
                    $violation_entry['proposed_fix'] = [
                        'fixable'       => true,
                        'action'        => 'delete_orphaned_taxonomy',
                        'taxonomy_slug' => $taxonomy,
                        'description'   => 'Taxonomy "' . $taxonomy . '" verwijderen: ' . $term_count . ' terms, termmeta en relaties',
                    ];
                } elseif ( $status === 'orphaned_has_posts' ) {
                    // Alleen fixable als alle gekoppelde posts tot één post_type behoren,
                    // dat post_type een bekende dead-plugin herkomst heeft, en die plugin
                    // bij herverificatie nog steeds inactief is. Anders: needs_review, geen fix.
                    $linked_types = array_unique( array_map( fn( $p ) => $p->post_type, $linked_posts ) );
                    if ( count( $linked_types ) === 1 ) {
                        $dep_post_type   = $linked_types[0];
                        $known_pt        = aspera_known_post_types();
                        if ( isset( $known_pt[ $dep_post_type ] )
                             && ! in_array( $known_pt[ $dep_post_type ]['slug'], aspera_get_plugin_slugs()['active'], true ) ) {
                            $violation_entry['proposed_fix'] = [
                                'fixable'       => true,
                                'action'        => 'delete_orphaned_taxonomy_and_posts',
                                'taxonomy_slug' => $taxonomy,
                                'post_type'     => $dep_post_type,
                                'plugin_slug'   => $known_pt[ $dep_post_type ]['slug'],
                                'description'   => 'Taxonomy "' . $taxonomy . '" + ' . count( $linked_posts ) . ' post(s) van type "' . $dep_post_type . '" verwijderen (herkomst: ' . $known_pt[ $dep_post_type ]['plugin'] . ', plugin inactief)',
                            ];
                        }
                    }

                    // Geen dead-plugin herkomst gevonden? Dan blijven de posts
                    // staan en is alleen de taxonomy-data verweesd: terms en
                    // koppelingen weg, posts ongemoeid. Alleen aanbieden zolang
                    // niets meer naar de taxonomy verwijst (per definitie zo bij
                    // deze status) en er geen bekende plugin-herkomst is — een
                    // tijdelijk gedeactiveerde plugin mag geen koppelingen
                    // verliezen die na heractivering weer nodig zijn.
                    if ( ! isset( $violation_entry['proposed_fix'] )
                         && ( $known_plugins[ $taxonomy ] ?? null ) === null ) {
                        $violation_entry['proposed_fix'] = [
                            'fixable'            => true,
                            'action'             => 'delete_orphaned_taxonomy',
                            'taxonomy_slug'      => $taxonomy,
                            'keep_posts'         => true,
                            'terms'              => $term_count,
                            'relationships'      => $total_rels,
                            'linked_posts_count' => count( $linked_posts ),
                            'description'        => 'Taxonomy "' . $taxonomy . '" opruimen: ' . $term_count . ' terms en '
                                                    . $total_rels . ' koppeling(en) verwijderen; '
                                                    . count( $linked_posts ) . ' gekoppelde post(s) blijven bestaan',
                        ];
                    }
                }
                $violations[] = $violation_entry;
            }

            // ── Achtergebleven backup-options van eerdere opruimingen ────
            // aspera_delete_taxonomy_data() legt de verwijderde rijen vast in
            // een option zodat de opruiming terug te draaien is. Zodra de
            // gebruiker heeft vastgesteld dat er niets ontbreekt, mag die
            // backup weg. Observation: het is geen sitefout maar een bewust
            // achtergelaten vangnet, dus 0 scorepunten.
            $backups     = [];
            $backup_like = $wpdb->esc_like( ASPERA_TAXONOMY_BACKUP_PREFIX ) . '%';
            $backup_rows = $wpdb->get_results( $wpdb->prepare(
                "SELECT option_name, LENGTH(option_value) AS bytes
                 FROM {$wpdb->options}
                 WHERE option_name LIKE %s",
                $backup_like
            ) );

            foreach ( $backup_rows as $brow ) {
                $bytes  = (int) $brow->bytes;
                $bentry = [
                    'option_name' => $brow->option_name,
                    'taxonomy'    => substr( $brow->option_name, strlen( ASPERA_TAXONOMY_BACKUP_PREFIX ) ),
                    'bytes'       => $bytes,
                    'created'     => null,
                    'row_count'   => null,
                ];

                // Payload alleen uitlezen zolang hij redelijk van omvang is —
                // de metadata is nice-to-have, de melding werkt ook zonder.
                if ( $bytes <= ASPERA_TAXONOMY_BACKUP_READ_MAX_BYTES ) {
                    $payload = get_option( $brow->option_name );
                    if ( is_array( $payload ) ) {
                        $bentry['created']   = $payload['created']   ?? null;
                        $bentry['row_count'] = isset( $payload['row_count'] ) ? (int) $payload['row_count'] : null;
                    }
                }

                $backups[] = $bentry;

                $detail = 'Backup "' . $brow->option_name . '"';
                if ( $bentry['row_count'] !== null ) {
                    $detail .= ': ' . $bentry['row_count'] . ' rij(en)';
                }
                if ( $bentry['created'] !== null ) {
                    $detail .= ', gemaakt op ' . $bentry['created'];
                }
                $detail .= ' (' . size_format( $bytes ) . ')';

                $violations[] = [
                    'taxonomy'     => $bentry['taxonomy'],
                    'rule'         => 'taxonomy_backup_present',
                    'detail'       => $detail,
                    'proposed_fix' => [
                        'fixable'     => true,
                        'action'      => 'delete_taxonomy_backup',
                        'option_name' => $brow->option_name,
                        'row_count'   => $bentry['row_count'],
                        'created'     => $bentry['created'],
                        'description' => 'Backup-option "' . $brow->option_name . '" verwijderen',
                    ],
                ];
            }

            return [
                'status'               => empty( $results ) && empty( $backups ) ? 'ok' : 'issues_found',
                'orphaned_taxonomies'  => $results,
                'backups'              => $backups,
                'violations'           => $violations,
                'summary'              => [
                    'total_orphaned'  => count( $results ),
                    'backups_present' => count( $backups ),
                    'safe_to_remove'  => count( array_filter( $results, function ( $r ) {
                        return $r['status'] === 'orphaned_safe';
                    } ) ),
                    'needs_review'    => count( array_filter( $results, function ( $r ) {
                        return $r['status'] !== 'orphaned_safe';
                    } ) ),
                ],
            ];
        },
    ] );

    register_rest_route( 'aspera/v1', '/cache/validate', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function () {
            $violations = [];

            if ( ! function_exists( 'is_plugin_active' ) ) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }
            $plugin_active = is_plugin_active( 'wp-fastest-cache/wpFastestCache.php' );
            if ( ! $plugin_active ) {
                return [
                    'violation_count' => 0,
                    'violations'      => [],
                    'config'          => [ 'plugin_active' => false ],
                ];
            }

            $main_raw = get_option( 'WpFastestCache' );
            $main = is_string( $main_raw ) ? json_decode( $main_raw, true ) : ( is_array( $main_raw ) ? $main_raw : [] );
            if ( ! is_array( $main ) ) { $main = []; }

            $on  = function ( $k ) use ( $main ) { return isset( $main[ $k ] ) && $main[ $k ] === 'on'; };
            $off = function ( $k ) use ( $main ) { return ! isset( $main[ $k ] ) || $main[ $k ] !== 'on'; };

            if ( $off( 'wpFastestCacheStatus' ) ) {
                $violations[] = [ 'rule' => 'cache_disabled', 'detail' => 'wpFastestCacheStatus != "on"' ];
            }

            $preload_required = [
                'wpFastestCachePreload'                 => 'cache_preload_disabled',
                'wpFastestCachePreload_homepage'        => 'cache_preload_homepage_missing',
                'wpFastestCachePreload_post'            => 'cache_preload_post_missing',
                'wpFastestCachePreload_page'            => 'cache_preload_page_missing',
                'wpFastestCachePreload_customposttypes' => 'cache_preload_cpt_missing',
            ];
            foreach ( $preload_required as $opt => $rule ) {
                if ( $off( $opt ) ) {
                    $violations[] = [ 'rule' => $rule, 'detail' => $opt . ' staat niet aan' ];
                }
            }
            $threads = $main['wpFastestCachePreload_number'] ?? '';
            if ( $threads === '' || $threads === null ) {
                $violations[] = [ 'rule' => 'cache_preload_threads_missing', 'detail' => 'wpFastestCachePreload_number leeg' ];
            }
            if ( $off( 'wpFastestCachePreload_restart' ) ) {
                $violations[] = [ 'rule' => 'cache_preload_restart_missing', 'detail' => 'Preload herstart na cache-clear staat uit' ];
            }
            if ( $off( 'wpFastestCacheNewPost' ) ) {
                $violations[] = [ 'rule' => 'cache_purge_on_new_post_missing', 'detail' => 'Cache wordt niet gewist bij nieuwe post' ];
            }
            if ( $off( 'wpFastestCacheUpdatePost' ) ) {
                $violations[] = [ 'rule' => 'cache_purge_on_update_post_missing', 'detail' => 'Cache wordt niet gewist bij update post' ];
            }
            if ( $off( 'wpFastestCacheMinifyHtml' ) ) { $violations[] = [ 'rule' => 'cache_minify_html_disabled',  'detail' => 'Minify HTML staat uit' ]; }
            if ( $off( 'wpFastestCacheMinifyCss' )  ) { $violations[] = [ 'rule' => 'cache_minify_css_disabled',   'detail' => 'Minify CSS staat uit'  ]; }
            if ( $off( 'wpFastestCacheCombineCss' ) ) { $violations[] = [ 'rule' => 'cache_combine_css_disabled',  'detail' => 'Combine CSS staat uit' ]; }
            if ( $on( 'wpFastestCacheMinifyJs' )  ) { $violations[] = [ 'rule' => 'cache_minify_js_enabled',  'detail' => 'Minify JS staat aan, moet uit' ]; }
            if ( $on( 'wpFastestCacheCombineJs' ) ) { $violations[] = [ 'rule' => 'cache_combine_js_enabled', 'detail' => 'Combine JS staat aan, moet uit' ]; }
            if ( $off( 'wpFastestCacheGzip' ) ) { $violations[] = [ 'rule' => 'cache_gzip_disabled',             'detail' => 'Gzip staat uit' ]; }
            if ( $off( 'wpFastestCacheLBC' )  ) { $violations[] = [ 'rule' => 'cache_browser_caching_disabled', 'detail' => 'Leverage Browser Caching staat uit' ]; }
            if ( $on( 'wpFastestCacheMobileTheme' ) ) {
                $violations[] = [ 'rule' => 'cache_mobile_theme_enabled', 'detail' => 'Aparte mobiele cache staat aan' ];
            }
            if ( $on( 'wpFastestCacheLoggedInUser' ) ) {
                $violations[] = [ 'rule' => 'cache_logged_in_user_enabled', 'detail' => 'Cache voor ingelogde users staat aan' ];
            }

            // Cache timeout via WP cron
            $cron = function_exists( '_get_cron_array' ) ? ( _get_cron_array() ?: [] ) : [];
            $timeout_events = [];
            foreach ( $cron as $ts => $hooks ) {
                foreach ( $hooks as $hook => $payload ) {
                    if ( preg_match( '/^wp_fastest_cache_\d+$/', $hook ) ) {
                        foreach ( $payload as $sig => $event ) {
                            $timeout_events[] = [
                                'hook'     => $hook,
                                'schedule' => $event['schedule'] ?? null,
                                'interval' => $event['interval'] ?? null,
                                'args'     => $event['args'] ?? [],
                            ];
                        }
                    }
                }
            }
            if ( empty( $timeout_events ) ) {
                $violations[] = [ 'rule' => 'cache_timeout_missing', 'detail' => 'Geen wp_fastest_cache_* cron-event aanwezig' ];
            } else {
                $not_daily_details = [];
                $scope_partial_details = [];
                foreach ( $timeout_events as $ev ) {
                    if ( $ev['schedule'] !== 'onceaday' || (int) $ev['interval'] !== 86400 ) {
                        $not_daily_details[] = $ev['hook'] . ' (schedule=' . $ev['schedule'] . ', interval=' . $ev['interval'] . ')';
                    }
                    $args_json = $ev['args'][0] ?? null;
                    $args_arr  = is_string( $args_json ) ? json_decode( $args_json, true ) : null;
                    if ( is_array( $args_arr ) ) {
                        if ( ( $args_arr['prefix'] ?? '' ) !== 'all' || ( $args_arr['content'] ?? '' ) !== 'all' ) {
                            $scope_partial_details[] = $ev['hook'] . ' (prefix=' . ( $args_arr['prefix'] ?? '?' ) . ', content=' . ( $args_arr['content'] ?? '?' ) . ')';
                        }
                    }
                }
                if ( ! empty( $not_daily_details ) ) {
                    $violations[] = [ 'rule' => 'cache_timeout_not_daily', 'detail' => 'Verwacht onceaday/86400. Afwijkend: ' . implode( '; ', $not_daily_details ) ];
                }
                if ( ! empty( $scope_partial_details ) ) {
                    $violations[] = [ 'rule' => 'cache_timeout_scope_partial', 'detail' => 'Verwacht prefix=all en content=all. Afwijkend: ' . implode( '; ', $scope_partial_details ) ];
                }
            }

            $lang = $main['wpFastestCacheLanguage'] ?? '';
            if ( stripos( (string) $lang, 'en' ) !== 0 ) {
                $violations[] = [ 'rule' => 'cache_language_not_english', 'detail' => 'wpFastestCacheLanguage="' . $lang . '" (verwacht: en_*)' ];
            }

            // Toolbar beperken tot beheerder is alleen zinvol als er naast Aspera andere users zijn.
            $toolbar_skip = aspera_only_aspera_user();
            $toolbar_raw  = get_option( 'WpFastestCacheToolbarSettings' );
            $toolbar      = is_array( $toolbar_raw ) ? $toolbar_raw : ( is_string( $toolbar_raw ) ? maybe_unserialize( $toolbar_raw ) : [] );
            if ( ! $toolbar_skip && ( ! is_array( $toolbar ) || ( $toolbar['wpfc_toolbar_beheerder'] ?? '' ) !== '1' ) ) {
                $violations[] = [ 'rule' => 'cache_toolbar_admin_only_missing', 'detail' => 'wpfc_toolbar_beheerder != "1"' ];
            }

            return [
                'violation_count' => count( $violations ),
                'violations'      => $violations,
                'config'          => [
                    'plugin_active'  => true,
                    'cache_status'   => $main['wpFastestCacheStatus'] ?? null,
                    'language'       => $lang,
                    'timeout_events' => count( $timeout_events ),
                ],
                'toolbar_check_skipped' => $toolbar_skip ? 'geen andere users dan Aspera' : null,
            ];
        },
    ] );

    // ── AIOS-instellingen uitlezen (read-only) ──────────────────────────────
    // Beide opslagplekken van AIOS: database en PHP-firewallconfig. Secrets
    // worden gemaskeerd, lange lijsten (IP-ranges, blocklists) als aantal.
    register_rest_route( 'aspera/v1', '/security/aios', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function () {
            $mask = function ( $data ) {
                if ( ! is_array( $data ) ) return $data;
                $out = [];
                foreach ( $data as $k => $v ) {
                    if ( preg_match( '/secret|password|_key$|salt|cookie_name|secret_word|session_path/i', (string) $k ) ) {
                        $out[ $k ] = ( $v === '' || $v === null ) ? $v : '••••';
                    } elseif ( is_array( $v ) && count( $v ) > 10 ) {
                        $out[ $k ] = [ '_count' => count( $v ) ];
                    } else {
                        $out[ $k ] = $v;
                    }
                }
                return $out;
            };
            $slugs = aspera_get_plugin_slugs();
            $fw    = aspera_aios_firewall_config();
            return [
                'aios_active'       => in_array( ASPERA_AIOS['slug'], $slugs['active'], true ),
                'aios_version'      => defined( 'AIO_WP_SECURITY_VERSION' ) ? AIO_WP_SECURITY_VERSION : null,
                'verified_against'  => ASPERA_AIOS['verified_against'],
                'custom_theme'      => aspera_custom_theme_active(),
                'configs'           => $mask( get_option( ASPERA_AIOS['option'] ) ),
                'firewall'          => $mask( $fw['contents'] ),
                'firewall_source'   => $fw['source'],
            ];
        },
    ] );

    register_rest_route( 'aspera/v1', '/site/audit', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            // ── Severity mapping per rule ─────────────────────────────────
            $severity_map = [
                // wpb/validate/all
                'unused_acf_field'            => 'warning',

                // media — framework + WP core media-instellingen

                // plugins/validate
                'extra_plugin'                => 'observation',
                'impreza_component_installed' => 'warning',
                'maintenance_mode_active'     => 'warning',

                // cpt/validate
                'empty_labels'                => 'error',
                'missing_title_support'       => 'error',
                'nav_menus_no_frontend'       => 'warning',
                'nav_menus_missing_frontend'  => 'observation',
                'custom_permissions'          => 'observation',
                'cptui_leftover'              => 'warning',

                // db/tables/validate
                'orphaned_table'              => 'warning',
                'unknown_table'               => 'observation',
                'orphaned_post_type'          => 'warning',
                'orphaned_plugin_options'     => 'warning',
                'impreza_leftover_options'    => 'warning',
                'impreza_leftover_posts'      => 'warning',
                'impreza_leftover_meta'       => 'warning',
                'orphaned_plugin_meta'        => 'warning',
                'wpo_schedule_disabled'       => 'warning',
                'wpo_schedule_wrong_interval' => 'warning',
                'wpo_cleanup_task_missing'    => 'warning',

                // nav/validate
                'unused_nav_menu'             => 'warning',
                'external_link_no_target_blank' => 'warning',


                // taxonomy/validate
                'orphaned_taxonomy'                    => 'warning',
                'orphaned_taxonomy_has_dependencies'    => 'warning',
                'taxonomy_backup_present'               => 'observation',

                // acf/validate/all
                'missing_name'                           => 'error',
                'broken_conditional_reference'           => 'error',
                'mixed_choice_key_types'                 => 'warning',
                'wysiwyg_media_upload_enabled'           => 'warning',
                'page_link_missing_allow_null'           => 'warning',

                // meta/validate
                'orphaned_meta'                          => 'warning',
                'orphaned_meta_slug_mismatch'            => 'warning',
                'stale_meta_field_key'                   => 'observation',

                // options/validate
                'orphaned_option'                        => 'warning',


                // theme/check
                'unauthorized_installed_theme'           => 'warning',
                'theme_mwai_log_present'                 => 'warning',
                'smtp_plugin_inactive'                   => 'warning',
                'smtp_announcements_visible'             => 'warning',
                'smtp_dashboard_widget_visible'          => 'warning',
                'smtp_summary_email_enabled'             => 'warning',
                'smtp_brevo_api_key_missing'             => 'critical',
                'smtp_mailer_not_allowed'                => 'warning',
                'smtp_do_not_send_enabled'               => 'critical',
                'smtp_delivery_errors_hidden'            => 'critical',
                'smtp_usage_tracking_enabled'            => 'warning',
                'smtp_optimize_sending_enabled'          => 'critical',
                'smtp_from_email_not_forced'             => 'warning',
                'smtp_from_name_not_forced'              => 'warning',
                'search_engine_noindex'                  => aspera_host_is_subdomain() ? 'warning' : 'critical',
                'missing_favicon'                        => 'warning',
                'permalink_structure_invalid'            => 'critical',
                'homepage_on_latest_posts'               => 'critical',
                'homepage_missing'                       => 'critical',
                'date_format_invalid'                    => 'warning',
                'timezone_invalid'                       => 'warning',
                'site_language_invalid'                  => 'warning',
                'start_of_week_invalid'                  => 'warning',
                'default_role_invalid'                   => 'warning',
                'users_can_register_enabled'             => 'warning',
                'admin_email_invalid'                    => 'warning',
                'php_version_critical'                   => 'critical',
                'php_version_outdated'                   => 'warning',
                'php_memory_limit_low'                   => 'warning',
                'orphaned_wpforms_scheduled_actions'     => 'warning',

                // cache/validate (WP Fastest Cache)
                'cache_disabled'                         => 'critical',
                'cache_preload_disabled'                 => 'warning',
                'cache_preload_homepage_missing'         => 'warning',
                'cache_preload_post_missing'             => 'warning',
                'cache_preload_page_missing'             => 'warning',
                'cache_preload_cpt_missing'              => 'warning',
                'cache_preload_threads_missing'          => 'warning',
                'cache_preload_restart_missing'          => 'critical',
                'cache_purge_on_new_post_missing'        => 'critical',
                'cache_purge_on_update_post_missing'     => 'critical',
                'cache_minify_html_disabled'             => 'warning',
                'cache_minify_css_disabled'              => 'warning',
                'cache_combine_css_disabled'             => 'warning',
                'cache_minify_js_enabled'                => 'critical',
                'cache_combine_js_enabled'               => 'critical',
                'cache_gzip_disabled'                    => 'warning',
                'cache_browser_caching_disabled'         => 'critical',
                'cache_mobile_theme_enabled'             => 'warning',
                'cache_logged_in_user_enabled'           => 'warning',
                'cache_timeout_missing'                  => 'critical',
                'cache_timeout_not_daily'                => 'warning',
                'cache_timeout_scope_partial'            => 'warning',
                'cache_language_not_english'             => 'warning',
                'cache_toolbar_admin_only_missing'       => 'critical',
            ];

            // Beveiliging: severity komt uit de centrale regeldefinitie.
            $severity_map += array_map( function ( $d ) { return $d['severity']; }, aspera_security_rules() );

            // ── Per-categorie caps ────────────────────────────────────────
            $category_caps = [
                'plugins'    => 10,
                'cpt'        => 10,
                'db_tables'  =>  5,
                'nav'        =>  5,
                'taxonomy'         =>   5,
                'acf_fields'       =>  10,
                'meta_orphaned'    =>   5,
                'options_orphaned' =>   5,
                'theme_check'      =>   5,
                'wp_settings'      =>  10,
                'cache'            =>   5,
                'smtp'             =>   5,
                'security'         =>  20,
            ];

            $severity_points = [
                'critical'    => 3,
                'error'       => 2,
                'warning'     => 1,
                'observation' => 0,
            ];

            // ── Helper: interne REST call ─────────────────────────────────
            $not_applicable = [];

            $call = function ( string $route, array $params = [] ): array {
                $request = new WP_REST_Request( 'GET', '/aspera/v1/' . $route );
                foreach ( $params as $k => $v ) {
                    $request->set_param( $k, $v );
                }
                // Bypass auth — we zijn al geauthenticeerd
                $request->set_param( 'aspera_key', aspera_get_secret_key() );
                $response = rest_do_request( $request );
                if ( $response->is_error() ) {
                    $error = $response->as_error();
                    return [ '_error' => $error->get_error_message() ];
                }
                return $response->get_data();
            };

            // ── Endpoints aanroepen ───────────────────────────────────────
            $categories = [];

            // 6. Plugins validate (whitelist: alleen extra plugins flaggen)
            $plugins = $call( 'plugins/validate' );
            $plugin_violations = [];
            if ( ! isset( $plugins['_error'] ) ) {
                foreach ( $plugins['impreza_components'] ?? [] as $p ) {
                    $plugin_violations[] = [
                        'rule'     => 'impreza_component_installed',
                        'severity' => 'warning',
                        'detail'   => $p['name'] . ' (' . $p['slug'] . ') is nog ' . ( $p['active'] ? 'actief' : 'geïnstalleerd' ),
                    ];
                }
                foreach ( $plugins['extra_plugins'] ?? [] as $p ) {
                    $plugin_violations[] = [
                        'rule'     => 'extra_plugin',
                        'severity' => 'observation',
                        'detail'   => $p['name'] ?? $p['slug'] ?? '',
                    ];
                }
                if ( ! empty( $plugins['maintenance_active'] ) ) {
                    $plugin_violations[] = [
                        'rule'     => 'maintenance_mode_active',
                        'severity' => 'warning',
                        'detail'   => 'Slim Maintenance Mode is actief; site niet publiek bereikbaar',
                    ];
                }
            }
            $categories['plugins'] = [
                'violation_count' => count( $plugin_violations ),
                'violations'      => $plugin_violations,
                'error'           => $plugins['_error'] ?? null,
            ];

            // 7. CPT validate
            $cpt = $call( 'cpt/validate' );
            $cpt_violations = [];
            if ( ! isset( $cpt['_error'] ) ) {
                foreach ( $cpt['violations'] ?? [] as $v ) {
                    $rule = $v['rule'] ?? 'unknown';
                    $sev  = $severity_map[ $rule ] ?? 'warning';
                    $cpt_violations[] = [
                        'rule'     => $rule,
                        'severity' => $sev,
                        'detail'   => $v['detail'] ?? '',
                    ];
                }
                // Observations dragen hun eigen severity via de severity_map;
                // zonder deze loop bleven ze buiten de audit-output hangen.
                foreach ( $cpt['observations'] ?? [] as $o ) {
                    $rule = $o['rule'] ?? 'unknown';
                    $cpt_violations[] = [
                        'rule'     => $rule,
                        'severity' => $severity_map[ $rule ] ?? 'observation',
                        'detail'   => $o['detail'] ?? '',
                    ];
                }
                if ( ! empty( $cpt['cptui_leftover'] ) ) {
                    $cptui_entry = [
                        'rule'     => 'cptui_leftover',
                        'severity' => 'warning',
                        'detail'   => 'CPTUI data aanwezig in wp_options terwijl SCF leidend is',
                    ];
                    if ( ! empty( $cpt['cptui_fix'] ) ) $cptui_entry['proposed_fix'] = $cpt['cptui_fix'];
                    $cpt_violations[] = $cptui_entry;
                }
            }
            $categories['cpt'] = [
                'violation_count' => count( $cpt_violations ),
                'violations'      => $cpt_violations,
                'error'           => $cpt['_error'] ?? null,
            ];

            // 8. DB tables validate
            $db = $call( 'db/tables/validate' );
            $db_violations = [];
            if ( ! isset( $db['_error'] ) ) {
                foreach ( $db['orphaned_tables'] ?? [] as $t ) {
                    $entry = [
                        'rule'     => 'orphaned_table',
                        'severity' => 'warning',
                        'detail'   => $t['table'] . ' (' . ( $t['plugin'] ?? 'onbekend' ) . ')',
                    ];
                    if ( isset( $t['proposed_fix'] ) ) $entry['proposed_fix'] = $t['proposed_fix'];
                    $db_violations[] = $entry;
                }
                foreach ( $db['unknown_tables'] ?? [] as $t ) {
                    $db_violations[] = [
                        'rule'     => 'unknown_table',
                        'severity' => 'observation',
                        'detail'   => $t['table'],
                    ];
                }
                foreach ( $db['orphaned_post_types'] ?? [] as $pt ) {
                    $entry = [
                        'rule'     => 'orphaned_post_type',
                        'severity' => 'warning',
                        'detail'   => $pt['post_type'] . ' (' . $pt['plugin'] . ', ' . $pt['count'] . ' posts)',
                    ];
                    if ( isset( $pt['proposed_fix'] ) ) $entry['proposed_fix'] = $pt['proposed_fix'];
                    $db_violations[] = $entry;
                }
                foreach ( $db['orphaned_options'] ?? [] as $oo ) {
                    $entry = [
                        'rule'     => 'orphaned_plugin_options',
                        'severity' => 'warning',
                        'detail'   => $oo['prefix'] . '* (' . $oo['plugin'] . ', ' . $oo['count'] . ' rijen)',
                    ];
                    if ( isset( $oo['proposed_fix'] ) ) $entry['proposed_fix'] = $oo['proposed_fix'];
                    $db_violations[] = $entry;
                }
                foreach ( $db['impreza_leftover_options'] ?? [] as $il ) {
                    $db_violations[] = [
                        'rule'         => 'impreza_leftover_options',
                        'severity'     => 'warning',
                        'detail'       => $il['label'] . ': ' . $il['count'] . ' option(s), o.a. ' . implode( ', ', $il['examples'] ),
                        'proposed_fix' => $il['proposed_fix'],
                    ];
                }
                foreach ( $db['impreza_leftover_posts'] ?? [] as $ip ) {
                    $db_violations[] = [
                        'rule'         => 'impreza_leftover_posts',
                        'severity'     => 'warning',
                        'detail'       => $ip['post_type'] . ' (' . $ip['label'] . ', ' . $ip['count'] . ' posts)'
                                          . ( $ip['has_content'] ? ': bevat eigen inhoud van de site, controleer eerst of die is overgezet' : '' ),
                        'proposed_fix' => $ip['proposed_fix'],
                    ];
                }
                foreach ( $db['impreza_leftover_meta'] ?? [] as $im ) {
                    $db_violations[] = [
                        'rule'         => 'impreza_leftover_meta',
                        'severity'     => 'warning',
                        'detail'       => $im['label'] . ': ' . $im['count'] . ' postmeta-rij(en) in ' . $im['keys'] . ' key(s), o.a. ' . implode( ', ', $im['examples'] ),
                        'proposed_fix' => $im['proposed_fix'],
                    ];
                }
                foreach ( $db['orphaned_meta'] ?? [] as $om ) {
                    $entry = [
                        'rule'     => 'orphaned_plugin_meta',
                        'severity' => 'warning',
                        'detail'   => $om['prefix'] . '* (' . $om['plugin'] . ', ' . $om['count'] . ' rijen)',
                    ];
                    if ( isset( $om['proposed_fix'] ) ) $entry['proposed_fix'] = $om['proposed_fix'];
                    $db_violations[] = $entry;
                }
                foreach ( $db['wp_optimize'] ?? [] as $w ) {
                    $db_violations[] = [
                        'rule'     => $w['rule'],
                        'severity' => $severity_map[ $w['rule'] ] ?? 'warning',
                        'detail'   => $w['detail'] ?? '',
                    ];
                }
            }
            $categories['db_tables'] = [
                'violation_count' => count( $db_violations ),
                'violations'      => $db_violations,
                'error'           => $db['_error'] ?? null,
            ];

            // 10. Nav menu validate
            $nav = $call( 'nav/validate' );
            $nav_violations = [];
            if ( ! isset( $nav['_error'] ) ) {
                foreach ( $nav['unused'] ?? [] as $u ) {
                    $nav_violations[] = [
                        'rule'     => 'unused_nav_menu',
                        'severity' => 'warning',
                        'detail'   => $u['detail'] ?? '',
                    ];
                }
                foreach ( $nav['link_issues'] ?? [] as $l ) {
                    $nav_violations[] = [
                        'rule'     => 'external_link_no_target_blank',
                        'severity' => 'warning',
                        'detail'   => $l['detail'] ?? '',
                    ];
                }
            }
            $categories['nav'] = [
                'violation_count' => count( $nav_violations ),
                'violations'      => $nav_violations,
                'error'           => $nav['_error'] ?? null,
            ];

            // 15. Taxonomy validate
            $tax = $call( 'taxonomy/validate' );
            $tax_violations = [];
            if ( ! isset( $tax['_error'] ) ) {
                foreach ( $tax['violations'] ?? [] as $v ) {
                    $rule  = $v['rule'] ?? 'unknown';
                    $sev   = $severity_map[ $rule ] ?? 'warning';
                    $entry = [
                        'rule'     => $rule,
                        'severity' => $sev,
                        'detail'   => $v['detail'] ?? '',
                    ];
                    if ( isset( $v['proposed_fix'] ) ) $entry['proposed_fix'] = $v['proposed_fix'];
                    $tax_violations[] = $entry;
                }
            }
            $categories['taxonomy'] = [
                'violation_count' => count( $tax_violations ),
                'violations'      => $tax_violations,
                'error'           => $tax['_error'] ?? null,
            ];

            // 17. SCF field group validate (alle groups)
            $acf_val              = $call( 'acf/validate/all' );
            $acf_field_violations = [];
            if ( ! isset( $acf_val['_error'] ) ) {
                foreach ( $acf_val['violations'] ?? [] as $v ) {
                    $rule = $v['rule'] ?? 'unknown';
                    $sev  = $severity_map[ $rule ] ?? 'warning';
                    $entry = [
                        'rule'     => $rule,
                        'severity' => $sev,
                        'post_id'  => $v['post_id'] ?? null,
                        'detail'   => $v['detail'] ?? '',
                    ];
                    if ( isset( $v['proposed_fix'] ) ) $entry['proposed_fix'] = $v['proposed_fix'];
                    $acf_field_violations[] = $entry;
                }
            }
            $categories['acf_fields'] = [
                'violation_count' => count( $acf_field_violations ),
                'violations'      => $acf_field_violations,
                'error'           => $acf_val['_error'] ?? null,
            ];

            // 18. Orphaned SCF meta
            $meta_val        = $call( 'meta/validate' );
            $meta_violations = [];
            if ( ! isset( $meta_val['_error'] ) ) {
                foreach ( $meta_val['orphaned'] ?? [] as $m ) {
                    $meta_violations[] = [
                        'rule'         => 'orphaned_meta',
                        'severity'     => $severity_map['orphaned_meta'] ?? 'warning',
                        'detail'       => $m['meta_key'] . ' (' . $m['rows'] . ' rijen)',
                        'proposed_fix' => [
                            'fixable'  => true,
                            'action'   => 'delete_orphaned_meta',
                            'meta_key' => $m['meta_key'],
                            'rows'     => (int) $m['rows'],
                        ],
                    ];
                }

                // Meta-key wijst naar een bestaand veld, maar hoort niet bij dat veld
                foreach ( $meta_val['mismatched'] ?? [] as $m ) {
                    $meta_violations[] = [
                        'rule'         => 'orphaned_meta_slug_mismatch',
                        'severity'     => $severity_map['orphaned_meta_slug_mismatch'] ?? 'warning',
                        'detail'       => $m['meta_key'] . ' verwijst naar ' . $m['field_key']
                            . ' (veld "' . $m['expected_slug'] . '"), ' . $m['rows'] . ' rijen',
                        'proposed_fix' => [
                            'fixable'  => true,
                            'action'   => 'delete_orphaned_meta',
                            'meta_key' => $m['meta_key'],
                            'rows'     => (int) $m['rows'],
                        ],
                    ];
                }

                // Verouderde field key referentie terwijl het veld met deze slug nog bestaat
                foreach ( $meta_val['stale_refs'] ?? [] as $m ) {
                    $meta_violations[] = [
                        'rule'     => 'stale_meta_field_key',
                        'severity' => $severity_map['stale_meta_field_key'] ?? 'observation',
                        'detail'   => $m['meta_key'] . ' verwijst naar niet-bestaande field key '
                            . $m['field_key'] . ' (' . $m['rows'] . ' rijen)',
                    ];
                }
            }
            $categories['meta_orphaned'] = [
                'violation_count' => count( $meta_violations ),
                'violations'      => $meta_violations,
                'error'           => $meta_val['_error'] ?? null,
            ];

            // 19. Orphaned option page data
            $opt_val        = $call( 'options/validate' );
            $opt_violations = [];
            if ( ! isset( $opt_val['_error'] ) ) {
                foreach ( $opt_val['orphaned'] ?? [] as $g ) {
                    $opt_violations[] = [
                        'rule'     => 'orphaned_option',
                        'severity' => $severity_map['orphaned_option'] ?? 'warning',
                        'detail'   => $g['prefix'] . ' (' . $g['keys'] . ' keys, ' . $g['total_rows'] . ' rijen'
                            . ( $g['option_page_active']
                                ? ', option page actief maar veld verwijderd'
                                : ', option page niet actief' )
                            . ')',
                        'proposed_fix' => [
                            'fixable'       => true,
                            'action'        => 'delete_orphaned_option',
                            'option_prefix' => $g['prefix'],
                            'rows'          => $g['total_rows'],
                        ],
                    ];
                }
            }
            $categories['options_orphaned'] = [
                'violation_count' => count( $opt_violations ),
                'violations'      => $opt_violations,
                'error'           => $opt_val['_error'] ?? null,
            ];

            // ── 24. Theme check: alleen het actieve maatwerkthema ─────
            // Toegestaan: het actieve thema en zijn parent. Impreza en child themes
            // daarvan worden altijd gemeld, ook als ze nog actief zijn.
            $theme_violations = [];
            $allowed_slugs    = array_unique( [ get_stylesheet(), get_template() ] );
            foreach ( wp_get_themes() as $installed_slug => $theme_obj ) {
                $installed_slug = (string) $installed_slug;
                $is_active      = in_array( $installed_slug, $allowed_slugs, true );
                $is_impreza     = strtolower( $installed_slug ) === 'impreza' || strtolower( (string) $theme_obj->get_template() ) === 'impreza';
                if ( $is_active && ! $is_impreza ) continue;
                $theme_violations[] = [
                    'rule'     => 'unauthorized_installed_theme',
                    'severity' => 'warning',
                    'detail'   => 'Geinstalleerd thema "' . $theme_obj->get( 'Name' ) . '" (' . $installed_slug . ') v' . $theme_obj->get( 'Version' )
                                  . ( $is_active ? ': nog in gebruik, vervangen door een maatwerkthema' : ': niet in gebruik, verwijderen' ),
                ];
            }

            // AI Engine schrijft bij elke themawijziging een log in de themamap; die
            // is via de URL van het thema voor iedereen leesbaar.
            foreach ( aspera_theme_mwai_logs() as $log_path ) {
                $theme_violations[] = [
                    'rule'         => 'theme_mwai_log_present',
                    'severity'     => 'warning',
                    'detail'       => basename( dirname( $log_path ) ) . '/mwai.log (' . size_format( (int) filesize( $log_path ) ) . ') staat in de themamap',
                    'proposed_fix' => [ 'fixable' => true, 'action' => 'delete_theme_mwai_log' ],
                ];
            }

            $categories['theme_check'] = [
                'violation_count' => count( $theme_violations ),
                'violations'      => $theme_violations,
                'error'           => null,
            ];

            // ── 25. WP Settings ──────────────────────────────────────────
            $wp_settings_violations = [];
            if ( get_option( 'blog_public' ) === '0' ) {
                $is_subdomain = aspera_host_is_subdomain();
                $wp_settings_violations[] = [
                    'rule'     => 'search_engine_noindex',
                    'severity' => $is_subdomain ? 'warning' : 'critical',
                    'detail'   => 'Search engine visibility staat uit (Settings > Reading) — de site wordt niet geindexeerd door Google'
                                  . ( $is_subdomain ? ' (subdomein gedetecteerd: severity verlaagd naar warning omdat subdomeinen vaak voor dev/test worden gebruikt)' : '' ),
                ];
            }
            $site_icon_id = (int) get_option( 'site_icon', 0 );
            if ( $site_icon_id <= 0 || ! wp_attachment_is_image( $site_icon_id ) ) {
                $wp_settings_violations[] = [
                    'rule'     => 'missing_favicon',
                    'severity' => 'warning',
                    'detail'   => 'Geen favicon ingesteld (Settings > General > Site Icon)',
                ];
            }
            $permalink_structure = (string) get_option( 'permalink_structure', '' );
            $allowed_permalinks  = [ '/%postname%/', '/%category%/%postname%/' ];
            if ( ! in_array( $permalink_structure, $allowed_permalinks, true ) ) {
                $wp_settings_violations[] = [
                    'rule'     => 'permalink_structure_invalid',
                    'severity' => 'critical',
                    'detail'   => 'permalink_structure="' . $permalink_structure . '" (toegestaan: "/%postname%/" of "/%category%/%postname%/")',
                ];
            }
            $date_format_val = (string) get_option( 'date_format', '' );
            if ( $date_format_val !== 'j F Y' ) {
                $wp_settings_violations[] = [
                    'rule'     => 'date_format_invalid',
                    'severity' => 'warning',
                    'detail'   => 'date_format="' . $date_format_val . '" (verwacht: "j F Y")',
                ];
            }
            $timezone_val = (string) get_option( 'timezone_string', '' );
            if ( $timezone_val !== 'Europe/Amsterdam' ) {
                $wp_settings_violations[] = [
                    'rule'     => 'timezone_invalid',
                    'severity' => 'warning',
                    'detail'   => 'timezone_string="' . $timezone_val . '" (verwacht: "Europe/Amsterdam")',
                ];
            }
            $locale_val = function_exists( 'get_locale' ) ? get_locale() : (string) get_option( 'WPLANG', '' );
            if ( ! in_array( $locale_val, [ 'nl_NL', 'en_US', 'en_GB' ], true ) ) {
                $wp_settings_violations[] = [
                    'rule'     => 'site_language_invalid',
                    'severity' => 'warning',
                    'detail'   => 'site_language="' . $locale_val . '" (toegestaan: nl_NL, en_US, en_GB)',
                ];
            }
            $start_of_week_val = (int) get_option( 'start_of_week', -1 );
            if ( $start_of_week_val !== 1 ) {
                $wp_settings_violations[] = [
                    'rule'     => 'start_of_week_invalid',
                    'severity' => 'warning',
                    'detail'   => 'start_of_week=' . $start_of_week_val . ' (verwacht: 1 / maandag)',
                ];
            }
            $default_role_val = (string) get_option( 'default_role', '' );
            if ( $default_role_val !== 'subscriber' ) {
                $wp_settings_violations[] = [
                    'rule'     => 'default_role_invalid',
                    'severity' => 'warning',
                    'detail'   => 'default_role="' . $default_role_val . '" (verwacht: "subscriber")',
                ];
            }
            $users_can_register_val = (string) get_option( 'users_can_register', '0' );
            if ( $users_can_register_val !== '0' && $users_can_register_val !== 0 ) {
                $wp_settings_violations[] = [
                    'rule'     => 'users_can_register_enabled',
                    'severity' => 'warning',
                    'detail'   => 'users_can_register="' . $users_can_register_val . '" (verwacht: 0 / membership uit)',
                ];
            }
            $admin_email_val = (string) get_option( 'admin_email', '' );
            if ( $admin_email_val !== 'wp@asperagrafica.nl' ) {
                $wp_settings_violations[] = [
                    'rule'     => 'admin_email_invalid',
                    'severity' => 'warning',
                    'detail'   => 'admin_email="' . $admin_email_val . '" (verwacht: "wp@asperagrafica.nl")',
                ];
            }
            $php_version = PHP_VERSION;
            if ( version_compare( $php_version, ASPERA_PHP_MINIMUM, '<' ) ) {
                $wp_settings_violations[] = [
                    'rule'     => 'php_version_critical',
                    'severity' => 'critical',
                    'detail'   => 'PHP versie ' . $php_version . ' (minimaal ' . ASPERA_PHP_MINIMUM . ' vereist, norm ' . ASPERA_PHP_BASELINE . ')',
                ];
            } elseif ( version_compare( $php_version, ASPERA_PHP_BASELINE, '<' ) ) {
                $wp_settings_violations[] = [
                    'rule'     => 'php_version_outdated',
                    'severity' => 'warning',
                    'detail'   => 'PHP versie ' . $php_version . ' (norm is ' . ASPERA_PHP_BASELINE . ')',
                ];
            }
            $memory_limit_raw   = ini_get( 'memory_limit' );
            $memory_limit_bytes = function_exists( 'wp_convert_hr_to_bytes' ) ? wp_convert_hr_to_bytes( $memory_limit_raw ) : (int) $memory_limit_raw;
            if ( $memory_limit_bytes > 0 && $memory_limit_bytes < 128 * 1024 * 1024 ) {
                $wp_settings_violations[] = [
                    'rule'     => 'php_memory_limit_low',
                    'severity' => 'warning',
                    'detail'   => 'memory_limit=' . $memory_limit_raw . ' (minimaal 128M vereist)',
                ];
            }
            // Orphaned WPForms scheduled actions: alleen als WPForms inactief
            $wpforms_active_check = false;
            foreach ( (array) get_option( 'active_plugins', [] ) as $ap ) {
                if ( stripos( $ap, 'wpforms' ) !== false ) { $wpforms_active_check = true; break; }
            }
            if ( ! $wpforms_active_check ) {
                global $wpdb;
                $as_table_name = $wpdb->prefix . 'actionscheduler_actions';
                $as_exists     = $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $as_table_name ) );
                if ( $as_exists ) {
                    $wpforms_action_count = (int) $wpdb->get_var(
                        "SELECT COUNT(*) FROM {$as_table_name} WHERE hook LIKE 'wpforms%'"
                    );
                    if ( $wpforms_action_count > 0 ) {
                        $wp_settings_violations[] = [
                            'rule'         => 'orphaned_wpforms_scheduled_actions',
                            'severity'     => 'warning',
                            'detail'       => $wpforms_action_count . ' WPForms scheduled action(s) gevonden terwijl WPForms inactief is — kunnen verwijderd worden',
                            'proposed_fix' => [
                                'fixable' => true,
                                'action'  => 'delete_wpforms_scheduled_actions',
                                'count'   => $wpforms_action_count,
                            ],
                        ];
                    }
                }
            }
            $show_on_front  = (string) get_option( 'show_on_front', 'posts' );
            $page_on_front  = (int) get_option( 'page_on_front', 0 );
            if ( $show_on_front !== 'page' ) {
                $wp_settings_violations[] = [
                    'rule'     => 'homepage_on_latest_posts',
                    'severity' => 'critical',
                    'detail'   => 'show_on_front="' . $show_on_front . '" (verwacht: "page" / static homepage)',
                ];
            } else {
                $front_post = $page_on_front > 0 ? get_post( $page_on_front ) : null;
                if ( ! $front_post || $front_post->post_status !== 'publish' ) {
                    $wp_settings_violations[] = [
                        'rule'     => 'homepage_missing',
                        'severity' => 'critical',
                        'detail'   => 'show_on_front="page" maar page_on_front=' . $page_on_front . ( $front_post ? ' (status=' . $front_post->post_status . ')' : ' (pagina bestaat niet)' ),
                    ];
                }
            }
            $categories['wp_settings'] = [
                'violation_count' => count( $wp_settings_violations ),
                'violations'      => $wp_settings_violations,
                'error'           => null,
            ];

            // ── Cache validate (WP Fastest Cache) ─────────────────────────
            $cache = $call( 'cache/validate' );
            $cache_violations = [];
            if ( ! isset( $cache['_error'] ) ) {
                foreach ( $cache['violations'] ?? [] as $v ) {
                    $rule = $v['rule'] ?? 'unknown';
                    $cache_violations[] = [
                        'rule'     => $rule,
                        'severity' => $severity_map[ $rule ] ?? 'warning',
                        'detail'   => $v['detail'] ?? '',
                    ];
                }
            }
            $categories['cache'] = [
                'violation_count' => count( $cache_violations ),
                'violations'      => $cache_violations,
                'error'           => $cache['_error'] ?? null,
            ];

            // ── SMTP (WP Mail SMTP) ──────────────────────────────────────
            // De drie UI-opties horen aan te staan: geen announcements, geen
            // dashboard-widget, geen wekelijkse samenvattingsmail. Ze zijn
            // alleen te beoordelen als de plugin daadwerkelijk actief is.
            $smtp_violations = [];
            $smtp_plugins    = [ 'wp-mail-smtp', 'wp-mail-smtp-pro' ];
            $plugin_slug_set = aspera_get_plugin_slugs();
            $smtp_is_active  = ! empty( array_intersect( $smtp_plugins, $plugin_slug_set['active'] ) );

            if ( ! $smtp_is_active ) {
                $smtp_is_installed = ! empty( array_intersect( $smtp_plugins, $plugin_slug_set['installed'] ) );
                $smtp_violations[] = [
                    'rule'     => 'smtp_plugin_inactive',
                    'severity' => 'warning',
                    'detail'   => $smtp_is_installed
                        ? 'WP Mail SMTP is geinstalleerd maar niet geactiveerd'
                        : 'WP Mail SMTP is niet geinstalleerd',
                ];
            } else {
                $smtp_raw  = get_option( 'wp_mail_smtp', [] );
                $smtp_opts = is_array( $smtp_raw ) ? $smtp_raw : ( is_string( $smtp_raw ) ? maybe_unserialize( $smtp_raw ) : [] );
                $smtp_gen  = is_array( $smtp_opts ) ? (array) ( $smtp_opts['general'] ?? [] ) : [];

                $smtp_required = [
                    'am_notifications_hidden'       => [ 'smtp_announcements_visible',    'Hide Announcements' ],
                    'dashboard_widget_hidden'       => [ 'smtp_dashboard_widget_visible', 'Hide Dashboard Widget' ],
                    'summary_report_email_disabled' => [ 'smtp_summary_email_enabled',    'Disable Email Summaries' ],
                ];
                foreach ( $smtp_required as $opt_key => list( $smtp_rule, $smtp_label ) ) {
                    if ( empty( $smtp_gen[ $opt_key ] ) ) {
                        $smtp_violations[] = [
                            'rule'     => $smtp_rule,
                            'severity' => 'warning',
                            'detail'   => '"' . $smtp_label . '" staat uit (' . $opt_key . ') — moet aan',
                        ];
                    }
                }

                // Deze opties horen juist uit te staan.
                $smtp_forbidden = [
                    'do_not_send'                    => [ 'smtp_do_not_send_enabled',      'Do Not Send',                'critical' ],
                    'email_delivery_errors_hidden'   => [ 'smtp_delivery_errors_hidden',   'Hide Email Delivery Errors', 'critical' ],
                    'usage-tracking-enabled'         => [ 'smtp_usage_tracking_enabled',   'Allow Usage Tracking',       'warning'  ],
                    'optimize_email_sending_enabled' => [ 'smtp_optimize_sending_enabled', 'Optimize Email Sending',     'critical' ],
                ];
                foreach ( $smtp_forbidden as $opt_key => list( $smtp_rule, $smtp_label, $smtp_sev ) ) {
                    if ( ! empty( $smtp_gen[ $opt_key ] ) ) {
                        $smtp_violations[] = [
                            'rule'     => $smtp_rule,
                            'severity' => $smtp_sev,
                            'detail'   => '"' . $smtp_label . '" staat aan (' . $opt_key . ') — moet uit',
                        ];
                    }
                }

                // Mailer-specifiek: Brevo vereist een ingevulde API-key. De plugin
                // gebruikt intern nog de oude merknaam sendinblue als mailer-sleutel;
                // 'brevo' wordt meegenomen voor het geval die ooit hernoemd wordt.
                // De key wordt niet gevalideerd, alleen op aanwezigheid gecontroleerd.
                $smtp_mail_cfg = is_array( $smtp_opts ) ? (array) ( $smtp_opts['mail'] ?? [] ) : [];
                $smtp_mailer   = (string) ( $smtp_mail_cfg['mailer'] ?? '' );

                // Toegestane verzendpaden: Brevo of Other SMTP. De verificatie-
                // instellingen van Other SMTP (host, poort, encryptie, auth) blijven
                // bewust buiten scope.
                if ( ! in_array( $smtp_mailer, [ 'sendinblue', 'brevo', 'smtp' ], true ) ) {
                    $smtp_violations[] = [
                        'rule'     => 'smtp_mailer_not_allowed',
                        'severity' => 'warning',
                        'detail'   => 'mailer="' . ( $smtp_mailer !== '' ? $smtp_mailer : 'leeg' ) . '" — alleen Brevo of Other SMTP zijn toegestaan',
                    ];
                }

                if ( in_array( $smtp_mailer, [ 'sendinblue', 'brevo' ], true ) ) {
                    $brevo_cfg = is_array( $smtp_opts ) ? (array) ( $smtp_opts[ $smtp_mailer ] ?? [] ) : [];
                    if ( trim( (string) ( $brevo_cfg['api_key'] ?? '' ) ) === '' ) {
                        $smtp_violations[] = [
                            'rule'     => 'smtp_brevo_api_key_missing',
                            'severity' => 'critical',
                            'detail'   => 'Mailer staat op Brevo (' . $smtp_mailer . ') maar api_key is leeg — uitgaande mail wordt niet verstuurd',
                        ];
                    }
                }

                // Force-toggles gelden ongeacht de gekozen mailer.
                if ( empty( $smtp_mail_cfg['from_email_force'] ) ) {
                    $smtp_violations[] = [
                        'rule'     => 'smtp_from_email_not_forced',
                        'severity' => 'warning',
                        'detail'   => '"Force From Email" staat uit (from_email_force) — plugins kunnen een eigen afzenderadres meesturen',
                    ];
                }
                if ( empty( $smtp_mail_cfg['from_name_force'] ) ) {
                    $smtp_violations[] = [
                        'rule'     => 'smtp_from_name_not_forced',
                        'severity' => 'warning',
                        'detail'   => '"Force From Name" staat uit (from_name_force) — plugins kunnen een eigen afzendernaam meesturen',
                    ];
                }
            }
            $categories['smtp'] = [
                'violation_count' => count( $smtp_violations ),
                'violations'      => $smtp_violations,
                'error'           => null,
            ];

            // ── Beveiliging (alleen maatwerkthema) ───────────────────────
            // Op een site zonder Impreza(-child) als actief thema is AIOS de
            // beveiligingslaag en moet die volgens de Aspera-standaard staan.
            // Op Impreza-sites niet van toepassing: een deel van deze opties
            // werkt daar niet of slecht.
            if ( ! aspera_custom_theme_active() ) {
                $not_applicable['security'] = 'Impreza-thema actief';
            } else {
                $sec_rules      = aspera_security_rules();
                $sec_violations = [];
                $sec_add        = function ( string $rule, string $detail ) use ( &$sec_violations, $sec_rules ) {
                    $sec_violations[] = [
                        'rule'     => $rule,
                        'severity' => $sec_rules[ $rule ]['severity'],
                        'detail'   => $detail,
                    ];
                };
                $sec_slugs  = aspera_get_plugin_slugs();
                $aios_cfg   = get_option( ASPERA_AIOS['option'] );

                if ( ! in_array( ASPERA_AIOS['slug'], $sec_slugs['active'], true ) ) {
                    $sec_add( 'security_aios_inactive', in_array( ASPERA_AIOS['slug'], $sec_slugs['installed'], true )
                        ? 'AIOS is geinstalleerd maar niet geactiveerd'
                        : 'AIOS is niet geinstalleerd' );
                    // Zonder actieve AIOS wordt geen enkele instelling afgedwongen.
                    foreach ( $sec_rules as $rule => $def ) {
                        if ( ! empty( $def['keys'] ) ) {
                            $sec_add( $rule, 'AIOS niet actief: ' . implode( ' / ', $def['keys'] ) . ' wordt niet afgedwongen' );
                        }
                    }
                } elseif ( ! is_array( $aios_cfg ) || ! array_key_exists( ASPERA_AIOS['probe_key'], $aios_cfg ) ) {
                    $sec_add( 'security_aios_config_unreadable', ASPERA_AIOS['option'] . ' ontbreekt of mist ' . ASPERA_AIOS['probe_key'] . ' (gecontroleerd tegen ' . ASPERA_AIOS['verified_against'] . ')' );
                } else {
                    $aios_on = function ( string $key ) use ( $aios_cfg ): bool {
                        return (string) ( $aios_cfg[ $key ] ?? '' ) === '1';
                    };

                    // .htaccess lezen zoals AIOS hem schrijft (home path). Niet
                    // leesbaar (bv. Nginx): terugvallen op de opgeslagen schakelaar.
                    if ( ! function_exists( 'get_home_path' ) ) {
                        require_once ABSPATH . 'wp-admin/includes/file.php';
                    }
                    $ht_path    = get_home_path() . '.htaccess';
                    $ht_content = is_readable( $ht_path ) ? (string) file_get_contents( $ht_path ) : null;

                    // Aan/uit-instellingen uit de centrale regeldefinitie.
                    foreach ( $sec_rules as $rule => $def ) {
                        if ( empty( $def['keys'] ) ) continue;
                        $on = false;
                        foreach ( $def['keys'] as $k ) {
                            if ( $aios_on( $k ) ) { $on = true; break; }
                        }
                        $marker = ASPERA_AIOS['htaccess_markers'][ $def['keys'][0] ] ?? null;
                        if ( $marker !== null && $ht_content !== null ) {
                            // Effect is leidend: staat de regel in .htaccess, dan is de site beschermd.
                            if ( strpos( $ht_content, $marker ) === false ) {
                                $sec_add( $rule, $on
                                    ? $def['keys'][0] . ' staat aan in AIOS, maar de regel ontbreekt in .htaccess (opnieuw opslaan in AIOS)'
                                    : $def['keys'][0] . ' staat uit en de regel ontbreekt in .htaccess' );
                            }
                            continue;
                        }
                        if ( ! $on ) {
                            $sec_add( $rule, implode( ' / ', $def['keys'] ) . ' staat uit'
                                . ( $marker !== null ? ' (.htaccess niet leesbaar, alleen de instelling gecontroleerd)' : '' ) );
                        }
                    }

                    // Effect controleren waar de instelling alleen een schakelaar is.
                    if ( $aios_on( 'aiowps_disable_file_editing' ) && ! ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) ) {
                        $sec_add( 'security_file_editing_enabled', 'Staat aan in AIOS, maar DISALLOW_FILE_EDIT is niet actief (wp-config.php niet bijgewerkt?)' );
                    }
                    if ( $aios_on( 'aiowps_enable_rename_login_page' ) && trim( (string) ( $aios_cfg['aiowps_login_page_slug'] ?? '' ) ) === '' ) {
                        $sec_add( 'security_login_page_not_renamed', 'Rename login page staat aan, maar aiowps_login_page_slug is leeg' );
                    }
                    if ( $aios_on( 'aiowps_enable_login_captcha' ) && in_array( (string) ( $aios_cfg['aiowps_default_captcha'] ?? '' ), [ '', 'none' ], true ) ) {
                        $sec_add( 'security_login_captcha_disabled', 'Login-captcha staat aan, maar er is geen captcha-type gekozen (aiowps_default_captcha)' );
                    }

                    // Baseline van de referentiesite (database en PHP-firewallconfig).
                    $sec_baseline = aspera_security_baseline();
                    $fw_cfg       = null;
                    if ( in_array( 'firewall', array_column( $sec_baseline, 'store' ), true ) ) {
                        $fw_read = aspera_aios_firewall_config();
                        $fw_cfg  = $fw_read['contents'];
                        if ( $fw_cfg === null ) {
                            $sec_add( 'security_aios_firewall_unreadable', $fw_read['source'] );
                        }
                    }
                    foreach ( $sec_baseline as $bl_key => $bl ) {
                        if ( $bl['store'] === 'firewall' ) {
                            if ( $fw_cfg === null ) continue; // al gemeld als niet leesbaar
                            $bl_on = ! empty( $fw_cfg[ $bl_key ] );
                        } else {
                            $bl_on = $aios_on( $bl_key );
                        }
                        if ( ! $bl_on ) {
                            $sec_add( 'security_baseline_setting_off', $bl_key . ' staat uit: ' . $bl['label'] );
                        }
                    }
                }

                $categories['security'] = [
                    'violation_count' => count( $sec_violations ),
                    'violations'      => $sec_violations,
                    'error'           => null,
                ];
            }

            // ── Niet-toepasselijke categorieën verwijderen ──────────────
            foreach ( array_keys( $not_applicable ) as $na_cat ) {
                unset( $categories[ $na_cat ] );
            }

            // ── Uitzonderingen laden en markeren ─────────────────────────
            $exc_raw   = get_option( 'aspera_audit_exceptions', [] );
            $exc_index = [];
            if ( is_array( $exc_raw ) ) {
                foreach ( $exc_raw as $e ) {
                    $exc_index[ $e['id'] ] = true;
                }
            }
            // ── Migratie exception hashes v1 → v2 (detail in hash) ──────
            if ( ! empty( $exc_raw ) && (int) get_option( 'aspera_exception_hash_version', 1 ) < 2 ) {
                $old_to_new = [];
                foreach ( $categories as $ck => $cd ) {
                    foreach ( $cd['violations'] as $v ) {
                        $pid      = (int) ( $v['post_id'] ?? 0 );
                        $old_hash = md5( $ck . '|' . ( $v['rule'] ?? '' ) . '|' . $pid );
                        $new_hash = md5( $ck . '|' . ( $v['rule'] ?? '' ) . '|' . $pid . '|' . ( $v['detail'] ?? '' ) );
                        if ( $old_hash !== $new_hash ) {
                            $old_to_new[ $old_hash ][ $new_hash ] = true;
                        }
                    }
                }
                $new_exc = [];
                $seen    = [];
                foreach ( $exc_raw as $e ) {
                    if ( isset( $old_to_new[ $e['id'] ] ) ) {
                        foreach ( array_keys( $old_to_new[ $e['id'] ] ) as $nh ) {
                            if ( ! isset( $seen[ $nh ] ) ) {
                                $new_exc[]   = [ 'id' => $nh ];
                                $seen[ $nh ] = true;
                            }
                        }
                    } elseif ( ! isset( $seen[ $e['id'] ] ) ) {
                        $new_exc[]           = $e;
                        $seen[ $e['id'] ]    = true;
                    }
                }
                update_option( 'aspera_audit_exceptions', $new_exc );
                update_option( 'aspera_exception_hash_version', 2 );
                $exc_raw   = $new_exc;
                $exc_index = [];
                foreach ( $exc_raw as $e ) {
                    $exc_index[ $e['id'] ] = true;
                }
            }

            // Voeg exception_id toe aan elke violation; markeer genegeerde
            foreach ( $categories as $cat_key => &$cat_ref ) {
                $active = 0;
                foreach ( $cat_ref['violations'] as &$vref ) {
                    $pid  = (int) ( $vref['post_id'] ?? 0 );
                    $eid  = md5( $cat_key . '|' . ( $vref['rule'] ?? '' ) . '|' . $pid . '|' . ( $vref['detail'] ?? '' ) );
                    $vref['exception_id'] = $eid;
                    if ( isset( $exc_index[ $eid ] ) ) {
                        $vref['is_excepted'] = true;
                    } else {
                        $active++;
                    }
                }
                unset( $vref );
                $cat_ref['violation_count'] = $active;
            }
            unset( $cat_ref );

            // ── Uitgeschakelde categorieën ───────────────────────────────
            // Door de beheerder uitgezet via de toggle in het dashboard. Ze
            // worden wél gecontroleerd (zodat hun uitzonderingen niet als
            // stale gelden), maar tellen niet mee in score en tellingen.
            $disabled_cats  = array_values( array_intersect( aspera_disabled_categories(), array_keys( $categories ) ) );
            $disabled_index = array_flip( $disabled_cats );

            // ── Health score berekenen ────────────────────────────────────
            $total_deductions = 0;
            $category_scores  = [];

            foreach ( $categories as $cat_key => $cat_data ) {
                if ( isset( $disabled_index[ $cat_key ] ) ) {
                    $category_scores[ $cat_key ] = [
                        'deductions'      => 0,
                        'cap'             => $category_caps[ $cat_key ] ?? 10,
                        'violation_count' => $cat_data['violation_count'],
                        'disabled'        => true,
                    ];
                    continue;
                }
                if ( ! empty( $cat_data['error'] ) ) {
                    // Endpoint faalde — tel als cap (worst case)
                    $cap        = $category_caps[ $cat_key ] ?? 10;
                    $deductions = $cap;
                } else {
                    $deductions = 0;
                    foreach ( $cat_data['violations'] as $v ) {
                        if ( $v['is_excepted'] ?? false ) continue; // genegeerd — niet aftrekken
                        $sev = $v['severity'] ?? 'warning';
                        $deductions += $severity_points[ $sev ] ?? 1;
                    }
                    $cap        = $category_caps[ $cat_key ] ?? 10;
                    $deductions = min( $deductions, $cap );
                }

                $category_scores[ $cat_key ] = [
                    'deductions'      => $deductions,
                    'cap'             => $cap,
                    'violation_count' => $cat_data['violation_count'],
                ];

                $total_deductions += $deductions;
            }

            $health_score = max( 0, 100 - $total_deductions );

            // ── Stoplicht ─────────────────────────────────────────────────
            if ( $health_score >= 80 ) {
                $traffic_light = 'green';
            } elseif ( $health_score >= 50 ) {
                $traffic_light = 'yellow';
            } else {
                $traffic_light = 'red';
            }

            // ── Severity summary (alleen actieve violations) ──────────────
            $severity_counts = [ 'critical' => 0, 'error' => 0, 'warning' => 0, 'observation' => 0 ];
            foreach ( $categories as $cat_key => $cat_data ) {
                if ( isset( $disabled_index[ $cat_key ] ) ) continue;
                foreach ( $cat_data['violations'] as $v ) {
                    if ( $v['is_excepted'] ?? false ) continue;
                    $sev = $v['severity'] ?? 'warning';
                    if ( isset( $severity_counts[ $sev ] ) ) {
                        $severity_counts[ $sev ]++;
                    }
                }
            }

            $total_violations = array_sum( array_column( array_diff_key( $categories, $disabled_index ), 'violation_count' ) );

            // ── Token-efficiënt: strip violations als alles ok ────────────
            $categories_output = [];
            foreach ( $categories as $cat_key => $cat_data ) {
                $entry = [
                    'status'          => $cat_data['violation_count'] === 0 && empty( $cat_data['error'] ) ? 'ok' : 'issues',
                    'violation_count' => $cat_data['violation_count'],
                    'deductions'      => $category_scores[ $cat_key ]['deductions'],
                ];
                if ( isset( $disabled_index[ $cat_key ] ) ) {
                    $entry['disabled'] = true;
                }
                if ( ! empty( $cat_data['error'] ) ) {
                    $entry['error'] = $cat_data['error'];
                }
                if ( ! empty( $cat_data['violations'] ) ) {
                    $entry['violations'] = $cat_data['violations'];
                }
                $categories_output[ $cat_key ] = $entry;
            }

            // ── Snapshot opslaan ──────────────────────────────────────────
            $audit_date = gmdate( 'c' );

            // Delta-engine: bewaar vorige summary in history voor we overschrijven (max 7 entries, FIFO).
            $prev_summary_raw = get_option( 'aspera_audit_summary' );
            // De dagelijkse audit van de monitor telt alleen mee als er iets veranderd is,
            // anders verdringt hij de vergelijking met de vorige echte stand.
            $prev_summary = json_decode( (string) $prev_summary_raw, true );
            $unchanged    = ! empty( $GLOBALS['aspera_monitor_audit'] )
                && (int) ( $prev_summary['score'] ?? -1 ) === (int) $health_score
                && (int) ( $prev_summary['total_violations'] ?? -1 ) === (int) $total_violations;
            if ( $prev_summary_raw && ! $unchanged ) {
                $prev_date    = get_option( 'aspera_audit_date' );
                $history      = get_option( 'aspera_audit_history', [] );
                if ( ! is_array( $history ) ) $history = [];
                $history[]    = [ 'date' => $prev_date, 'summary' => $prev_summary_raw ];
                if ( count( $history ) > 7 ) $history = array_slice( $history, -7 );
                update_option( 'aspera_audit_history', $history, false );
            }

            update_option( 'aspera_audit_score', $health_score, false );
            update_option( 'aspera_audit_date', $audit_date, false );
            update_option( 'aspera_audit_summary', wp_json_encode( [
                'score'           => $health_score,
                'traffic_light'   => $traffic_light,
                'total_violations'=> $total_violations,
                'severity_counts' => $severity_counts,
                'category_scores' => $category_scores,
                'disabled_categories' => $disabled_cats,
            ] ), false );
            // Volledig snapshot met violations — gebruikt door dashboard widget
            update_option( 'aspera_audit_snapshot', wp_json_encode( $categories_output ), false );
            update_option( 'aspera_audit_not_applicable', $not_applicable, false );

            return [
                'health_score'     => $health_score,
                'traffic_light'    => $traffic_light,
                'total_violations' => $total_violations,
                'severity_counts'  => $severity_counts,
                'category_scores'  => $category_scores,
                'categories'       => $categories_output,
                'not_applicable'   => $not_applicable,
                'disabled_categories' => $disabled_cats,
                'audit_date'       => $audit_date,
            ];
        },
    ] );

    // ── SCF Fields endpoints ─────────────────────────────────────────────────

    /**
     * Formatteert een SCF-veld naar compact JSON.
     */
    function aspera_format_acf_field( array $f ): array {
        $props_whitelist = [
            'key', 'name', 'label', 'type', 'instructions',
            'required', 'default_value', 'placeholder',
            'choices', 'conditional_logic', 'wrapper',
            'min', 'max', 'step', 'prepend', 'append',
            'min_val', 'max_val',
            'rows', 'maxlength', 'new_lines',
            'return_format', 'display_format',
            'post_type', 'taxonomy', 'field_type', 'allow_null',
            'multiple', 'ui', 'ajax',
            'layouts', 'button_label', 'min_rows', 'max_rows',
            'sub_fields',
            'media_upload', 'toolbar', 'tabs', 'delay',
            'library', 'mime_types', 'preview_size', 'min_width', 'max_width', 'min_height', 'max_height', 'min_size', 'max_size',
            'layout', 'collapsed',
        ];

        $out = [];
        foreach ( $props_whitelist as $prop ) {
            if ( ! isset( $f[ $prop ] ) ) continue;
            $val = $f[ $prop ];
            if ( $val === '' || $val === [] || $val === 0 || $val === false || $val === null ) continue;
            $out[ $prop ] = $val;
        }

        if ( ! empty( $f['sub_fields'] ) ) {
            $out['sub_fields'] = array_map( 'aspera_format_acf_field', $f['sub_fields'] );
        }
        if ( ! empty( $f['layouts'] ) ) {
            $out['layouts'] = array_map( function ( $layout ) {
                $l = [
                    'key'        => $layout['key'] ?? '',
                    'name'       => $layout['name'] ?? '',
                    'label'      => $layout['label'] ?? '',
                    'display'    => $layout['display'] ?? 'block',
                    'min'        => $layout['min'] ?? '',
                    'max'        => $layout['max'] ?? '',
                ];
                if ( ! empty( $layout['sub_fields'] ) ) {
                    $l['sub_fields'] = array_map( 'aspera_format_acf_field', $layout['sub_fields'] );
                }
                return array_filter( $l, function ( $v ) { return $v !== '' && $v !== []; } );
            }, $f['layouts'] );
        }

        $out['key']  = $f['key'] ?? '';
        $out['name'] = $f['name'] ?? '';
        $out['type'] = $f['type'] ?? '';

        return $out;
    }

    /**
     * GET /wp-json/aspera/v1/acf/fields
     * Geeft field groups met hun volledige configuratie en velden terug.
     * Optionele filters: ?post_type=casino_cpt  ?group_id=123
     */
    register_rest_route( 'aspera/v1', '/acf/fields', [
        'methods'             => 'GET',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            if ( ! function_exists( 'acf_get_field_groups' ) || ! function_exists( 'acf_get_fields' ) ) {
                return new WP_Error( 'acf_missing', 'SCF is niet actief.', [ 'status' => 500 ] );
            }

            $filter_post_type = $req->get_param( 'post_type' );
            $filter_group     = $req->get_param( 'group_id' );

            if ( $filter_group ) {
                $identifier = is_numeric( $filter_group ) ? (int) $filter_group : $filter_group;
                $group_obj  = acf_get_field_group( $identifier );
                if ( ! $group_obj ) {
                    return new WP_Error( 'not_found', 'Field group niet gevonden.', [ 'status' => 404 ] );
                }
                $groups = [ $group_obj ];
            } else {
                $groups = acf_get_field_groups();
            }

            $output = [];

            foreach ( $groups as $group ) {
                $location = $group['location'] ?? [];

                if ( $filter_post_type ) {
                    $matches = false;
                    foreach ( $location as $or_group ) {
                        foreach ( (array) $or_group as $rule ) {
                            if ( ( $rule['param'] ?? '' ) === 'post_type'
                                 && ( $rule['operator'] ?? '==' ) === '=='
                                 && $rule['value'] === $filter_post_type ) {
                                $matches = true;
                                break 2;
                            }
                        }
                    }
                    if ( ! $matches ) continue;
                }

                $fields = acf_get_fields( $group['key'] );

                $group_data = [
                    'id'              => $group['ID'],
                    'key'             => $group['key'],
                    'title'           => $group['title'],
                    'active'          => (bool) $group['active'],
                    'style'           => $group['style'] ?? 'default',
                    'position'        => $group['position'] ?? 'normal',
                    'label_placement' => $group['label_placement'] ?? 'top',
                    'location'        => $location,
                    'menu_order'      => $group['menu_order'] ?? 0,
                    'field_count'     => $fields ? count( $fields ) : 0,
                    'fields'          => $fields ? array_map( 'aspera_format_acf_field', $fields ) : [],
                ];

                $output[] = $group_data;
            }

            return [
                'group_count' => count( $output ),
                'groups'      => $output,
            ];
        },
    ] );

    /**
     * POST /wp-json/aspera/v1/acf/fields/update
     * Voegt velden toe of wijzigt bestaande velden in een field group.
     * Ondersteunt dry_run=true om wijzigingen te previeuwen zonder opslaan.
     *
     * Body JSON:
     * {
     *   "group_id": 123,
     *   "group_settings": { "title": "...", "label_placement": "left" },  // optioneel
     *   "fields": [
     *     { "key": "field_abc123", "label": "Nieuw label", "type": "text", "name": "slug_1" },
     *     { "name": "new_field_1", "label": "Nieuw veld", "type": "select", "choices": {"a":"A"} }
     *   ]
     * }
     */
    register_rest_route( 'aspera/v1', '/acf/fields/update', [
        'methods'             => 'POST',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            if ( ! function_exists( 'acf_get_field_groups' ) || ! function_exists( 'acf_update_field' ) ) {
                return new WP_Error( 'acf_missing', 'SCF is niet actief.', [ 'status' => 500 ] );
            }

            $body     = $req->get_json_params();
            $group_id = (int) ( $body['group_id'] ?? 0 );
            $dry_run  = filter_var( $req->get_param( 'dry_run' ), FILTER_VALIDATE_BOOLEAN );

            if ( ! $group_id ) {
                return new WP_Error( 'missing_group', 'group_id is verplicht.', [ 'status' => 400 ] );
            }

            $group = acf_get_field_group( $group_id );
            if ( ! $group ) {
                return new WP_Error( 'not_found', 'Field group niet gevonden.', [ 'status' => 404 ] );
            }

            $results = [];

            // Group-level settings update
            $group_settings = $body['group_settings'] ?? null;
            if ( is_array( $group_settings ) && ! empty( $group_settings ) ) {
                $allowed_group_props = [ 'title', 'style', 'position', 'label_placement',
                                         'instruction_placement', 'active', 'menu_order', 'location' ];
                $changes = [];
                foreach ( $group_settings as $prop => $value ) {
                    if ( ! in_array( $prop, $allowed_group_props, true ) ) continue;
                    if ( isset( $group[ $prop ] ) && $group[ $prop ] === $value ) continue;
                    $changes[ $prop ] = [ 'from' => $group[ $prop ] ?? null, 'to' => $value ];
                    $group[ $prop ] = $value;
                }
                if ( ! empty( $changes ) ) {
                    if ( ! $dry_run ) {
                        acf_update_field_group( $group );
                    }
                    $results[] = [
                        'action'  => 'group_updated',
                        'changes' => $changes,
                    ];
                }
            }

            // Field-level updates
            $fields_input = $body['fields'] ?? [];
            if ( ! is_array( $fields_input ) ) {
                $fields_input = [];
            }

            $existing_fields = acf_get_fields( $group['key'] );
            $existing_by_key  = [];
            $existing_by_name = [];
            foreach ( $existing_fields as $ef ) {
                $existing_by_key[ $ef['key'] ]   = $ef;
                $existing_by_name[ $ef['name'] ] = $ef;
            }

            foreach ( $fields_input as $field_input ) {
                $field_key  = $field_input['key'] ?? '';
                $field_name = $field_input['name'] ?? '';

                // Zoek bestaand veld op key of name
                $existing = null;
                if ( $field_key && isset( $existing_by_key[ $field_key ] ) ) {
                    $existing = $existing_by_key[ $field_key ];
                } elseif ( $field_name && isset( $existing_by_name[ $field_name ] ) ) {
                    $existing = $existing_by_name[ $field_name ];
                }

                if ( $existing ) {
                    $changes = [];
                    foreach ( $field_input as $prop => $value ) {
                        if ( $prop === 'key' || $prop === 'ID' ) continue;
                        $old = $existing[ $prop ] ?? null;
                        if ( $old !== $value ) {
                            $changes[ $prop ] = [ 'from' => $old, 'to' => $value ];
                            $existing[ $prop ] = $value;
                        }
                    }

                    if ( ! empty( $changes ) ) {
                        if ( ! $dry_run ) {
                            acf_update_field( $existing );
                        }
                        $results[] = [
                            'action'  => 'field_updated',
                            'key'     => $existing['key'],
                            'name'    => $existing['name'],
                            'changes' => $changes,
                        ];
                    }
                } else {
                    // Nieuw veld
                    if ( empty( $field_input['name'] ) || empty( $field_input['type'] ) ) {
                        $results[] = [
                            'action' => 'skipped',
                            'reason' => 'Nieuw veld vereist name en type.',
                            'input'  => $field_input,
                        ];
                        continue;
                    }

                    $new_field = $field_input;
                    $new_field['parent'] = $group['key'];
                    if ( empty( $new_field['key'] ) ) {
                        $new_field['key'] = 'field_' . uniqid();
                    }

                    if ( ! $dry_run ) {
                        $saved = acf_update_field( $new_field );
                        $results[] = [
                            'action' => 'field_created',
                            'key'    => $saved['key'],
                            'name'   => $saved['name'],
                            'type'   => $saved['type'],
                        ];
                    } else {
                        $results[] = [
                            'action' => 'field_would_create',
                            'key'    => $new_field['key'],
                            'name'   => $new_field['name'],
                            'type'   => $new_field['type'],
                        ];
                    }
                }
            }

            return [
                'dry_run'    => $dry_run,
                'group_id'   => $group_id,
                'group_title'=> $group['title'],
                'actions'    => $results,
            ];
        },
    ] );

    /**
     * POST /wp-json/aspera/v1/acf/fields/clone
     * Dupliceert een field group met nieuwe keys en slug-prefix.
     *
     * Body JSON:
     * {
     *   "source_group_id": 123,
     *   "new_title": "CPT - nieuwe_cpt",
     *   "slug_find": "_cpt_vestiging_",
     *   "slug_replace": "_cpt_nieuwe_"
     * }
     */
    register_rest_route( 'aspera/v1', '/acf/fields/clone', [
        'methods'             => 'POST',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {

            if ( ! function_exists( 'acf_get_field_group' ) || ! function_exists( 'acf_update_field' ) ) {
                return new WP_Error( 'acf_missing', 'SCF is niet actief.', [ 'status' => 500 ] );
            }

            $body            = $req->get_json_params();
            $source_id       = (int) ( $body['source_group_id'] ?? 0 );
            $new_title       = $body['new_title'] ?? '';
            $slug_find       = $body['slug_find'] ?? '';
            $slug_replace    = $body['slug_replace'] ?? '';
            $dry_run         = filter_var( $req->get_param( 'dry_run' ), FILTER_VALIDATE_BOOLEAN );

            if ( ! $source_id || ! $new_title ) {
                return new WP_Error( 'missing_params', 'source_group_id en new_title zijn verplicht.', [ 'status' => 400 ] );
            }

            $source = acf_get_field_group( $source_id );
            if ( ! $source ) {
                return new WP_Error( 'not_found', 'Bron field group niet gevonden.', [ 'status' => 404 ] );
            }

            $source_fields = acf_get_fields( $source['key'] );
            if ( ! $source_fields ) {
                return new WP_Error( 'empty_group', 'Bron field group heeft geen velden.', [ 'status' => 400 ] );
            }

            // Key mapping: oud -> nieuw (voor conditional logic referenties)
            $key_map = [];

            // Genereer nieuwe keys voor alle velden (inclusief sub_fields recursief)
            $map_keys_recursive = function ( array $fields ) use ( &$map_keys_recursive, &$key_map ) {
                foreach ( $fields as $f ) {
                    $old_key = $f['key'] ?? '';
                    if ( $old_key ) {
                        $key_map[ $old_key ] = 'field_' . uniqid( '', true );
                    }
                    if ( ! empty( $f['sub_fields'] ) ) {
                        $map_keys_recursive( $f['sub_fields'] );
                    }
                    if ( ! empty( $f['layouts'] ) ) {
                        foreach ( $f['layouts'] as $layout ) {
                            $layout_key = $layout['key'] ?? '';
                            if ( $layout_key ) {
                                $key_map[ $layout_key ] = 'layout_' . uniqid( '', true );
                            }
                            if ( ! empty( $layout['sub_fields'] ) ) {
                                $map_keys_recursive( $layout['sub_fields'] );
                            }
                        }
                    }
                }
            };
            $map_keys_recursive( $source_fields );

            // Nieuwe group key
            $new_group_key          = 'group_' . uniqid( '', true );
            $key_map[ $source['key'] ] = $new_group_key;

            // Kloon velden met nieuwe keys en slugs
            $clone_fields_recursive = function ( array $fields, string $parent_key ) use ( &$clone_fields_recursive, &$key_map, $slug_find, $slug_replace ) {
                $cloned = [];
                foreach ( $fields as $f ) {
                    $new_field = $f;
                    unset( $new_field['ID'], $new_field['id'] );

                    $new_field['key']    = $key_map[ $f['key'] ] ?? ( 'field_' . uniqid( '', true ) );
                    $new_field['parent'] = $parent_key;

                    if ( $slug_find && $slug_replace && ! empty( $new_field['name'] ) ) {
                        $new_field['name'] = str_replace( $slug_find, $slug_replace, $new_field['name'] );
                    }

                    // Update conditional logic referenties
                    if ( ! empty( $new_field['conditional_logic'] ) && is_array( $new_field['conditional_logic'] ) ) {
                        foreach ( $new_field['conditional_logic'] as &$or_group ) {
                            foreach ( $or_group as &$rule ) {
                                if ( isset( $rule['field'] ) && isset( $key_map[ $rule['field'] ] ) ) {
                                    $rule['field'] = $key_map[ $rule['field'] ];
                                }
                            }
                        }
                    }

                    if ( ! empty( $new_field['sub_fields'] ) ) {
                        $new_field['sub_fields'] = $clone_fields_recursive( $new_field['sub_fields'], $new_field['key'] );
                    }

                    if ( ! empty( $new_field['layouts'] ) ) {
                        $new_layouts = [];
                        foreach ( $new_field['layouts'] as $layout ) {
                            $new_layout = $layout;
                            $new_layout['key'] = $key_map[ $layout['key'] ] ?? ( 'layout_' . uniqid( '', true ) );
                            if ( ! empty( $new_layout['sub_fields'] ) ) {
                                $new_layout['sub_fields'] = $clone_fields_recursive( $new_layout['sub_fields'], $new_layout['key'] );
                            }
                            $new_layouts[] = $new_layout;
                        }
                        $new_field['layouts'] = $new_layouts;
                    }

                    $cloned[] = $new_field;
                }
                return $cloned;
            };

            $cloned_fields = $clone_fields_recursive( $source_fields, $new_group_key );

            if ( $dry_run ) {
                return [
                    'dry_run'        => true,
                    'source_group'   => $source['title'],
                    'new_title'      => $new_title,
                    'new_group_key'  => $new_group_key,
                    'field_count'    => count( $cloned_fields ),
                    'slug_mapping'   => $slug_find ? [ $slug_find => $slug_replace ] : null,
                    'key_mapping'    => $key_map,
                    'fields_preview' => array_map( 'aspera_format_acf_field', $cloned_fields ),
                ];
            }

            // Maak de nieuwe field group aan
            $new_group = $source;
            unset( $new_group['ID'], $new_group['id'] );
            $new_group['key']   = $new_group_key;
            $new_group['title'] = $new_title;

            $saved_group = acf_update_field_group( $new_group );

            // Sla alle velden op
            $saved_fields = [];
            $save_recursive = function ( array $fields ) use ( &$save_recursive, &$saved_fields ) {
                foreach ( $fields as $field ) {
                    $subs    = $field['sub_fields'] ?? [];
                    $layouts = $field['layouts'] ?? [];
                    unset( $field['sub_fields'], $field['layouts'] );

                    $saved = acf_update_field( $field );
                    $saved_fields[] = [
                        'key'  => $saved['key'],
                        'name' => $saved['name'],
                        'type' => $saved['type'],
                    ];

                    if ( ! empty( $subs ) ) {
                        foreach ( $subs as &$sub ) {
                            $sub['parent'] = $saved['key'];
                        }
                        $save_recursive( $subs );
                    }

                    if ( ! empty( $layouts ) ) {
                        foreach ( $layouts as $layout ) {
                            if ( ! empty( $layout['sub_fields'] ) ) {
                                foreach ( $layout['sub_fields'] as &$lsub ) {
                                    $lsub['parent'] = $layout['key'];
                                }
                                $save_recursive( $layout['sub_fields'] );
                            }
                        }
                    }
                }
            };
            $save_recursive( $cloned_fields );

            return [
                'dry_run'       => false,
                'source_group'  => $source['title'],
                'new_group_id'  => $saved_group['ID'],
                'new_group_key' => $new_group_key,
                'new_title'     => $new_title,
                'field_count'   => count( $saved_fields ),
                'fields'        => $saved_fields,
            ];
        },
    ] );

    /**
     * POST /wp-json/aspera/v1/acf/fields/migrate
     * Hernoemt een SCF-veld én migreert alle bestaande verwijzingen:
     * field-definitie, postmeta-keys, wp_options-names, post_content,
     * us_grid_layout post_excerpt, en serialized blobs in usof_options_* / theme_mods_*.
     *
     * Body JSON:
     * {
     *   "field_key": "field_abc123",
     *   "new_name":  "still_cpt_collabs_1",
     *   "scope":     ["field_def","postmeta","options","post_content","post_excerpt","serialized_options"],
     *   "dry_run":   true
     * }
     *
     * Vervangingen gebruiken word-boundary (`\b`) zodat `link_social_1` niet matcht binnen `link_social_10`.
     * Mutaties draaien in een SQL-transactie; bij Throwable rollback.
     */
    register_rest_route( 'aspera/v1', '/acf/fields/migrate', [
        'methods'             => 'POST',
        'permission_callback' => 'aspera_check_key',
        'callback'            => function ( WP_REST_Request $req ) {
            global $wpdb;

            if ( ! function_exists( 'acf_get_field' ) || ! function_exists( 'acf_update_field' ) ) {
                return new WP_Error( 'acf_missing', 'SCF is niet actief.', [ 'status' => 500 ] );
            }

            $body      = $req->get_json_params();
            $field_key = (string) ( $body['field_key'] ?? '' );
            $new_name  = (string) ( $body['new_name']  ?? '' );
            $dry_run   = isset( $body['dry_run'] ) ? (bool) $body['dry_run'] : true;
            $scope     = (array) ( $body['scope'] ?? [ 'field_def', 'postmeta', 'options', 'post_content', 'post_excerpt', 'serialized_options' ] );

            if ( ! $field_key || ! $new_name ) {
                return new WP_Error( 'missing_params', 'field_key en new_name zijn verplicht.', [ 'status' => 400 ] );
            }
            if ( ! preg_match( '/^[a-z0-9_]+$/i', $new_name ) ) {
                return new WP_Error( 'invalid_name', 'new_name mag alleen letters, cijfers en underscores bevatten.', [ 'status' => 400 ] );
            }

            $field = acf_get_field( $field_key );
            if ( ! $field ) {
                return new WP_Error( 'not_found', 'Veld niet gevonden voor field_key.', [ 'status' => 404 ] );
            }
            $old_name = (string) $field['name'];
            if ( $old_name === $new_name ) {
                return [ 'noop' => true, 'reason' => 'old_name == new_name' ];
            }

            @set_time_limit( 0 );
            @ignore_user_abort( true );

            $pm = $wpdb->postmeta;
            $op = $wpdb->options;
            $ps = $wpdb->posts;
            $report = [
                'dry_run'   => $dry_run,
                'field_key' => $field_key,
                'old_name'  => $old_name,
                'new_name'  => $new_name,
                'affected'  => [],
                'warnings'  => [],
                'errors'    => [],
            ];

            // Conflict-check: postmeta, options en bestaand SCF-veld met new_name
            $conflict_pm = (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $pm WHERE meta_key IN (%s, %s)",
                $new_name, '_' . $new_name
            ) );
            $conflict_op = (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $op WHERE option_name IN (%s, %s)",
                'options_' . $new_name, '_options_' . $new_name
            ) );
            $conflict_acf = acf_get_field( $new_name );
            if ( $conflict_pm + $conflict_op > 0 || $conflict_acf ) {
                $report['errors'][] = sprintf(
                    'Conflict: new_name bestaat al (postmeta=%d, options=%d, acf_field=%s).',
                    $conflict_pm,
                    $conflict_op,
                    $conflict_acf ? 'ja' : 'nee'
                );
                return $report;
            }

            // Word-boundary regex voor plain text contexts
            $pat_plain = '/\b' . preg_quote( $old_name, '/' ) . '\b/';
            // URL-encoded slash-prefix (e.g. `option%2FSLUG` in WPBakery button URLs).
            // \b matcht hier niet omdat F en l beide word chars zijn, dus expliciet vangen.
            $pat_urlenc = '/(%2[Ff])' . preg_quote( $old_name, '/' ) . '(?![A-Za-z0-9_])/';

            $apply_rename = function ( $s ) use ( $pat_plain, $pat_urlenc, $new_name ) {
                $s = preg_replace( $pat_plain,  $new_name,           $s );
                $s = preg_replace( $pat_urlenc, '${1}' . $new_name,  $s );
                return $s;
            };

            // Recursieve walker — vervangt zowel keys als string-values
            $rename = function ( $data, &$changed ) use ( &$rename, $apply_rename ) {
                if ( is_string( $data ) ) {
                    $new = $apply_rename( $data );
                    if ( $new !== $data ) { $changed = true; }
                    return $new;
                }
                if ( is_array( $data ) ) {
                    $out = [];
                    foreach ( $data as $k => $v ) {
                        $new_k = $k;
                        if ( is_string( $k ) ) {
                            $rk = $apply_rename( $k );
                            if ( $rk !== $k ) { $new_k = $rk; $changed = true; }
                        }
                        $out[ $new_k ] = $rename( $v, $changed );
                    }
                    return $out;
                }
                return $data;
            };

            $used_tx = false;
            if ( ! $dry_run ) {
                $wpdb->query( 'START TRANSACTION' );
                $used_tx = true;
            }

            try {
                // 1. field_def
                if ( in_array( 'field_def', $scope, true ) ) {
                    if ( ! $dry_run ) {
                        $field['name'] = $new_name;
                        acf_update_field( $field );
                    }
                    $report['affected']['field_def'] = 1;
                }

                // 2. postmeta keys (plain text, exact match)
                if ( in_array( 'postmeta', $scope, true ) ) {
                    $cnt_main = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $pm WHERE meta_key = %s", $old_name ) );
                    $cnt_ref  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $pm WHERE meta_key = %s", '_' . $old_name ) );
                    if ( ! $dry_run ) {
                        $wpdb->update( $pm, [ 'meta_key' => $new_name ],       [ 'meta_key' => $old_name ] );
                        $wpdb->update( $pm, [ 'meta_key' => '_' . $new_name ], [ 'meta_key' => '_' . $old_name ] );
                    }
                    $report['affected']['postmeta']     = $cnt_main;
                    $report['affected']['postmeta_ref'] = $cnt_ref;
                }

                // 3. wp_options names (exact options_OLD en _options_OLD)
                if ( in_array( 'options', $scope, true ) ) {
                    $opt_main = 'options_' . $old_name;
                    $opt_ref  = '_options_' . $old_name;
                    $cnt_om = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $op WHERE option_name = %s", $opt_main ) );
                    $cnt_or = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $op WHERE option_name = %s", $opt_ref ) );
                    if ( ! $dry_run ) {
                        $wpdb->update( $op, [ 'option_name' => 'options_' . $new_name ],  [ 'option_name' => $opt_main ] );
                        $wpdb->update( $op, [ 'option_name' => '_options_' . $new_name ], [ 'option_name' => $opt_ref ] );
                    }
                    $report['affected']['options']     = $cnt_om;
                    $report['affected']['options_ref'] = $cnt_or;
                }

                // 4. post_content — PHP-side preg_replace per row (word-boundary)
                if ( in_array( 'post_content', $scope, true ) ) {
                    $types = [ 'us_header', 'us_content_template', 'us_page_block', 'us_grid_layout', 'page' ];
                    $cpts  = get_post_types( [ '_builtin' => false, 'public' => true ], 'names' );
                    foreach ( $cpts as $t ) {
                        if ( ! in_array( $t, $types, true ) && strpos( $t, 'us_' ) !== 0 && strpos( $t, 'acf-' ) !== 0 ) {
                            $types[] = $t;
                        }
                    }
                    $by_type = [];
                    foreach ( $types as $t ) {
                        $rows = $wpdb->get_results( $wpdb->prepare(
                            "SELECT ID, post_content FROM $ps WHERE post_status='publish' AND post_type=%s AND post_content LIKE %s",
                            $t, '%' . $wpdb->esc_like( $old_name ) . '%'
                        ) );
                        $cnt = 0;
                        foreach ( $rows as $r ) {
                            $new_content = $apply_rename( $r->post_content );
                            if ( $new_content !== $r->post_content ) {
                                $cnt++;
                                if ( ! $dry_run ) {
                                    $wpdb->update( $ps, [ 'post_content' => $new_content ], [ 'ID' => (int) $r->ID ] );
                                }
                            }
                        }
                        if ( $cnt > 0 ) {
                            $by_type[ $t ] = $cnt;
                        }
                    }
                    $report['affected']['post_content'] = $by_type;
                }

                // 5. post_excerpt op us_grid_layout — PHP-side preg_replace
                if ( in_array( 'post_excerpt', $scope, true ) ) {
                    $rows = $wpdb->get_results( $wpdb->prepare(
                        "SELECT ID, post_excerpt FROM $ps WHERE post_status='publish' AND post_type='us_grid_layout' AND post_excerpt LIKE %s",
                        '%' . $wpdb->esc_like( $old_name ) . '%'
                    ) );
                    $cnt = 0;
                    foreach ( $rows as $r ) {
                        $new_excerpt = $apply_rename( $r->post_excerpt );
                        if ( $new_excerpt !== $r->post_excerpt ) {
                            $cnt++;
                            if ( ! $dry_run ) {
                                $wpdb->update( $ps, [ 'post_excerpt' => $new_excerpt ], [ 'ID' => (int) $r->ID ] );
                            }
                        }
                    }
                    $report['affected']['post_excerpt'] = $cnt;
                }

                // 6. Serialized blobs — usof_options_* en theme_mods_*
                if ( in_array( 'serialized_options', $scope, true ) ) {
                    $candidates = $wpdb->get_results( $wpdb->prepare(
                        "SELECT option_name FROM $op WHERE (option_name LIKE 'usof_options_%' OR option_name LIKE 'theme_mods_%') AND option_value LIKE %s",
                        '%' . $wpdb->esc_like( $old_name ) . '%'
                    ) );
                    $modified = [];
                    foreach ( $candidates as $row ) {
                        $name  = $row->option_name;
                        $value = get_option( $name );
                        if ( ! is_array( $value ) && ! is_object( $value ) ) {
                            continue;
                        }
                        $changed   = false;
                        $new_value = $rename( $value, $changed );
                        if ( $changed ) {
                            if ( ! $dry_run ) {
                                update_option( $name, $new_value );
                            }
                            $modified[] = $name;
                        }
                    }
                    $report['affected']['serialized_options'] = $modified;
                }

                if ( $used_tx ) {
                    $wpdb->query( 'COMMIT' );
                }

                if ( ! $dry_run ) {
                    wp_cache_flush();
                    if ( function_exists( 'acf_flush_value_cache' ) ) {
                        acf_flush_value_cache();
                    }
                }

                return $report;

            } catch ( Throwable $e ) {
                if ( $used_tx ) {
                    $wpdb->query( 'ROLLBACK' );
                }
                $report['errors'][] = 'Migratie afgebroken: ' . $e->getMessage();
                return new WP_REST_Response( $report, 500 );
            }
        },
    ] );

} );
