<?php
use YahnisElsts\PluginUpdateChecker\v5\PucFactory;

/**
 * Plugin Name: WeRocket Agent
 * Plugin URI: https://werocket.com
 * Description: Agent sécurisé pour l'audit de maintenance et les mises à jour à distance ! Authentification par signature Ed25519 (clé publique) — plus de secret partagé.
 * Version: 3.9.0
 * Author: Romain
 * License: GPL v2 or later
 */

if ( ! defined( 'ABSPATH' ) ) { exit; }

// Clé publique de production — n'est PAS un secret : sa fuite ne permet pas de forger une
// signature, seulement de la vérifier. La clé privée correspondante ne vit que sur le backend.
define( 'WEROCKET_PUBLIC_KEY_HEX', 'a75d86c991623949b9201d3df9fcce99073982fe76cd24d829032bd78e02cdbc' );

class WeRocket_Agent {

    private $public_key;
    private $header_key;
    private $namespace = 'werocket/v1';
    private $max_attempts = 5;
    private $time_window = 3600;
    private $timestamp_tolerance = 300;

    public function __construct() {
        if ( ! defined( 'WEROCKET_PUBLIC_KEY_HEX' ) || empty( WEROCKET_PUBLIC_KEY_HEX ) ) {
            if ( is_admin() ) {
                add_action( 'admin_notices', array( $this, 'admin_notice' ) );
            }
            return;
        }

        if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
            if ( is_admin() ) {
                add_action( 'admin_notices', array( $this, 'admin_notice_sodium' ) );
            }
            return;
        }

        $this->public_key = hex2bin( WEROCKET_PUBLIC_KEY_HEX );
        $this->header_key = defined( 'WEROCKET_AGENT_HEADER_KEY' ) ? WEROCKET_AGENT_HEADER_KEY : '';

        add_action( 'rest_api_init', array( $this, 'register_api_routes' ) );
    }

    public function admin_notice() {
        echo '<div class="notice notice-error"><p><strong>WeRocket Agent:</strong> Clé publique manquante (WEROCKET_PUBLIC_KEY_HEX).</p></div>';
    }

    public function admin_notice_sodium() {
        echo '<div class="notice notice-error"><p><strong>WeRocket Agent:</strong> Extension PHP <code>sodium</code> manquante (PHP ≥ 7.2 requis).</p></div>';
    }

    public function register_api_routes() {
        // 1. Route pour le statut (Lecture)
        register_rest_route(
            $this->namespace,
            '/status',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_status_request' ),
                'permission_callback' => '__return_true',
                'args'                => $this->get_default_args(),
            )
        );

        // 2. Route pour mettre à jour un plugin précis (Action)
        register_rest_route(
            $this->namespace,
            '/update-plugin',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_update_plugin_request' ),
                'permission_callback' => '__return_true',
                'args'                => array_merge( $this->get_default_args(), array(
                    'plugin_path' => array(
                        'required' => false,
                        'type' => 'string',
                        'sanitize_callback' => 'sanitize_text_field'
                    ),
                    'plugin_slug' => array(
                        'required' => false,
                        'type' => 'string',
                        'sanitize_callback' => 'sanitize_text_field'
                    ),
                )),
            )
        );

        // 3. Route pour mettre à jour le core WordPress (Action)
        register_rest_route(
            $this->namespace,
            '/update-core',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_update_core_request' ),
                'permission_callback' => '__return_true',
                'args'                => $this->get_default_args(),
            )
        );

        // 4. Configuration de la liste blanche d'IP autorisées à appeler l'API
        register_rest_route(
            $this->namespace,
            '/set-allowed-ips',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_set_allowed_ips_request' ),
                'permission_callback' => '__return_true',
                'args'                => array_merge( $this->get_default_args(), array(
                    'ips' => array(
                        'required'          => true,
                        'type'              => 'string', // Liste d'IP séparées par des virgules
                        'sanitize_callback' => 'sanitize_text_field',
                    ),
                )),
            )
        );

        // 5. Suppression d'un thème inutilisé (Action)
        register_rest_route(
            $this->namespace,
            '/delete-theme',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_delete_theme_request' ),
                'permission_callback' => '__return_true',
                'args'                => array_merge( $this->get_default_args(), array(
                    'theme_slug' => array(
                        'required'          => true,
                        'type'              => 'string',
                        'sanitize_callback' => 'sanitize_text_field',
                    ),
                )),
            )
        );

        // 6. Activation/revalidation d'une licence Breakdance (Action)
        register_rest_route(
            $this->namespace,
            '/activate-license',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_activate_license_request' ),
                'permission_callback' => '__return_true',
                'args'                => array_merge( $this->get_default_args(), array(
                    'license_key' => array(
                        'required'          => true,
                        'type'              => 'string',
                        'sanitize_callback' => 'sanitize_text_field',
                    ),
                )),
            )
        );

        // 7. Installation/mise à jour d'un plugin quelconque depuis un zip (Action)
        register_rest_route(
            $this->namespace,
            '/install-plugin-zip',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_install_plugin_zip_request' ),
                'permission_callback' => '__return_true',
                'args'                => array_merge( $this->get_default_args(), array(
                    // Pas de sanitize_callback : la valeur est signée telle quelle par le backend,
                    // la modifier (esc_url_raw) casserait la vérification de signature.
                    'zip_url' => array(
                        'required' => true,
                        'type'     => 'string',
                    ),
                    'sha256' => array(
                        'required'          => true,
                        'type'              => 'string',
                        'sanitize_callback' => 'sanitize_text_field',
                    ),
                )),
            )
        );

        // 8. Suppression d'un plugin (Action)
        register_rest_route(
            $this->namespace,
            '/delete-plugin',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_delete_plugin_request' ),
                'permission_callback' => '__return_true',
                'args'                => array_merge( $this->get_default_args(), array(
                    // Pas de sanitize_callback : la valeur est signée telle quelle par le backend.
                    'plugin_path' => array(
                        'required' => true,
                        'type'     => 'string',
                    ),
                )),
            )
        );

        // 9. Désactivation d'un plugin (Action)
        register_rest_route(
            $this->namespace,
            '/deactivate-plugin',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_deactivate_plugin_request' ),
                'permission_callback' => '__return_true',
                'args'                => array_merge( $this->get_default_args(), array(
                    // Pas de sanitize_callback : la valeur est signée telle quelle par le backend.
                    'plugin_path' => array(
                        'required' => true,
                        'type'     => 'string',
                    ),
                )),
            )
        );

        // 10. Activation d'un plugin déjà installé (Action)
        register_rest_route(
            $this->namespace,
            '/activate-plugin',
            array(
                'methods'             => 'POST',
                'callback'            => array( $this, 'handle_activate_plugin_request' ),
                'permission_callback' => '__return_true',
                'args'                => array_merge( $this->get_default_args(), array(
                    // Pas de sanitize_callback : la valeur est signée telle quelle par le backend.
                    'plugin_path' => array(
                        'required' => true,
                        'type'     => 'string',
                    ),
                )),
            )
        );
    }

    // Plus de paramètre "token" : la signature Ed25519 est la seule preuve d'identité nécessaire.
    private function get_default_args() {
        return array(
            'timestamp' => array( 'required' => true, 'type' => 'integer', 'sanitize_callback' => 'absint' ),
            'signature' => array( 'required' => true, 'type' => 'string', 'sanitize_callback' => 'sanitize_text_field' ),
        );
    }

    // --- SÉCURITÉ CENTRALISÉE ---

    // IP allowlist appliquée à TOUTES les routes (pas seulement les routes sensibles).
    // $signed_extra : paramètres supplémentaires inclus dans le message signé (routes sensibles).
    private function authenticate_request( WP_REST_Request $request, $signed_extra = '' ) {
        if ( ! $this->verify_ip_allowlist() ) {
            $this->log_event( 'ip_not_allowed', $this->get_client_ip() );
            return new WP_Error( 'ip_not_allowed', 'IP non autorisée pour cette route', array( 'status' => 403 ) );
        }
        if ( ! $this->check_rate_limit() ) return new WP_Error( 'rate_limit', 'Trop de requêtes', array( 'status' => 429 ) );
        if ( ! $this->verify_header() ) return new WP_Error( 'header_invalid', 'Header invalide', array( 'status' => 403 ) );

        $timestamp = $request->get_param( 'timestamp' );
        $signature = $request->get_param( 'signature' );

        if ( ! $this->verify_timestamp( $timestamp ) ) return new WP_Error( 'timestamp_old', 'Timestamp expiré', array( 'status' => 403 ) );
        if ( ! $this->verify_signature( $signature, $timestamp, $request->get_route(), $signed_extra ) ) return new WP_Error( 'sig_invalid', 'Signature invalide', array( 'status' => 403 ) );

        $ip_address = $this->get_client_ip();
        delete_transient( 'werocket_rate_limit_' . md5( $ip_address ) );
        $this->log_event( 'access_granted', $ip_address );
        return true;
    }

    private function check_rate_limit() {
        $ip_address = $this->get_client_ip();
        $transient_key = 'werocket_rate_limit_' . md5( $ip_address );
        $attempts = get_transient( $transient_key );
        if ( false === $attempts ) { $attempts = 0; }

        if ( $attempts >= $this->max_attempts ) {
            $this->log_event( 'rate_limit', $ip_address );
            return false;
        }

        set_transient( $transient_key, $attempts + 1, $this->time_window );
        return true;
    }

    // L'IP de connexion réelle (REMOTE_ADDR) ne peut pas être falsifiée par le client, contrairement
    // aux headers X-Forwarded-For / X-Real-IP / CF-Connecting-IP qu'il envoie lui-même. On ne fait
    // confiance à ces headers que si la requête vient d'un proxy explicitement déclaré de confiance
    // (WEROCKET_TRUSTED_PROXIES dans wp-config), sinon on s'appuie uniquement sur REMOTE_ADDR.
    private function get_client_ip() {
        $remote_addr = ( isset( $_SERVER['REMOTE_ADDR'] ) && filter_var( $_SERVER['REMOTE_ADDR'], FILTER_VALIDATE_IP ) )
            ? $_SERVER['REMOTE_ADDR']
            : '0.0.0.0';

        if ( $this->is_trusted_proxy( $remote_addr ) ) {
            if ( isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && filter_var( trim( $_SERVER['HTTP_CF_CONNECTING_IP'] ), FILTER_VALIDATE_IP ) ) {
                return trim( $_SERVER['HTTP_CF_CONNECTING_IP'] );
            }
            if ( isset( $_SERVER['HTTP_X_REAL_IP'] ) && filter_var( trim( $_SERVER['HTTP_X_REAL_IP'] ), FILTER_VALIDATE_IP ) ) {
                return trim( $_SERVER['HTTP_X_REAL_IP'] );
            }
            if ( isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
                $chain = array_map( 'trim', explode( ',', $_SERVER['HTTP_X_FORWARDED_FOR'] ) );
                $last = end( $chain );
                if ( filter_var( $last, FILTER_VALIDATE_IP ) ) return $last;
            }
        }

        return $remote_addr;
    }

    private function is_trusted_proxy( $remote_addr ) {
        if ( ! defined( 'WEROCKET_TRUSTED_PROXIES' ) || empty( WEROCKET_TRUSTED_PROXIES ) ) return false;
        $trusted = array_filter( array_map( 'trim', explode( ',', WEROCKET_TRUSTED_PROXIES ) ) );
        return in_array( $remote_addr, $trusted, true );
    }

    // Liste blanche d'IP autorisées à appeler l'API. Configurable à distance via /set-allowed-ips
    // (stockée en wp_options), avec WEROCKET_ALLOWED_IPS (wp-config) comme repli.
    // Vide des deux côtés = pas de restriction (bootstrap avant première configuration).
    private function get_allowed_ips() {
        $stored = get_option( 'werocket_allowed_ips', '' );
        $raw = ! empty( $stored ) ? $stored : ( defined( 'WEROCKET_ALLOWED_IPS' ) ? WEROCKET_ALLOWED_IPS : '' );
        if ( empty( $raw ) ) return array();
        return array_filter( array_map( 'trim', explode( ',', $raw ) ) );
    }

    private function verify_ip_allowlist() {
        $allowed = $this->get_allowed_ips();
        if ( empty( $allowed ) ) return true; // Pas encore configurée : pas de restriction.
        return in_array( $this->get_client_ip(), $allowed, true );
    }

    private function verify_header() {
        if ( empty( $this->header_key ) ) return true;
        $provided = isset( $_SERVER['HTTP_X_WEROCKET_KEY'] ) ? $_SERVER['HTTP_X_WEROCKET_KEY'] : '';
        $valid = hash_equals( $this->header_key, $provided );
        if ( ! $valid ) {
            $this->log_event( 'header_invalid', $this->get_client_ip() );
        }
        return $valid;
    }

    private function verify_timestamp( $timestamp ) {
        if ( empty( $timestamp ) || ! is_numeric( $timestamp ) ) return false;
        $diff = abs( time() - $timestamp );
        return $diff <= $this->timestamp_tolerance;
    }

    // Vérifie une signature Ed25519 détachée avec la clé PUBLIQUE (la clé privée ne quitte
    // jamais le backend). Message signé : "site_url|timestamp|route[|extra]" (deux variantes testées
    // pour tolérer la présence/absence du slash final sur l'URL du site).
    private function verify_signature( $provided_signature_hex, $timestamp, $route, $extra = '' ) {
        if ( ! ctype_xdigit( $provided_signature_hex ) || strlen( $provided_signature_hex ) !== 128 ) {
            return false; // signature détachée Ed25519 = 64 octets = 128 caractères hex
        }
        $signature = hex2bin( $provided_signature_hex );

        $site_url = get_site_url();
        $site_url_clean = rtrim( $site_url, '/' );

        $suffix   = '' === $extra ? '' : '|' . $extra;
        $message1 = $site_url . '|' . $timestamp . '|' . $route . $suffix;
        $message2 = $site_url_clean . '|' . $timestamp . '|' . $route . $suffix;

        return sodium_crypto_sign_verify_detached( $signature, $message1, $this->public_key )
            || sodium_crypto_sign_verify_detached( $signature, $message2, $this->public_key );
    }

    private function log_event( $type, $ip ) {
        error_log( sprintf( '[WeRocket Security] %s | IP: %s | Site: %s', $type, $ip, get_site_url() ) );
    }

    // --- HANDLERS D'API ---

    // 1. L'Audit
    public function handle_status_request( WP_REST_Request $request ) {
        $auth = $this->authenticate_request( $request );
        if ( is_wp_error( $auth ) ) return $auth;

        // Force le recalcul du cache de mises à jour AVANT de le lire — sinon
        // get_site_transient('update_plugins') peut être vide/obsolète (vidé après
        // chaque upgrade, et sinon dépendant du cron WP qui peut être désactivé).
        // On supprime le transient d'abord (comme le lien "Vérifier à nouveau" de
        // l'admin WP) : wp_update_plugins() seul ne revérifie QUE les plugins
        // hébergés sur WordPress.org (les plugins avec un header "Update URI:"
        // personnalisé, ex. Headspin, en sont exclus depuis WP 5.8) — sans ce
        // delete, leur propre checker (accroché au filtre site_transient_update_plugins)
        // ne se redéclenche pas forcément à cet instant précis.
        delete_site_transient( 'update_plugins' );
        if ( ! function_exists( 'wp_update_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/update.php';
        }
        wp_update_plugins();

        return rest_ensure_response( array(
            'success'   => true,
            'timestamp' => time(),
            'site'      => array( 'url'  => get_site_url(), 'name' => get_bloginfo( 'name' ) ),
            'versions'  => $this->get_versions_info(),
            'plugins'   => $this->get_plugins_info(),
            'theme'     => $this->get_theme_info(),
            'themes'    => $this->get_all_themes_info(),
            'server'    => $this->get_server_info(),
            'licenses'  => $this->get_license_info(),
        ));
    }

    // 2. La mise à jour d'un plugin à distance
    public function handle_update_plugin_request( WP_REST_Request $request ) {
        $auth = $this->authenticate_request( $request );
        if ( is_wp_error( $auth ) ) return $auth;

        $plugin_path = $request->get_param( 'plugin_path' ); // ex: "seo-by-rank-math/rank-math.php"
        $plugin_slug = $request->get_param( 'plugin_slug' );

        if ( empty( $plugin_path ) && ! empty( $plugin_slug ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
            foreach ( get_plugins() as $path => $info ) {
                if ( strpos( $path, $plugin_slug . '/' ) === 0 ) {
                    $plugin_path = $path;
                    break;
                }
            }
        }

        if ( empty( $plugin_path ) ) {
            return new WP_Error( 'plugin_not_found', "Plugin '$plugin_slug' introuvable.", array( 'status' => 404 ) );
        }

        // Chargement forcé des fichiers d'administration de WordPress
        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        require_once ABSPATH . 'wp-admin/includes/class-automatic-upgrader-skin.php';
        require_once ABSPATH . 'wp-admin/includes/plugin.php';

        // Initialisation du système de fichiers WP
        WP_Filesystem();

        // Validation stricte du format : dossier/fichier.php, sans traversal
        if ( ! preg_match( '#^[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+\.php$#', $plugin_path ) ) {
            return new WP_Error( 'plugin_path_invalid', 'Chemin de plugin invalide.', array( 'status' => 400 ) );
        }

        // On vérifie que le plugin existe bien
        if ( ! file_exists( WP_PLUGIN_DIR . '/' . $plugin_path ) ) {
            return new WP_Error( 'plugin_not_found', 'Le plugin spécifié est introuvable.', array( 'status' => 404 ) );
        }

        // On vérifie s'il était actif avant la mise à jour
        $was_active = is_plugin_active( $plugin_path );

        // Force le recalcul du cache de mises à jour AVANT de lancer l'upgrade — sinon
        // bulk_upgrade() peut ne rien trouver dans un cache périmé/vide et répondre
        // « déjà à jour » sans jamais avoir réellement téléchargé la nouvelle version.
        // Le delete_site_transient() est nécessaire en plus de wp_update_plugins() :
        // ce dernier ne revérifie que les plugins hébergés sur WordPress.org — les plugins à
        // updater personnalisé (header "Update URI:", ex. Headspin) en sont exclus depuis WP
        // 5.8, donc sans supprimer le transient d'abord, leur propre checker ne se relance pas.
        delete_site_transient( 'update_plugins' );
        if ( ! function_exists( 'wp_update_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/update.php';
        }
        wp_update_plugins();

        // Même appel que le bouton « Mettre à jour » de la page Extensions (wp_ajax_update_plugin) :
        // le plugin reste actif et le site passe en maintenance pendant le remplacement des fichiers.
        // Surtout pas upgrade() : hors cron, il désactive le plugin, et les extensions qui en dépendent
        // tournent alors sans lui.
        $skin     = new WP_Ajax_Upgrader_Skin();
        $upgrader = new Plugin_Upgrader( $skin );

        // Refuse, avant de toucher aux fichiers en place, une version qui demande un PHP ou un WordPress plus
        // récent que ceux du site : le plugin restant actif, elle ferait tomber le site. bulk_upgrade() ne le
        // vérifie que depuis WP 6.3 ; on lit donc aussi l'annonce de mise à jour, puis l'en-tête du zip.
        $updates = get_site_transient( 'update_plugins' );
        $offer   = isset( $updates->response[ $plugin_path ] ) ? (object) $updates->response[ $plugin_path ] : new stdClass();
        if ( ! empty( $offer->requires_php ) && ! is_php_version_compatible( $offer->requires_php ) ) {
            return new WP_Error( 'incompatible_version', sprintf( 'La nouvelle version demande PHP %s, le site est en PHP %s : rien n\'a été modifié.', $offer->requires_php, PHP_VERSION ), array( 'status' => 409 ) );
        }
        if ( ! empty( $offer->requires ) && ! is_wp_version_compatible( $offer->requires ) ) {
            return new WP_Error( 'incompatible_version', sprintf( 'La nouvelle version demande WordPress %s, le site est en %s : rien n\'a été modifié.', $offer->requires, get_bloginfo( 'version' ) ), array( 'status' => 409 ) );
        }
        add_filter( 'upgrader_source_selection', array( $upgrader, 'check_package' ) );

        // PHP interrompu en plein remplacement (mémoire, délai, erreur fatale) : bulk_upgrade() n'enlève pas la
        // maintenance, et le site entier resterait en 503 pendant 10 minutes, agent compris.
        // Un arrêt brutal du processus par l'hébergeur (SIGKILL) ne passe pas par ici.
        $finished     = false;
        $files_opened = false; // vrai dès que l'ancien dossier du plugin est retiré
        $mark_opened  = function ( $removed ) use ( &$files_opened ) {
            $files_opened = true;
            return $removed;
        };
        add_filter( 'upgrader_clear_destination', $mark_opened, 1 );
        register_shutdown_function( function () use ( &$finished, &$files_opened, $plugin_path ) {
            if ( ! $finished ) {
                $this->recover_interrupted_update( $plugin_path, $files_opened );
            }
        } );

        $results  = $upgrader->bulk_upgrade( array( $plugin_path ) );
        $finished = true;
        remove_filter( 'upgrader_source_selection', array( $upgrader, 'check_package' ) );
        remove_filter( 'upgrader_clear_destination', $mark_opened, 1 );
        $result   = is_array( $results ) && isset( $results[ $plugin_path ] ) ? $results[ $plugin_path ] : false;

        // Le résultat du plugin d'abord : un tableau = fichiers installés. Le skin ne sert qu'à détailler un échec,
        // car WordPress peut y ajouter ensuite des erreurs sans rapport (téléchargement des traductions).
        $errors = is_wp_error( $result ) ? $result : ( is_wp_error( $skin->result ) ? $skin->result : $skin->get_errors() );

        if ( is_array( $result ) && ! empty( $result ) ) {
            $response = rest_ensure_response( array(
                'success' => true,
                'message' => 'Mise à jour réussie',
                'plugin'  => $plugin_path,
            ) );
        } elseif ( true === $result ) {
            // Rien à installer d'après WordPress. Pas un succès : la plateforme relit le site et décide
            // si le plugin est vraiment à jour ou si la mise à jour est toujours en attente.
            $response = new WP_Error( 'no_update_found', 'WordPress ne trouve aucune mise à jour pour ce plugin.', array( 'status' => 409 ) );
        } elseif ( $errors->get_error_code() ) {
            // Le détail utile est souvent dans les données de l'erreur (ex. version de PHP demandée).
            $detail   = $errors->get_error_data();
            $message  = $errors->get_error_message() . ( is_string( $detail ) ? ' ' . $detail : '' );
            $response = new WP_Error(
                'upgrade_failed',
                wp_strip_all_tags( $message ),
                array( 'status' => 500, 'wp_error_code' => $errors->get_error_code() )
            );
        } else {
            $response = new WP_Error( 'upgrade_failed', 'La mise à jour a échoué (système de fichiers inaccessible ?).', array( 'status' => 500 ) );
        }

        if ( is_wp_error( $result ) && $files_opened && ! method_exists( $upgrader, 'restore_temp_backup' ) ) {
            // Avant WP 6.3, l'ancienne version n'est pas remise : le dossier est peut-être incomplet. Mieux vaut
            // un plugin éteint qu'un site en erreur.
            deactivate_plugins( $plugin_path, true );
        } elseif ( $was_active && ! is_plugin_active( $plugin_path ) ) {
            // Filet de sécurité, échec compris : la mise à jour ne désactive plus le plugin, mais autre chose a pu le faire.
            activate_plugin( $plugin_path );
        }

        return $response;
    }

    // Appelée à l'arrêt de PHP si bulk_upgrade() n'est pas allé au bout. La maintenance encore posée prouve que
    // l'opération était en cours : on remet l'ancienne version si ses fichiers ont été retirés, puis on rouvre le
    // site. Sans maintenance, l'installation était finie : on ne touche à rien.
    // Restauration faite ici : restore_temp_backup() n'accepte de plugin en paramètre que depuis WP 6.6.
    private function recover_interrupted_update( $plugin_path, $files_opened ) {
        global $wp_filesystem;

        $maintenance_file = ABSPATH . '.maintenance';
        if ( ! file_exists( $maintenance_file ) ) return;

        try {
            // Fichiers intacts : ne rien restaurer, une sauvegarde présente daterait d'une opération précédente.
            if ( $files_opened || ! file_exists( WP_PLUGIN_DIR . '/' . $plugin_path ) ) {
                $slug     = dirname( $plugin_path );
                $backup   = $wp_filesystem->wp_content_dir() . 'upgrade-temp-backup/plugins/' . $slug;
                $dest     = $wp_filesystem->wp_plugins_dir() . $slug;
                $restored = false;
                if ( $wp_filesystem->is_dir( $backup ) ) { // WP 6.3 et plus
                    $wp_filesystem->delete( $dest, true );
                    $restored = true === move_dir( $backup, $dest, true );
                }
                if ( ! $restored ) {
                    deactivate_plugins( $plugin_path, true ); // dossier incomplet : plugin éteint, site en ligne
                }
            }
        } finally {
            @unlink( $maintenance_file );
        }
        $this->log_event( 'update_interrupted:' . $plugin_path, $this->get_client_ip() );
    }

    // 3. La mise à jour du core WordPress
    public function handle_update_core_request( WP_REST_Request $request ) {
        $auth = $this->authenticate_request( $request );
        if ( is_wp_error( $auth ) ) return $auth;

        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        require_once ABSPATH . 'wp-admin/includes/update.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        require_once ABSPATH . 'wp-admin/includes/class-core-upgrader.php';
        require_once ABSPATH . 'wp-admin/includes/class-automatic-upgrader-skin.php';

        WP_Filesystem();

        // Force la vérification officielle WordPress.org avant de lire les updates
        wp_version_check( array(), true );
        $updates = get_core_updates();

        if ( empty( $updates ) || ! isset( $updates[0]->response ) || 'upgrade' !== $updates[0]->response ) {
            return rest_ensure_response( array(
                'success' => true,
                'message' => 'WordPress déjà à jour',
                'version' => get_bloginfo( 'version' ),
            ));
        }

        $skin     = new Automatic_Upgrader_Skin();
        $upgrader = new Core_Upgrader( $skin );
        $result   = $upgrader->upgrade( $updates[0] );

        if ( is_wp_error( $result ) ) {
            return new WP_Error( 'core_upgrade_failed', $result->get_error_message(), array( 'status' => 500 ) );
        }

        if ( false === $result ) {
            return new WP_Error( 'core_upgrade_failed', 'La mise à jour du core a échoué silencieusement.', array( 'status' => 500 ) );
        }

        return rest_ensure_response( array(
            'success' => true,
            'message' => 'WordPress mis à jour',
            'version' => get_bloginfo( 'version' ),
        ));
    }

    // 4. Configuration de la liste blanche d'IP
    public function handle_set_allowed_ips_request( WP_REST_Request $request ) {
        $auth = $this->authenticate_request( $request );
        if ( is_wp_error( $auth ) ) return $auth;

        $ips_raw = $request->get_param( 'ips' );
        $ips = array_filter( array_map( 'trim', explode( ',', $ips_raw ) ) );

        foreach ( $ips as $ip ) {
            if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                return new WP_Error( 'ip_invalid', sprintf( "L'adresse IP '%s' est invalide.", $ip ), array( 'status' => 400 ) );
            }
        }

        update_option( 'werocket_allowed_ips', implode( ',', $ips ) );
        $this->log_event( 'allowed_ips_updated', $this->get_client_ip() );

        return rest_ensure_response( array(
            'success' => true,
            'message' => 'Liste blanche IP mise à jour',
            'ips'     => array_values( $ips ),
        ));
    }

    // 5. Suppression d'un thème inutilisé
    public function handle_delete_theme_request( WP_REST_Request $request ) {
        $auth = $this->authenticate_request( $request );
        if ( is_wp_error( $auth ) ) return $auth;

        $theme_slug = $request->get_param( 'theme_slug' );

        // Validation stricte du format : pas de traversal de répertoire
        if ( ! preg_match( '#^[a-zA-Z0-9_\-]+$#', $theme_slug ) ) {
            return new WP_Error( 'theme_slug_invalid', 'Nom de thème invalide.', array( 'status' => 400 ) );
        }

        if ( $theme_slug === get_stylesheet() ) {
            return new WP_Error( 'theme_active', 'Impossible de supprimer le thème actuellement actif.', array( 'status' => 400 ) );
        }

        $active_template = wp_get_theme()->get( 'Template' );
        if ( ! empty( $active_template ) && $theme_slug === $active_template ) {
            return new WP_Error( 'theme_parent_active', 'Ce thème est le parent du thème actif — suppression refusée.', array( 'status' => 400 ) );
        }

        if ( ! wp_get_theme( $theme_slug )->exists() ) {
            return new WP_Error( 'theme_not_found', 'Le thème spécifié est introuvable.', array( 'status' => 404 ) );
        }

        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/theme.php';

        WP_Filesystem();

        $result = delete_theme( $theme_slug );

        if ( is_wp_error( $result ) ) {
            return new WP_Error( 'delete_failed', $result->get_error_message(), array( 'status' => 500 ) );
        }

        $this->log_event( 'theme_deleted:' . $theme_slug, $this->get_client_ip() );

        return rest_ensure_response( array(
            'success' => true,
            'message' => 'Thème supprimé',
            'theme'   => $theme_slug,
        ));
    }

    // 8. Suppression d'un plugin (désactivation puis suppression des fichiers)
    public function handle_delete_plugin_request( WP_REST_Request $request ) {
        // Lu AVANT l'authentification : fait partie du message signé.
        $plugin_path = (string) $request->get_param( 'plugin_path' ); // ex: "akismet/akismet.php"

        $auth = $this->authenticate_request( $request, $plugin_path );
        if ( is_wp_error( $auth ) ) return $auth;

        // Validation stricte du format : dossier/fichier.php, sans traversal
        if ( ! preg_match( '#^[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+\.php$#', $plugin_path ) ) {
            return new WP_Error( 'plugin_path_invalid', 'Chemin de plugin invalide.', array( 'status' => 400 ) );
        }

        // Garde-fou : l'agent ne peut pas se supprimer lui-même
        if ( $plugin_path === plugin_basename( __FILE__ ) ) {
            return new WP_Error( 'plugin_self', 'Impossible de supprimer l\'agent WeRocket lui-même.', array( 'status' => 400 ) );
        }

        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/plugin.php';

        if ( ! file_exists( WP_PLUGIN_DIR . '/' . $plugin_path ) ) {
            return new WP_Error( 'plugin_not_found', 'Le plugin spécifié est introuvable.', array( 'status' => 404 ) );
        }

        WP_Filesystem();

        if ( is_plugin_active( $plugin_path ) ) {
            deactivate_plugins( $plugin_path, true );
        }

        $result = delete_plugins( array( $plugin_path ) );

        if ( is_wp_error( $result ) ) {
            return new WP_Error( 'delete_failed', $result->get_error_message(), array( 'status' => 500 ) );
        }
        if ( true !== $result ) {
            return new WP_Error( 'delete_failed', 'La suppression du plugin a échoué.', array( 'status' => 500 ) );
        }

        delete_site_transient( 'update_plugins' );
        $this->log_event( 'plugin_deleted:' . $plugin_path, $this->get_client_ip() );

        return rest_ensure_response( array(
            'success' => true,
            'message' => 'Plugin supprimé',
            'plugin'  => $plugin_path,
        ));
    }

    // 9. Désactivation d'un plugin (les fichiers restent en place)
    public function handle_deactivate_plugin_request( WP_REST_Request $request ) {
        // Lu AVANT l'authentification : fait partie du message signé.
        $plugin_path = (string) $request->get_param( 'plugin_path' ); // ex: "akismet/akismet.php"

        $auth = $this->authenticate_request( $request, $plugin_path );
        if ( is_wp_error( $auth ) ) return $auth;

        // Validation stricte du format : dossier/fichier.php, sans traversal
        if ( ! preg_match( '#^[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+\.php$#', $plugin_path ) ) {
            return new WP_Error( 'plugin_path_invalid', 'Chemin de plugin invalide.', array( 'status' => 400 ) );
        }

        // Garde-fou : l'agent ne peut pas se désactiver lui-même
        if ( $plugin_path === plugin_basename( __FILE__ ) ) {
            return new WP_Error( 'plugin_self', 'Impossible de désactiver l\'agent WeRocket lui-même.', array( 'status' => 400 ) );
        }

        require_once ABSPATH . 'wp-admin/includes/plugin.php';

        if ( ! file_exists( WP_PLUGIN_DIR . '/' . $plugin_path ) ) {
            return new WP_Error( 'plugin_not_found', 'Le plugin spécifié est introuvable.', array( 'status' => 404 ) );
        }

        // is_plugin_active() couvre aussi l'activation réseau en multisite.
        if ( ! is_plugin_active( $plugin_path ) ) {
            return rest_ensure_response( array(
                'success' => true,
                'message' => 'Plugin déjà inactif',
                'plugin'  => $plugin_path,
            ));
        }

        // silent = false : les hooks de désactivation du plugin s'exécutent (nettoyage crons, etc.).
        // network_wide = null : désactive là où il est actif (site ou réseau).
        deactivate_plugins( $plugin_path );

        if ( is_plugin_active( $plugin_path ) ) {
            return new WP_Error( 'deactivate_failed', 'La désactivation du plugin a échoué.', array( 'status' => 500 ) );
        }

        $this->log_event( 'plugin_deactivated:' . $plugin_path, $this->get_client_ip() );

        return rest_ensure_response( array(
            'success' => true,
            'message' => 'Plugin désactivé',
            'plugin'  => $plugin_path,
        ));
    }

    // 10. Activation d'un plugin déjà installé (inverse de /deactivate-plugin)
    public function handle_activate_plugin_request( WP_REST_Request $request ) {
        // Lu AVANT l'authentification : fait partie du message signé.
        $plugin_path = (string) $request->get_param( 'plugin_path' ); // ex: "akismet/akismet.php"

        $auth = $this->authenticate_request( $request, $plugin_path );
        if ( is_wp_error( $auth ) ) return $auth;

        // Validation stricte du format : dossier/fichier.php, sans traversal
        if ( ! preg_match( '#^[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+\.php$#', $plugin_path ) ) {
            return new WP_Error( 'plugin_path_invalid', 'Chemin de plugin invalide.', array( 'status' => 400 ) );
        }

        require_once ABSPATH . 'wp-admin/includes/plugin.php';

        if ( ! file_exists( WP_PLUGIN_DIR . '/' . $plugin_path ) ) {
            return new WP_Error( 'plugin_not_found', 'Le plugin spécifié est introuvable.', array( 'status' => 404 ) );
        }

        if ( is_plugin_active( $plugin_path ) ) {
            return rest_ensure_response( array(
                'success' => true,
                'message' => 'Plugin déjà actif',
                'plugin'  => $plugin_path,
            ));
        }

        // Activation sur le site courant uniquement (pas d'activation réseau en multisite).
        // activate_plugin() vérifie lui-même les prérequis (version WP/PHP) et, depuis WP 6.5,
        // les dépendances déclarées (Requires Plugins). Les hooks d'activation s'exécutent.
        $result = activate_plugin( $plugin_path );

        if ( is_wp_error( $result ) ) {
            // 'unexpected_output' : le plugin a bien été activé mais a affiché du texte pendant
            // l'activation (cas fréquent et bénin : espaces, notices PHP).
            if ( 'unexpected_output' === $result->get_error_code() && is_plugin_active( $plugin_path ) ) {
                $this->log_event( 'plugin_activated:' . $plugin_path, $this->get_client_ip() );
                return rest_ensure_response( array(
                    'success' => true,
                    'message' => 'Plugin activé (avec sortie inattendue pendant l\'activation)',
                    'plugin'  => $plugin_path,
                    'warning' => 'unexpected_output',
                ));
            }
            return new WP_Error( 'activate_failed', $result->get_error_message(), array( 'status' => 500, 'wp_error_code' => $result->get_error_code() ) );
        }

        if ( ! is_plugin_active( $plugin_path ) ) {
            return new WP_Error( 'activate_failed', 'L\'activation du plugin a échoué.', array( 'status' => 500 ) );
        }

        $this->log_event( 'plugin_activated:' . $plugin_path, $this->get_client_ip() );

        return rest_ensure_response( array(
            'success' => true,
            'message' => 'Plugin activé',
            'plugin'  => $plugin_path,
        ));
    }

    // 6. Activation/revalidation d'une licence Breakdance
    // Appelle directement Breakdance\...\LicenseKeyManager::changeLicenseKey(), la même
    // méthode publique utilisée par leur propre commande WP-CLI (`wp breakdance license`).
    // Le namespace exact n'étant pas garanti stable entre versions de Breakdance, on
    // recherche la classe par son nom court plutôt que de le coder en dur.
    public function handle_activate_license_request( WP_REST_Request $request ) {
        $auth = $this->authenticate_request( $request );
        if ( is_wp_error( $auth ) ) return $auth;

        if ( ! $this->is_breakdance_active() ) {
            return new WP_Error( 'breakdance_not_active', 'Breakdance n\'est pas actif sur ce site.', array( 'status' => 404 ) );
        }

        $license_key = $request->get_param( 'license_key' );
        if ( empty( trim( $license_key ) ) ) {
            return new WP_Error( 'license_key_empty', 'Clé de licence vide.', array( 'status' => 400 ) );
        }

        $manager_class = null;
        foreach ( get_declared_classes() as $class ) {
            if ( substr( $class, -strlen( 'LicenseKeyManager' ) ) === 'LicenseKeyManager' ) {
                $manager_class = $class;
                break;
            }
        }

        if ( ! $manager_class || ! method_exists( $manager_class, 'getInstance' ) ) {
            return new WP_Error( 'breakdance_api_unavailable', 'LicenseKeyManager introuvable (API interne de Breakdance modifiée ou plugin absent).', array( 'status' => 500 ) );
        }

        $manager = $manager_class::getInstance();

        if ( ! method_exists( $manager, 'changeLicenseKey' ) ) {
            return new WP_Error( 'breakdance_api_unavailable', 'Méthode changeLicenseKey() introuvable sur LicenseKeyManager.', array( 'status' => 500 ) );
        }

        $manager->changeLicenseKey( $license_key );

        $this->log_event( 'breakdance_license_activated', $this->get_client_ip() );

        // changeLicenseKey() ne remonte pas l'échec (clé refusée, quota de sites atteint…) :
        // on relit le statut réel plutôt que de répondre "revalidée" à l'aveugle.
        $license = $this->get_breakdance_license_status();
        $is_ok   = is_array( $license ) && ! empty( $license['valid'] );

        return rest_ensure_response( array(
            'success' => $is_ok,
            'message' => $is_ok ? 'Licence Breakdance revalidée' : 'Clé transmise à Breakdance mais licence non validée (clé refusée ou quota de sites atteint ?)',
            'license' => $license,
        ));
    }

    // 7. Installation/remplacement de Breakdance depuis un zip officiel hébergé par la plateforme.
    // L'agent télécharge lui-même le zip (évite limites de POST/mémoire PHP). La signature Ed25519
    // couvre ici "site_url|timestamp|route|sha256|zip_url" : URL et empreinte ne peuvent pas être
    // altérées lors d'un rejeu. Le zip doit correspondre au sha256 et ne contenir que breakdance/.
    // Restriction d'hôte facultative (WEROCKET_ZIP_ALLOWED_HOSTS ou option 'werocket_zip_allowed_hosts').
    // L'activation de la licence est un appel séparé (/activate-license) : dans cette requête,
    // l'ancien code de Breakdance est encore en mémoire.
    public function handle_install_plugin_zip_request( WP_REST_Request $request ) {
        // Paramètres lus AVANT l'authentification : ils font partie du message signé.
        $zip_url = $request->get_param( 'zip_url' );
        $sha256  = strtolower( trim( $request->get_param( 'sha256' ) ) );

        $auth = $this->authenticate_request( $request, $sha256 . '|' . $zip_url );
        if ( is_wp_error( $auth ) ) return $auth;

        if ( ! preg_match( '/^[a-f0-9]{64}$/', $sha256 ) ) {
            return new WP_Error( 'sha256_invalid', 'Empreinte sha256 invalide.', array( 'status' => 400 ) );
        }

        $parts = wp_parse_url( $zip_url );
        if ( empty( $parts['scheme'] ) || ! in_array( $parts['scheme'], array( 'http', 'https' ), true ) || empty( $parts['host'] ) ) {
            return new WP_Error( 'zip_url_invalid', 'URL du zip invalide.', array( 'status' => 400 ) );
        }

        // Allowlist facultative : l'URL et le sha256 sont déjà couverts par la signature Ed25519.
        $allowed_hosts = $this->get_allowed_zip_hosts();
        if ( ! empty( $allowed_hosts ) && ! in_array( strtolower( $parts['host'] ), $allowed_hosts, true ) ) {
            $this->log_event( 'zip_host_not_allowed:' . $parts['host'], $this->get_client_ip() );
            return new WP_Error( 'zip_host_not_allowed', 'Hôte du zip non autorisé.', array( 'status' => 403 ) );
        }

        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        require_once ABSPATH . 'wp-admin/includes/class-automatic-upgrader-skin.php';

        WP_Filesystem();
        @set_time_limit( 300 );

        $tmp = download_url( $zip_url, 300 );
        if ( is_wp_error( $tmp ) ) {
            return new WP_Error( 'zip_download_failed', $tmp->get_error_message(), array( 'status' => 502 ) );
        }

        if ( ! hash_equals( $sha256, hash_file( 'sha256', $tmp ) ) ) {
            @unlink( $tmp );
            return new WP_Error( 'zip_hash_mismatch', 'Empreinte du zip incorrecte.', array( 'status' => 400 ) );
        }

        // Le zip doit contenir un seul dossier racine (le plugin), sans traversal, avec un
        // fichier PHP principal portant un en-tête "Plugin Name".
        if ( ! class_exists( 'ZipArchive' ) ) {
            @unlink( $tmp );
            return new WP_Error( 'zip_unsupported', 'Extension PHP zip manquante.', array( 'status' => 500 ) );
        }
        $zip = new ZipArchive();
        if ( true !== $zip->open( $tmp ) ) {
            @unlink( $tmp );
            return new WP_Error( 'zip_invalid', 'Archive zip illisible.', array( 'status' => 400 ) );
        }
        $root_dir    = null;
        $has_main    = false;
        $zip_failure = null;
        for ( $i = 0; $i < $zip->numFiles; $i++ ) {
            $name = $zip->getNameIndex( $i );
            if ( false !== strpos( $name, '..' ) || '/' === substr( $name, 0, 1 ) || false !== strpos( $name, '\\' ) ) {
                $zip_failure = 'Chemin interdit dans le zip.';
                break;
            }
            // __MACOSX/ est ajouté par le Finder de macOS, il est ignoré
            if ( 0 === strpos( $name, '__MACOSX/' ) ) continue;

            $parts = explode( '/', $name, 2 );
            if ( ! isset( $parts[1] ) || ! preg_match( '#^[a-zA-Z0-9_\-]+$#', $parts[0] ) ) {
                $zip_failure = 'Le zip doit contenir un seul dossier racine (le plugin).';
                break;
            }
            if ( null === $root_dir ) $root_dir = $parts[0];
            if ( $parts[0] !== $root_dir ) {
                $zip_failure = 'Le zip doit contenir un seul dossier racine (le plugin).';
                break;
            }
            // Fichier PHP principal : directement dans le dossier racine, avec un en-tête Plugin Name
            if ( ! $has_main && preg_match( '#^[a-zA-Z0-9_\-]+\.php$#', $parts[1] ) ) {
                $head = $zip->getFromIndex( $i, 8192 );
                if ( false !== $head && preg_match( '/^[ \t\/*#@]*Plugin Name:/mi', $head ) ) $has_main = true;
            }
        }
        $zip->close();
        if ( null === $zip_failure && ( null === $root_dir || ! $has_main ) ) {
            $zip_failure = 'Aucun plugin WordPress valide dans le zip (en-tête "Plugin Name" introuvable).';
        }
        if ( null !== $zip_failure ) {
            @unlink( $tmp );
            return new WP_Error( 'zip_invalid_plugin', $zip_failure, array( 'status' => 400 ) );
        }

        // Plugin déjà présent ? (pour distinguer installation / mise à jour)
        wp_clean_plugins_cache( false );
        $old_path    = null;
        $old_version = null;
        foreach ( get_plugins() as $path => $info ) {
            if ( 0 === strpos( $path, $root_dir . '/' ) ) {
                $old_path    = $path;
                $old_version = $info['Version'];
                break;
            }
        }
        $was_active = null !== $old_path && is_plugin_active( $old_path );

        $upgrader = new Plugin_Upgrader( new Automatic_Upgrader_Skin() );
        $result   = $upgrader->install( $tmp, array( 'overwrite_package' => true ) );
        @unlink( $tmp );

        if ( is_wp_error( $result ) ) {
            return new WP_Error( 'install_failed', $result->get_error_message(), array( 'status' => 500 ) );
        }
        if ( ! $result ) {
            $skin_errors = $upgrader->skin->get_errors();
            $message = is_wp_error( $skin_errors ) && $skin_errors->has_errors() ? $skin_errors->get_error_message() : 'L\'installation a échoué.';
            return new WP_Error( 'install_failed', $message, array( 'status' => 500 ) );
        }

        wp_clean_plugins_cache( true );
        $plugin_path = $upgrader->plugin_info();
        if ( empty( $plugin_path ) ) {
            return new WP_Error( 'install_failed', 'Plugin installé mais fichier principal introuvable.', array( 'status' => 500 ) );
        }

        // Mise à jour : on conserve l'état d'activation d'avant. Nouvelle installation : activation.
        if ( ! is_plugin_active( $plugin_path ) && ( null === $old_path || $was_active ) ) {
            $activated = activate_plugin( $plugin_path );
            if ( is_wp_error( $activated ) ) {
                return new WP_Error( 'activation_failed', $activated->get_error_message(), array( 'status' => 500 ) );
            }
        }

        $plugins = get_plugins();
        $this->log_event( 'plugin_zip_installed:' . $plugin_path, $this->get_client_ip() );

        return rest_ensure_response( array(
            'success'     => true,
            'message'     => null === $old_path ? 'Plugin installé depuis le zip' : 'Plugin mis à jour depuis le zip',
            'plugin'      => $plugin_path,
            'installed'   => null === $old_path,
            'was_active'  => $was_active,
            'is_active'   => is_plugin_active( $plugin_path ),
            'old_version' => $old_version,
            'new_version' => isset( $plugins[ $plugin_path ] ) ? $plugins[ $plugin_path ]['Version'] : null,
        ));
    }

    private function get_allowed_zip_hosts() {
        $raw = defined( 'WEROCKET_ZIP_ALLOWED_HOSTS' ) ? WEROCKET_ZIP_ALLOWED_HOSTS : get_option( 'werocket_zip_allowed_hosts', '' );
        if ( empty( $raw ) ) return array();
        return array_filter( array_map( 'strtolower', array_map( 'trim', explode( ',', $raw ) ) ) );
    }

    // --- DATA GETTERS ---

    private function get_versions_info() {
        global $wp_version, $wpdb;
        return array( 'wordpress' => $wp_version, 'php' => PHP_VERSION, 'mysql' => $wpdb->db_version() );
    }

    private function get_plugins_info() {
        if ( ! function_exists( 'get_plugins' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin.php'; }
        $all_plugins = get_plugins();
        $active_plugins = get_option( 'active_plugins', array() );
        $data = array();

        foreach ( $all_plugins as $path => $info ) {
            $plugin_slug = dirname( $path );
            if ( '.' === $plugin_slug ) { $plugin_slug = basename( $path, '.php' ); }

            $data[] = array(
                'name' => $info['Name'],
                'version' => $info['Version'],
                'slug' => $plugin_slug,
                'path' => $path, // AJOUT IMPORTANT : on renvoie le chemin complet pour pouvoir cibler la mise à jour plus tard
                'author' => isset($info['Author']) ? $info['Author'] : '',
                'is_active' => in_array( $path, $active_plugins, true ),
                'update_available' => $this->check_update( $path )
            );
        }
        return $data;
    }

    private function check_update( $path ) {
        $updates = get_site_transient( 'update_plugins' );
        if ( isset( $updates->response[ $path ] ) ) {
            return array( 'available' => true, 'new_version' => $updates->response[ $path ]->new_version );
        }
        return array( 'available' => false );
    }

    private function get_theme_info() {
        $theme = wp_get_theme();
        return array(
            'name' => $theme->get('Name'),
            'version' => $theme->get('Version'),
            'author' => $theme->get('Author')
        );
    }

    // Tous les thèmes installés (pas seulement l'actif) — pour repérer les thèmes par défaut
    // ajoutés automatiquement par WordPress à chaque mise à jour du core, à nettoyer si inutiles.
    private function get_all_themes_info() {
        $all_themes = wp_get_themes();
        $active_stylesheet = get_stylesheet();
        $active_theme = wp_get_theme();
        $active_template = $active_theme->get( 'Template' ); // thème parent utilisé par l'actif, si enfant

        $data = array();
        foreach ( $all_themes as $slug => $theme ) {
            $data[] = array(
                'slug'       => $slug,
                'name'       => $theme->get( 'Name' ),
                'version'    => $theme->get( 'Version' ),
                'author'     => $theme->get( 'Author' ),
                'is_active'  => ( $slug === $active_stylesheet ),
                // Empêche la suppression accidentelle d'un thème parent encore utilisé par l'actif.
                'is_parent_of_active' => ( ! empty( $active_template ) && $slug === $active_template ),
            );
        }
        return $data;
    }

    private function get_server_info() {
        return array(
            'software' => isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( $_SERVER['SERVER_SOFTWARE'] ) : 'Unknown',
            'php_memory' => ini_get( 'memory_limit' ),
            'wp_memory' => WP_MEMORY_LIMIT,
            'upload_max' => ini_get( 'upload_max_filesize' ),
            'post_max' => ini_get( 'post_max_size' )
        );
    }

    // Statut des licences de plugins premium connus. On ne renvoie JAMAIS la clé de
    // licence brute ni les infos client (email, etc.) — seulement le strict nécessaire
    // pour savoir si la licence est valide et quand elle expire.
    // Extensible : ajouter une entrée par plugin premium à surveiller.
    private function get_license_info() {
        $licenses = array();

        $breakdance = $this->get_breakdance_license_status();
        if ( null !== $breakdance ) {
            $licenses['breakdance'] = $breakdance;
        }

        return $licenses;
    }

    // Breakdance stocke sa licence via le système EDD (Easy Digital Downloads) Software
    // Licensing dans l'option 'breakdance_license_key_validity_info', en JSON stringifié.
    // Cette option disparaît entièrement quand la licence est désactivée (pas juste modifiée) —
    // on ne renvoie donc PAS null dans ce cas : Breakdance est présent, mais sans info exploitable,
    // ce qui doit être signalé ("a_verifier") plutôt que de disparaître silencieusement du rapport.
    private function get_breakdance_license_status() {
        if ( ! $this->is_breakdance_active() ) return null; // Breakdance absent : rien à signaler

        $plugin_version = $this->get_breakdance_plugin_version();

        $raw = get_option( 'breakdance_license_key_validity_info' );
        $decoded = ( is_string( $raw ) && ! empty( $raw ) ) ? json_decode( $raw, true ) : null;
        $edd = is_array( $decoded ) ? ( $decoded['edd_key_info'] ?? null ) : null;

        if ( empty( $edd ) ) {
            return array(
                'status'         => 'a_verifier',
                'valid'          => null,
                'item'           => null,
                'expires'        => null,
                'plugin_version' => $plugin_version,
            );
        }

        // Même tolérance que Breakdance applique lui-même (LicenseKeyManager::
        // isLicenseValidityStatusEligibleForProMode) : une licence "expired" reste
        // considérée fonctionnelle si elle a déjà été payée une fois — sinon on
        // remonterait une fausse alerte "invalide" pour un site qui marche très bien.
        $license = $edd['license'] ?? '';
        $is_ok = ( 'valid' === $license )
            || ( 'expired' === $license && ! empty( $edd['has_license_been_paid_for'] ) );

        return array(
            'status'         => $is_ok ? 'ok' : 'invalide',
            'valid'          => $is_ok,
            'item'           => $edd['item_name'] ?? null,
            'expires'        => $edd['expires'] ?? null,
            'plugin_version' => $plugin_version,
        );
    }

    // Version du plugin Breakdance lui-même — utile pour repérer les installs GPL/piratées,
    // qui restent typiquement bloquées sur une vieille version (leur système de mise à jour
    // dépend souvent du même mécanisme de licence, patché et donc non fonctionnel).
    private function get_breakdance_plugin_version() {
        if ( ! function_exists( 'get_plugin_data' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $path = WP_PLUGIN_DIR . '/breakdance/plugin.php';
        if ( ! file_exists( $path ) ) return null;

        $data = get_plugin_data( $path, false, false );
        return $data['Version'] ?? null;
    }

    private function is_breakdance_active() {
        if ( ! function_exists( 'is_plugin_active' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        return is_plugin_active( 'breakdance/plugin.php' );
    }
}

// Init & Activation
add_action( 'plugins_loaded', function() { new WeRocket_Agent(); } );

register_activation_hook( __FILE__, function() {
    flush_rewrite_rules();
});

register_deactivation_hook( __FILE__, function() {
    global $wpdb;
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_werocket_rate_limit_%'" );
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_timeout_werocket_rate_limit_%'" );
    flush_rewrite_rules();
});

// ============================================================================
// SYSTÈME DE MISE À JOUR PRIVÉ (GitHub via Plugin Update Checker)
// ============================================================================

require_once __DIR__ . '/lib/plugin-update-checker/plugin-update-checker.php';

$myUpdateChecker = PucFactory::buildUpdateChecker(
    'https://github.com/werocket-dev/werocket-agent',
    __FILE__,
    'werocket-agent'
);

if ( defined( 'WEROCKET_GITHUB_TOKEN' ) && ! empty( WEROCKET_GITHUB_TOKEN ) ) {
    $myUpdateChecker->setAuthentication( WEROCKET_GITHUB_TOKEN );
}

$myUpdateChecker->getVcsApi()->enableReleaseAssets();

if ( defined( 'WEROCKET_BETA_TESTER' ) && WEROCKET_BETA_TESTER ) {
    $myUpdateChecker->setBranch( 'main' );
}

add_filter( 'auto_update_plugin', function ( $update, $item ) {
    if ( isset( $item->slug ) && 'werocket-agent' === $item->slug ) {
        return true;
    }
    return $update;
}, 10, 2 );
