<?php
/**
 * Plugin Name:       Quantum AI Safeguard Site Hardening
 * Plugin URI:        https://quantum-ai-safeguard.com/start#wordpress
 * Description:       Basic hardening with one click: security headers, hiding version numbers, disabling XML-RPC, blocking user enumeration and an optional security.txt. No external requests unless you add a connection key for our monitoring service.
 * Version:           0.3.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Quantum AI Safeguard
 * Author URI:        https://quantum-ai-safeguard.com
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       quantum-ai-safeguard-lite
 *
 * @package Quantum_AI_Safeguard_Lite
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Main plugin class. Everything is static so that the pure helpers can be tested without WordPress.
 */
final class Quantum_AI_Safeguard_Lite {

	const OPTION = 'quantum_ai_safeguard_lite_options';

	/** Option name used by version 0.1.x (migrated once on load). */
	const LEGACY_OPTION = 'qas_lite_options';

	const SETTINGS_GROUP = 'quantum_ai_safeguard_lite';

	const PAGE_SLUG = 'quantum-ai-safeguard-lite';

	const VERSION = '0.3.0';

	/** Connection key for the optional monitoring service (stored separately, not autoloaded). */
	const LINK_KEY_OPTION = 'quantum_ai_safeguard_lite_link_key';

	/** Cached response from the monitoring service (1 hour). */
	const STATUS_TRANSIENT = 'quantum_ai_safeguard_lite_status';

	/** Read-only endpoint of the monitoring service. Called only when a connection key has been saved. */
	const STATUS_ENDPOINT = 'https://zgrgomcurdyctkdtatci.supabase.co/functions/v1/site-status';

	/**
	 * Defaults: enable only what is safe and unlikely to break a site.
	 *
	 * @return array<string, int|string>
	 */
	public static function defaults(): array {
		return array(
			'headers'         => 1, // nosniff / SAMEORIGIN / Referrer-Policy / Permissions-Policy.
			'hsts'            => 0, // Only for sites that are fully on HTTPS (off by default).
			'hide_versions'   => 1, // Hide WordPress and PHP version numbers.
			'disable_xmlrpc'  => 1, // XML-RPC is often used for password guessing.
			'block_user_enum' => 1, // Block ?author= and REST API user listing for visitors.
			'security_txt'    => 0, // Serve /.well-known/security.txt.
			'contact_url'     => '',
			'verify_token'    => '', // Optional site-ownership string for the Quantum AI Safeguard monitoring service.
		);
	}

	/**
	 * Saved options merged with the defaults.
	 *
	 * @return array<string, int|string>
	 */
	public static function options(): array {
		$saved = get_option( self::OPTION, array() );
		return array_merge( self::defaults(), is_array( $saved ) ? $saved : array() );
	}

	/** Copy settings saved by version 0.1.x to the new option name. */
	public static function migrate_legacy_option(): void {
		$legacy = get_option( self::LEGACY_OPTION, null );
		if ( null === $legacy ) {
			return;
		}
		if ( false === get_option( self::OPTION, false ) && is_array( $legacy ) ) {
			update_option( self::OPTION, self::sanitize( $legacy ) );
		}
		delete_option( self::LEGACY_OPTION );
	}

	/** Register hooks according to the saved options. */
	public static function boot(): void {
		self::migrate_legacy_option();
		$o = self::options();
		if ( $o['headers'] || $o['hsts'] || $o['hide_versions'] ) {
			add_action( 'send_headers', array( __CLASS__, 'send_security_headers' ) );
		}
		if ( $o['hide_versions'] ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( __CLASS__, 'strip_core_version' ), 9999 );
			add_filter( 'script_loader_src', array( __CLASS__, 'strip_core_version' ), 9999 );
		}
		if ( $o['disable_xmlrpc'] ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'wp_headers', array( __CLASS__, 'remove_pingback_header' ) );
			add_filter( 'xmlrpc_methods', '__return_empty_array' );
		}
		if ( $o['block_user_enum'] ) {
			add_action( 'template_redirect', array( __CLASS__, 'block_author_query' ) );
			add_filter( 'rest_endpoints', array( __CLASS__, 'hide_user_endpoints' ) );
		}
		if ( $o['security_txt'] || '' !== $o['verify_token'] ) {
			add_action( 'init', array( __CLASS__, 'serve_well_known' ), 1 );
		}
		if ( '' !== $o['verify_token'] ) {
			add_action( 'wp_head', array( __CLASS__, 'print_verification_meta' ), 1 );
		}
		if ( is_admin() ) {
			add_action( 'admin_menu', array( __CLASS__, 'admin_menu' ) );
			add_action( 'admin_init', array( __CLASS__, 'register_settings' ) );
			add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), array( __CLASS__, 'action_links' ) );
			add_action( 'admin_post_qasl_link_save', array( __CLASS__, 'handle_link_save' ) );
			add_action( 'admin_post_qasl_link_remove', array( __CLASS__, 'handle_link_remove' ) );
			add_action( 'admin_post_qasl_link_refresh', array( __CLASS__, 'handle_link_refresh' ) );
		}
	}

	/**
	 * Headers to send (separated for testing).
	 *
	 * @param array<string, int|string> $o      Options.
	 * @param bool                      $is_ssl Whether the request is over HTTPS.
	 * @return array<string, string>
	 */
	public static function header_list( array $o, bool $is_ssl ): array {
		$h = array();
		if ( $o['headers'] ) {
			$h['X-Content-Type-Options'] = 'nosniff';
			$h['X-Frame-Options']        = 'SAMEORIGIN';
			$h['Referrer-Policy']        = 'strict-origin-when-cross-origin';
			$h['Permissions-Policy']     = 'camera=(), microphone=(), geolocation=(), usb=()';
		}
		if ( $o['hsts'] && $is_ssl ) {
			$h['Strict-Transport-Security'] = 'max-age=31536000';
		}
		return $h;
	}

	/** Send the security headers. */
	public static function send_security_headers(): void {
		if ( headers_sent() ) {
			return;
		}
		$o = self::options();
		foreach ( self::header_list( $o, is_ssl() ) as $name => $value ) {
			header( $name . ': ' . $value );
		}
		if ( $o['hide_versions'] && function_exists( 'header_remove' ) ) {
			header_remove( 'X-Powered-By' );
		}
	}

	/**
	 * Remove ?ver= only when it equals the WordPress core version (theme and plugin versions are kept).
	 *
	 * @param mixed $src Asset URL.
	 * @return mixed
	 */
	public static function strip_core_version( $src ) {
		if ( ! is_string( $src ) || false === strpos( $src, 'ver=' ) ) {
			return $src;
		}
		$wp_version = get_bloginfo( 'version' );
		if ( $wp_version && preg_match( '/[?&]ver=' . preg_quote( $wp_version, '/' ) . '(&|$)/', $src ) ) {
			return remove_query_arg( 'ver', $src );
		}
		return $src;
	}

	/**
	 * Remove the X-Pingback header.
	 *
	 * @param array<string, string> $headers Response headers.
	 * @return array<string, string>
	 */
	public static function remove_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/** Redirect ?author= requests from visitors to the home page. */
	public static function block_author_query(): void {
		// Only the presence of the parameter is checked; its value is never used. No form is processed, so no nonce applies.
		if ( ! is_user_logged_in() && isset( $_GET['author'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	/**
	 * Hide the users endpoints of the REST API from visitors.
	 *
	 * @param array<string, mixed> $endpoints REST endpoints.
	 * @return array<string, mixed>
	 */
	public static function hide_user_endpoints( $endpoints ) {
		if ( is_user_logged_in() ) {
			return $endpoints;
		}
		foreach ( array_keys( $endpoints ) as $route ) {
			if ( preg_match( '#^/wp/v2/users(/|$)#', $route ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	/**
	 * Body of security.txt (RFC 9116). Expires one year from now.
	 *
	 * @param string $contact_url Contact URL.
	 * @param int    $now         Current Unix time.
	 */
	public static function security_txt_body( string $contact_url, int $now ): string {
		$expires = gmdate( 'Y-m-d\TH:i:s\Z', $now + 365 * 24 * 3600 );
		return "Contact: {$contact_url}\nExpires: {$expires}\nPreferred-Languages: ja, en\n";
	}

	/**
	 * Keep only letters, digits, hyphens and underscores (max 64 characters).
	 *
	 * @param string $token Raw token.
	 */
	public static function clean_token( string $token ): string {
		return substr( (string) preg_replace( '/[^A-Za-z0-9_-]/', '', $token ), 0, 64 );
	}

	/**
	 * Path part of the current request URL.
	 *
	 * @param string $request_uri Unslashed REQUEST_URI.
	 */
	public static function request_path( string $request_uri ): string {
		$path = wp_parse_url( $request_uri, PHP_URL_PATH );
		return is_string( $path ) ? $path : '';
	}

	/** Serve /.well-known/security.txt and the optional ownership file as plain text. */
	public static function serve_well_known(): void {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$path = self::request_path( $uri );
		$o    = self::options();
		if ( '/.well-known/security.txt' === $path && $o['security_txt'] ) {
			$contact = esc_url_raw( (string) $o['contact_url'] );
			if ( '' === $contact ) {
				return;
			}
			header( 'Content-Type: text/plain; charset=utf-8' );
			// Plain-text response (not HTML). The only variable part is a URL already sanitized with esc_url_raw().
			echo self::security_txt_body( $contact, time() ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			exit;
		}
		if ( '/.well-known/qas-verification.txt' === $path && '' !== $o['verify_token'] ) {
			header( 'Content-Type: text/plain; charset=utf-8' );
			echo esc_html( self::clean_token( (string) $o['verify_token'] ) );
			exit;
		}
	}

	/** Print the ownership meta tag. */
	public static function print_verification_meta(): void {
		$o     = self::options();
		$token = self::clean_token( (string) $o['verify_token'] );
		if ( '' !== $token ) {
			echo '<meta name="qas-site-verification" content="' . esc_attr( $token ) . '" />' . "\n";
		}
	}

	/* ---------------- Optional connection to the monitoring service ---------------- */

	/** Whether a string is a well-formed connection key (qas_wp_ + 48 hex characters). */
	public static function valid_link_key( string $key ): bool {
		return 1 === preg_match( '/^qas_wp_[0-9a-f]{48}$/', $key );
	}

	/** The saved connection key, or an empty string. */
	public static function link_key(): string {
		$k = get_option( self::LINK_KEY_OPTION, '' );
		return is_string( $k ) && self::valid_link_key( $k ) ? $k : '';
	}

	/** Request URL for the status endpoint. */
	public static function status_url( string $home, string $version ): string {
		return self::STATUS_ENDPOINT . '?site=' . rawurlencode( $home ) . '&v=' . rawurlencode( $version );
	}

	/**
	 * Turn an HTTP response from the service into a small, validated array.
	 *
	 * @param int    $code HTTP status code (0 when the request failed).
	 * @param string $body Response body.
	 * @return array{ok: bool, error: string, data: array<string, mixed>}
	 */
	public static function parse_status_response( int $code, string $body ): array {
		$j = json_decode( $body, true );
		if ( 200 !== $code ) {
			$err = is_array( $j ) && isset( $j['error'] ) && is_string( $j['error'] ) && preg_match( '/^[a-z_]{3,30}$/', $j['error'] ) ? $j['error'] : ( 0 === $code ? 'network' : 'unexpected' );
			return array( 'ok' => false, 'error' => $err, 'data' => array() );
		}
		if ( ! is_array( $j ) || ! isset( $j['monitor'] ) || ! is_array( $j['monitor'] ) ) {
			return array( 'ok' => false, 'error' => 'unexpected', 'data' => array() );
		}
		$m    = $j['monitor'];
		$data = array(
			'site'           => isset( $j['site'] ) ? (string) $j['site'] : '',
			'plan'           => isset( $j['plan'] ) ? (string) $j['plan'] : '',
			'status'         => isset( $m['status'] ) && in_array( $m['status'], array( 'up', 'down', 'unknown' ), true ) ? $m['status'] : 'unknown',
			'last_checked'   => isset( $m['lastCheckedAt'] ) ? (string) $m['lastCheckedAt'] : '',
			'cert_not_after' => isset( $m['certNotAfter'] ) ? (string) $m['certNotAfter'] : '',
			'uptime7d'       => isset( $m['uptime7d'] ) && is_numeric( $m['uptime7d'] ) ? (float) $m['uptime7d'] : null,
			'events'         => array(),
			'scan'           => null,
		);
		if ( isset( $m['events'] ) && is_array( $m['events'] ) ) {
			foreach ( array_slice( $m['events'], 0, 5 ) as $e ) {
				if ( is_array( $e ) && isset( $e['kind'], $e['at'] ) ) {
					$data['events'][] = array( 'kind' => (string) $e['kind'], 'at' => (string) $e['at'] );
				}
			}
		}
		if ( isset( $j['scan'] ) && is_array( $j['scan'] ) && isset( $j['scan']['score'] ) ) {
			$top = array();
			if ( isset( $j['scan']['top'] ) && is_array( $j['scan']['top'] ) ) {
				foreach ( array_slice( $j['scan']['top'], 0, 5 ) as $t ) {
					if ( is_array( $t ) && isset( $t['title'] ) ) {
						$top[] = array( 'title' => (string) $t['title'], 'status' => isset( $t['status'] ) ? (string) $t['status'] : '' );
					}
				}
			}
			$data['scan'] = array(
				'score'      => (int) $j['scan']['score'],
				'grade'      => isset( $j['scan']['grade'] ) ? substr( (string) $j['scan']['grade'], 0, 1 ) : '',
				'scanned_at' => isset( $j['scan']['scannedAt'] ) ? (string) $j['scan']['scannedAt'] : '',
				'top'        => $top,
			);
		}
		return array( 'ok' => true, 'error' => '', 'data' => $data );
	}

	/**
	 * Status from the service. Makes no request when no connection key is saved.
	 *
	 * @param bool $force Skip the 1-hour cache.
	 * @return array{ok: bool, error: string, data: array<string, mixed>}|null Null when not connected.
	 */
	public static function fetch_status( bool $force = false ): ?array {
		$key = self::link_key();
		if ( '' === $key ) {
			return null;
		}
		if ( ! $force ) {
			$cached = get_transient( self::STATUS_TRANSIENT );
			if ( is_array( $cached ) ) {
				return $cached;
			}
		}
		$res    = wp_remote_get(
			self::status_url( home_url( '/' ), self::VERSION ),
			array(
				'timeout' => 10,
				'headers' => array( 'Authorization' => 'Bearer ' . $key ),
			)
		);
		$result = is_wp_error( $res )
			? self::parse_status_response( 0, '' )
			: self::parse_status_response( (int) wp_remote_retrieve_response_code( $res ), (string) wp_remote_retrieve_body( $res ) );
		set_transient( self::STATUS_TRANSIENT, $result, $result['ok'] ? HOUR_IN_SECONDS : 10 * MINUTE_IN_SECONDS );
		return $result;
	}

	/** Common checks for the connection actions (capability and nonce). */
	private static function guard_link_action( string $action ): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'quantum-ai-safeguard-lite' ) );
		}
		check_admin_referer( $action );
	}

	/** Back to the settings page with a short result code. */
	private static function back( string $result ): void {
		wp_safe_redirect( add_query_arg( 'qasl', $result, admin_url( 'options-general.php?page=' . self::PAGE_SLUG ) ) . '#qasl-link' );
		exit;
	}

	/** Save the connection key. */
	public static function handle_link_save(): void {
		self::guard_link_action( 'qasl_link_save' );
		$key = isset( $_POST['qasl_link_key'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['qasl_link_key'] ) ) ) : '';
		if ( ! self::valid_link_key( $key ) ) {
			self::back( 'invalid' );
		}
		update_option( self::LINK_KEY_OPTION, $key, false );
		delete_transient( self::STATUS_TRANSIENT );
		self::back( 'saved' );
	}

	/** Remove the connection key (stops all requests to the service). */
	public static function handle_link_remove(): void {
		self::guard_link_action( 'qasl_link_remove' );
		delete_option( self::LINK_KEY_OPTION );
		delete_transient( self::STATUS_TRANSIENT );
		self::back( 'removed' );
	}

	/** Refresh the cached status. */
	public static function handle_link_refresh(): void {
		self::guard_link_action( 'qasl_link_refresh' );
		delete_transient( self::STATUS_TRANSIENT );
		self::back( 'refreshed' );
	}

	/** Format an ISO 8601 date in the site's date and time format. */
	private static function when( string $iso ): string {
		$t = '' === $iso ? false : strtotime( $iso );
		return false === $t ? '—' : wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $t );
	}

	/** Render the connection section of the settings page. */
	private static function render_link_section(): void {
		$key    = self::link_key();
		$notice = isset( $_GET['qasl'] ) ? sanitize_key( wp_unslash( $_GET['qasl'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$notes  = array(
			'saved'     => __( 'The connection key was saved.', 'quantum-ai-safeguard-lite' ),
			'invalid'   => __( 'That does not look like a connection key. Copy it again from My page (it starts with qas_wp_).', 'quantum-ai-safeguard-lite' ),
			'removed'   => __( 'Disconnected. The plugin no longer contacts the service.', 'quantum-ai-safeguard-lite' ),
			'refreshed' => __( 'Updated.', 'quantum-ai-safeguard-lite' ),
		);
		echo '<div id="qasl-link" class="card" style="max-width:720px">';
		echo '<h2 class="title">' . esc_html__( 'Connect to website monitoring (optional)', 'quantum-ai-safeguard-lite' ) . '</h2>';
		if ( isset( $notes[ $notice ] ) ) {
			echo '<div class="notice notice-' . ( 'invalid' === $notice ? 'error' : 'success' ) . ' inline"><p>' . esc_html( $notes[ $notice ] ) . '</p></div>';
		}
		if ( '' === $key ) {
			echo '<p>' . esc_html__( 'If you use the Quantum AI Safeguard website monitoring service (including the 30-day free trial), paste the connection key from My page to see the monitoring status and the daily external scan here. Until you add a key, this plugin makes no external requests.', 'quantum-ai-safeguard-lite' ) . '</p>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			wp_nonce_field( 'qasl_link_save' );
			echo '<input type="hidden" name="action" value="qasl_link_save" />';
			echo '<p><label for="qasl-link-key">' . esc_html__( 'Connection key', 'quantum-ai-safeguard-lite' ) . '</label><br />';
			echo '<input id="qasl-link-key" name="qasl_link_key" type="password" class="regular-text" autocomplete="off" spellcheck="false" placeholder="qas_wp_..." /></p>';
			submit_button( __( 'Save key', 'quantum-ai-safeguard-lite' ), 'primary', 'submit', false );
			echo '</form>';
			printf(
				'<p><a href="%1$s" target="_blank" rel="noopener noreferrer">%2$s</a></p>',
				esc_url( 'https://quantum-ai-safeguard.com/services/web-security/monitoring' ),
				esc_html__( 'About website monitoring and the free trial (opens a new tab)', 'quantum-ai-safeguard-lite' )
			);
			echo '</div>';
			return;
		}

		/* translators: %s: first characters of the connection key */
		echo '<p>' . esc_html( sprintf( __( 'Connected with key %s…', 'quantum-ai-safeguard-lite' ), substr( $key, 0, 12 ) ) ) . '</p>';
		$r = self::fetch_status();
		if ( is_array( $r ) && ! $r['ok'] ) {
			$errors = array(
				'invalid_key'       => __( 'The key is not valid. It may have been regenerated or deleted on My page. Paste the current key.', 'quantum-ai-safeguard-lite' ),
				'site_mismatch'     => __( 'This key belongs to a different site. Issue a key for this site on My page.', 'quantum-ai-safeguard-lite' ),
				'site_not_verified' => __( 'Ownership of this site has not been confirmed yet. Confirm it on My page.', 'quantum-ai-safeguard-lite' ),
				'plan_inactive'     => __( 'The free trial or plan has ended. Results will show again once a plan is active.', 'quantum-ai-safeguard-lite' ),
				'rate_limited'      => __( 'Too many requests. Please try again later.', 'quantum-ai-safeguard-lite' ),
			);
			$msg = $errors[ $r['error'] ] ?? __( 'Could not reach the service. Please try again later.', 'quantum-ai-safeguard-lite' );
			echo '<div class="notice notice-warning inline"><p>' . esc_html( $msg ) . '</p></div>';
		} elseif ( is_array( $r ) ) {
			$d      = $r['data'];
			$labels = array(
				'up'      => __( 'Up', 'quantum-ai-safeguard-lite' ),
				'down'    => __( 'Down', 'quantum-ai-safeguard-lite' ),
				'unknown' => __( 'Not checked yet', 'quantum-ai-safeguard-lite' ),
			);
			echo '<table class="widefat striped" style="margin:8px 0"><tbody>';
			printf( '<tr><th scope="row">%1$s</th><td><strong>%2$s</strong></td></tr>', esc_html__( 'Status', 'quantum-ai-safeguard-lite' ), esc_html( $labels[ $d['status'] ] ) );
			printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html__( 'Last checked', 'quantum-ai-safeguard-lite' ), esc_html( self::when( $d['last_checked'] ) ) );
			printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html__( 'Uptime (7 days)', 'quantum-ai-safeguard-lite' ), null === $d['uptime7d'] ? '—' : esc_html( number_format_i18n( $d['uptime7d'], 2 ) . '%' ) );
			printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html__( 'Certificate expires', 'quantum-ai-safeguard-lite' ), esc_html( self::when( $d['cert_not_after'] ) ) );
			echo '</tbody></table>';
			if ( is_array( $d['scan'] ) ) {
				/* translators: 1: score out of 100, 2: grade letter, 3: date and time of the scan */
				echo '<h3>' . esc_html__( 'Daily external scan (43 checks)', 'quantum-ai-safeguard-lite' ) . '</h3><p>' . esc_html( sprintf( __( 'Score %1$d (%2$s), scanned %3$s', 'quantum-ai-safeguard-lite' ), $d['scan']['score'], $d['scan']['grade'], self::when( $d['scan']['scanned_at'] ) ) ) . '</p>';
				if ( ! empty( $d['scan']['top'] ) ) {
					echo '<p><strong>' . esc_html__( 'Worth fixing', 'quantum-ai-safeguard-lite' ) . '</strong></p><ul style="list-style:disc;padding-left:20px">';
					foreach ( $d['scan']['top'] as $t ) {
						echo '<li>' . esc_html( $t['title'] ) . '</li>';
					}
					echo '</ul>';
				}
			} else {
				echo '<p>' . esc_html__( 'The first daily scan will appear the morning after the key is issued.', 'quantum-ai-safeguard-lite' ) . '</p>';
			}
		}
		echo '<p style="display:flex;gap:8px;flex-wrap:wrap">';
		foreach ( array( 'qasl_link_refresh' => __( 'Refresh now', 'quantum-ai-safeguard-lite' ), 'qasl_link_remove' => __( 'Disconnect', 'quantum-ai-safeguard-lite' ) ) as $action => $label ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline">';
			wp_nonce_field( $action );
			echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '" />';
			submit_button( $label, 'qasl_link_refresh' === $action ? 'secondary' : 'link-delete', 'submit', false );
			echo '</form>';
		}
		echo '</p>';
		printf(
			'<p><a href="%1$s" target="_blank" rel="noopener noreferrer">%2$s</a></p>',
			esc_url( 'https://quantum-ai-safeguard.com/account' ),
			esc_html__( 'Open My page for details (opens a new tab)', 'quantum-ai-safeguard-lite' )
		);
		echo '</div>';
	}

	/* ---------------- Settings screen (Settings > Quantum AI Safeguard) ---------------- */

	/** Add the settings page. */
	public static function admin_menu(): void {
		add_options_page(
			__( 'Quantum AI Safeguard Site Hardening', 'quantum-ai-safeguard-lite' ),
			__( 'Quantum AI Safeguard', 'quantum-ai-safeguard-lite' ),
			'manage_options',
			self::PAGE_SLUG,
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Add a "Settings" link on the Plugins screen.
	 *
	 * @param array<int|string, string> $links Action links.
	 * @return array<int|string, string>
	 */
	public static function action_links( $links ) {
		$url = admin_url( 'options-general.php?page=' . self::PAGE_SLUG );
		array_unshift( $links, '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Settings', 'quantum-ai-safeguard-lite' ) . '</a>' );
		return $links;
	}

	/** Register the option and its sanitizer. */
	public static function register_settings(): void {
		register_setting(
			self::SETTINGS_GROUP,
			self::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( __CLASS__, 'sanitize' ),
				'default'           => self::defaults(),
			)
		);
	}

	/**
	 * Sanitize submitted settings.
	 *
	 * @param mixed $in Submitted value.
	 * @return array<string, int|string>
	 */
	public static function sanitize( $in ): array {
		$in  = is_array( $in ) ? $in : array();
		$out = self::defaults();
		foreach ( array( 'headers', 'hsts', 'hide_versions', 'disable_xmlrpc', 'block_user_enum', 'security_txt' ) as $k ) {
			$out[ $k ] = empty( $in[ $k ] ) ? 0 : 1;
		}
		$out['contact_url']  = isset( $in['contact_url'] ) ? esc_url_raw( trim( (string) $in['contact_url'] ) ) : '';
		$out['verify_token'] = isset( $in['verify_token'] ) ? self::clean_token( (string) $in['verify_token'] ) : '';
		return $out;
	}

	/** Render the settings page. */
	public static function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$o    = self::options();
		$rows = array(
			'headers'         => array( __( 'Send basic security headers', 'quantum-ai-safeguard-lite' ), __( 'MIME sniffing protection, limits on embedding by other sites, a referrer policy and a permissions policy.', 'quantum-ai-safeguard-lite' ) ),
			'hsts'            => array( __( 'HSTS (always open the site over HTTPS)', 'quantum-ai-safeguard-lite' ), __( 'Turn this on only after confirming that the whole site works over HTTPS.', 'quantum-ai-safeguard-lite' ) ),
			'hide_versions'   => array( __( 'Hide WordPress and PHP version numbers', 'quantum-ai-safeguard-lite' ), __( 'Avoids giving attackers hints about which known weaknesses to try.', 'quantum-ai-safeguard-lite' ) ),
			'disable_xmlrpc'  => array( __( 'Disable XML-RPC', 'quantum-ai-safeguard-lite' ), __( 'A common entry point for password guessing. Safe to disable unless you post from a mobile app or an external tool that uses it.', 'quantum-ai-safeguard-lite' ) ),
			'block_user_enum' => array( __( 'Block user enumeration', 'quantum-ai-safeguard-lite' ), __( 'Stops visitors from listing user names through ?author= and the REST API.', 'quantum-ai-safeguard-lite' ) ),
			'security_txt'    => array( __( 'Publish security.txt', 'quantum-ai-safeguard-lite' ), __( 'Tells people who find a weakness how to contact you. Requires the contact URL below.', 'quantum-ai-safeguard-lite' ) ),
		);
		echo '<div class="wrap"><h1>' . esc_html__( 'Quantum AI Safeguard Site Hardening', 'quantum-ai-safeguard-lite' ) . '</h1>';
		echo '<p>' . esc_html__( 'The recommended settings were applied when you activated the plugin. Change only what you need. This plugin collects no data, and makes no external requests unless you connect it to our monitoring service below.', 'quantum-ai-safeguard-lite' ) . '</p>';
		echo '<form method="post" action="options.php">';
		settings_fields( self::SETTINGS_GROUP );
		echo '<table class="form-table" role="presentation">';
		foreach ( $rows as $k => $r ) {
			printf(
				'<tr><th scope="row">%1$s</th><td><label><input type="checkbox" name="%2$s[%3$s]" value="1" %4$s /> %5$s</label><p class="description">%6$s</p></td></tr>',
				esc_html( $r[0] ),
				esc_attr( self::OPTION ),
				esc_attr( $k ),
				checked( 1, (int) $o[ $k ], false ),
				esc_html__( 'Enable', 'quantum-ai-safeguard-lite' ),
				esc_html( $r[1] )
			);
		}
		printf(
			'<tr><th scope="row"><label for="qasl-contact-url">%1$s</label></th><td><input id="qasl-contact-url" type="url" class="regular-text" name="%2$s[contact_url]" value="%3$s" placeholder="https://example.com/contact" /></td></tr>',
			esc_html__( 'Contact URL (for security.txt)', 'quantum-ai-safeguard-lite' ),
			esc_attr( self::OPTION ),
			esc_url( (string) $o['contact_url'] )
		);
		printf(
			'<tr><th scope="row"><label for="qasl-verify-token">%1$s</label></th><td><input id="qasl-verify-token" type="text" class="regular-text" name="%2$s[verify_token]" value="%3$s" /><p class="description">%4$s</p></td></tr>',
			esc_html__( 'Monitoring verification string (optional)', 'quantum-ai-safeguard-lite' ),
			esc_attr( self::OPTION ),
			esc_attr( (string) $o['verify_token'] ),
			esc_html__( 'Only if you signed up for website monitoring by Quantum AI Safeguard: paste the string we sent you. The plugin itself sends nothing.', 'quantum-ai-safeguard-lite' )
		);
		echo '</table>';
		submit_button( __( 'Save Changes', 'quantum-ai-safeguard-lite' ) );
		echo '</form>';
		self::render_link_section();
		// Plain links on the plugin's own settings page only (no admin notices, no tracking parameters, nothing is sent).
		printf(
			'<div class="card" style="max-width:720px"><h2 class="title">%1$s</h2><p>%2$s</p><p><a class="button button-secondary" href="%3$s" target="_blank" rel="noopener noreferrer">%4$s</a></p><p>%5$s <a href="%6$s" target="_blank" rel="noopener noreferrer">%7$s</a></p></div>',
			esc_html__( 'Check your site from the outside', 'quantum-ai-safeguard-lite' ),
			esc_html__( 'See what attackers can see: HTTPS, certificates, security headers and exposed version numbers. Free, no sign-up, about 30 seconds.', 'quantum-ai-safeguard-lite' ),
			esc_url( 'https://quantum-ai-safeguard.com/check' ),
			esc_html__( 'Run the free check (opens a new tab)', 'quantum-ai-safeguard-lite' ),
			esc_html__( 'Website monitoring, emergency response for PHP vulnerabilities and AI-based protection are available from Quantum AI Safeguard.', 'quantum-ai-safeguard-lite' ),
			esc_url( 'https://quantum-ai-safeguard.com/services' ),
			esc_html__( 'See the services (opens a new tab)', 'quantum-ai-safeguard-lite' )
		);
		echo '</div>';
	}
}

add_action( 'plugins_loaded', array( 'Quantum_AI_Safeguard_Lite', 'boot' ) );
