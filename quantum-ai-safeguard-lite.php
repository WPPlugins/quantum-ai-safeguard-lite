<?php
/**
 * Plugin Name:       Quantum AI Safeguard Site Hardening
 * Plugin URI:        https://quantum-ai-safeguard.com/start#wordpress
 * Description:       Basic hardening with one click: security headers, hiding version numbers, disabling XML-RPC, blocking user enumeration and an optional security.txt. No external requests and no data collection.
 * Version:           0.2.2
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
		echo '<p>' . esc_html__( 'The recommended settings were applied when you activated the plugin. Change only what you need. This plugin makes no external requests and collects no data.', 'quantum-ai-safeguard-lite' ) . '</p>';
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
