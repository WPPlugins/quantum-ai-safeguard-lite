<?php
/**
 * Remove the saved settings, the connection key and cached status when the plugin is deleted.
 *
 * @package Quantum_AI_Safeguard_Lite
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'quantum_ai_safeguard_lite_options' );
delete_option( 'qas_lite_options' ); // Saved by version 0.1.x.
delete_option( 'quantum_ai_safeguard_lite_link_key' ); // Connection key (0.3.0+).
delete_transient( 'quantum_ai_safeguard_lite_status' );
