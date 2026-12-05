<?php
/**
 * Remove the saved settings when the plugin is deleted.
 *
 * @package Quantum_AI_Safeguard_Lite
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'quantum_ai_safeguard_lite_options' );
delete_option( 'qas_lite_options' ); // Saved by version 0.1.x.
