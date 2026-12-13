<?php
/**
 * Saves BugRelayAddon Web UI configuration with CSRF protection and strict validation.
 */

form_security_validate('plugin_BugRelayAddon_config_edit');

auth_reauthenticate();
access_ensure_global_level(config_get('manage_plugin_threshold'));

$f_strict_user_scope = gpc_get_bool('strict_user_scope', false) ? ON : OFF;
$f_manager_only_close = gpc_get_bool('manager_only_close', false) ? ON : OFF;
$f_require_assignee_to_close = gpc_get_bool('require_assignee_to_close', false) ? ON : OFF;
$f_enable_password_login = gpc_get_bool('enable_password_login', false) ? ON : OFF;
$f_max_mobile_tokens = max(1, min(50, gpc_get_int('max_mobile_tokens', 10)));
$f_max_bulk_items = max(1, min(200, gpc_get_int('max_bulk_items', 50)));
$f_webhook_url = trim(gpc_get_string('webhook_url', ''));
$f_webhook_secret = gpc_get_string('webhook_secret', '');
$f_clear_webhook_secret = gpc_get_bool('clear_webhook_secret', false);

if ($f_webhook_url !== '') {
    $t_scheme = strtolower((string)parse_url($f_webhook_url, PHP_URL_SCHEME));
    if ($t_scheme !== 'https' || filter_var($f_webhook_url, FILTER_VALIDATE_URL) === false) {
        form_security_purge('plugin_BugRelayAddon_config_edit');
        print_header_redirect(
            plugin_page('config', true) . '&error=' . urlencode('Webhook URL must be a valid https:// URL.')
        );
        exit;
    }
}

plugin_config_set('strict_user_scope', $f_strict_user_scope);
plugin_config_set('manager_only_close', $f_manager_only_close);
plugin_config_set('require_assignee_to_close', $f_require_assignee_to_close);
plugin_config_set('enable_password_login', $f_enable_password_login);
plugin_config_set('max_mobile_tokens', $f_max_mobile_tokens);
plugin_config_set('max_bulk_items', $f_max_bulk_items);
plugin_config_set('webhook_url', $f_webhook_url);

if ($f_clear_webhook_secret) {
    plugin_config_set('webhook_secret', '');
} elseif ($f_webhook_secret !== '') {
    plugin_config_set('webhook_secret', $f_webhook_secret);
}

form_security_purge('plugin_BugRelayAddon_config_edit');

print_header_redirect(plugin_page('config', true) . '&saved=1');
