<?php
/**
 * Mobile credential-to-API-token exchange endpoint:
 * POST /plugin.php?page=BugRelayAddon/login
 *
 * Routed through MantisBT's native `plugin.php` dispatcher so it works cleanly
 * even when Apache/Nginx denies direct HTTP access to `/plugins/*`.
 *
 * Security notes:
 * - Enforces MantisBT account lockout (`user_is_login_request_allowed`),
 *   account enabled status, and `api_token_can_create`.
 * - Mints a standard full-access MantisBT API token and enforces a per-user
 *   cap (`max_mobile_tokens`) on plugin-created mobile tokens.
 * - Bypasses third-party web MFA/SSO plugins; disable via plugin config
 *   `enable_password_login = OFF` if MFA/SSO is required.
 */

require_api('authentication_api.php');
require_api('api_token_api.php');
require_api('user_api.php');

while (ob_get_level() > 0) {
    ob_end_clean();
}
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(array('message' => 'Use POST with username and password.'));
    exit;
}

if (plugin_config_get('enable_password_login', ON) !== ON) {
    http_response_code(403);
    echo json_encode(array('message' => 'Password login is disabled on this server.'));
    exit;
}

$t_raw = file_get_contents('php://input');
$t_body = json_decode($t_raw ?: '', true);
if (!is_array($t_body)) {
    http_response_code(400);
    echo json_encode(array('message' => 'Invalid JSON body.'));
    exit;
}

$t_username = trim((string)($t_body['username'] ?? ''));
$t_password = (string)($t_body['password'] ?? '');
$t_device = preg_replace('/[\r\n\t]+/', ' ', trim((string)($t_body['device_name'] ?? 'BugRelay Mobile')));
$t_device = substr($t_device !== '' ? $t_device : 'BugRelay Mobile', 0, 64);

if ($t_username === '' || $t_password === '') {
    http_response_code(400);
    echo json_encode(array('message' => 'Username and password are required.'));
    exit;
}

$t_user_id = user_get_id_by_name($t_username);
if ($t_user_id === false || !user_is_enabled($t_user_id)) {
    http_response_code(401);
    echo json_encode(array('message' => 'Invalid username or password.'));
    exit;
}

// Enforce MantisBT account lockout before verifying password (never reset while locked).
// Return the same 401 status and message as unknown/invalid credentials to avoid
// account-existence enumeration via lockout status.
if (!user_is_login_request_allowed($t_user_id)) {
    http_response_code(401);
    echo json_encode(array('message' => 'Invalid username or password.'));
    exit;
}

if (!auth_does_password_match($t_user_id, $t_password)) {
    user_increment_failed_login_count($t_user_id);
    http_response_code(401);
    echo json_encode(array('message' => 'Invalid username or password.'));
    exit;
}

if (!api_token_can_create($t_user_id)) {
    http_response_code(403);
    echo json_encode(array('message' => 'API token creation is not allowed for this account.'));
    exit;
}

user_reset_failed_login_count_to_zero($t_user_id);

// Enforce per-user cap on tokens minted by BugRelayAddon (prune oldest excess).
$t_max_tokens = max(1, (int)plugin_config_get('max_mobile_tokens', 10));
$t_existing_tokens = api_token_get_all($t_user_id);
$t_mobile_tokens = array();
foreach ($t_existing_tokens as $t_tok) {
    if (isset($t_tok['name']) && strpos((string)$t_tok['name'], 'BugRelayMobile:') === 0) {
        $t_mobile_tokens[] = $t_tok;
    }
}
if (count($t_mobile_tokens) >= $t_max_tokens) {
    usort($t_mobile_tokens, function($a, $b) {
        return (int)($a['date_created'] ?? 0) <=> (int)($b['date_created'] ?? 0);
    });
    $t_to_revoke = count($t_mobile_tokens) - $t_max_tokens + 1;
    for ($i = 0; $i < $t_to_revoke; $i++) {
        api_token_revoke((int)$t_mobile_tokens[$i]['id'], $t_user_id);
    }
}

$t_token_name = 'BugRelayMobile: ' . $t_device . ' (' . date('Y-m-d H:i:s') . ' ' . bin2hex(random_bytes(2)) . ')';
$t_plain_token = api_token_create($t_token_name, $t_user_id);

http_response_code(200);
echo json_encode(array(
    'token' => $t_plain_token,
    'token_name' => $t_token_name,
    'user' => array(
        'id' => (int)$t_user_id,
        'name' => user_get_username($t_user_id),
        'real_name' => user_get_realname($t_user_id),
        'email' => user_get_email($t_user_id),
    ),
));
exit;
