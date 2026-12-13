<?php
/**
 * Event hook notification, in-app inbox persistence & @mention dispatcher
 * for BugRelayAddon.
 *
 * Security:
 * - Verifies `access_has_bug_level(view_bug_threshold)` for every recipient
 *   before storing a notification or emitting a webhook.
 * - For note events, also verifies `access_has_bugnote_level(view_bug_threshold)`
 *   so private notes never leak to unauthorized recipients.
 * - Enforces HTTPS-only webhooks with tight 1s timeouts and redirects disabled.
 */

function bugrelay_ensure_notifications_table() {
    $t_table = plugin_table('notifications', 'BugRelayAddon');
    if (db_table_exists($t_table)) {
        return $t_table;
    }

    // Defensive self-healing creation for installations upgraded via file copy
    // prior to running Manage Plugins -> Upgrade.
    db_query(
        "CREATE TABLE IF NOT EXISTS $t_table (
            id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            user_id INT UNSIGNED NOT NULL,
            actor_id INT UNSIGNED NOT NULL DEFAULT 0,
            issue_id INT UNSIGNED NOT NULL DEFAULT 0,
            note_id INT UNSIGNED NOT NULL DEFAULT 0,
            event_type VARCHAR(40) NOT NULL DEFAULT '',
            title VARCHAR(200) NOT NULL DEFAULT '',
            body VARCHAR(255) NOT NULL DEFAULT '',
            is_read TINYINT UNSIGNED NOT NULL DEFAULT 0,
            created_at INT UNSIGNED NOT NULL DEFAULT 0,
            INDEX idx_bugrelay_notif_user_read (user_id, is_read, created_at)
        )"
    );
    return $t_table;
}

function bugrelay_extract_mentions($p_text) {
    if (!is_string($p_text) || $p_text === '') {
        return array();
    }
    preg_match_all('/@([a-zA-Z0-9._-]+)/', $p_text, $t_matches);
    return array_values(array_unique($t_matches[1] ?? array()));
}

/**
 * Checks whether `$p_user_id` is authorized to view `$p_bug_id` (and `$p_note_id`
 * when provided), matching MantisBT core private-issue, private-note, project
 * membership, and limited-view rules.
 */
function bugrelay_user_can_view_notification_target($p_user_id, $p_bug_id, $p_note_id = null) {
    $t_uid = (int)$p_user_id;
    $t_bug_id = (int)$p_bug_id;
    if ($t_uid <= 0 || !user_exists($t_uid) || !user_is_enabled($t_uid)) {
        return false;
    }
    if ($t_bug_id <= 0 || !bug_exists($t_bug_id)) {
        return false;
    }

    $t_project_id = (int)bug_get_field($t_bug_id, 'project_id');
    $t_view_threshold = config_get('view_bug_threshold', null, $t_uid, $t_project_id);
    if (!access_has_bug_level($t_view_threshold, $t_bug_id, $t_uid)) {
        return false;
    }

    if ($p_note_id !== null && (int)$p_note_id > 0) {
        $t_note_id = (int)$p_note_id;
        if (!bugnote_exists($t_note_id)) {
            return false;
        }
        if (!access_has_bugnote_level($t_view_threshold, $t_note_id, $t_uid)) {
            return false;
        }
    }

    return true;
}

function bugrelay_insert_notification(
    $p_user_id,
    $p_actor_id,
    $p_issue_id,
    $p_note_id,
    $p_event_type,
    $p_title,
    $p_body
) {
    $t_table = bugrelay_ensure_notifications_table();
    $t_now = time();
    db_query(
        "INSERT INTO $t_table (user_id, actor_id, issue_id, note_id, event_type, title, body, is_read, created_at)
         VALUES (" . db_param() . ", " . db_param() . ", " . db_param() . ", " . db_param() . ", " . db_param() . ", " . db_param() . ", " . db_param() . ", 0, " . db_param() . ")",
        array(
            (int)$p_user_id,
            (int)$p_actor_id,
            (int)$p_issue_id,
            (int)$p_note_id,
            substr((string)$p_event_type, 0, 40),
            substr((string)$p_title, 0, 200),
            substr((string)$p_body, 0, 255),
            $t_now,
        )
    );
    return (int)db_insert_id($t_table);
}

function bugrelay_dispatch_issue_event($p_event_type, $p_bug_id, $p_note_id = null, array $p_explicit_mentions = array()) {
    static $s_dispatched = array();
    $t_dedup_key = $p_event_type . ':' . (int)$p_bug_id . ':' . (int)($p_note_id ?? 0);
    if (isset($s_dispatched[$t_dedup_key])) {
        return;
    }
    $s_dispatched[$t_dedup_key] = true;

    if (!bug_exists($p_bug_id)) {
        return;
    }

    $t_actor_id = (int)auth_get_current_user_id();
    $t_actor_name = ($t_actor_id > 0 && user_exists($t_actor_id))
        ? (user_get_realname($t_actor_id) ?: user_get_username($t_actor_id))
        : 'System';

    $t_bug = bug_get($p_bug_id, false);
    $t_formatted_id = '#' . str_pad((string)$p_bug_id, 6, '0', STR_PAD_LEFT);
    $t_recipient_ids = array();
    $t_mentioned_ids = array();

    if ((int)$t_bug->handler_id > 0) {
        $t_recipient_ids[] = (int)$t_bug->handler_id;
    }
    if ((int)$t_bug->reporter_id > 0) {
        $t_recipient_ids[] = (int)$t_bug->reporter_id;
    }

    if (function_exists('bug_get_monitors')) {
        foreach (bug_get_monitors($p_bug_id) as $t_monitor_id) {
            $t_recipient_ids[] = (int)$t_monitor_id;
        }
    }

    $t_note_text = null;
    if ($p_note_id !== null && bugnote_exists($p_note_id)) {
        $t_note_text = trim((string)bugnote_get_text($p_note_id));
        $t_mentions = !empty($p_explicit_mentions)
            ? $p_explicit_mentions
            : bugrelay_extract_mentions($t_note_text);
        foreach ($t_mentions as $t_username) {
            $t_uid = user_get_id_by_name($t_username);
            if ($t_uid !== false) {
                $t_mentioned_ids[] = (int)$t_uid;
                $t_recipient_ids[] = (int)$t_uid;
            }
        }
    }

    // For note.mention_only (e.g. mentions added during PATCH edit), notify only newly mentioned users.
    if ($p_event_type === 'note.mention_only') {
        $t_recipient_ids = $t_mentioned_ids;
    }

    // Remove the acting user AND strictly drop any recipient who lacks permission
    // to view the target issue or (if applicable) the private note.
    $t_recipient_ids = array_values(array_unique(array_filter(
        $t_recipient_ids,
        function($id) use ($t_actor_id, $p_bug_id, $p_note_id) {
            if ($id <= 0 || $id === $t_actor_id) {
                return false;
            }
            return bugrelay_user_can_view_notification_target($id, $p_bug_id, $p_note_id);
        }
    )));

    if (empty($t_recipient_ids)) {
        return;
    }

    // 1. Persist in-app notifications into plugin_table('notifications')
    foreach ($t_recipient_ids as $t_uid) {
        $t_type = $p_event_type;
        if (($p_event_type === 'note.added' || $p_event_type === 'note.mention_only') && in_array($t_uid, $t_mentioned_ids, true)) {
            $t_type = 'note.mention';
            $t_title = "$t_actor_name mentioned you on $t_formatted_id";
            $t_body = $t_note_text !== '' ? $t_note_text : $t_bug->summary;
        } elseif ($p_event_type === 'note.added') {
            $t_title = "$t_actor_name commented on $t_formatted_id";
            $t_body = $t_note_text !== '' ? $t_note_text : $t_bug->summary;
        } elseif ($p_event_type === 'issue.assigned' && (int)$t_bug->handler_id === $t_uid) {
            $t_title = "$t_actor_name assigned $t_formatted_id to you";
            $t_body = $t_bug->summary;
        } elseif ($p_event_type === 'issue.resolved') {
            $t_title = "$t_actor_name resolved $t_formatted_id";
            $t_body = $t_bug->summary;
        } elseif ($p_event_type === 'issue.closed') {
            $t_title = "$t_actor_name closed $t_formatted_id";
            $t_body = $t_bug->summary;
        } elseif ($p_event_type === 'issue.reopened') {
            $t_title = "$t_actor_name reopened $t_formatted_id";
            $t_body = $t_bug->summary;
        } elseif ($p_event_type === 'issue.created') {
            $t_title = "New issue $t_formatted_id by $t_actor_name";
            $t_body = $t_bug->summary;
        } else {
            $t_title = "$t_actor_name updated $t_formatted_id";
            $t_body = $t_bug->summary;
        }

        bugrelay_insert_notification(
            $t_uid,
            $t_actor_id,
            $p_bug_id,
            $p_note_id !== null ? (int)$p_note_id : 0,
            $t_type,
            $t_title,
            $t_body
        );
    }

    // 2. Optional external push/webhook relay (HTTPS only, short timeout, no redirects)
    plugin_push_current('BugRelayAddon');
    $t_webhook_url = trim((string)plugin_config_get('webhook_url', ''));
    $t_secret = (string)plugin_config_get('webhook_secret', '');
    plugin_pop_current();

    if ($t_webhook_url === '' || !function_exists('curl_init')) {
        return;
    }

    $t_scheme = strtolower((string)parse_url($t_webhook_url, PHP_URL_SCHEME));
    if ($t_scheme !== 'https') {
        return;
    }

    $t_table = plugin_table('devices', 'BugRelayAddon');
    $t_tokens = array();
    if (db_table_exists($t_table)) {
        $t_res = db_query(
            "SELECT user_id, push_token, platform FROM $t_table WHERE user_id IN (" . implode(',', $t_recipient_ids) . ")"
        );
        while ($t_row = db_fetch_array($t_res)) {
            $t_tokens[] = array(
                'user_id' => (int)$t_row['user_id'],
                'push_token' => $t_row['push_token'],
                'platform' => $t_row['platform'],
            );
        }
    }

    $t_payload = json_encode(array(
        'event' => $p_event_type,
        'issue_id' => $p_bug_id,
        'summary' => $t_bug->summary,
        'note_id' => $p_note_id,
        'note_excerpt' => $t_note_text !== null ? substr($t_note_text, 0, 180) : null,
        'actor_id' => $t_actor_id,
        'recipient_user_ids' => $t_recipient_ids,
        'device_tokens' => $t_tokens,
        'timestamp' => date('c'),
    ));

    $t_headers = array('Content-Type: application/json');
    if ($t_secret !== '') {
        $t_headers[] = 'X-BugRelay-Signature: sha256=' . hash_hmac('sha256', $t_payload, $t_secret);
    }

    bugrelay_enqueue_webhook_delivery($t_webhook_url, $t_payload, $t_headers);
}

/**
 * Queues a webhook POST to run after the HTTP response finishes (zero added
 * client latency on PHP-FPM/LiteSpeed via `fastcgi_finish_request` /
 * `litespeed_finish_request`, and parallel `curl_multi` dispatch on shutdown).
 */
function bugrelay_enqueue_webhook_delivery($p_url, $p_payload, array $p_headers) {
    static $s_queue = array();
    static $s_registered = false;

    $s_queue[] = array(
        'url' => (string)$p_url,
        'payload' => (string)$p_payload,
        'headers' => $p_headers,
    );

    if ($s_registered) {
        return;
    }
    $s_registered = true;

    register_shutdown_function(function() use (&$s_queue) {
        if (empty($s_queue) || !function_exists('curl_init')) {
            return;
        }

        if (function_exists('session_write_close') && session_status() === PHP_SESSION_ACTIVE) {
            @session_write_close();
        }
        if (function_exists('fastcgi_finish_request')) {
            @fastcgi_finish_request();
        } elseif (function_exists('litespeed_finish_request')) {
            @litespeed_finish_request();
        } else {
            // Flush response buffers before outbound I/O on mod_php
            while (ob_get_level() > 0) {
                @ob_end_flush();
            }
            @flush();
        }

        $t_items = $s_queue;
        $s_queue = array();

        if (count($t_items) === 1 || !function_exists('curl_multi_init')) {
            foreach ($t_items as $t_item) {
                $t_ch = bugrelay_build_webhook_curl($t_item['url'], $t_item['payload'], $t_item['headers']);
                @curl_exec($t_ch);
                curl_close($t_ch);
            }
            return;
        }

        $t_mh = curl_multi_init();
        $t_handles = array();
        foreach ($t_items as $t_item) {
            $t_ch = bugrelay_build_webhook_curl($t_item['url'], $t_item['payload'], $t_item['headers']);
            curl_multi_add_handle($t_mh, $t_ch);
            $t_handles[] = $t_ch;
        }

        $t_running = null;
        do {
            $t_status = curl_multi_exec($t_mh, $t_running);
            if ($t_running && $t_status === CURLM_OK) {
                curl_multi_select($t_mh, 0.2);
            }
        } while ($t_running > 0 && $t_status === CURLM_OK);

        foreach ($t_handles as $t_ch) {
            curl_multi_remove_handle($t_mh, $t_ch);
            curl_close($t_ch);
        }
        curl_multi_close($t_mh);
    });
}

function bugrelay_build_webhook_curl($p_url, $p_payload, array $p_headers) {
    $t_ch = curl_init($p_url);
    curl_setopt($t_ch, CURLOPT_POST, true);
    curl_setopt($t_ch, CURLOPT_POSTFIELDS, $p_payload);
    curl_setopt($t_ch, CURLOPT_HTTPHEADER, $p_headers);
    curl_setopt($t_ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($t_ch, CURLOPT_FOLLOWLOCATION, false);
    if (defined('CURLPROTO_HTTPS')) {
        curl_setopt($t_ch, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
    }
    curl_setopt($t_ch, CURLOPT_CONNECTTIMEOUT, 1);
    curl_setopt($t_ch, CURLOPT_TIMEOUT, 1);
    return $t_ch;
}
