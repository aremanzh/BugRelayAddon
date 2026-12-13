<?php
/**
 * Slim REST route handlers for BugRelayAddon.
 * Mounted at `/api/rest/plugins/BugRelayAddon`.
 */

function bugrelay_api_addon_register_routes($p_app) {
    $p_app->group('/plugins/BugRelayAddon', function() use ($p_app) {
        $p_app->get('/capabilities', 'bugrelay_route_capabilities');
        $p_app->patch('/issues/{id}/notes/{note_id}', 'bugrelay_route_update_note');
        $p_app->get('/dashboard', 'bugrelay_route_dashboard');
        $p_app->get('/issues/search', 'bugrelay_route_search_issues');
        $p_app->post('/issues/{id}/notes/upload', 'bugrelay_route_upload_note_multipart');
        $p_app->get('/files/{file_id}/raw', 'bugrelay_route_download_file_raw');
        $p_app->get('/issues/{id}/capabilities', 'bugrelay_route_issue_capabilities');
        $p_app->post('/issues/bulk', 'bugrelay_route_bulk_issues');
        $p_app->post('/devices', 'bugrelay_route_register_device');
        $p_app->delete('/devices/{token}', 'bugrelay_route_unregister_device');
        $p_app->post('/auth/logout', 'bugrelay_route_auth_logout');
        $p_app->get('/notifications', 'bugrelay_route_notifications_list');
        $p_app->post('/notifications/read-all', 'bugrelay_route_notifications_read_all');
        $p_app->post('/notifications/test', 'bugrelay_route_notifications_test');
        $p_app->post('/notifications/{id}/read', 'bugrelay_route_notifications_mark_read');
        $p_app->get('/config', 'bugrelay_route_get_config');
        $p_app->patch('/config', 'bugrelay_route_update_config');
    });
}

function bugrelay_json_response($p_response, $p_status, array $p_payload) {
    return $p_response
        ->withStatus($p_status)
        ->withHeader('Content-Type', 'application/json')
        ->write(json_encode($p_payload));
}

/**
 * Reads optional BugRelayAddon workflow policy flags (all OFF by default so
 * standard installations stay faithful to MantisBT Core configuration).
 */
function bugrelay_get_addon_policies() {
    plugin_push_current('BugRelayAddon');
    $t_policies = array(
        'strict_user_scope' => plugin_config_get('strict_user_scope', OFF) === ON,
        'manager_only_close' => plugin_config_get('manager_only_close', OFF) === ON,
        'require_assignee_to_close' => plugin_config_get('require_assignee_to_close', OFF) === ON,
    );
    plugin_pop_current();
    return $t_policies;
}

function bugrelay_route_capabilities($p_request, $p_response) {
    return bugrelay_json_response($p_response, 200, array(
        'plugin' => 'BugRelayAddon',
        'version' => '2.1.1',
        'features' => array(
            'note_edit',
            'dashboard_stats',
            'issue_search',
            'multipart_files',
            'password_login',
            'issue_capabilities',
            'bulk_actions',
            'device_push',
            'notifications',
            'admin_config',
        ),
        'policies' => bugrelay_get_addon_policies(),
    ));
}

/**
 * Builds an SQL WHERE clause matching MantisBT core visibility rules
 * (accessible projects, view_bug_threshold, private_bug_threshold, and
 * limited-view restrictions).
 *
 * Returns `false` if the caller explicitly requested a `$p_project_id`
 * they do not have access to.
 */
function bugrelay_build_visible_bugs_where($p_project_id, $p_user_id, $p_alias = '') {
    $t_uid = (int)$p_user_id;
    $t_prefix = $p_alias !== '' ? ($p_alias . '.') : '';

    if ($p_project_id !== ALL_PROJECTS && (int)$p_project_id > 0) {
        $t_req_pid = (int)$p_project_id;
        if (!project_exists($t_req_pid) || !access_has_project_level(config_get('view_bug_threshold', null, $t_uid, $t_req_pid), $t_req_pid, $t_uid)) {
            return false;
        }
        $t_projects = array_merge(
            array($t_req_pid),
            user_get_all_accessible_subprojects($t_uid, $t_req_pid)
        );
    } else {
        $t_projects = user_get_all_accessible_projects($t_uid);
    }

    $t_projects = array_values(array_unique(array_map('intval', $t_projects)));
    if (empty($t_projects)) {
        return '1 = 0';
    }

    $t_monitor_table = db_get_table('bug_monitor');
    $t_clauses = array();

    foreach ($t_projects as $t_pid) {
        $t_level = access_get_project_level($t_pid, $t_uid);
        $t_view_thr = config_get('view_bug_threshold', null, $t_uid, $t_pid);
        if (!access_compare_level($t_level, $t_view_thr)) {
            continue;
        }

        $t_parts = array("{$t_prefix}project_id = $t_pid");

        // Private issues: only visible to reporter or users meeting private_bug_threshold
        $t_priv_thr = config_get('private_bug_threshold', null, $t_uid, $t_pid);
        if (!access_compare_level($t_level, $t_priv_thr)) {
            $t_parts[] = "({$t_prefix}view_state = " . VS_PUBLIC . " OR {$t_prefix}reporter_id = $t_uid)";
        }

        // Limited view: reporter, handler, or monitoring user only
        if (access_has_limited_view($t_pid, $t_uid)) {
            $t_parts[] = "({$t_prefix}reporter_id = $t_uid OR {$t_prefix}handler_id = $t_uid OR EXISTS (SELECT 1 FROM $t_monitor_table bm WHERE bm.bug_id = {$t_prefix}id AND bm.user_id = $t_uid))";
        }

        $t_clauses[] = '(' . implode(' AND ', $t_parts) . ')';
    }

    if (empty($t_clauses)) {
        return '1 = 0';
    }
    return '(' . implode(' OR ', $t_clauses) . ')';
}

/**
 * Checks whether the current user can view `$p_bug_id`.
 */
function bugrelay_can_view_bug($p_bug_id, $p_user_id = null) {
    if (!bug_exists($p_bug_id)) {
        return false;
    }
    $t_uid = $p_user_id !== null ? (int)$p_user_id : (int)auth_get_current_user_id();
    $t_project_id = (int)bug_get_field($p_bug_id, 'project_id');
    return access_has_bug_level(
        config_get('view_bug_threshold', null, $t_uid, $t_project_id),
        $p_bug_id,
        $t_uid
    );
}

/**
 * PATCH /plugins/BugRelayAddon/issues/{id}/notes/{note_id}
 * Lossless in-place note editing preserving original ID, author, and timestamps.
 */
function bugrelay_route_update_note($p_request, $p_response, array $p_args) {
    $t_issue_id = (int)$p_args['id'];
    $t_note_id = (int)$p_args['note_id'];
    $t_body = $p_request->getParsedBody();
    if (!is_array($t_body)) {
        return bugrelay_json_response($p_response, 400, array(
            'message' => 'Expected JSON body.',
        ));
    }

    $t_user_id = (int)auth_get_current_user_id();
    if (!bugrelay_can_view_bug($t_issue_id, $t_user_id)) {
        return bugrelay_json_response($p_response, 404, array(
            'message' => "Issue #$t_issue_id not found.",
        ));
    }
    if (!bugnote_exists($t_note_id) || (int)bugnote_get_field($t_note_id, 'bug_id') !== $t_issue_id) {
        return bugrelay_json_response($p_response, 404, array(
            'message' => "Note #$t_note_id not found on issue #$t_issue_id.",
        ));
    }

    $t_project_id = (int)bug_get_field($t_issue_id, 'project_id');
    $t_view_thr = config_get('view_bug_threshold', null, $t_user_id, $t_project_id);
    if (!access_has_bugnote_level($t_view_thr, $t_note_id, $t_user_id)) {
        return bugrelay_json_response($p_response, 404, array(
            'message' => "Note #$t_note_id not found on issue #$t_issue_id.",
        ));
    }

    if (bug_is_readonly($t_issue_id)) {
        return bugrelay_json_response($p_response, 403, array(
            'message' => 'Access denied: issue is read-only.',
        ));
    }

    $t_reporter_id = (int)bugnote_get_field($t_note_id, 'reporter_id');
    $t_project_level = access_get_project_level($t_project_id, $t_user_id);

    $t_can_edit_any = access_has_bugnote_level(
        config_get('update_bugnote_threshold', null, $t_user_id, $t_project_id),
        $t_note_id,
        $t_user_id
    );
    $t_can_edit_own = ($t_reporter_id === $t_user_id) &&
        access_compare_level(
            $t_project_level,
            config_get('bugnote_user_edit_threshold', null, $t_user_id, $t_project_id)
        );

    if (!$t_can_edit_any && !$t_can_edit_own) {
        return bugrelay_json_response($p_response, 403, array(
            'message' => 'Access denied: you cannot edit this note.',
        ));
    }

    // Validate requested text & view_state permissions BEFORE mutating anything
    $t_old_text = (string)bugnote_get_text($t_note_id);
    $t_new_text = $t_old_text;
    $t_has_new_text = false;
    if (isset($t_body['text'])) {
        $t_text = trim((string)$t_body['text']);
        if ($t_text === '') {
            return bugrelay_json_response($p_response, 400, array(
                'message' => 'Note text cannot be empty.',
            ));
        }
        $t_new_text = $t_text;
        $t_has_new_text = true;
    }

    $t_current_vs = (int)bugnote_get_field($t_note_id, 'view_state');
    $t_change_vs = false;
    $t_is_private = ($t_current_vs === VS_PRIVATE);
    if (isset($t_body['view_state'])) {
        $t_vs = $t_body['view_state'];
        $t_req_private = false;
        if (is_array($t_vs)) {
            $t_req_private = (isset($t_vs['id']) && (int)$t_vs['id'] === VS_PRIVATE) ||
                (isset($t_vs['name']) && strtolower((string)$t_vs['name']) === 'private');
        }
        $t_req_vs = $t_req_private ? VS_PRIVATE : VS_PUBLIC;
        if ($t_req_vs !== $t_current_vs) {
            $t_can_change_vs_any = access_has_bugnote_level(
                config_get('change_view_status_threshold', null, $t_user_id, $t_project_id),
                $t_note_id,
                $t_user_id
            );
            $t_can_change_vs_own = ($t_reporter_id === $t_user_id) &&
                access_compare_level(
                    $t_project_level,
                    config_get('bugnote_user_change_view_state_threshold', null, $t_user_id, $t_project_id)
                );
            if (!$t_can_change_vs_any && !$t_can_change_vs_own) {
                return bugrelay_json_response($p_response, 403, array(
                    'message' => 'Access denied: you cannot change this note\'s visibility.',
                ));
            }
            $t_change_vs = true;
            $t_is_private = $t_req_private;
        }
    }

    if ($t_has_new_text) {
        bugnote_set_text($t_note_id, $t_new_text);
    }
    if ($t_change_vs) {
        bugnote_set_view_state($t_note_id, $t_is_private);
    }

    bugnote_date_update($t_note_id);
    bug_update_date($t_issue_id);
    bugnote_clear_cache($t_note_id);

    // Notify any @username mentions newly introduced by the edit (permission-checked inside dispatcher)
    require_once dirname(__DIR__) . '/core/notification_dispatcher.php';
    $t_old_mentions = bugrelay_extract_mentions($t_old_text);
    $t_new_mentions = array_values(array_diff(
        bugrelay_extract_mentions($t_new_text),
        $t_old_mentions
    ));
    if (!empty($t_new_mentions)) {
        bugrelay_dispatch_issue_event('note.mention_only', $t_issue_id, $t_note_id, $t_new_mentions);
    }

    $t_note = bugnote_get($t_note_id);
    $t_view_state_id = (int)$t_note->view_state;

    return bugrelay_json_response($p_response, 200, array(
        'note' => array(
            'id' => (int)$t_note->id,
            'text' => $t_note->note,
            'view_state' => array(
                'id' => $t_view_state_id,
                'name' => $t_view_state_id === VS_PRIVATE ? 'private' : 'public',
                'label' => $t_view_state_id === VS_PRIVATE ? 'private' : 'public',
            ),
            'reporter' => bugrelay_serialize_user((int)$t_note->reporter_id, $t_project_id),
            'created_at' => date('c', (int)$t_note->date_submitted),
            'updated_at' => date('c', (int)$t_note->last_modified),
        ),
    ));
}

/**
 * Maps a numeric MantisBT access level to a canonical role slug and human label.
 */
function bugrelay_role_from_access_level($p_level) {
    $t_lvl = (int)$p_level;
    if ($t_lvl >= ADMINISTRATOR) {
        return array('role' => 'administrator', 'label' => 'Administrator');
    }
    if ($t_lvl >= MANAGER) {
        return array('role' => 'manager', 'label' => 'Manager');
    }
    if ($t_lvl >= DEVELOPER) {
        return array('role' => 'developer', 'label' => 'Developer');
    }
    if ($t_lvl >= UPDATER) {
        return array('role' => 'updater', 'label' => 'Updater');
    }
    if ($t_lvl >= REPORTER) {
        return array('role' => 'reporter', 'label' => 'Reporter');
    }
    return array('role' => 'viewer', 'label' => 'Viewer');
}

/**
 * Resolves the user's effective role & workflow capabilities for `$p_project_id`
 * (or the highest accessible project level when `$p_project_id == ALL_PROJECTS`).
 */
function bugrelay_resolve_dashboard_role_context($p_project_id, $p_user_id) {
    $t_uid = (int)$p_user_id;
    $t_projects = array();
    if ($p_project_id !== ALL_PROJECTS && (int)$p_project_id > 0) {
        $t_projects = array((int)$p_project_id);
    } else {
        $t_projects = user_get_all_accessible_projects($t_uid);
    }

    $t_best_level = (int)user_get_access_level($t_uid, ALL_PROJECTS);
    $t_can_report = false;
    $t_can_handle = false;
    $t_can_assign = false;
    $t_can_close = false;

    $t_policies = bugrelay_get_addon_policies();
    $t_manager_only_close = !empty($t_policies['manager_only_close']);

    if (!empty($t_projects)) {
        $t_best_level = 0;
        foreach ($t_projects as $t_pid) {
            $t_pid = (int)$t_pid;
            $t_lvl = (int)access_get_project_level($t_pid, $t_uid);
            if ($t_lvl > $t_best_level) {
                $t_best_level = $t_lvl;
            }
            if (access_compare_level($t_lvl, config_get('report_bug_threshold', null, $t_uid, $t_pid))) {
                $t_can_report = true;
            }
            if (access_compare_level($t_lvl, config_get('handle_bug_threshold', null, $t_uid, $t_pid))) {
                $t_can_handle = true;
            }
            if (access_compare_level($t_lvl, config_get('update_bug_assign_threshold', null, $t_uid, $t_pid))) {
                $t_can_assign = true;
            }
            $t_set_status_thr = config_get('set_status_threshold', array(), $t_uid, $t_pid);
            $t_close_thr = is_array($t_set_status_thr) && isset($t_set_status_thr[CLOSED])
                ? $t_set_status_thr[CLOSED]
                : config_get('update_bug_status_threshold', null, $t_uid, $t_pid);
            if (
                access_compare_level($t_lvl, $t_close_thr) &&
                (!$t_manager_only_close || access_compare_level($t_lvl, MANAGER))
            ) {
                $t_can_close = true;
            }
        }
    }

    $t_meta = bugrelay_role_from_access_level($t_best_level);
    return array(
        'access_level' => $t_best_level,
        'role' => $t_meta['role'],
        'label' => $t_meta['label'],
        'can_report' => $t_can_report,
        'can_handle' => $t_can_handle,
        'can_assign' => $t_can_assign,
        'can_close' => $t_can_close,
    );
}

/**
 * Applies optional `strict_user_scope` policy on top of MantisBT Core
 * visibility (`$p_visible_where`).
 *
 * When `strict_user_scope = OFF` (default): returns `$p_visible_where`
 * unchanged, matching MantisBT Core (including `$g_limit_reporters`).
 *
 * When `strict_user_scope = ON`:
 * - Manager / Administrator / Viewer: unchanged project visibility (Viewers
 *   remain able to inspect the project read-only).
 * - Developer: own assigned/reported/monitored issues + unassigned backlog.
 * - Updater (QA): own reported/monitored issues + resolved issues ready to verify.
 * - Reporter: own reported/assigned/monitored issues only.
 */
function bugrelay_build_role_scoped_bugs_where($p_visible_where, $p_user_id, array $p_role_context, $p_alias = '') {
    $t_policies = bugrelay_get_addon_policies();
    if (empty($t_policies['strict_user_scope'])) {
        return $p_visible_where;
    }

    $t_level = (int)($p_role_context['access_level'] ?? 0);
    if ($t_level >= MANAGER || $t_level < REPORTER) {
        return $p_visible_where;
    }

    $t_uid = (int)$p_user_id;
    $t_prefix = $p_alias !== '' ? ($p_alias . '.') : '';
    $t_monitor_table = db_get_table('bug_monitor');
    $t_monitor_exists = "EXISTS (SELECT 1 FROM $t_monitor_table bm WHERE bm.bug_id = {$t_prefix}id AND bm.user_id = $t_uid)";

    if (!empty($p_role_context['can_handle'])) {
        return "($p_visible_where) AND ({$t_prefix}handler_id = $t_uid OR {$t_prefix}handler_id = 0 OR {$t_prefix}reporter_id = $t_uid OR $t_monitor_exists)";
    }

    if ($t_level >= UPDATER) {
        $t_resolved_threshold = (int)config_get('bug_resolved_status_threshold');
        $t_closed_threshold = (int)config_get('bug_closed_status_threshold');
        return "($p_visible_where) AND ({$t_prefix}reporter_id = $t_uid OR {$t_prefix}handler_id = $t_uid OR $t_monitor_exists OR ({$t_prefix}status >= $t_resolved_threshold AND {$t_prefix}status < $t_closed_threshold))";
    }

    return "($p_visible_where) AND ({$t_prefix}reporter_id = $t_uid OR {$t_prefix}handler_id = $t_uid OR $t_monitor_exists)";
}

/**
 * GET /plugins/BugRelayAddon/dashboard?project_id=1
 * SQL-backed KPI aggregations enforcing full MantisBT private-issue visibility
 * and returning role-scoped metrics + previews.
 */
function bugrelay_route_dashboard($p_request, $p_response) {
    $t_user_id = (int)auth_get_current_user_id();
    $t_params = $p_request->getQueryParams();
    $t_project_id = isset($t_params['project_id']) && (int)$t_params['project_id'] > 0
        ? (int)$t_params['project_id']
        : ALL_PROJECTS;

    $t_visible_where = bugrelay_build_visible_bugs_where($t_project_id, $t_user_id);
    if ($t_visible_where === false) {
        return bugrelay_json_response($p_response, 403, array(
            'message' => 'Access denied for requested project.',
        ));
    }

    $t_role_context = bugrelay_resolve_dashboard_role_context($t_project_id, $t_user_id);
    $t_dash_where = bugrelay_build_role_scoped_bugs_where($t_visible_where, $t_user_id, $t_role_context);

    $t_bug_table = db_get_table('bug');
    $t_monitor_table = db_get_table('bug_monitor');
    $t_resolved_threshold = (int)config_get('bug_resolved_status_threshold');
    $t_closed_threshold = (int)config_get('bug_closed_status_threshold');

    $t_sql = "SELECT status, priority, handler_id, reporter_id, COUNT(*) AS cnt
              FROM $t_bug_table
              WHERE $t_dash_where
              GROUP BY status, priority, handler_id, reporter_id";
    $t_result = db_query($t_sql);

    $t_total = 0;
    $t_open = 0;
    $t_assigned_to_me = 0;
    $t_assigned_to_me_high = 0;
    $t_unassigned = 0;
    $t_resolved = 0;
    $t_closed = 0;
    $t_high_priority_open = 0;
    $t_reported_by_me = 0;
    $t_reported_by_me_open = 0;
    $t_reported_by_me_resolved = 0;
    $t_reported_by_me_closed = 0;
    $t_awaiting_feedback = 0;
    $t_by_status = array();
    $t_by_priority_open = array();

    while ($t_row = db_fetch_array($t_result)) {
        $t_status = (int)$t_row['status'];
        $t_priority = (int)$t_row['priority'];
        $t_handler = (int)$t_row['handler_id'];
        $t_reporter = (int)$t_row['reporter_id'];
        $t_count = (int)$t_row['cnt'];

        $t_total += $t_count;
        $t_by_status[(string)$t_status] = ($t_by_status[(string)$t_status] ?? 0) + $t_count;

        $t_is_my_report = ($t_reporter === $t_user_id);
        if ($t_is_my_report) {
            $t_reported_by_me += $t_count;
        }

        if ($t_status >= $t_closed_threshold) {
            $t_closed += $t_count;
            if ($t_is_my_report) {
                $t_reported_by_me_closed += $t_count;
            }
        } elseif ($t_status >= $t_resolved_threshold) {
            $t_resolved += $t_count;
            if ($t_is_my_report) {
                $t_reported_by_me_resolved += $t_count;
            }
        } else {
            $t_open += $t_count;
            if ($t_is_my_report) {
                $t_reported_by_me_open += $t_count;
                if ($t_status === FEEDBACK) {
                    $t_awaiting_feedback += $t_count;
                }
            }
            $t_by_priority_open[(string)$t_priority] =
                ($t_by_priority_open[(string)$t_priority] ?? 0) + $t_count;
            if ($t_handler === 0) {
                $t_unassigned += $t_count;
            } elseif ($t_handler === $t_user_id) {
                $t_assigned_to_me += $t_count;
                if ($t_priority >= HIGH) {
                    $t_assigned_to_me_high += $t_count;
                }
            }
            if ($t_priority >= HIGH) {
                $t_high_priority_open += $t_count;
            }
        }
    }

    // Fetch visible issue IDs currently monitored by this user
    $t_watch_res = db_query(
        "SELECT b.id FROM $t_bug_table b
         INNER JOIN $t_monitor_table bm ON bm.bug_id = b.id AND bm.user_id = " . db_param() . "
         WHERE " . bugrelay_build_visible_bugs_where($t_project_id, $t_user_id, 'b'),
        array($t_user_id)
    );
    $t_watching_ids = array();
    while ($t_wrow = db_fetch_array($t_watch_res)) {
        $t_watching_ids[] = (int)$t_wrow['id'];
    }
    $t_watching_count = count($t_watching_ids);

    // Fetch role-relevant issue previews (all enforcing $t_dash_where)
    $t_recent_ids = bugrelay_query_issue_ids(
        "SELECT id FROM $t_bug_table WHERE $t_dash_where ORDER BY last_updated DESC",
        5
    );
    $t_urgent_ids = bugrelay_query_issue_ids(
        "SELECT id FROM $t_bug_table
         WHERE $t_dash_where AND status < $t_resolved_threshold AND priority >= " . HIGH . "
         ORDER BY priority DESC, last_updated DESC",
        5
    );
    $t_my_reported_ids = bugrelay_query_issue_ids(
        "SELECT id FROM $t_bug_table
         WHERE $t_dash_where AND reporter_id = $t_user_id
         ORDER BY (CASE WHEN status = " . FEEDBACK . " THEN 0 WHEN status < $t_resolved_threshold THEN 1 ELSE 2 END), last_updated DESC",
        5
    );
    $t_my_assigned_ids = bugrelay_query_issue_ids(
        "SELECT id FROM $t_bug_table
         WHERE $t_dash_where AND status < $t_resolved_threshold AND handler_id = $t_user_id
         ORDER BY priority DESC, last_updated DESC",
        5
    );
    $t_unassigned_ids = bugrelay_query_issue_ids(
        "SELECT id FROM $t_bug_table
         WHERE $t_dash_where AND status < $t_resolved_threshold AND handler_id = 0
         ORDER BY priority DESC, last_updated DESC",
        5
    );
    $t_ready_to_close_ids = bugrelay_query_issue_ids(
        "SELECT id FROM $t_bug_table
         WHERE $t_dash_where AND status >= $t_resolved_threshold AND status < $t_closed_threshold
         ORDER BY last_updated DESC",
        5
    );

    return bugrelay_json_response($p_response, 200, array(
        'role_context' => $t_role_context,
        'total_count' => $t_total,
        'open_count' => $t_open,
        'assigned_to_me_count' => $t_assigned_to_me,
        'assigned_to_me_high_priority_count' => $t_assigned_to_me_high,
        'unassigned_count' => $t_unassigned,
        'resolved_count' => $t_resolved,
        'closed_count' => $t_closed,
        'high_priority_open_count' => $t_high_priority_open,
        'reported_by_me_count' => $t_reported_by_me,
        'reported_by_me_open_count' => $t_reported_by_me_open,
        'reported_by_me_resolved_count' => $t_reported_by_me_resolved,
        'reported_by_me_closed_count' => $t_reported_by_me_closed,
        'awaiting_feedback_count' => $t_awaiting_feedback,
        'watching_count' => $t_watching_count,
        'watching_issue_ids' => $t_watching_ids,
        'by_status' => $t_by_status,
        'by_priority_open' => $t_by_priority_open,
        'recent_issues' => array_map('bugrelay_serialize_issue_summary', $t_recent_ids),
        'urgent_open_issues' => array_map('bugrelay_serialize_issue_summary', $t_urgent_ids),
        'my_reported_issues' => array_map('bugrelay_serialize_issue_summary', $t_my_reported_ids),
        'my_assigned_issues' => array_map('bugrelay_serialize_issue_summary', $t_my_assigned_ids),
        'unassigned_issues' => array_map('bugrelay_serialize_issue_summary', $t_unassigned_ids),
        'ready_to_close_issues' => array_map('bugrelay_serialize_issue_summary', $t_ready_to_close_ids),
    ));
}

/**
 * GET /plugins/BugRelayAddon/issues/search
 * Dynamic server-side search & ad-hoc filtering enforcing private-issue visibility.
 */
function bugrelay_route_search_issues($p_request, $p_response) {
    $t_user_id = (int)auth_get_current_user_id();
    $t_params = $p_request->getQueryParams();

    $t_project_id = isset($t_params['project_id']) && (int)$t_params['project_id'] > 0
        ? (int)$t_params['project_id']
        : ALL_PROJECTS;

    $t_visible_where = bugrelay_build_visible_bugs_where($t_project_id, $t_user_id, 'b');
    if ($t_visible_where === false) {
        return bugrelay_json_response($p_response, 403, array(
            'message' => 'Access denied for requested project.',
        ));
    }

    $t_role_context = bugrelay_resolve_dashboard_role_context($t_project_id, $t_user_id);
    $t_scoped_where = bugrelay_build_role_scoped_bugs_where($t_visible_where, $t_user_id, $t_role_context, 'b');

    $t_page = max(1, (int)($t_params['page'] ?? 1));
    $t_page_size = min(100, max(1, (int)($t_params['page_size'] ?? 50)));
    $t_offset = ($t_page - 1) * $t_page_size;

    $t_bug_table = db_get_table('bug');
    $t_text_table = db_get_table('bug_text');

    $t_where = array($t_scoped_where);
    $t_bind = array();

    if (!empty($t_params['q'])) {
        $t_q = trim((string)$t_params['q']);
        $t_like = '%' . $t_q . '%';
        $t_id_match = ltrim($t_q, '#');
        if (ctype_digit($t_id_match)) {
            $t_where[] = '(b.id = ' . db_param() . ' OR b.summary LIKE ' . db_param() . ' OR t.description LIKE ' . db_param() . ')';
            $t_bind[] = (int)$t_id_match;
            $t_bind[] = $t_like;
            $t_bind[] = $t_like;
        } else {
            $t_where[] = '(b.summary LIKE ' . db_param() . ' OR t.description LIKE ' . db_param() . ')';
            $t_bind[] = $t_like;
            $t_bind[] = $t_like;
        }
    }

    if (!empty($t_params['status_ids'])) {
        $t_ids = array_values(array_filter(array_map('intval', explode(',', (string)$t_params['status_ids']))));
        if (!empty($t_ids)) {
            $t_where[] = 'b.status IN (' . implode(',', $t_ids) . ')';
        }
    }

    if (!empty($t_params['priority_ids'])) {
        $t_ids = array_values(array_filter(array_map('intval', explode(',', (string)$t_params['priority_ids']))));
        if (!empty($t_ids)) {
            $t_where[] = 'b.priority IN (' . implode(',', $t_ids) . ')';
        }
    }

    if (isset($t_params['handler_id']) && $t_params['handler_id'] !== '') {
        $t_h = $t_params['handler_id'] === 'me' ? $t_user_id : (int)$t_params['handler_id'];
        $t_where[] = 'b.handler_id = ' . db_param();
        $t_bind[] = $t_h;
    }

    if (!empty($t_params['updated_after'])) {
        $t_ts = strtotime((string)$t_params['updated_after']);
        if ($t_ts !== false) {
            $t_where[] = 'b.last_updated >= ' . db_param();
            $t_bind[] = $t_ts;
        }
    }

    $t_where_sql = implode(' AND ', $t_where);
    $t_count_res = db_query(
        "SELECT COUNT(*) FROM $t_bug_table b JOIN $t_text_table t ON b.bug_text_id = t.id WHERE $t_where_sql",
        $t_bind
    );
    $t_total = (int)db_result($t_count_res);

    $t_list_res = db_query(
        "SELECT b.id FROM $t_bug_table b JOIN $t_text_table t ON b.bug_text_id = t.id
         WHERE $t_where_sql ORDER BY b.last_updated DESC",
        $t_bind,
        $t_page_size,
        $t_offset
    );

    $t_issues = array();
    while ($t_row = db_fetch_array($t_list_res)) {
        $t_issues[] = bugrelay_serialize_issue_summary((int)$t_row['id']);
    }

    return bugrelay_json_response($p_response, 200, array(
        'issues' => $t_issues,
        'pagination' => array(
            'total' => $t_total,
            'page' => $t_page,
            'page_size' => $t_page_size,
            'has_more' => ($t_offset + count($t_issues)) < $t_total,
        ),
    ));
}

/**
 * POST /plugins/BugRelayAddon/issues/{id}/notes/upload
 * Accepts `multipart/form-data` for zero-Base64-overhead Excel/CSV/image uploads.
 */
function bugrelay_route_upload_note_multipart($p_request, $p_response, array $p_args) {
    $t_issue_id = (int)$p_args['id'];
    $t_user_id = (int)auth_get_current_user_id();
    if (!bugrelay_can_view_bug($t_issue_id, $t_user_id)) {
        return bugrelay_json_response($p_response, 404, array(
            'message' => "Issue #$t_issue_id not found.",
        ));
    }

    if (bug_is_readonly($t_issue_id)) {
        return bugrelay_json_response($p_response, 403, array(
            'message' => 'Access denied: issue is read-only.',
        ));
    }

    $t_project_id = (int)bug_get_field($t_issue_id, 'project_id');
    if (!access_has_bug_level(config_get('add_bugnote_threshold', null, $t_user_id, $t_project_id), $t_issue_id, $t_user_id)) {
        return bugrelay_json_response($p_response, 403, array(
            'message' => 'Access denied: you cannot add notes to this issue.',
        ));
    }

    $t_body = $p_request->getParsedBody() ?: array();
    $t_text = trim((string)($t_body['text'] ?? ''));
    $t_is_private = strtolower((string)($t_body['view_state'] ?? 'public')) === 'private';

    if ($t_is_private && !access_has_bug_level(config_get('set_view_status_threshold', null, $t_user_id, $t_project_id), $t_issue_id, $t_user_id)) {
        return bugrelay_json_response($p_response, 403, array(
            'message' => 'Access denied: you cannot create private notes.',
        ));
    }

    $t_uploaded = $p_request->getUploadedFiles();
    $t_files_flat = array();
    if (isset($t_uploaded['files'])) {
        $t_files_flat = is_array($t_uploaded['files']) ? $t_uploaded['files'] : array($t_uploaded['files']);
    }

    if ($t_text === '' && empty($t_files_flat)) {
        return bugrelay_json_response($p_response, 400, array(
            'message' => 'Provide note text or at least one file.',
        ));
    }

    // Validate upload permissions and every file BEFORE saving the note
    if (!empty($t_files_flat)) {
        if (!file_is_uploading_enabled() || !file_allow_bug_upload($t_issue_id, $t_user_id, $t_project_id)) {
            return bugrelay_json_response($p_response, 403, array(
                'message' => 'Access denied: file uploads are disabled or not permitted for this issue.',
            ));
        }
        $t_max_size = file_get_max_file_size();
        foreach ($t_files_flat as $t_file) {
            if ($t_file->getError() !== UPLOAD_ERR_OK) {
                return bugrelay_json_response($p_response, 400, array(
                    'message' => 'File upload failed with error code ' . $t_file->getError() . '.',
                ));
            }
            $t_fname = (string)$t_file->getClientFilename();
            if ($t_fname === '' || !file_type_check($t_fname)) {
                return bugrelay_json_response($p_response, 400, array(
                    'message' => "File type not allowed: $t_fname.",
                ));
            }
            if ((int)$t_file->getSize() <= 0) {
                return bugrelay_json_response($p_response, 400, array(
                    'message' => "Uploaded file is empty: $t_fname.",
                ));
            }
            if ((int)$t_file->getSize() > $t_max_size) {
                return bugrelay_json_response($p_response, 400, array(
                    'message' => "File exceeds maximum allowed size ($t_max_size bytes): $t_fname.",
                ));
            }
        }
    }

    if ($t_text === '') {
        $t_names = array_map(function($f) { return $f->getClientFilename(); }, $t_files_flat);
        $t_text = 'Attached: ' . implode(', ', $t_names);
    }

    $t_note_id = bugnote_add($t_issue_id, $t_text, '0:00', $t_is_private);
    $t_saved_attachments = array();

    foreach ($t_files_flat as $t_file) {
        $t_tmp_path = tempnam(sys_get_temp_dir(), 'bugrelay_up_');
        $t_file->moveTo($t_tmp_path);
        $t_file_info = array(
            'name' => $t_file->getClientFilename(),
            'type' => $t_file->getClientMediaType() ?: 'application/octet-stream',
            'tmp_name' => $t_tmp_path,
            'error' => UPLOAD_ERR_OK,
            'size' => (int)$t_file->getSize(),
        );
        $t_added = file_add(
            $t_issue_id,
            $t_file_info,
            'bug',
            '',
            '',
            null,
            0,
            false,
            $t_note_id
        );
        @unlink($t_tmp_path);
        $t_real_file_id = is_array($t_added) ? (int)($t_added['id'] ?? 0) : (int)$t_added;
        $t_saved_attachments[] = array(
            'id' => $t_real_file_id,
            'filename' => $t_file_info['name'],
            'size' => $t_file_info['size'],
            'content_type' => $t_file_info['type'],
        );
    }

    return bugrelay_json_response($p_response, 201, array(
        'note' => array(
            'id' => (int)$t_note_id,
            'text' => $t_text,
            'view_state' => array(
                'id' => $t_is_private ? VS_PRIVATE : VS_PUBLIC,
                'name' => $t_is_private ? 'private' : 'public',
            ),
            'reporter' => bugrelay_serialize_user($t_user_id, $t_project_id),
            'attachments' => $t_saved_attachments,
            'created_at' => date('c'),
            'updated_at' => date('c'),
        ),
    ));
}

/**
 * Resolves a safe non-executable Content-Type for raw attachment downloads.
 * Anything that a browser could render as active HTML/SVG/JS is downgraded to
 * `application/octet-stream`.
 */
function bugrelay_safe_download_content_type($p_raw_type) {
    $t_mime = strtolower(trim(explode(';', (string)$p_raw_type)[0]));
    $t_safe = array(
        'image/png',
        'image/jpeg',
        'image/gif',
        'image/webp',
        'text/plain',
        'text/csv',
        'text/tab-separated-values',
        'application/pdf',
        'application/vnd.ms-excel',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'application/octet-stream',
    );
    if (in_array($t_mime, $t_safe, true)) {
        return $t_mime;
    }
    return 'application/octet-stream';
}

/**
 * GET /plugins/BugRelayAddon/files/{file_id}/raw
 * Streams binary attachment with strict XSS defenses and private-note guards.
 */
function bugrelay_route_download_file_raw($p_request, $p_response, array $p_args) {
    $t_file_id = (int)$p_args['file_id'];
    $t_user_id = (int)auth_get_current_user_id();
    $t_file_table = db_get_table('bug_file');
    $t_res = db_query(
        "SELECT id, bug_id, bugnote_id, filename, file_type, user_id FROM $t_file_table WHERE id = " . db_param(),
        array($t_file_id)
    );
    $t_file = db_fetch_array($t_res);
    if (!$t_file) {
        return bugrelay_json_response($p_response, 404, array(
            'message' => "File #$t_file_id not found.",
        ));
    }

    $t_bug_id = (int)$t_file['bug_id'];
    $t_bugnote_id = (int)($t_file['bugnote_id'] ?? 0);
    $t_uploader_id = (int)$t_file['user_id'];

    if (!bugrelay_can_view_bug($t_bug_id, $t_user_id)) {
        return bugrelay_json_response($p_response, 404, array(
            'message' => "File #$t_file_id not found.",
        ));
    }

    $t_project_id = (int)bug_get_field($t_bug_id, 'project_id');
    $t_view_thr = config_get('view_bug_threshold', null, $t_user_id, $t_project_id);

    // If attached to a note, require visibility and download rights on that note (hides private note files).
    if ($t_bugnote_id > 0) {
        if (
            !bugnote_exists($t_bugnote_id) ||
            !access_has_bugnote_level($t_view_thr, $t_bugnote_id, $t_user_id) ||
            !file_can_download_bugnote_attachments($t_bugnote_id, $t_uploader_id, $t_bug_id)
        ) {
            return bugrelay_json_response($p_response, 404, array(
                'message' => "File #$t_file_id not found.",
            ));
        }
    } elseif (!file_can_download_bug_attachments($t_bug_id, $t_uploader_id)) {
        return bugrelay_json_response($p_response, 404, array(
            'message' => "File #$t_file_id not found.",
        ));
    }

    $t_content = file_get_content($t_file_id);
    if ($t_content === false || !isset($t_content['content'])) {
        return bugrelay_json_response($p_response, 404, array(
            'message' => "File content for #$t_file_id unavailable.",
        ));
    }

    $t_bytes = (string)$t_content['content'];
    $t_etag = '"' . sha1($t_bytes) . '"';
    if ($p_request->getHeaderLine('If-None-Match') === $t_etag) {
        return $p_response->withStatus(304)->withHeader('ETag', $t_etag);
    }

    $t_filename = basename((string)$t_file['filename']);
    $t_filename = preg_replace('/[\r\n"\\\\]/', '_', $t_filename);
    if ($t_filename === '' || $t_filename === '.' || $t_filename === '..') {
        $t_filename = 'attachment_' . $t_file_id;
    }
    $t_safe_type = bugrelay_safe_download_content_type($t_file['file_type']);

    return $p_response
        ->withStatus(200)
        ->withHeader('Content-Type', $t_safe_type)
        ->withHeader('Content-Disposition', 'attachment; filename="' . $t_filename . '"')
        ->withHeader('X-Content-Type-Options', 'nosniff')
        ->withHeader('Content-Security-Policy', "default-src 'none'; sandbox")
        ->withHeader('Content-Length', (string)strlen($t_bytes))
        ->withHeader('ETag', $t_etag)
        ->withHeader('Cache-Control', 'private, max-age=3600')
        ->write($t_bytes);
}

/**
 * GET /plugins/BugRelayAddon/issues/{id}/capabilities
 * Exposes exact user permissions & allowed workflow transitions for visible issues.
 */
function bugrelay_route_issue_capabilities($p_request, $p_response, array $p_args) {
    $t_issue_id = (int)$p_args['id'];
    $t_user_id = (int)auth_get_current_user_id();
    if (!bugrelay_can_view_bug($t_issue_id, $t_user_id)) {
        return bugrelay_json_response($p_response, 404, array(
            'message' => "Issue #$t_issue_id not found.",
        ));
    }

    $t_project_id = (int)bug_get_field($t_issue_id, 'project_id');
    $t_current_status = (int)bug_get_field($t_issue_id, 'status');
    $t_handler_id = (int)bug_get_field($t_issue_id, 'handler_id');
    $t_has_handler = ($t_handler_id > 0);
    $t_is_readonly = bug_is_readonly($t_issue_id);
    $t_project_level = (int)access_get_project_level($t_project_id, $t_user_id);
    $t_is_manager = access_compare_level($t_project_level, MANAGER);
    $t_resolved_threshold = (int)config_get('bug_resolved_status_threshold');
    $t_policies = bugrelay_get_addon_policies();
    $t_require_assignee = !empty($t_policies['require_assignee_to_close']);
    $t_manager_only_close = !empty($t_policies['manager_only_close']);

    $t_allowed_map = get_status_option_list(
        $t_project_level,
        $t_current_status,
        true,
        false,
        $t_project_id
    );

    // Status hygiene: never allow "Assigned" status without an assignee.
    if (!$t_has_handler) {
        unset($t_allowed_map[ASSIGNED]);
        if ($t_require_assignee) {
            unset($t_allowed_map[RESOLVED], $t_allowed_map[CLOSED]);
        }
    }
    if ($t_manager_only_close && !$t_is_manager) {
        unset($t_allowed_map[CLOSED]);
    }

    $t_allowed_statuses = array();
    foreach ($t_allowed_map as $t_status_id => $t_label) {
        $t_allowed_statuses[] = array(
            'id' => (int)$t_status_id,
            'name' => MantisEnum::getLabel(config_get('status_enum_string'), (int)$t_status_id),
            'label' => $t_label,
        );
    }

    $t_can_resolve = !$t_is_readonly &&
        (!$t_require_assignee || $t_has_handler) &&
        $t_current_status < $t_resolved_threshold &&
        array_key_exists(RESOLVED, $t_allowed_map);
    $t_can_close = !$t_is_readonly &&
        (!$t_require_assignee || $t_has_handler) &&
        (!$t_manager_only_close || $t_is_manager) &&
        array_key_exists(CLOSED, $t_allowed_map);

    return bugrelay_json_response($p_response, 200, array(
        'can_edit' => !$t_is_readonly && access_has_bug_level(config_get('update_bug_threshold', null, $t_user_id, $t_project_id), $t_issue_id, $t_user_id),
        'can_assign' => !$t_is_readonly && access_has_bug_level(config_get('update_bug_assign_threshold', null, $t_user_id, $t_project_id), $t_issue_id, $t_user_id),
        'can_resolve' => $t_can_resolve,
        'can_close' => $t_can_close,
        'can_reopen' => bug_check_workflow($t_current_status, config_get('bug_reopen_status', null, $t_user_id, $t_project_id)) &&
            access_has_bug_level(config_get('reopen_bug_threshold', null, $t_user_id, $t_project_id), $t_issue_id, $t_user_id),
        'can_delete_notes' => !$t_is_readonly && access_has_bug_level(config_get('delete_bugnote_threshold', null, $t_user_id, $t_project_id), $t_issue_id, $t_user_id),
        'allowed_statuses' => $t_allowed_statuses,
    ));
}

/**
 * POST /plugins/BugRelayAddon/issues/bulk
 * Bulk assign, close, or priority update enforcing core permissions,
 * read-only guards, workflow transitions, and valid enum values.
 */
function bugrelay_route_bulk_issues($p_request, $p_response) {
    $t_body = $p_request->getParsedBody();
    if (!is_array($t_body) || empty($t_body['issue_ids']) || empty($t_body['action'])) {
        return bugrelay_json_response($p_response, 400, array(
            'message' => 'Required fields: action, issue_ids[].',
        ));
    }

    $t_user_id = (int)auth_get_current_user_id();
    $t_action = (string)$t_body['action'];
    plugin_push_current('BugRelayAddon');
    $t_max = (int)plugin_config_get('max_bulk_items', 50);
    plugin_pop_current();
    $t_ids = array_slice(array_map('intval', (array)$t_body['issue_ids']), 0, $t_max);
    $t_succeeded = array();
    $t_failed = array();

    foreach ($t_ids as $t_id) {
        try {
            if (!bugrelay_can_view_bug($t_id, $t_user_id)) {
                throw new Exception("Issue #$t_id not found.");
            }
            if (bug_is_readonly($t_id)) {
                throw new Exception("Issue #$t_id is read-only.");
            }

            $t_project_id = (int)bug_get_field($t_id, 'project_id');

            switch ($t_action) {
                case 'assign':
                    access_ensure_bug_level(config_get('update_bug_assign_threshold', null, $t_user_id, $t_project_id), $t_id);
                    $t_handler_id = (int)($t_body['handler_id'] ?? 0);
                    bug_assign($t_id, $t_handler_id);
                    if ($t_handler_id === 0 && (int)bug_get_field($t_id, 'status') === ASSIGNED) {
                        bug_set_field($t_id, 'status', NEW_);
                    }
                    break;
                case 'close':
                    $t_policies = bugrelay_get_addon_policies();
                    $t_handler_id = (int)bug_get_field($t_id, 'handler_id');
                    if (!empty($t_policies['require_assignee_to_close']) && $t_handler_id <= 0) {
                        throw new Exception("Issue #$t_id must be assigned before it can be closed.");
                    }
                    $t_project_level = (int)access_get_project_level($t_project_id, $t_user_id);
                    if (!empty($t_policies['manager_only_close']) && !access_compare_level($t_project_level, MANAGER)) {
                        throw new Exception("Only managers can close issue #$t_id.");
                    }
                    $t_current_status = (int)bug_get_field($t_id, 'status');
                    $t_allowed_map = get_status_option_list(
                        $t_project_level,
                        $t_current_status,
                        true,
                        false,
                        $t_project_id
                    );
                    if (!array_key_exists(CLOSED, $t_allowed_map) || !bug_check_workflow($t_current_status, CLOSED)) {
                        throw new Exception("Closing issue #$t_id is not permitted by workflow or role.");
                    }
                    $t_res_id = (int)($t_body['resolution_id'] ?? FIXED);
                    if (!MantisEnum::hasValue(config_get('resolution_enum_string', null, $t_user_id, $t_project_id), $t_res_id)) {
                        throw new Exception("Invalid resolution ID: $t_res_id.");
                    }
                    $t_note_text = trim((string)($t_body['note'] ?? ''));
                    if (
                        $t_note_text !== '' &&
                        !access_has_bug_level(
                            config_get('add_bugnote_threshold', null, $t_user_id, $t_project_id),
                            $t_id,
                            $t_user_id
                        )
                    ) {
                        throw new Exception("Access denied: you cannot add notes to issue #$t_id.");
                    }
                    bug_set_field($t_id, 'resolution', $t_res_id);
                    bug_close($t_id, $t_note_text);
                    break;
                case 'update_priority':
                    access_ensure_bug_level(config_get('update_bug_threshold', null, $t_user_id, $t_project_id), $t_id);
                    $t_prio_id = (int)($t_body['priority_id'] ?? NORMAL);
                    if (!MantisEnum::hasValue(config_get('priority_enum_string', null, $t_user_id, $t_project_id), $t_prio_id)) {
                        throw new Exception("Invalid priority ID: $t_prio_id.");
                    }
                    bug_set_field($t_id, 'priority', $t_prio_id);
                    break;
                default:
                    throw new Exception("Unsupported bulk action: $t_action");
            }
            $t_succeeded[] = $t_id;
        } catch (Throwable $e) {
            $t_failed[] = array('id' => $t_id, 'error' => $e->getMessage());
        }
    }

    return bugrelay_json_response($p_response, 200, array(
        'succeeded' => $t_succeeded,
        'failed' => $t_failed,
    ));
}

function bugrelay_route_register_device($p_request, $p_response) {
    $t_body = $p_request->getParsedBody();
    $t_token = trim((string)($t_body['push_token'] ?? ''));
    if ($t_token === '') {
        return bugrelay_json_response($p_response, 400, array('message' => 'push_token is required.'));
    }

    $t_user_id = (int)auth_get_current_user_id();
    $t_name = substr(trim((string)($t_body['device_name'] ?? 'Mobile Device')), 0, 128);
    $t_platform = substr(trim((string)($t_body['platform'] ?? 'android')), 0, 32);
    $t_now = time();
    $t_table = plugin_table('devices', 'BugRelayAddon');

    db_query(
        "DELETE FROM $t_table WHERE user_id = " . db_param() . " AND push_token = " . db_param(),
        array($t_user_id, $t_token)
    );
    db_query(
        "INSERT INTO $t_table (user_id, device_name, push_token, platform, created_at, updated_at)
         VALUES (" . db_param() . ", " . db_param() . ", " . db_param() . ", " . db_param() . ", " . db_param() . ", " . db_param() . ")",
        array($t_user_id, $t_name, $t_token, $t_platform, $t_now, $t_now)
    );

    return bugrelay_json_response($p_response, 201, array('registered' => true));
}

function bugrelay_route_unregister_device($p_request, $p_response, array $p_args) {
    $t_user_id = (int)auth_get_current_user_id();
    $t_table = plugin_table('devices', 'BugRelayAddon');
    db_query(
        "DELETE FROM $t_table WHERE user_id = " . db_param() . " AND push_token = " . db_param(),
        array($t_user_id, urldecode((string)$p_args['token']))
    );
    return bugrelay_json_response($p_response, 200, array('unregistered' => true));
}

function bugrelay_route_auth_logout($p_request, $p_response) {
    require_api('api_token_api.php');
    $t_auth = $p_request->getHeaderLine('Authorization');
    $t_raw_token = preg_replace('/^Bearer\s+/i', '', trim($t_auth));
    if ($t_raw_token !== '') {
        $t_user_id = (int)auth_get_current_user_id();
        $t_hash = api_token_hash($t_raw_token);
        $t_token_table = db_get_table('api_token');
        $t_res = db_query(
            "SELECT id FROM $t_token_table WHERE user_id = " . db_param() . " AND hash = " . db_param(),
            array($t_user_id, $t_hash)
        );
        if ($t_row = db_fetch_array($t_res)) {
            api_token_revoke((int)$t_row['id'], $t_user_id);
        }
    }
    return bugrelay_json_response($p_response, 200, array('revoked' => true));
}

/**
 * GET /plugins/BugRelayAddon/notifications?unread_only=0&limit=40
 */
function bugrelay_route_notifications_list($p_request, $p_response) {
    require_once dirname(__DIR__) . '/core/notification_dispatcher.php';
    $t_table = bugrelay_ensure_notifications_table();
    $t_user_id = (int)auth_get_current_user_id();
    $t_params = $p_request->getQueryParams();
    $t_unread_only = isset($t_params['unread_only']) &&
        ($t_params['unread_only'] === '1' || strtolower((string)$t_params['unread_only']) === 'true');
    $t_limit = max(1, min(100, (int)($t_params['limit'] ?? 40)));

    $t_where = "user_id = " . db_param();
    if ($t_unread_only) {
        $t_where .= " AND is_read = 0";
    }
    $t_res = db_query(
        "SELECT id, actor_id, issue_id, note_id, event_type, title, body, is_read, created_at
         FROM $t_table
         WHERE $t_where
         ORDER BY created_at DESC, id DESC",
        array($t_user_id),
        $t_limit,
        0
    );

    $t_items = array();
    while ($t_row = db_fetch_array($t_res)) {
        $t_issue_id = (int)$t_row['issue_id'];
        $t_note_id = (int)$t_row['note_id'];
        // Defense-in-depth: re-verify access in case permissions changed since creation
        if ($t_issue_id > 0 && !bugrelay_user_can_view_notification_target($t_user_id, $t_issue_id, $t_note_id > 0 ? $t_note_id : null)) {
            continue;
        }
        $t_project_id = ($t_issue_id > 0 && bug_exists($t_issue_id))
            ? (int)bug_get_field($t_issue_id, 'project_id')
            : null;
        $t_items[] = array(
            'id' => (int)$t_row['id'],
            'issue_id' => $t_issue_id,
            'note_id' => $t_note_id,
            'event_type' => (string)$t_row['event_type'],
            'title' => (string)$t_row['title'],
            'body' => (string)$t_row['body'],
            'is_read' => ((int)$t_row['is_read']) === 1,
            'actor' => bugrelay_serialize_user((int)$t_row['actor_id'], $t_project_id),
            'created_at' => date('c', (int)$t_row['created_at']),
        );
    }

    $t_unread_res = db_query(
        "SELECT id, issue_id, note_id FROM $t_table WHERE user_id = " . db_param() . " AND is_read = 0",
        array($t_user_id)
    );
    $t_unread_count = 0;
    while ($t_urow = db_fetch_array($t_unread_res)) {
        $t_uiid = (int)$t_urow['issue_id'];
        $t_unid = (int)$t_urow['note_id'];
        if ($t_uiid === 0 || bugrelay_user_can_view_notification_target($t_user_id, $t_uiid, $t_unid > 0 ? $t_unid : null)) {
            $t_unread_count++;
        }
    }

    return bugrelay_json_response($p_response, 200, array(
        'unread_count' => $t_unread_count,
        'notifications' => $t_items,
    ));
}

/**
 * POST /plugins/BugRelayAddon/notifications/{id}/read
 */
function bugrelay_route_notifications_mark_read($p_request, $p_response, array $p_args) {
    require_once dirname(__DIR__) . '/core/notification_dispatcher.php';
    $t_table = bugrelay_ensure_notifications_table();
    $t_user_id = (int)auth_get_current_user_id();
    $t_id = (int)$p_args['id'];

    db_query(
        "UPDATE $t_table SET is_read = 1 WHERE id = " . db_param() . " AND user_id = " . db_param(),
        array($t_id, $t_user_id)
    );
    return bugrelay_json_response($p_response, 200, array('read' => true, 'id' => $t_id));
}

/**
 * POST /plugins/BugRelayAddon/notifications/read-all
 */
function bugrelay_route_notifications_read_all($p_request, $p_response) {
    require_once dirname(__DIR__) . '/core/notification_dispatcher.php';
    $t_table = bugrelay_ensure_notifications_table();
    $t_user_id = (int)auth_get_current_user_id();

    db_query(
        "UPDATE $t_table SET is_read = 1 WHERE user_id = " . db_param() . " AND is_read = 0",
        array($t_user_id)
    );
    return bugrelay_json_response($p_response, 200, array('read_all' => true));
}

/**
 * POST /plugins/BugRelayAddon/notifications/test
 * Creates a sample unread notification referencing only an issue the caller may view.
 */
function bugrelay_route_notifications_test($p_request, $p_response) {
    require_once dirname(__DIR__) . '/core/notification_dispatcher.php';
    $t_user_id = (int)auth_get_current_user_id();

    $t_bug_table = db_get_table('bug');
    $t_visible_where = bugrelay_build_visible_bugs_where(ALL_PROJECTS, $t_user_id);
    $t_issue_id = 0;
    if ($t_visible_where !== false && $t_visible_where !== '1 = 0') {
        $t_res = db_query(
            "SELECT id FROM $t_bug_table WHERE $t_visible_where ORDER BY id DESC",
            array(),
            1,
            0
        );
        if ($t_row = db_fetch_array($t_res)) {
            $t_issue_id = (int)$t_row['id'];
        }
    }

    $t_title = $t_issue_id > 0
        ? 'Test notification for #' . str_pad((string)$t_issue_id, 6, '0', STR_PAD_LEFT)
        : 'Test notification from BugRelayAddon';
    $t_body = 'In-app inbox and local mobile notifications are connected and working.';

    $t_id = bugrelay_insert_notification(
        $t_user_id,
        $t_user_id,
        $t_issue_id,
        0,
        'test',
        $t_title,
        $t_body
    );

    return bugrelay_json_response($p_response, 201, array(
        'notification' => array(
            'id' => $t_id,
            'issue_id' => $t_issue_id,
            'note_id' => 0,
            'event_type' => 'test',
            'title' => $t_title,
            'body' => $t_body,
            'is_read' => false,
            'actor' => bugrelay_serialize_user($t_user_id),
            'created_at' => date('c'),
        ),
    ));
}

/* ---- Serialization helpers ---- */

function bugrelay_query_issue_ids($p_sql, $p_limit) {
    $t_res = db_query($p_sql, array(), (int)$p_limit, 0);
    $t_ids = array();
    while ($t_row = db_fetch_array($t_res)) {
        $t_ids[] = (int)$t_row['id'];
    }
    return $t_ids;
}

function bugrelay_serialize_user($p_user_id, $p_project_id = null) {
    $t_uid = (int)$p_user_id;
    if ($t_uid <= 0 || !user_exists($t_uid)) {
        return null;
    }

    $t_result = array(
        'id' => $t_uid,
        'name' => user_get_username($t_uid),
        'real_name' => user_get_realname($t_uid),
    );

    $t_current_uid = (int)auth_get_current_user_id();
    $t_email_thr = config_get('show_user_email_threshold', null, $t_current_uid, $p_project_id);
    if ($t_uid === $t_current_uid || access_has_project_level($t_email_thr, $p_project_id, $t_current_uid)) {
        $t_result['email'] = user_get_email($t_uid);
    }

    return $t_result;
}

function bugrelay_serialize_issue_summary($p_bug_id) {
    $t_bug = bug_get($p_bug_id, true);
    $t_project_id = (int)$t_bug->project_id;
    $t_status_id = (int)$t_bug->status;
    $t_priority_id = (int)$t_bug->priority;
    $t_severity_id = (int)$t_bug->severity;
    $t_resolution_id = (int)$t_bug->resolution;

    return array(
        'id' => (int)$t_bug->id,
        'summary' => $t_bug->summary,
        'description' => $t_bug->description,
        'project' => array(
            'id' => $t_project_id,
            'name' => project_get_name($t_project_id),
        ),
        'category' => array(
            'id' => (int)$t_bug->category_id,
            'name' => category_get_name($t_bug->category_id),
        ),
        'status' => array(
            'id' => $t_status_id,
            'name' => MantisEnum::getLabel(config_get('status_enum_string'), $t_status_id),
            'label' => get_enum_element('status', $t_status_id),
        ),
        'priority' => array(
            'id' => $t_priority_id,
            'name' => MantisEnum::getLabel(config_get('priority_enum_string'), $t_priority_id),
            'label' => get_enum_element('priority', $t_priority_id),
        ),
        'severity' => array(
            'id' => $t_severity_id,
            'name' => MantisEnum::getLabel(config_get('severity_enum_string'), $t_severity_id),
            'label' => get_enum_element('severity', $t_severity_id),
        ),
        'resolution' => array(
            'id' => $t_resolution_id,
            'name' => MantisEnum::getLabel(config_get('resolution_enum_string'), $t_resolution_id),
            'label' => get_enum_element('resolution', $t_resolution_id),
        ),
        'reporter' => bugrelay_serialize_user((int)$t_bug->reporter_id, $t_project_id),
        'handler' => bugrelay_serialize_user((int)$t_bug->handler_id, $t_project_id),
        'created_at' => date('c', (int)$t_bug->date_submitted),
        'updated_at' => date('c', (int)$t_bug->last_updated),
    );
}

/**
 * Serializes BugRelayAddon settings for administrators (never exposes the raw webhook_secret).
 */
function bugrelay_serialize_addon_config() {
    plugin_push_current('BugRelayAddon');
    $t_cfg = array(
        'strict_user_scope' => plugin_config_get('strict_user_scope', OFF) === ON,
        'manager_only_close' => plugin_config_get('manager_only_close', OFF) === ON,
        'require_assignee_to_close' => plugin_config_get('require_assignee_to_close', OFF) === ON,
        'enable_password_login' => plugin_config_get('enable_password_login', ON) === ON,
        'max_mobile_tokens' => (int)plugin_config_get('max_mobile_tokens', 10),
        'max_bulk_items' => (int)plugin_config_get('max_bulk_items', 50),
        'webhook_url' => (string)plugin_config_get('webhook_url', ''),
        'has_webhook_secret' => trim((string)plugin_config_get('webhook_secret', '')) !== '',
    );
    plugin_pop_current();
    return $t_cfg;
}

/**
 * GET /plugins/BugRelayAddon/config
 * Administrator-only endpoint returning current BugRelayAddon settings.
 */
function bugrelay_route_get_config($p_request, $p_response) {
    $t_user_id = (int)auth_get_current_user_id();
    if (!access_has_global_level(config_get('manage_plugin_threshold'), $t_user_id)) {
        return bugrelay_json_response($p_response, 403, array(
            'message' => 'Access denied: administrator plugin management permission required.',
        ));
    }

    return bugrelay_json_response($p_response, 200, array(
        'config' => bugrelay_serialize_addon_config(),
    ));
}

/**
 * PATCH /plugins/BugRelayAddon/config
 * Administrator-only endpoint updating BugRelayAddon policy & server settings.
 */
function bugrelay_route_update_config($p_request, $p_response) {
    $t_user_id = (int)auth_get_current_user_id();
    if (!access_has_global_level(config_get('manage_plugin_threshold'), $t_user_id)) {
        return bugrelay_json_response($p_response, 403, array(
            'message' => 'Access denied: administrator plugin management permission required.',
        ));
    }

    $t_body = $p_request->getParsedBody();
    if (!is_array($t_body)) {
        return bugrelay_json_response($p_response, 400, array(
            'message' => 'Expected JSON body.',
        ));
    }

    // Validate webhook_url before mutating any config values
    if (array_key_exists('webhook_url', $t_body)) {
        $t_url = trim((string)$t_body['webhook_url']);
        if ($t_url !== '') {
            $t_scheme = strtolower((string)parse_url($t_url, PHP_URL_SCHEME));
            if ($t_scheme !== 'https' || filter_var($t_url, FILTER_VALIDATE_URL) === false) {
                return bugrelay_json_response($p_response, 400, array(
                    'message' => 'webhook_url must be a valid https:// URL.',
                ));
            }
        }
    }

    plugin_push_current('BugRelayAddon');
    if (array_key_exists('strict_user_scope', $t_body)) {
        plugin_config_set('strict_user_scope', !empty($t_body['strict_user_scope']) ? ON : OFF);
    }
    if (array_key_exists('manager_only_close', $t_body)) {
        plugin_config_set('manager_only_close', !empty($t_body['manager_only_close']) ? ON : OFF);
    }
    if (array_key_exists('require_assignee_to_close', $t_body)) {
        plugin_config_set('require_assignee_to_close', !empty($t_body['require_assignee_to_close']) ? ON : OFF);
    }
    if (array_key_exists('enable_password_login', $t_body)) {
        plugin_config_set('enable_password_login', !empty($t_body['enable_password_login']) ? ON : OFF);
    }
    if (array_key_exists('max_mobile_tokens', $t_body)) {
        $t_val = max(1, min(50, (int)$t_body['max_mobile_tokens']));
        plugin_config_set('max_mobile_tokens', $t_val);
    }
    if (array_key_exists('max_bulk_items', $t_body)) {
        $t_val = max(1, min(200, (int)$t_body['max_bulk_items']));
        plugin_config_set('max_bulk_items', $t_val);
    }
    if (array_key_exists('webhook_url', $t_body)) {
        plugin_config_set('webhook_url', trim((string)$t_body['webhook_url']));
    }
    if (!empty($t_body['clear_webhook_secret'])) {
        plugin_config_set('webhook_secret', '');
    } elseif (isset($t_body['webhook_secret']) && (string)$t_body['webhook_secret'] !== '') {
        plugin_config_set('webhook_secret', (string)$t_body['webhook_secret']);
    }
    plugin_pop_current();

    return bugrelay_json_response($p_response, 200, array(
        'config' => bugrelay_serialize_addon_config(),
    ));
}
