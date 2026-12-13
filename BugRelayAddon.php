<?php
/**
 * BugRelayAddon — MantisBT REST API Extension Plugin for BugRelay Mobile App.
 *
 * Mounts upgrade-safe REST endpoints under `/api/rest/plugins/BugRelayAddon/*`
 * via MantisBT's built-in `EVENT_REST_API_ROUTES` Slim router hook without
 * modifying any MantisBT core files.
 */
class BugRelayAddonPlugin extends MantisPlugin {
    public function register() {
        $this->name = 'BugRelay API Addon';
        $this->description = 'Extends MantisBT REST API v2 with lossless in-place note editing, SQL dashboard aggregations, dynamic search, multipart binary file upload/download, workflow capabilities, bulk operations, and push/webhook event hooks.';
        $this->version = '2.1.1';
        $this->requires = array(
            'MantisCore' => '2.25.0',
        );
        $this->author = 'BugRelay';
        $this->url = '';
        $this->page = 'config';
    }

    public function config() {
        return array(
            'enable_password_login' => ON,
            'max_mobile_tokens' => 10,
            'webhook_url' => '',
            'webhook_secret' => '',
            'max_bulk_items' => 50,
            // Optional workflow policy flags (all OFF by default to stay 100%
            // faithful to MantisBT Core thresholds and project visibility).
            'strict_user_scope' => OFF,
            'manager_only_close' => OFF,
            'require_assignee_to_close' => OFF,
        );
    }

    public function schema() {
        return array(
            array(
                'CreateTableSQL',
                array(
                    plugin_table('devices'),
                    '
                    id          I       NOTNULL UNSIGNED AUTOINCREMENT PRIMARY,
                    user_id     I       NOTNULL UNSIGNED,
                    device_name C(128)  NOTNULL DEFAULT \'\',
                    push_token  C(255)  NOTNULL,
                    platform    C(32)   NOTNULL DEFAULT \'android\',
                    created_at  I       NOTNULL UNSIGNED DEFAULT 0,
                    updated_at  I       NOTNULL UNSIGNED DEFAULT 0
                    ',
                ),
            ),
            array(
                'CreateIndexSQL',
                array(
                    'idx_bugrelay_devices_user_token',
                    plugin_table('devices'),
                    'user_id, push_token',
                    array('UNIQUE'),
                ),
            ),
        );
    }

    public function install() {
        require_once __DIR__ . '/core/notification_dispatcher.php';
        bugrelay_ensure_notifications_table();
        return true;
    }

    public function hooks() {
        return array(
            'EVENT_REST_API_ROUTES' => 'onRestApiRoutes',
            'EVENT_REPORT_BUG' => 'onIssueReported',
            'EVENT_UPDATE_BUG' => 'onIssueUpdated',
            'EVENT_BUGNOTE_ADD' => 'onNoteAdded',
            'EVENT_NOTIFY_USER_INCLUDE' => 'onNotifyUserInclude',
        );
    }

    public function onRestApiRoutes($p_event, $p_event_args) {
        require_once __DIR__ . '/api/routes.php';
        $t_app = $p_event_args['app'];
        bugrelay_api_addon_register_routes($t_app);
    }

    public function onIssueReported($p_event, $p_bug_data, $p_bug_id) {
        require_once __DIR__ . '/core/notification_dispatcher.php';
        bugrelay_dispatch_issue_event('issue.created', (int)$p_bug_id, null);
    }

    public function onIssueUpdated($p_event, $p_existing_bug, $p_updated_bug) {
        require_once __DIR__ . '/core/notification_dispatcher.php';
        $t_event_type = ((int)$p_existing_bug->handler_id !== (int)$p_updated_bug->handler_id && (int)$p_updated_bug->handler_id > 0)
            ? 'issue.assigned'
            : 'issue.updated';
        bugrelay_dispatch_issue_event($t_event_type, (int)$p_updated_bug->id, null);
    }

    public function onNoteAdded($p_event, $p_bug_id, $p_bugnote_id, $p_files = array()) {
        require_once __DIR__ . '/core/notification_dispatcher.php';
        bugrelay_dispatch_issue_event('note.added', (int)$p_bug_id, (int)$p_bugnote_id);
    }

    /**
     * Captures issue mutations from REST API / SOAP (`mc_issue_update`) as well
     * as web updates, since `mc_issue_update` triggers `email_*` notifications
     * without signaling `EVENT_UPDATE_BUG`.
     */
    public function onNotifyUserInclude($p_event, $p_bug_id, $p_notify_type) {
        $t_type = strtolower((string)$p_notify_type);
        if ($t_type === 'bugnote' || $t_type === 'new' || $t_type === 'relation' || $t_type === 'monitor') {
            return array();
        }
        $t_mapped = 'issue.updated';
        if ($t_type === 'owner' || $t_type === 'assigned') {
            $t_mapped = 'issue.assigned';
        } elseif ($t_type === 'resolved') {
            $t_mapped = 'issue.resolved';
        } elseif ($t_type === 'closed') {
            $t_mapped = 'issue.closed';
        } elseif ($t_type === 'reopened') {
            $t_mapped = 'issue.reopened';
        }

        require_once __DIR__ . '/core/notification_dispatcher.php';
        bugrelay_dispatch_issue_event($t_mapped, (int)$p_bug_id, null);
        return array();
    }
}
