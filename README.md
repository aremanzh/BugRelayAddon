# BugRelayAddon — MantisBT Backend Plugin

Upgrade-safe MantisBT 2.25+ REST API extension plugin powering Phase 2 & Phase 3 mobile capabilities for **BugRelay**, with **zero MantisBT core edits**.

## Installation

### Docker (e.g., `http://localhost:8989`)
Mount the plugin folder into your MantisBT container's `plugins/` directory:
```yaml
volumes:
  - ./backend_addon/BugRelayAddon:/var/www/html/plugins/BugRelayAddon
```
Or, from the project root, copy it into an existing running container:
```powershell
docker cp .\backend_addon\BugRelayAddon <container_name>:/var/www/html/plugins/BugRelayAddon
```

### Laragon / Local PHP
Copy `backend_addon/BugRelayAddon` into `<mantisbt-root>/plugins/BugRelayAddon`.

### Activation
1. Log in to MantisBT Web UI as Administrator.
2. Open **Manage → Manage Plugins**.
3. Click **Install** next to **BugRelay API Addon**.
4. In the BugRelay Flutter app, open **Settings** — the app automatically detects the addon via `GET /api/rest/plugins/BugRelayAddon/capabilities`.

## Recommended `php.ini` Limits for Excel & CSV Attachments
```ini
upload_max_filesize = 32M
post_max_size = 40M
memory_limit = 256M
```

## Optional Workflow Policy Flags
All policy flags default to `OFF` so existing MantisBT Core thresholds and project visibility remain unchanged unless an administrator opts in:
- `strict_user_scope` (`OFF` | `ON`) — scopes Dashboard & Search/Issues for Reporters (own/watched), Developers (own/watched + unassigned), and Updaters (own/watched + resolved).
- `manager_only_close` (`OFF` | `ON`) — restricts closing issues to `MANAGER` (`70`) and above instead of following `$g_set_status_threshold[CLOSED]`.
- `require_assignee_to_close` (`OFF` | `ON`) — requires an assignee before an issue can be resolved or closed.

## Endpoints Provided

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/rest/plugins/BugRelayAddon/capabilities` | Auto-discover supported addon features |
| `PATCH` | `/api/rest/plugins/BugRelayAddon/issues/{id}/notes/{note_id}` | Lossless in-place note edit (`#000002`) |
| `GET` | `/api/rest/plugins/BugRelayAddon/dashboard?project_id=...` | SQL-aggregated KPIs & status/priority breakdowns |
| `GET` | `/api/rest/plugins/BugRelayAddon/issues/search` | Server-side full-text search & filtering with total count |
| `POST` | `/api/rest/plugins/BugRelayAddon/issues/{id}/notes/upload` | Binary `multipart/form-data` note + Excel/CSV upload |
| `GET` | `/api/rest/plugins/BugRelayAddon/files/{file_id}/raw` | Raw binary file streaming with `ETag` |
| `GET` | `/api/rest/plugins/BugRelayAddon/issues/{id}/capabilities` | Per-issue permissions & allowed workflow transitions |
| `POST` | `/api/rest/plugins/BugRelayAddon/issues/bulk` | Bulk assign, close, or update priority |
| `POST` | `/plugin.php?page=BugRelayAddon/login` | Exchange MantisBT username & password for a full-access API token (capped by `max_mobile_tokens`; disable via `enable_password_login = OFF` if MFA/SSO is required) |
| `POST` | `/api/rest/plugins/BugRelayAddon/auth/logout` | Revoke active device API token |
| `POST/DELETE` | `/api/rest/plugins/BugRelayAddon/devices` | Register/unregister device push tokens |
| `GET` | `/api/rest/plugins/BugRelayAddon/notifications` | Fetch in-app notification inbox & unread count |
| `POST` | `/api/rest/plugins/BugRelayAddon/notifications/{id}/read` | Mark a single notification as read |
| `POST` | `/api/rest/plugins/BugRelayAddon/notifications/read-all` | Mark all notifications as read |
| `POST` | `/api/rest/plugins/BugRelayAddon/notifications/test` | Create a test notification for the signed-in user |

## License

Copyright (C) 2026 BugRelay

BugRelayAddon is free software, licensed under the [GNU General Public License v2.0](LICENSE), the same license family as MantisBT itself. You may redistribute and modify it under the terms of that license. It comes with no warranty.
