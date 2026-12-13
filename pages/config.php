<?php
/**
 * MantisBT Web UI Configuration Page for BugRelayAddon.
 * Accessible via Manage -> Manage Plugins -> BugRelay API Addon
 * (`plugin.php?page=BugRelayAddon/config`).
 */

auth_reauthenticate();
access_ensure_global_level(config_get('manage_plugin_threshold'));

layout_page_header('BugRelay API Addon — Configuration');
layout_page_begin('manage_overview_page.php');
print_manage_menu('manage_plugin_page.php');

$t_enable_password_login = plugin_config_get('enable_password_login', ON) === ON;
$t_max_mobile_tokens = (int)plugin_config_get('max_mobile_tokens', 10);
$t_max_bulk_items = (int)plugin_config_get('max_bulk_items', 50);
$t_strict_user_scope = plugin_config_get('strict_user_scope', OFF) === ON;
$t_manager_only_close = plugin_config_get('manager_only_close', OFF) === ON;
$t_require_assignee_to_close = plugin_config_get('require_assignee_to_close', OFF) === ON;
$t_webhook_url = (string)plugin_config_get('webhook_url', '');
$t_has_webhook_secret = trim((string)plugin_config_get('webhook_secret', '')) !== '';
$t_saved = gpc_get_bool('saved', false);
$t_error = gpc_get_string('error', '');
?>

<div class="col-md-12 col-xs-12">
<div class="space-10"></div>

<?php if ($t_saved) { ?>
<div class="alert alert-success">
    <i class="fa fa-check"></i> BugRelay API Addon settings saved.
</div>
<?php } ?>

<?php if ($t_error !== '') { ?>
<div class="alert alert-danger">
    <i class="fa fa-exclamation-triangle"></i> <?php echo string_display_line($t_error); ?>
</div>
<?php } ?>

<div class="form-container">
<form id="bugrelay-config-form" action="<?php echo plugin_page('config_edit'); ?>" method="post">
<?php echo form_security_field('plugin_BugRelayAddon_config_edit'); ?>

<div class="widget-box widget-color-blue2">
    <div class="widget-header widget-header-small">
        <h4 class="widget-title lighter">
            <?php print_icon('fa-sliders', 'ace-icon'); ?>
            BugRelay API Addon: Configuration
        </h4>
    </div>

    <div class="widget-body">
        <div class="widget-main no-padding">
            <div class="table-responsive">
                <table class="table table-bordered table-condensed table-striped">
                    <tr>
                        <th class="category" colspan="2">Workflow Policies (All OFF by default for MantisBT Core parity)</th>
                    </tr>
                    <tr>
                        <td class="category" style="width: 35%;">
                            Strict User Scope (<code>strict_user_scope</code>)<br />
                            <span class="small">
                                When OFF, follows MantisBT Core project visibility (including <code>$g_limit_reporters</code>).
                                When ON, scopes Dashboard, Search &amp; Issues to own/watched issues for Reporters, own/watched + unassigned for Developers, and own/watched + resolved for Updaters.
                            </span>
                        </td>
                        <td>
                            <label>
                                <input type="checkbox" class="ace" name="strict_user_scope" value="1" <?php check_checked($t_strict_user_scope, true); ?> />
                                <span class="lbl"> Enforce strict per-user issue scoping</span>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <td class="category">
                            Manager-Only Close (<code>manager_only_close</code>)<br />
                            <span class="small">
                                When OFF, honors MantisBT <code>$g_set_status_threshold[CLOSED]</code>.
                                When ON, restricts closing tickets (including bulk close) to Manager (70) and above; Developers resolve only.
                            </span>
                        </td>
                        <td>
                            <label>
                                <input type="checkbox" class="ace" name="manager_only_close" value="1" <?php check_checked($t_manager_only_close, true); ?> />
                                <span class="lbl"> Restrict closing issues to Managers &amp; Administrators</span>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <td class="category">
                            Require Assignee to Close (<code>require_assignee_to_close</code>)<br />
                            <span class="small">
                                When OFF, unassigned issues can be closed directly (e.g., duplicates/invalid).
                                When ON, issues must be assigned or picked up before resolving or closing.
                            </span>
                        </td>
                        <td>
                            <label>
                                <input type="checkbox" class="ace" name="require_assignee_to_close" value="1" <?php check_checked($t_require_assignee_to_close, true); ?> />
                                <span class="lbl"> Require an assignee before resolving or closing</span>
                            </label>
                        </td>
                    </tr>

                    <tr>
                        <th class="category" colspan="2">Authentication &amp; Limits</th>
                    </tr>
                    <tr>
                        <td class="category">
                            Password Login (<code>enable_password_login</code>)<br />
                            <span class="small">
                                Allows mobile username &amp; password sign-in (mints a capped API token).
                                <strong>Disable this if your server enforces web MFA or SSO plugins.</strong>
                            </span>
                        </td>
                        <td>
                            <label>
                                <input type="checkbox" class="ace" name="enable_password_login" value="1" <?php check_checked($t_enable_password_login, true); ?> />
                                <span class="lbl"> Enable mobile username &amp; password login</span>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <td class="category">
                            Max Mobile Tokens per User (<code>max_mobile_tokens</code>)<br />
                            <span class="small">Oldest <code>BugRelayMobile:</code> tokens are revoked automatically when exceeded (1–50).</span>
                        </td>
                        <td>
                            <input type="number" class="input-sm" name="max_mobile_tokens" min="1" max="50" value="<?php echo $t_max_mobile_tokens; ?>" />
                        </td>
                    </tr>
                    <tr>
                        <td class="category">
                            Max Bulk Action Items (<code>max_bulk_items</code>)<br />
                            <span class="small">Maximum issues processed in a single bulk assign/close request (1–200).</span>
                        </td>
                        <td>
                            <input type="number" class="input-sm" name="max_bulk_items" min="1" max="200" value="<?php echo $t_max_bulk_items; ?>" />
                        </td>
                    </tr>

                    <tr>
                        <th class="category" colspan="2">Push / Webhook Relay (Optional)</th>
                    </tr>
                    <tr>
                        <td class="category">
                            Webhook URL (<code>webhook_url</code>)<br />
                            <span class="small">Optional <code>https://</code> endpoint for relaying event payloads (dispatched after response shutdown). Leave blank to disable.</span>
                        </td>
                        <td>
                            <input type="url" class="input-sm" style="width: 100%; max-width: 480px;" name="webhook_url" placeholder="https://push.example.com/mantis-hook" value="<?php echo string_attribute($t_webhook_url); ?>" />
                        </td>
                    </tr>
                    <tr>
                        <td class="category">
                            Webhook Secret (<code>webhook_secret</code>)<br />
                            <span class="small">
                                Signs payloads with <code>X-BugRelay-Signature: sha256=...</code>.
                                <?php echo $t_has_webhook_secret ? '<strong>Currently configured.</strong> Leave blank to keep unchanged.' : 'Not currently set.'; ?>
                            </span>
                        </td>
                        <td>
                            <input type="password" class="input-sm" style="width: 100%; max-width: 320px;" name="webhook_secret" autocomplete="new-password" placeholder="<?php echo $t_has_webhook_secret ? '•••••••• (unchanged)' : 'Enter shared secret'; ?>" value="" />
                            <?php if ($t_has_webhook_secret) { ?>
                                <div class="space-4"></div>
                                <label>
                                    <input type="checkbox" class="ace" name="clear_webhook_secret" value="1" />
                                    <span class="lbl"> Clear stored webhook secret</span>
                                </label>
                            <?php } ?>
                        </td>
                    </tr>
                </table>
            </div>
        </div>

        <div class="widget-toolbox padding-8 clearfix">
            <input type="submit" class="btn btn-primary btn-white btn-round" value="Update Configuration" />
        </div>
    </div>
</div>
</form>
</div>
</div>

<?php
layout_page_end();
