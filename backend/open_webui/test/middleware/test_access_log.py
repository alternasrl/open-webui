"""Tests for the NIS2 access log middleware.

Covers:
  - _classify_action: all NIS2 action categories (auth, user, group, config,
    tasks, automations, calendar, skills, pipelines, SCIM, channels, …)
  - _NIS2_SECURITY_ACTIONS membership (nis2=Y flag)
  - _extract_object_ref: URL → (type, id) extraction
  - _outcome_from_status: HTTP status → outcome string
  - log_scheduled_activity: format, fields, meta, nis2=Y level
  - invalidate_user_cache: cache eviction
"""

import logging
from unittest.mock import MagicMock, patch

import pytest
from open_webui.middleware.access_log import (
    _NIS2_SECURITY_ACTIONS,
    AccessLogMiddleware,
    _cache_data,
    _cache_lock,
    _classify_action,
    _decode_allowed_oidc_audit_claims,
    _extract_event_object_ref,
    _extract_object_ref,
    _outcome_from_status,
    _sanitize_audit_object_id,
    _UserContext,
    invalidate_user_cache,
    log_scheduled_activity,
)
from starlette.requests import Request
from starlette.responses import Response

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def classify(method: str, path: str):
    """Thin wrapper that returns (action, is_security) for a given request."""
    return _classify_action(method, path)


@pytest.mark.parametrize(
    ('method', 'path', 'expected'),
    [
        ('POST', '/api/v1/users/user-id/sessions/revoke', ('user', 'user-id')),
        ('DELETE', '/api/v1/models/model/history/revision-id', ('model_history', 'revision-id')),
        ('POST', '/api/v1/models/model/update/version', ('model', None)),
        ('POST', '/api/v1/auths/mfa/verify', ('mfa', None)),
        ('DELETE', '/api/v1/functions/id/function|injected/history/revision', ('function', 'function%7Cinjected')),
        ('POST', '/api/v1/machines/server/chats/chat-id/command', ('terminal_chat', 'chat-id')),
        ('PATCH', '/api/v1/apps/app|id', ('app', 'app%7Cid')),
        ('POST', '/api/v1/apps/manifest/preview', (None, None)),
        ('POST', '/api/v1/channels/webhooks/webhook-id/token-secret', ('channel_webhook', 'webhook-id')),
    ],
)
def test_v0120_event_objects_have_only_sanitized_identifiers(method, path, expected):
    assert _extract_event_object_ref(method, path) == expected


def test_terminal_browser_proxy_path_never_becomes_a_resource_id():
    path = '/api/v1/machines/server/browser/view/sid/ticket-secret/files/private-content-secret'
    assert _extract_event_object_ref('GET', path) == (None, None)


def test_leaderboard_model_path_converter_keeps_history_action():
    assert (
        action_of('GET', '/api/v1/evaluations/leaderboard/org/model/history') == 'EVALUATION_LEADERBOARD_HISTORY_READ'
    )


@pytest.mark.parametrize('path', ['/api/v1/files/user/search', '/api/v1/files/user/count'])
@pytest.mark.parametrize('suffix', ['', '/'])
def test_file_collection_path_and_slash_variant_have_no_file_id(path, suffix):
    assert _extract_event_object_ref('GET', path + suffix) == (None, None)


def action_of(method: str, path: str) -> str:
    return classify(method, path)[0]


def is_nis2(method: str, path: str) -> bool:
    return classify(method, path)[1]


# ---------------------------------------------------------------------------
# Authentication & Session
# ---------------------------------------------------------------------------


class TestClassifyAuth:
    def test_signin(self):
        assert action_of('POST', '/api/v1/auths/signin') == 'AUTH_LOGIN'
        assert is_nis2('POST', '/api/v1/auths/signin')

    def test_signin_wrong_method_is_not_auth_login(self):
        # GET to signin should fall through to READ / catch-all
        action, _ = classify('GET', '/api/v1/auths/signin')
        assert action != 'AUTH_LOGIN'

    def test_ldap_login(self):
        assert action_of('POST', '/api/v1/auths/ldap') == 'AUTH_LOGIN_LDAP'
        assert is_nis2('POST', '/api/v1/auths/ldap')

    def test_signup(self):
        assert action_of('POST', '/api/v1/auths/signup') == 'AUTH_SIGNUP'
        assert is_nis2('POST', '/api/v1/auths/signup')

    def test_signout_post(self):
        # v0.9.3+: signout is POST
        assert action_of('POST', '/api/v1/auths/signout') == 'AUTH_LOGOUT'
        assert is_nis2('POST', '/api/v1/auths/signout')

    def test_password_change(self):
        assert action_of('POST', '/api/v1/auths/update/password') == 'AUTH_PASSWORD_CHANGE'
        assert is_nis2('POST', '/api/v1/auths/update/password')

    def test_api_key_create(self):
        assert action_of('POST', '/api/v1/auths/api_key') == 'AUTH_API_KEY_CREATE'
        assert is_nis2('POST', '/api/v1/auths/api_key')

    def test_api_key_delete(self):
        assert action_of('DELETE', '/api/v1/auths/api_key') == 'AUTH_API_KEY_DELETE'
        assert is_nis2('DELETE', '/api/v1/auths/api_key')

    def test_oauth_session_revoke(self):
        # v0.9.3: DELETE /api/v1/auths/oauth/sessions/{provider} → AUTH_LOGOUT
        assert action_of('DELETE', '/api/v1/auths/oauth/sessions/google') == 'AUTH_LOGOUT'
        assert is_nis2('DELETE', '/api/v1/auths/oauth/sessions/google')

    def test_oidc_callback(self):
        assert action_of('GET', '/oauth/google/login/callback') == 'AUTH_OIDC_LOGIN'
        assert is_nis2('GET', '/oauth/google/login/callback')

    def test_oidc_callback_legacy(self):
        assert action_of('GET', '/oauth/google/callback') == 'AUTH_OIDC_LOGIN'

    def test_mcp_oauth_client_callback(self):
        assert action_of('GET', '/oauth/clients/my-client-id/callback') == 'OAUTH_CLIENT_AUTHORIZE'
        assert is_nis2('GET', '/oauth/clients/my-client-id/callback')

    def test_mcp_oauth_authorize(self):
        assert action_of('GET', '/oauth/clients/my-client-id/authorize') == 'AUTH_OAUTH_AUTHORIZE'
        assert is_nis2('GET', '/oauth/clients/my-client-id/authorize')

    def test_backchannel_logout(self):
        assert action_of('POST', '/oauth/backchannel-logout') == 'AUTH_LOGOUT'
        assert is_nis2('POST', '/oauth/backchannel-logout')

    def test_config_auth(self):
        assert action_of('POST', '/api/v1/auths/admin/config') == 'CONFIG_AUTH'
        assert is_nis2('POST', '/api/v1/auths/admin/config')

    def test_config_ldap(self):
        assert action_of('POST', '/api/v1/auths/admin/config/ldap') == 'CONFIG_LDAP'

    def test_config_ldap_server(self):
        assert action_of('POST', '/api/v1/auths/admin/config/ldap/server') == 'CONFIG_LDAP_SERVER'


# ---------------------------------------------------------------------------
# User Management
# ---------------------------------------------------------------------------


class TestClassifyUser:
    def test_user_create(self):
        assert action_of('POST', '/api/v1/auths/add') == 'USER_CREATE'
        assert is_nis2('POST', '/api/v1/auths/add')

    def test_user_update(self):
        assert action_of('POST', '/api/v1/users/abc-123/update') == 'USER_UPDATE'
        assert is_nis2('POST', '/api/v1/users/abc-123/update')

    def test_user_delete(self):
        assert action_of('DELETE', '/api/v1/users/abc-123') == 'USER_DELETE'
        assert is_nis2('DELETE', '/api/v1/users/abc-123')

    def test_user_permissions_default(self):
        assert action_of('POST', '/api/v1/users/default/permissions') == 'USER_PERMISSIONS_DEFAULT'
        assert is_nis2('POST', '/api/v1/users/default/permissions')

    def test_user_settings_update(self):
        assert action_of('POST', '/api/v1/users/user/settings/update') == 'USER_SETTINGS_UPDATE'

    def test_user_info_update(self):
        assert action_of('POST', '/api/v1/users/user/info/update') == 'USER_INFO_UPDATE'

    def test_user_status_update(self):
        assert action_of('POST', '/api/v1/users/user/status/update') == 'USER_STATUS_UPDATE'


# ---------------------------------------------------------------------------
# Group Management
# ---------------------------------------------------------------------------


class TestClassifyGroup:
    def test_group_create(self):
        assert action_of('POST', '/api/v1/groups/create') == 'GROUP_CREATE'
        assert is_nis2('POST', '/api/v1/groups/create')

    def test_group_update(self):
        assert action_of('POST', '/api/v1/groups/id/grp-456/update') == 'GROUP_UPDATE'
        assert is_nis2('POST', '/api/v1/groups/id/grp-456/update')

    def test_group_delete(self):
        assert action_of('DELETE', '/api/v1/groups/id/grp-456/delete') == 'GROUP_DELETE'
        assert is_nis2('DELETE', '/api/v1/groups/id/grp-456/delete')

    def test_group_member_add(self):
        assert action_of('POST', '/api/v1/groups/id/grp-456/users/add') == 'GROUP_MEMBER_ADD'
        assert is_nis2('POST', '/api/v1/groups/id/grp-456/users/add')

    def test_group_member_remove(self):
        assert action_of('POST', '/api/v1/groups/id/grp-456/users/remove') == 'GROUP_MEMBER_REMOVE'
        assert is_nis2('POST', '/api/v1/groups/id/grp-456/users/remove')


# ---------------------------------------------------------------------------
# System Configuration
# ---------------------------------------------------------------------------


class TestClassifyConfig:
    def test_config_import(self):
        assert action_of('POST', '/api/v1/configs/import') == 'CONFIG_IMPORT'
        assert is_nis2('POST', '/api/v1/configs/import')

    def test_config_export(self):
        assert action_of('GET', '/api/v1/configs/export') == 'CONFIG_EXPORT'
        assert is_nis2('GET', '/api/v1/configs/export')

    def test_config_connections(self):
        assert action_of('POST', '/api/v1/configs/connections') == 'CONFIG_CONNECTIONS'

    def test_config_oauth_client(self):
        assert action_of('POST', '/api/v1/configs/oauth/clients/register') == 'CONFIG_OAUTH_CLIENT'
        assert is_nis2('POST', '/api/v1/configs/oauth/clients/register')

    def test_config_terminal_servers_verify(self):
        assert action_of('POST', '/api/v1/configs/terminal_servers/verify') == 'CONFIG_TERMINAL_SERVERS_VERIFY'
        assert is_nis2('POST', '/api/v1/configs/terminal_servers/verify')

    def test_config_terminal_servers_policy(self):
        assert action_of('POST', '/api/v1/configs/terminal_servers/policy') == 'CONFIG_TERMINAL_SERVERS_POLICY'
        assert is_nis2('POST', '/api/v1/configs/terminal_servers/policy')

    def test_config_code_execution(self):
        assert action_of('POST', '/api/v1/configs/code_execution') == 'CONFIG_CODE_EXECUTION'
        assert is_nis2('POST', '/api/v1/configs/code_execution')

    def test_config_retrieval(self):
        assert action_of('POST', '/api/v1/retrieval/config/update') == 'CONFIG_RETRIEVAL'
        assert is_nis2('POST', '/api/v1/retrieval/config/update')

    def test_config_retrieval_embedding(self):
        assert action_of('POST', '/api/v1/retrieval/embedding/update') == 'CONFIG_RETRIEVAL_EMBEDDING'
        assert is_nis2('POST', '/api/v1/retrieval/embedding/update')

    def test_config_audio(self):
        assert action_of('POST', '/api/v1/audio/config/update') == 'CONFIG_AUDIO'
        assert is_nis2('POST', '/api/v1/audio/config/update')

    def test_config_images(self):
        assert action_of('POST', '/api/v1/images/config/update') == 'CONFIG_IMAGES'
        assert is_nis2('POST', '/api/v1/images/config/update')

    def test_config_images_verify(self):
        assert action_of('POST', '/api/v1/images/verify') == 'CONFIG_IMAGES_VERIFY'
        assert is_nis2('POST', '/api/v1/images/verify')


# ---------------------------------------------------------------------------
# Tasks (AI generation + admin config) — v0.9.5 NIS2 patch
# ---------------------------------------------------------------------------


class TestClassifyTasks:
    def test_config_tasks(self):
        assert action_of('POST', '/api/v1/tasks/config/update') == 'CONFIG_TASKS'
        assert is_nis2('POST', '/api/v1/tasks/config/update')

    def test_task_title_generate(self):
        assert action_of('POST', '/api/v1/tasks/title/completions') == 'TASK_TITLE_GENERATE'
        # Not a security action (read-level AI generation)
        assert not is_nis2('POST', '/api/v1/tasks/title/completions')

    def test_task_followup_generate(self):
        assert action_of('POST', '/api/v1/tasks/follow_up/completions') == 'TASK_FOLLOWUP_GENERATE'

    def test_task_tags_generate(self):
        assert action_of('POST', '/api/v1/tasks/tags/completions') == 'TASK_TAGS_GENERATE'

    def test_task_image_prompt_generate(self):
        assert action_of('POST', '/api/v1/tasks/image_prompt/completions') == 'TASK_IMAGE_PROMPT_GENERATE'

    def test_task_query_generate(self):
        assert action_of('POST', '/api/v1/tasks/queries/completions') == 'TASK_QUERY_GENERATE'

    def test_task_autocomplete_generate(self):
        assert action_of('POST', '/api/v1/tasks/auto/completions') == 'TASK_AUTOCOMPLETE_GENERATE'

    def test_task_emoji_generate(self):
        assert action_of('POST', '/api/v1/tasks/emoji/completions') == 'TASK_EMOJI_GENERATE'

    def test_task_moa_generate(self):
        assert action_of('POST', '/api/v1/tasks/moa/completions') == 'TASK_MOA_GENERATE'


# ---------------------------------------------------------------------------
# Automations — v0.9.x
# ---------------------------------------------------------------------------


class TestClassifyAutomations:
    _AID = 'auto-uuid-1234'

    def test_create(self):
        assert action_of('POST', '/api/v1/automations/create') == 'RESOURCE_CREATE_AUTOMATION'
        assert is_nis2('POST', '/api/v1/automations/create')

    def test_update(self):
        assert action_of('POST', f'/api/v1/automations/{self._AID}/update') == 'RESOURCE_UPDATE_AUTOMATION'
        assert is_nis2('POST', f'/api/v1/automations/{self._AID}/update')

    def test_run(self):
        assert action_of('POST', f'/api/v1/automations/{self._AID}/run') == 'RESOURCE_RUN_AUTOMATION'
        assert is_nis2('POST', f'/api/v1/automations/{self._AID}/run')

    def test_toggle(self):
        assert action_of('POST', f'/api/v1/automations/{self._AID}/toggle') == 'RESOURCE_TOGGLE_AUTOMATION'

    def test_delete(self):
        assert action_of('DELETE', f'/api/v1/automations/{self._AID}/delete') == 'RESOURCE_DELETE_AUTOMATION'
        assert is_nis2('DELETE', f'/api/v1/automations/{self._AID}/delete')

    def test_view_runs(self):
        assert action_of('GET', f'/api/v1/automations/{self._AID}/runs') == 'RESOURCE_VIEW_AUTOMATION_RUNS'


# ---------------------------------------------------------------------------
# Calendar — v0.9.x
# ---------------------------------------------------------------------------


class TestClassifyCalendar:
    _CAL = 'cal-uuid-5678'
    _EVT = 'evt-uuid-9012'

    def test_calendar_create(self):
        assert action_of('POST', '/api/v1/calendars/create') == 'CALENDAR_CREATE'

    def test_calendar_update(self):
        assert action_of('POST', f'/api/v1/calendars/{self._CAL}/update') == 'CALENDAR_UPDATE'

    def test_calendar_set_default(self):
        assert action_of('POST', f'/api/v1/calendars/{self._CAL}/default') == 'CALENDAR_SET_DEFAULT'

    def test_calendar_delete(self):
        assert action_of('DELETE', f'/api/v1/calendars/{self._CAL}/delete') == 'CALENDAR_DELETE'
        assert is_nis2('DELETE', f'/api/v1/calendars/{self._CAL}/delete')

    def test_event_create(self):
        assert action_of('POST', '/api/v1/calendars/events/create') == 'CALENDAR_EVENT_CREATE'

    def test_event_update(self):
        assert action_of('POST', f'/api/v1/calendars/events/{self._EVT}/update') == 'CALENDAR_EVENT_UPDATE'

    def test_event_rsvp(self):
        assert action_of('POST', f'/api/v1/calendars/events/{self._EVT}/rsvp') == 'CALENDAR_EVENT_RSVP'

    def test_event_delete(self):
        assert action_of('DELETE', f'/api/v1/calendars/events/{self._EVT}/delete') == 'CALENDAR_EVENT_DELETE'


# ---------------------------------------------------------------------------
# Skills — v0.9.x
# ---------------------------------------------------------------------------


class TestClassifySkills:
    _SID = 'skill-abc'

    def test_skill_create(self):
        assert action_of('POST', '/api/v1/skills/create') == 'RESOURCE_CREATE_SKILL'
        assert is_nis2('POST', '/api/v1/skills/create')

    def test_skill_update(self):
        assert action_of('POST', f'/api/v1/skills/id/{self._SID}/update') == 'RESOURCE_UPDATE_SKILL'
        assert is_nis2('POST', f'/api/v1/skills/id/{self._SID}/update')

    def test_skill_access_update(self):
        assert action_of('POST', f'/api/v1/skills/id/{self._SID}/access/update') == 'ACCESS_SKILL_UPDATE'
        assert is_nis2('POST', f'/api/v1/skills/id/{self._SID}/access/update')

    def test_skill_toggle(self):
        assert action_of('POST', f'/api/v1/skills/id/{self._SID}/toggle') == 'RESOURCE_TOGGLE_SKILL'

    def test_skill_delete(self):
        assert action_of('DELETE', f'/api/v1/skills/id/{self._SID}/delete') == 'RESOURCE_DELETE_SKILL'
        assert is_nis2('DELETE', f'/api/v1/skills/id/{self._SID}/delete')

    def test_skill_export(self):
        assert action_of('GET', '/api/v1/skills/export') == 'DATA_EXPORT'
        assert is_nis2('GET', '/api/v1/skills/export')


# ---------------------------------------------------------------------------
# SCIM 2.0
# ---------------------------------------------------------------------------


class TestClassifyScim:
    _UID = 'scim-user-42'
    _GID = 'scim-group-7'

    def test_scim_user_create(self):
        assert action_of('POST', '/api/v1/scim/v2/Users') == 'SCIM_USER_CREATE'
        assert is_nis2('POST', '/api/v1/scim/v2/Users')

    def test_scim_user_update(self):
        assert action_of('PUT', f'/api/v1/scim/v2/Users/{self._UID}') == 'SCIM_USER_UPDATE'
        assert is_nis2('PUT', f'/api/v1/scim/v2/Users/{self._UID}')

    def test_scim_user_patch(self):
        assert action_of('PATCH', f'/api/v1/scim/v2/Users/{self._UID}') == 'SCIM_USER_PATCH'
        assert is_nis2('PATCH', f'/api/v1/scim/v2/Users/{self._UID}')

    def test_scim_user_delete(self):
        assert action_of('DELETE', f'/api/v1/scim/v2/Users/{self._UID}') == 'SCIM_USER_DELETE'
        assert is_nis2('DELETE', f'/api/v1/scim/v2/Users/{self._UID}')

    def test_scim_group_create(self):
        assert action_of('POST', '/api/v1/scim/v2/Groups') == 'SCIM_GROUP_CREATE'
        assert is_nis2('POST', '/api/v1/scim/v2/Groups')

    def test_scim_group_delete(self):
        assert action_of('DELETE', f'/api/v1/scim/v2/Groups/{self._GID}') == 'SCIM_GROUP_DELETE'
        assert is_nis2('DELETE', f'/api/v1/scim/v2/Groups/{self._GID}')


# ---------------------------------------------------------------------------
# Pipelines
# ---------------------------------------------------------------------------


class TestClassifyPipelines:
    _PID = 'pipe-001'

    def test_pipeline_upload(self):
        assert action_of('POST', '/api/v1/pipelines/upload') == 'PIPELINE_UPLOAD'
        assert is_nis2('POST', '/api/v1/pipelines/upload')

    def test_pipeline_add(self):
        assert action_of('POST', '/api/v1/pipelines/add') == 'PIPELINE_ADD'
        assert is_nis2('POST', '/api/v1/pipelines/add')

    def test_pipeline_delete(self):
        assert action_of('DELETE', '/api/v1/pipelines/delete') == 'PIPELINE_DELETE'
        assert is_nis2('DELETE', '/api/v1/pipelines/delete')

    def test_pipeline_valves_update(self):
        assert action_of('POST', f'/api/v1/pipelines/{self._PID}/valves/update') == 'PIPELINE_VALVES_UPDATE'
        assert is_nis2('POST', f'/api/v1/pipelines/{self._PID}/valves/update')


# ---------------------------------------------------------------------------
# Channels & Webhooks
# ---------------------------------------------------------------------------


class TestClassifyChannels:
    _CID = 'chan-abc'
    _WID = 'wh-xyz'

    def test_channel_create(self):
        assert action_of('POST', '/api/v1/channels/create') == 'CHANNEL_CREATE'

    def test_channel_delete(self):
        assert action_of('DELETE', f'/api/v1/channels/{self._CID}/delete') == 'CHANNEL_DELETE'

    def test_webhook_create(self):
        assert action_of('POST', f'/api/v1/channels/{self._CID}/webhooks/create') == 'CHANNEL_WEBHOOK_CREATE'
        assert is_nis2('POST', f'/api/v1/channels/{self._CID}/webhooks/create')

    def test_webhook_update(self):
        assert (
            action_of('POST', f'/api/v1/channels/{self._CID}/webhooks/{self._WID}/update') == 'CHANNEL_WEBHOOK_UPDATE'
        )
        assert is_nis2('POST', f'/api/v1/channels/{self._CID}/webhooks/{self._WID}/update')

    def test_webhook_delete(self):
        assert (
            action_of('DELETE', f'/api/v1/channels/{self._CID}/webhooks/{self._WID}/delete') == 'CHANNEL_WEBHOOK_DELETE'
        )
        assert is_nis2('DELETE', f'/api/v1/channels/{self._CID}/webhooks/{self._WID}/delete')


# ---------------------------------------------------------------------------
# _NIS2_SECURITY_ACTIONS membership
# ---------------------------------------------------------------------------


class TestNis2SecurityActionsSet:
    def test_critical_auth_actions_in_set(self):
        for action in (
            'AUTH_LOGIN',
            'AUTH_LOGOUT',
            'AUTH_SIGNUP',
            'AUTH_PASSWORD_CHANGE',
            'AUTH_API_KEY_CREATE',
            'AUTH_OIDC_LOGIN',
            'AUTH_OAUTH_AUTHORIZE',
        ):
            assert action in _NIS2_SECURITY_ACTIONS, action

    def test_config_tasks_in_set(self):
        assert 'CONFIG_TASKS' in _NIS2_SECURITY_ACTIONS

    def test_config_audio_images_in_set(self):
        assert 'CONFIG_AUDIO' in _NIS2_SECURITY_ACTIONS
        assert 'CONFIG_IMAGES' in _NIS2_SECURITY_ACTIONS
        assert 'CONFIG_IMAGES_VERIFY' in _NIS2_SECURITY_ACTIONS

    def test_config_retrieval_in_set(self):
        assert 'CONFIG_RETRIEVAL' in _NIS2_SECURITY_ACTIONS
        assert 'CONFIG_RETRIEVAL_EMBEDDING' in _NIS2_SECURITY_ACTIONS

    def test_config_terminal_in_set(self):
        assert 'CONFIG_TERMINAL_SERVERS_VERIFY' in _NIS2_SECURITY_ACTIONS
        assert 'CONFIG_TERMINAL_SERVERS_POLICY' in _NIS2_SECURITY_ACTIONS

    def test_automation_actions_in_set(self):
        for action in (
            'RESOURCE_CREATE_AUTOMATION',
            'RESOURCE_UPDATE_AUTOMATION',
            'RESOURCE_DELETE_AUTOMATION',
            'RESOURCE_RUN_AUTOMATION',
        ):
            assert action in _NIS2_SECURITY_ACTIONS, action

    def test_scheduled_automation_actions_in_set(self):
        assert 'TASK_AUTOMATION_SCHEDULED' in _NIS2_SECURITY_ACTIONS
        assert 'TASK_AUTOMATION_SCHEDULED_ERROR' in _NIS2_SECURITY_ACTIONS

    def test_calendar_delete_in_set(self):
        assert 'CALENDAR_DELETE' in _NIS2_SECURITY_ACTIONS

    def test_webhook_actions_in_set(self):
        for action in ('CHANNEL_WEBHOOK_CREATE', 'CHANNEL_WEBHOOK_UPDATE', 'CHANNEL_WEBHOOK_DELETE'):
            assert action in _NIS2_SECURITY_ACTIONS, action

    def test_scim_actions_in_set(self):
        for action in (
            'SCIM_USER_CREATE',
            'SCIM_USER_UPDATE',
            'SCIM_USER_PATCH',
            'SCIM_USER_DELETE',
            'SCIM_GROUP_CREATE',
            'SCIM_GROUP_UPDATE',
            'SCIM_GROUP_PATCH',
            'SCIM_GROUP_DELETE',
        ):
            assert action in _NIS2_SECURITY_ACTIONS, action

    def test_skill_actions_in_set(self):
        for action in ('RESOURCE_CREATE_SKILL', 'RESOURCE_UPDATE_SKILL', 'RESOURCE_DELETE_SKILL'):
            assert action in _NIS2_SECURITY_ACTIONS, action

    def test_pipeline_actions_in_set(self):
        for action in ('PIPELINE_UPLOAD', 'PIPELINE_ADD', 'PIPELINE_DELETE', 'PIPELINE_VALVES_UPDATE'):
            assert action in _NIS2_SECURITY_ACTIONS, action

    def test_task_generation_not_in_set(self):
        # AI generation tasks are READ-level, not security-critical
        for action in (
            'TASK_TITLE_GENERATE',
            'TASK_FOLLOWUP_GENERATE',
            'TASK_TAGS_GENERATE',
            'TASK_IMAGE_PROMPT_GENERATE',
            'TASK_QUERY_GENERATE',
            'TASK_AUTOCOMPLETE_GENERATE',
            'TASK_EMOJI_GENERATE',
            'TASK_MOA_GENERATE',
        ):
            assert action not in _NIS2_SECURITY_ACTIONS, action


# ---------------------------------------------------------------------------
# _extract_object_ref
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ('method', 'path', 'expected'),
    [
        ('DELETE', '/api/v1/auths/sessions/session-1', ('auth_session', 'session-1')),
        ('PATCH', '/api/v1/machines/templates/template-1', ('terminal_template', 'template-1')),
        ('POST', '/api/v1/machines/templates/template-1/restart', ('terminal_template', 'template-1')),
        ('POST', '/api/v1/machines/managed/machine-1/configure', ('machine', 'machine-1')),
        ('POST', '/api/v1/auths/sessions/refresh', (None, None)),
        ('GET', '/api/v1/machines/templates/connections', (None, None)),
    ],
)
def test_session_and_template_audit_targets(method, path, expected):
    from open_webui.middleware.access_log import _extract_event_object_ref

    assert _extract_event_object_ref(method, path) == expected


def test_browser_root_uses_specific_audit_route_without_token():
    from open_webui.middleware.audit_routes import audit_route_template, match_route_policy

    path = '/api/v1/machines/server/browser/view/files/ticket-secret/'
    assert match_route_policy('GET', path).action == 'TERMINAL_BROWSER_READ'
    assert audit_route_template('GET', path) == (
        '/api/v1/machines/{server_id}/browser/view/{sid}/{browser_token}/{path:path}'
    )


def test_oidc_audit_context_does_not_reuse_stale_worker_cache(monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from open_webui.middleware import access_log
    from open_webui.models.oauth_sessions import OAuthSessions
    from open_webui.models.users import Users

    monkeypatch.setattr(Users, 'get_user_by_id', AsyncMock(return_value=SimpleNamespace(email='u@x', role='user')))
    sessions = AsyncMock(side_effect=[
        [SimpleNamespace(token={'userinfo': {'sub': 'before'}})],
        [SimpleNamespace(token={'userinfo': {'sub': 'after'}})],
    ])
    monkeypatch.setattr(OAuthSessions, 'get_sessions_by_user_id', sessions)
    access_log.invalidate_user_cache('audit-worker-test')

    async def run():
        assert (await access_log._resolve_user_context('audit-worker-test')).oidc_sub == 'before'
        assert (await access_log._resolve_user_context('audit-worker-test')).oidc_sub == 'after'

    try:
        asyncio.run(run())
    finally:
        access_log.invalidate_user_cache('audit-worker-test')


class TestExtractObjectRef:
    def test_group(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/groups/id/grp-789/update')
        assert obj_type == 'group'
        assert obj_id == 'grp-789'

    def test_user(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/users/usr-111/update')
        assert obj_type == 'user'
        assert obj_id == 'usr-111'

    def test_chat(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/chats/chat-uuid-abc')
        assert obj_type == 'chat'
        assert obj_id == 'chat-uuid-abc'

    def test_automation(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/automations/auto-uuid-1234/run')
        assert obj_type == 'automation'
        assert obj_id == 'auto-uuid-1234'

    def test_calendar_event(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/calendars/events/evt-uuid-9012/update')
        assert obj_type == 'calendar_event'
        assert obj_id == 'evt-uuid-9012'

    def test_calendar(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/calendars/cal-uuid-5678/update')
        assert obj_type == 'calendar'
        assert obj_id == 'cal-uuid-5678'

    def test_skill(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/skills/id/skill-abc/update')
        assert obj_type == 'skill'
        assert obj_id == 'skill-abc'

    def test_scim_user(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/scim/v2/Users/scim-user-42')
        assert obj_type == 'scim_user'
        assert obj_id == 'scim-user-42'

    def test_scim_group(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/scim/v2/Groups/scim-group-7')
        assert obj_type == 'scim_group'
        assert obj_id == 'scim-group-7'

    def test_no_match(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/tasks/title/completions')
        assert obj_type is None
        assert obj_id is None


class TestExtractEventObjectRef:
    def test_models_export_ids_are_recorded_in_object_reference(self):
        scope = {
            'type': 'http',
            'method': 'GET',
            'path': '/api/v1/models/export',
            'query_string': b'ids=model-a&ids=model-b',
            'headers': [],
        }
        request = Request(scope)

        obj_type, obj_id = _extract_event_object_ref(request.method, request.url.path, request.query_params)

        assert obj_type == 'model'
        assert obj_id == 'model-a,model-b'

    def test_models_export_without_ids_keeps_empty_object_reference(self):
        scope = {
            'type': 'http',
            'method': 'GET',
            'path': '/api/v1/models/export',
            'query_string': b'',
            'headers': [],
        }
        request = Request(scope)

        obj_type, obj_id = _extract_event_object_ref(request.method, request.url.path, request.query_params)

        assert obj_type is None
        assert obj_id is None

    def test_models_export_ids_are_percent_encoded_for_audit_log_safety(self):
        scope = {
            'type': 'http',
            'method': 'GET',
            'path': '/api/v1/models/export',
            'query_string': b'ids=model-a%7Crole%3Dadmin%0Aforged&ids=model-b%09tab',
            'headers': [],
        }
        request = Request(scope)

        obj_type, obj_id = _extract_event_object_ref(request.method, request.url.path, request.query_params)

        assert obj_type == 'model'
        assert obj_id == 'model-a%7Crole%3Dadmin%0Aforged,model-b%09tab'

    def test_models_export_dedupes_ids_that_only_collide_after_sanitization(self):
        # Two distinct raw values that both sanitize to the same encoded
        # string must be deduped once, not treated as separate entries
        # (dedup must compare sanitized-to-sanitized, not raw-to-sanitized).
        scope = {
            'type': 'http',
            'method': 'GET',
            'path': '/api/v1/models/export',
            'query_string': b'ids=model%7Ca&ids=model|a',
            'headers': [],
        }
        request = Request(scope)

        obj_type, obj_id = _extract_event_object_ref(request.method, request.url.path, request.query_params)

        assert obj_type == 'model'
        assert obj_id == 'model%7Ca'

    def test_models_export_ids_are_capped_in_count(self):
        many_ids = ','.join(f'model-{i}' for i in range(200))
        scope = {
            'type': 'http',
            'method': 'GET',
            'path': '/api/v1/models/export',
            'query_string': f'ids={many_ids}'.encode(),
            'headers': [],
        }
        request = Request(scope)

        obj_type, obj_id = _extract_event_object_ref(request.method, request.url.path, request.query_params)

        assert obj_type == 'model'
        assert obj_id.count(',') + 1 == 50

    def test_models_export_id_length_is_capped(self):
        long_id = 'x' * 500
        scope = {
            'type': 'http',
            'method': 'GET',
            'path': '/api/v1/models/export',
            'query_string': f'ids={long_id}'.encode(),
            'headers': [],
        }
        request = Request(scope)

        obj_type, obj_id = _extract_event_object_ref(request.method, request.url.path, request.query_params)

        assert obj_type == 'model'
        assert len(obj_id) == 200


class TestSanitizeAuditObjectId:
    def test_encodes_pipe_newline_and_control_characters(self):
        assert _sanitize_audit_object_id('model|x\n\r\t') == 'model%7Cx%0A%0D%09'


# ---------------------------------------------------------------------------
# _decode_allowed_oidc_audit_claims
# ---------------------------------------------------------------------------


class TestAllowedOidcAuditClaims:
    def test_only_allowlisted_claims_are_returned(self):
        token = (
            'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.'
            'eyJzdWIiOiJ1c2VyLTEyMyIsImVtYWlsIjoidXNlckBleGFtcGxlLmNvbSIsImdyb3VwcyI6WyJhZG1pbiJdLCJyb2xlcyI6WyJvd25lciJdLCJhbXIiOlsicHdkIiwibWZhIl0sImF1dGhfdGltZSI6MTcwMDAwMDAwMCwibm9uY2UiOiJzZWNyZXQifQ.'
        )

        claims = _decode_allowed_oidc_audit_claims(token)

        assert claims == {'sub': 'user-123', 'mfa': 'pwd,mfa', 'auth_time': '1700000000'}
        assert 'email' not in claims
        assert 'groups' not in claims
        assert 'roles' not in claims
        assert 'nonce' not in claims


# ---------------------------------------------------------------------------
# _outcome_from_status
# ---------------------------------------------------------------------------


class TestOutcomeFromStatus:
    @pytest.mark.parametrize(
        'code,expected',
        [
            (200, 'success'),
            (201, 'success'),
            (204, 'success'),
            (301, 'redirect'),
            (302, 'redirect'),
            (400, 'failure'),
            (401, 'failure'),
            (403, 'failure'),
            (404, 'failure'),
            (422, 'failure'),
            (500, 'error'),
            (502, 'error'),
            (503, 'error'),
        ],
    )
    def test_outcome_mapping(self, code, expected):
        assert _outcome_from_status(code) == expected


# ---------------------------------------------------------------------------
# log_scheduled_activity — format & NIS2=Y flag
# ---------------------------------------------------------------------------


class TestLogScheduledActivity:
    def _capture_log(self, fn, *args, **kwargs):
        """Call fn(*args) and return the log record emitted to open_webui.access."""
        logger = logging.getLogger('open_webui.access')
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        handler = MagicMock()
        handler.level = logging.DEBUG
        logger.addHandler(handler)
        try:
            fn(*args, **kwargs)
        finally:
            logger.removeHandler(handler)
            logger.setLevel(previous_level)
        assert handler.handle.called, 'No log record emitted'
        return handler.handle.call_args[0][0]

    def test_success_log_fields(self):
        record = self._capture_log(
            log_scheduled_activity,
            'TASK_AUTOMATION_SCHEDULED',
            'alice@example.com',
            'admin',
            'auto-uuid-42',
            'automation',
            200,
            1.234,
            meta='trigger=scheduler|name=Daily Report|chat_id=chat-001',
        )
        msg = record.getMessage()
        assert 'email=alice@example.com' in msg
        assert 'session_id=scheduler' in msg
        assert 'role=admin' in msg
        assert 'action=TASK_AUTOMATION_SCHEDULED' in msg
        assert 'outcome=success' in msg
        assert 'nis2=Y' in msg
        assert 'object=automation:auto-uuid-42' in msg
        assert 'ua=scheduler' in msg
        assert 'time=1.234s' in msg
        assert 'meta=trigger=scheduler|name=Daily Report|chat_id=chat-001' in msg

    def test_error_log_fields(self):
        record = self._capture_log(
            log_scheduled_activity,
            'TASK_AUTOMATION_SCHEDULED_ERROR',
            'unknown',
            'unknown',
            'auto-uuid-42',
            'automation',
            500,
            0.001,
        )
        msg = record.getMessage()
        assert 'action=TASK_AUTOMATION_SCHEDULED_ERROR' in msg
        assert 'outcome=error' in msg
        assert 'nis2=Y' in msg

    def test_log_level_is_warning(self):
        record = self._capture_log(
            log_scheduled_activity,
            'TASK_AUTOMATION_SCHEDULED',
            'bob@example.com',
            'user',
            'auto-uuid-99',
            'automation',
            200,
            0.5,
        )
        assert record.levelno == logging.WARNING

    def test_no_meta_omits_meta_field(self):
        record = self._capture_log(
            log_scheduled_activity,
            'TASK_AUTOMATION_SCHEDULED',
            'carol@example.com',
            'user',
            'auto-uuid-10',
            'automation',
            200,
            0.1,
        )
        msg = record.getMessage()
        assert 'meta=' not in msg

    def test_url_contains_object_id(self):
        record = self._capture_log(
            log_scheduled_activity,
            'TASK_AUTOMATION_SCHEDULED',
            'dave@example.com',
            'admin',
            'auto-uuid-77',
            'automation',
            200,
            2.0,
        )
        msg = record.getMessage()
        assert '/api/v1/automations/auto-uuid-77/run' in msg

    def test_duration_format(self):
        record = self._capture_log(
            log_scheduled_activity,
            'TASK_AUTOMATION_SCHEDULED',
            'eve@example.com',
            'user',
            'auto-uuid-55',
            'automation',
            200,
            12.3456789,
        )
        # 3 decimal places
        assert 'time=12.346s' in record.getMessage()


def test_models_export_dispatch_logs_filtered_ids_without_query_payload(monkeypatch):
    async def scenario():
        middleware = AccessLogMiddleware(lambda scope, receive, send: None)
        monkeypatch.setattr(middleware, '_get_session_id', lambda request: 'session-12345678')
        monkeypatch.setattr(middleware, '_extract_user_uuid', lambda request: None)
        monkeypatch.setattr(middleware, '_get_oidc_claims_from_cookies', lambda request: (None, None))
        monkeypatch.setattr(middleware, '_get_correlation_id', lambda request: None)
        monkeypatch.setattr(middleware, '_get_client_ip', lambda request: '127.0.0.1')

        logger = logging.getLogger('open_webui.access')
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        handler = MagicMock()
        handler.level = logging.DEBUG
        logger.addHandler(handler)
        try:

            async def call_next(request):
                return Response(status_code=200)

            request = Request(
                {
                    'type': 'http',
                    'method': 'GET',
                    'path': '/api/v1/models/export',
                    'query_string': b'ids=model-a&ids=model-b',
                    'headers': [(b'user-agent', b'pytest')],
                    'client': ('127.0.0.1', 12345),
                    'scheme': 'http',
                    'server': ('testserver', 80),
                }
            )

            response = await middleware.dispatch(request, call_next)
        finally:
            logger.removeHandler(handler)
            logger.setLevel(previous_level)

        assert response.status_code == 200
        assert handler.handle.called, 'No log record emitted'
        record = handler.handle.call_args[0][0]
        msg = record.getMessage()

        assert 'email=anonymous' in msg
        assert 'action=DATA_EXPORT' in msg
        assert 'outcome=success' in msg
        assert 'object=model:model-a,model-b' in msg
        assert '"GET /api/v1/models/export" 200' in msg
        assert 'ids=' not in msg

    import asyncio

    asyncio.run(scenario())


def test_models_export_dispatch_sanitizes_delimiters_and_controls(monkeypatch):
    async def scenario():
        middleware = AccessLogMiddleware(lambda scope, receive, send: None)
        monkeypatch.setattr(middleware, '_get_session_id', lambda request: 'session-12345678')
        monkeypatch.setattr(middleware, '_extract_user_uuid', lambda request: None)
        monkeypatch.setattr(middleware, '_get_oidc_claims_from_cookies', lambda request: (None, None))
        monkeypatch.setattr(middleware, '_get_correlation_id', lambda request: None)
        monkeypatch.setattr(middleware, '_get_client_ip', lambda request: '127.0.0.1')

        logger = logging.getLogger('open_webui.access')
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        handler = MagicMock()
        handler.level = logging.DEBUG
        logger.addHandler(handler)
        try:

            async def call_next(request):
                return Response(status_code=200)

            request = Request(
                {
                    'type': 'http',
                    'method': 'GET',
                    'path': '/api/v1/models/export',
                    'query_string': b'ids=model-a%7Crole%3Dadmin%0Aforged',
                    'headers': [(b'user-agent', b'pytest')],
                    'client': ('127.0.0.1', 12345),
                    'scheme': 'http',
                    'server': ('testserver', 80),
                }
            )

            response = await middleware.dispatch(request, call_next)
        finally:
            logger.removeHandler(handler)
            logger.setLevel(previous_level)

        assert response.status_code == 200
        record = handler.handle.call_args[0][0]
        msg = record.getMessage()

        assert 'object=model:model-a%7Crole%3Dadmin%0Aforged' in msg
        assert 'object=model:model-a|role=admin' not in msg
        assert '\n' not in msg
        assert 'ids=' not in msg

    import asyncio

    asyncio.run(scenario())


def test_folder_dispatch_logs_folder_object_reference(monkeypatch):
    async def scenario():
        middleware = AccessLogMiddleware(lambda scope, receive, send: None)
        monkeypatch.setattr(middleware, '_get_session_id', lambda request: 'session-12345678')
        monkeypatch.setattr(middleware, '_extract_user_uuid', lambda request: None)
        monkeypatch.setattr(middleware, '_get_oidc_claims_from_cookies', lambda request: (None, None))
        monkeypatch.setattr(middleware, '_get_correlation_id', lambda request: None)
        monkeypatch.setattr(middleware, '_get_client_ip', lambda request: '127.0.0.1')

        logger = logging.getLogger('open_webui.access')
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        handler = MagicMock()
        handler.level = logging.DEBUG
        logger.addHandler(handler)
        try:

            async def call_next(request):
                return Response(status_code=200)

            request = Request(
                {
                    'type': 'http',
                    'method': 'GET',
                    'path': '/api/v1/folders/folder-42',
                    'query_string': b'',
                    'headers': [(b'user-agent', b'pytest')],
                    'client': ('127.0.0.1', 12345),
                    'scheme': 'http',
                    'server': ('testserver', 80),
                }
            )

            response = await middleware.dispatch(request, call_next)
        finally:
            logger.removeHandler(handler)
            logger.setLevel(previous_level)

        assert response.status_code == 200
        assert handler.handle.called, 'No log record emitted'
        record = handler.handle.call_args[0][0]
        msg = record.getMessage()

        assert 'action=FOLDER_ACCESS_READ' in msg
        assert 'object=folder:folder-42' in msg

    import asyncio

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# invalidate_user_cache
# ---------------------------------------------------------------------------


class TestInvalidateUserCache:
    def test_evicts_entry(self):
        uid = 'test-user-evict'
        ctx = _UserContext(email='x@x.com', oidc_sub=None, mfa_status=None, role='user')
        with _cache_lock:
            _cache_data[uid] = (ctx, 0.0)

        invalidate_user_cache(uid)

        with _cache_lock:
            assert uid not in _cache_data

    def test_missing_key_is_noop(self):
        """Evicting a user not in cache must not raise."""
        invalidate_user_cache('nonexistent-user-id-xyz')


# ---------------------------------------------------------------------------
# New API surfaces added after v0.9.6 (v0.9.7–v0.10.1)
# ---------------------------------------------------------------------------


class TestClassifyPostV096Actions:
    def test_oauth_admin_config_write_is_security_relevant(self):
        assert action_of('POST', '/api/v1/auths/admin/config/oauth') == 'CONFIG_OAUTH_ADMIN'
        assert is_nis2('POST', '/api/v1/auths/admin/config/oauth')

    def test_oauth_admin_config_read_is_not_security_relevant(self):
        assert action_of('GET', '/api/v1/auths/admin/config/oauth') == 'CONFIG_OAUTH_ADMIN_READ'
        assert not is_nis2('GET', '/api/v1/auths/admin/config/oauth')

    def test_chats_delete_all_shared_is_security_relevant(self):
        assert action_of('DELETE', '/api/v1/chats/share/all') == 'CHAT_DELETE_ALL_SHARED'
        assert is_nis2('DELETE', '/api/v1/chats/share/all')

    def test_chats_config_write_is_security_relevant(self):
        assert action_of('POST', '/api/v1/chats/config') == 'CONFIG_CHATS'
        assert is_nis2('POST', '/api/v1/chats/config')

    def test_chats_compact_is_not_security_relevant(self):
        assert action_of('POST', '/api/v1/chats/some-chat-id/compact') == 'CHAT_COMPACT'
        assert not is_nis2('POST', '/api/v1/chats/some-chat-id/compact')

    def test_terminal_servers_lifecycle_is_security_relevant(self):
        assert action_of('POST', '/api/v1/configs/terminal_servers/lifecycle') == 'CONFIG_TERMINAL_SERVERS_LIFECYCLE'
        assert is_nis2('POST', '/api/v1/configs/terminal_servers/lifecycle')

    def test_terminal_servers_refresh_is_security_relevant(self):
        assert action_of('POST', '/api/v1/configs/terminal_servers/refresh') == 'CONFIG_TERMINAL_SERVERS_REFRESH'
        assert is_nis2('POST', '/api/v1/configs/terminal_servers/refresh')

    def test_folder_access_update_is_security_relevant(self):
        assert action_of('POST', '/api/v1/folders/folder-id/access/update') == 'ACCESS_FOLDER_UPDATE'
        assert is_nis2('POST', '/api/v1/folders/folder-id/access/update')

    def test_knowledge_external_connection_create_is_security_relevant(self):
        assert action_of('POST', '/api/v1/knowledge/external/connections') == 'KNOWLEDGE_EXTERNAL_CONNECTION_CREATE'
        assert is_nis2('POST', '/api/v1/knowledge/external/connections')

    def test_knowledge_external_connection_update_is_security_relevant(self):
        assert (
            action_of('PATCH', '/api/v1/knowledge/external/connections/conn-1')
            == 'KNOWLEDGE_EXTERNAL_CONNECTION_UPDATE'
        )
        assert is_nis2('PATCH', '/api/v1/knowledge/external/connections/conn-1')

    def test_knowledge_external_connection_delete_is_security_relevant(self):
        assert (
            action_of('DELETE', '/api/v1/knowledge/external/connections/conn-1')
            == 'KNOWLEDGE_EXTERNAL_CONNECTION_DELETE'
        )
        assert is_nis2('DELETE', '/api/v1/knowledge/external/connections/conn-1')

    def test_knowledge_external_connection_list_is_not_security_relevant(self):
        assert action_of('GET', '/api/v1/knowledge/external/connections') == 'KNOWLEDGE_EXTERNAL_CONNECTION_LIST'
        assert not is_nis2('GET', '/api/v1/knowledge/external/connections')

    def test_memory_search_is_not_security_relevant(self):
        assert action_of('POST', '/api/v1/memories/search') == 'MEMORY_SEARCH'
        assert not is_nis2('POST', '/api/v1/memories/search')


class TestExtractObjectRefV096Additions:
    def test_external_connection_object_ref(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/knowledge/external/connections/conn-42')
        assert obj_type == 'external_connection'
        assert obj_id == 'conn-42'

    def test_external_source_object_ref(self):
        obj_type, obj_id = _extract_object_ref('/api/v1/knowledge/external/source/src-7')
        assert obj_type == 'external_source'
        assert obj_id == 'src-7'

    def test_generic_knowledge_object_ref_still_works(self):
        """Ensure the more-specific external patterns didn't break the generic one."""
        obj_type, obj_id = _extract_object_ref('/api/v1/knowledge/kb-99')
        assert obj_type == 'knowledge'
        assert obj_id == 'kb-99'


class TestClassifyV0113Actions:
    def test_openai_provider_model_catalog(self):
        assert action_of('GET', '/openai/models/0/catalog') == 'MODEL_PROVIDER_CATALOG'
        assert not is_nis2('GET', '/openai/models/0/catalog')

    def test_openai_provider_model_list(self):
        assert action_of('GET', '/openai/models/0') == 'MODEL_PROVIDER_LIST'
        assert not is_nis2('GET', '/openai/models/0')

    def test_openai_provider_model_download(self):
        assert action_of('POST', '/openai/models/0/download') == 'MODEL_PROVIDER_DOWNLOAD'
        assert is_nis2('POST', '/openai/models/0/download')

    def test_openai_provider_model_download_status(self):
        assert action_of('GET', '/openai/models/0/download/status/job-42') == 'MODEL_PROVIDER_DOWNLOAD_STATUS'
        assert not is_nis2('GET', '/openai/models/0/download/status/job-42')

    def test_openai_provider_model_load(self):
        assert action_of('POST', '/openai/models/0/load') == 'MODEL_PROVIDER_LOAD'
        assert is_nis2('POST', '/openai/models/0/load')

    def test_openai_provider_model_unload(self):
        assert action_of('POST', '/openai/models/0/unload') == 'MODEL_PROVIDER_UNLOAD'
        assert is_nis2('POST', '/openai/models/0/unload')

    def test_openai_provider_model_sse(self):
        assert action_of('GET', '/openai/models/0/sse') == 'MODEL_PROVIDER_SSE'
        assert not is_nis2('GET', '/openai/models/0/sse')

    def test_retrieval_process_url(self):
        assert action_of('POST', '/api/v1/retrieval/process/url') == 'RETRIEVAL_PROCESS_URL'

    def test_memory_reindex(self):
        assert action_of('POST', '/api/v1/memories/reindex') == 'MEMORY_REINDEX'
        assert is_nis2('POST', '/api/v1/memories/reindex')

    def test_models_all_is_explicit_non_critical_read(self):
        assert action_of('GET', '/api/v1/models/all') == 'MODEL_LIST_ALL'
        assert not is_nis2('GET', '/api/v1/models/all')

    def test_folder_read_is_explicit_non_critical_read(self):
        assert action_of('GET', '/api/v1/folders/folder-42') == 'FOLDER_ACCESS_READ'
        assert not is_nis2('GET', '/api/v1/folders/folder-42')

    def test_legacy_images_verify_path_has_no_specific_rule(self):
        assert action_of('GET', '/api/v1/images/config/url/verify') == 'READ'
        assert not is_nis2('GET', '/api/v1/images/config/url/verify')

    def test_removed_utils_pdf_path_has_no_specific_rule(self):
        assert action_of('POST', '/api/v1/utils/pdf') == 'WRITE_OTHER'
        assert not is_nis2('POST', '/api/v1/utils/pdf')

    def test_ollama_admin_tags_read(self):
        assert action_of('GET', '/ollama/api/tags/0') == 'OLLAMA_COMPAT_TAGS_READ'
        assert not is_nis2('GET', '/ollama/api/tags/0')

    def test_ollama_admin_version_read(self):
        assert action_of('GET', '/ollama/api/version/0') == 'OLLAMA_COMPAT_VERSION_READ'
        assert not is_nis2('GET', '/ollama/api/version/0')

    def test_ollama_admin_models_read(self):
        assert action_of('GET', '/ollama/v1/models/0') == 'OLLAMA_COMPAT_MODELS_READ'
        assert not is_nis2('GET', '/ollama/v1/models/0')

    def test_ollama_embeddings_api_embed(self):
        assert action_of('POST', '/ollama/api/embed') == 'OLLAMA_EMBEDDINGS'
        assert action_of('POST', '/ollama/api/embed/0') == 'OLLAMA_EMBEDDINGS'

    def test_ollama_embeddings_api_embeddings(self):
        assert action_of('POST', '/ollama/api/embeddings') == 'OLLAMA_EMBEDDINGS'
        assert action_of('POST', '/ollama/api/embeddings/0') == 'OLLAMA_EMBEDDINGS'

    def test_ollama_embeddings_v1(self):
        assert action_of('POST', '/ollama/v1/embeddings') == 'OLLAMA_EMBEDDINGS'
        assert action_of('POST', '/ollama/v1/embeddings/0') == 'OLLAMA_EMBEDDINGS'

    def test_openai_compat_embeddings_shim(self):
        assert action_of('POST', '/api/embeddings') == 'OLLAMA_EMBEDDINGS'
        assert action_of('POST', '/api/v1/embeddings') == 'OLLAMA_EMBEDDINGS'


class TestClassifyV0114DeltaRoutes:
    @pytest.mark.parametrize(
        'method,path,expected_action,expected_nis2,wrong_method',
        [
            ('POST', '/api/v1/images/verify', 'CONFIG_IMAGES_VERIFY', True, 'GET'),
            ('GET', '/api/v1/models/all', 'MODEL_LIST_ALL', False, 'POST'),
            ('GET', '/api/v1/folders/abc123', 'FOLDER_ACCESS_READ', False, 'POST'),
            ('GET', '/api/v1/folders/shared', 'FOLDER_SHARED_READ', False, 'POST'),
            ('POST', '/api/v1/configs/suggestions', 'CONFIG_SUGGESTIONS', False, 'GET'),
            ('GET', '/api/v1/models/export', 'DATA_EXPORT', True, 'POST'),
            ('GET', '/openai/models/0', 'MODEL_PROVIDER_LIST', False, 'POST'),
        ],
    )
    def test_delta_route_classification(self, method, path, expected_action, expected_nis2, wrong_method):
        assert action_of(method, path) == expected_action
        assert is_nis2(method, path) is expected_nis2

        wrong_action, wrong_is_nis2 = classify(wrong_method, path)
        assert wrong_action != expected_action
        if wrong_method == 'POST' and path == '/openai/models/0':
            # This is a real mounted provider proxy write, not an unknown
            # method for the admin-only GET catalog operation.
            assert wrong_action == 'OPENAI_PROXY_WRITE'
            assert wrong_is_nis2 is True
        else:
            assert wrong_is_nis2 is False

    def test_folder_shared_precedes_folder_access_read(self):
        assert action_of('GET', '/api/v1/folders/shared') == 'FOLDER_SHARED_READ'
        assert action_of('GET', '/api/v1/folders/folder-42') == 'FOLDER_ACCESS_READ'
