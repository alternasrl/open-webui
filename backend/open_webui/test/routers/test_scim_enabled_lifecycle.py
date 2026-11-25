"""SCIM lifecycle against a disposable database, with SCIM enabled at app import."""

import asyncio
import logging
import os
import sys
from pathlib import Path

import httpx
import pytest


def test_scim_provision_deactivate_and_delete_revokes_access(caplog, monkeypatch):
    if os.environ.get('SCIM_LIFECYCLE_TEST') != 'isolated':
        pytest.skip('requires isolated SCIM lifecycle runner')
    root = Path(__file__).resolve().parents[4]
    data_path = Path(os.environ['DATA_DIR'])
    data = data_path.resolve()
    assert data_path.is_absolute() and data_path == data
    assert data.parent == (root / '.superpowers').resolve() and data.name.startswith('t2-be-scim-')
    home = data / 'home'
    assert set(data.iterdir()) == {home} and home.is_dir() and not home.is_symlink()
    assert Path(os.environ['HOME']) == home
    assert os.environ['DATABASE_URL'] == f'sqlite:///{data}/webui.db'
    database = data / 'webui.db'
    assert not database.exists() and not database.is_symlink() and database.resolve() == database
    assert os.environ.get('ENABLE_SCIM') == 'true'
    assert os.environ.get('PYTHON_DOTENV_DISABLED') == '1'
    assert not any(
        os.environ.get(key)
        for key in ('DATABASE_TYPE', 'DATABASE_USER', 'DATABASE_PASSWORD', 'DATABASE_HOST', 'DATABASE_PORT', 'DATABASE_NAME')
    )

    from open_webui import env

    assert env.DATABASE_URL == os.environ['DATABASE_URL']
    assert env.DATA_DIR.resolve() == data
    existing_db = sys.modules.get('open_webui.internal.db')
    if existing_db is not None:
        assert existing_db.async_engine.url.drivername == 'sqlite+aiosqlite'
        assert Path(existing_db.async_engine.url.database).resolve() == data / 'webui.db'

    from open_webui import events
    from open_webui.main import ENABLE_SCIM, app
    from open_webui.internal.db import async_engine
    from open_webui.utils.auth import create_token
    from open_webui.utils.mfa import get_auth

    assert ENABLE_SCIM
    assert async_engine.url.drivername == 'sqlite+aiosqlite'
    assert Path(async_engine.url.database).resolve() == data / 'webui.db'
    dispatched_tasks = set()
    for name in ('schedule_webhook_dispatch', 'schedule_notification_dispatch', 'schedule_event_function_dispatch'):
        original = getattr(events, name)

        def capture(*args, _original=original, **kwargs):
            before = asyncio.all_tasks()
            _original(*args, **kwargs)
            dispatched_tasks.update(asyncio.all_tasks() - before)

        monkeypatch.setattr(events, name, capture)
    caplog.set_level(logging.INFO, logger='open_webui.access')
    caplog.clear()
    logger = logging.getLogger('open_webui.access')
    logger.addHandler(caplog.handler)

    async def scenario():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url='http://testserver',
        ) as client:
            scim_headers = {'Authorization': f'Bearer {app.state.SCIM_TOKEN}'}
            email = 'scim-lifecycle@example.invalid'
            created = await client.post(
                '/api/v1/scim/v2/Users',
                headers=scim_headers,
                json={
                    'externalId': 'scim-lifecycle',
                    'userName': email,
                    'displayName': 'SCIM Lifecycle',
                    'emails': [{'value': email, 'primary': True}],
                },
            )
            assert created.status_code == 201, created.text
            user_id = created.json()['id']
            state = await get_auth(user_id)
            token = create_token({'id': user_id, 'session_stamp': state.session_stamp})
            user_headers = {'Authorization': f'Bearer {token}'}
            active = await client.get('/api/v1/users/user/info', headers=user_headers)
            assert active.status_code == 200, active.text
            deactivated = await client.patch(
                f'/api/v1/scim/v2/Users/{user_id}',
                headers=scim_headers,
                json={'Operations': [{'op': 'replace', 'path': 'active', 'value': False}]},
            )
            assert deactivated.status_code == 200, deactivated.text
            assert deactivated.json()['active'] is False
            denied = await client.get('/api/v1/users/user/info', headers=user_headers)
            assert denied.status_code == 401, denied.text
            deleted = await client.delete(f'/api/v1/scim/v2/Users/{user_id}', headers=scim_headers)
            assert deleted.status_code == 204, deleted.text
            denied = await client.get('/api/v1/users/user/info', headers=user_headers)
            assert denied.status_code == 401, denied.text
        if dispatched_tasks:
            await asyncio.wait_for(asyncio.gather(*dispatched_tasks), timeout=10)
        return user_id

    try:
        user_id = asyncio.run(scenario())
        messages = [record.getMessage() for record in caplog.records if record.name == 'open_webui.access']
        assert any('action=SCIM_USER_CREATE | outcome=success' in message for message in messages)
        for action in ('SCIM_USER_PATCH', 'SCIM_USER_DELETE'):
            assert any(
                f'action={action} | outcome=success' in message and f'object=scim_user:{user_id} |' in message
                for message in messages
            )
    finally:
        logger.removeHandler(caplog.handler)
