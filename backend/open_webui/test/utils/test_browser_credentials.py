import asyncio
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from open_webui.utils.auth import create_token, decode_token
from open_webui.utils.browser import create_browser_token


def test_preview_token_expires_within_one_hour():
    token = asyncio.run(create_browser_token(
        'server', 'user', 'user', 'chat', {'id': 'files', 'token': ''}, resource='files',
        request=SimpleNamespace(
            headers={}, cookies={'token': create_token({'id': 'user', 'sid': 'session'})}, state=SimpleNamespace(),
            app=SimpleNamespace(state=SimpleNamespace(redis=None)),
        ),
    ))
    claims = decode_token(token)
    assert 0 < claims['exp'] - int(time.time()) <= 3600


@pytest.mark.parametrize('missing', ['jti', 'exp'])
def test_preview_rejects_sidless_token_that_cannot_be_revoked(missing):
    import jwt
    from open_webui.utils import auth

    issuer = create_token({'id': 'user'}, timedelta(minutes=5))
    claims = decode_token(issuer)
    del claims[missing]
    issuer = jwt.encode(claims, auth.SESSION_SECRET, algorithm=auth.ALGORITHM)
    request = SimpleNamespace(
        headers={}, cookies={'token': issuer}, state=SimpleNamespace(),
        app=SimpleNamespace(state=SimpleNamespace(redis=object())),
    )
    with pytest.raises(HTTPException) as error:
        asyncio.run(create_browser_token('server', 'user', 'user', 'chat', {'id': 'files', 'token': ''}, request=request))
    assert error.value.status_code == 401
