import time
from datetime import timedelta

from fastapi import HTTPException
from open_webui.utils.auth import (
    VERIFIED_USER_ROLES,
    create_token,
    decode_token,
    get_current_user_by_api_key,
    get_http_authorization_cred,
    get_verified_user_by_token,
)


async def browser_issuer(request, user_id):
    authorization = get_http_authorization_cred(request.headers.get('Authorization'))
    issuer = (
        authorization.credentials if authorization and authorization.scheme.lower() == 'bearer' else request.cookies.get('token')
    )
    if not issuer and getattr(request.state, 'token', None):
        issuer = request.state.token.credentials
    if not issuer:
        raise HTTPException(401, 'Browser session expired')
    lifetime = 3600
    if not issuer.startswith('sk-'):
        claims = decode_token(issuer)
        if not claims or claims.get('id') != user_id:
            raise HTTPException(401, 'Browser session expired')
        if not claims.get('sid'):
            redis = getattr(request.app.state, 'redis', None)
            if not redis or not claims.get('jti') or not claims.get('exp'):
                raise HTTPException(401, 'Browser session expired')
            verified = await get_verified_user_by_token(issuer, redis, strict_revocation=True)
            if verified is None or verified.id != user_id:
                raise HTTPException(401, 'Browser session expired')
        if claims.get('exp') is not None:
            lifetime = min(lifetime, int(claims['exp'] - time.time()) - 1)
            if lifetime <= 0:
                raise HTTPException(401, 'Browser session expired')
    return issuer, lifetime


async def create_browser_token(
    server_id, user_id, instance_user_id, chat_id, session, headers=None, cookies=None, *, request, resource='browser'
):
    from open_webui.utils.oauth import encrypt_data

    issuer, lifetime = await browser_issuer(request, user_id)
    relay = encrypt_data(
        {
            'authorization': (headers or {}).get('Authorization'),
            'cookies': cookies or {},
            'issuer': issuer,
        }
    )
    return create_token(
        {
            'typ': 'browser_view',
            'server': server_id,
            'user': user_id,
            'instance_user': instance_user_id,
            'chat': chat_id,
            'session': session['id'],
            'resource': resource,
            'model': (headers or {}).get('X-Terminal-Model-Id'),
            'capability': session['token'],
            'relay': relay,
        },
        expires_delta=timedelta(seconds=lifetime),
    )


async def browser_access(server_id, sid, browser_token, request):
    data = decode_token(browser_token)
    if not data or data.get('typ') != 'browser_view' or data.get('server') != server_id or data.get('session') != sid:
        raise HTTPException(401, 'Browser session expired')
    from open_webui.utils.oauth import decrypt_data

    data['relay'] = decrypt_data(data['relay'])
    issuer = data['relay'].pop('issuer', None)
    if not issuer or not isinstance(issuer, str):
        raise HTTPException(401, 'Browser session expired')
    if issuer.startswith('sk-'):
        user = await get_current_user_by_api_key(request, issuer)
        if user.role not in VERIFIED_USER_ROLES:
            raise HTTPException(401, 'Browser session expired')
    else:
        issuer_claims = decode_token(issuer)
        redis = getattr(request.app.state, 'redis', None)
        if not issuer_claims or (
            not issuer_claims.get('sid')
            and (not redis or not issuer_claims.get('jti') or not issuer_claims.get('exp'))
        ):
            raise HTTPException(401, 'Browser session expired')
        user = await get_verified_user_by_token(
            issuer, redis, strict_revocation=True
        )
    if user is None or user.id != data.get('user'):
        raise HTTPException(401, 'Browser session expired')
    return user, data
