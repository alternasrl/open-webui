"""Mounted NIS2 wiring and dual-audit privacy, without startup or external I/O."""

import asyncio
import json
import logging
import re
import time
from dataclasses import asdict
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import HTTPException, Request
from open_webui.main import app
from open_webui.middleware import access_log
from open_webui.models.channels import ChannelModel
from open_webui.models.users import UserModel
from open_webui.routers import apps, channels
from open_webui.utils import audit, auth
from open_webui.utils.asgi_middleware import AppHTTPMiddleware

from middleware.access_log_route_coverage import REQUIRED_ACTIONS


@pytest.fixture
def mounted(monkeypatch, caplog):
    monkeypatch.setitem(app.state._state, 'redis', None)
    user = UserModel(
        id='actor',
        email='actor@example.com',
        name='Actor',
        role='admin',
        last_active_at=0,
        updated_at=0,
        created_at=0,
    )
    db = MagicMock()
    db.commit = AsyncMock()
    db.rollback = AsyncMock()
    db.execute = AsyncMock()
    db.scalar = AsyncMock(return_value=None)
    entries = []

    async def identity(request: Request):
        request.state.user = user
        request.state.oidc_audit_claims = {'sub': 'subject', 'mfa': 'pwd,otp'}
        return user

    async def database():
        yield db

    async def config(key, default=None):
        return True if key in {'apps.enable', 'channels.enable'} else default

    monkeypatch.setattr(
        app,
        'dependency_overrides',
        {
            **app.dependency_overrides,
            auth.get_admin_user: identity,
            auth.get_verified_user: identity,
            apps.get_async_session: database,
        },
    )
    monkeypatch.setattr(apps.Config, 'get', config)
    monkeypatch.setattr(
        access_log,
        '_resolve_user_context',
        AsyncMock(return_value=access_log._UserContext(user.email, 'subject', 'pwd,otp', user.role)),
    )
    monkeypatch.setattr(audit.AuditLogger, 'write', lambda self, entry, **kwargs: entries.append(asdict(entry)))
    # Install neither replacement routers nor replacement middleware: exercise
    # the same app/routes/ordering that main.py actually registered.
    logger = logging.getLogger('open_webui.access')
    logger.addHandler(caplog.handler)
    caplog.set_level(logging.INFO, logger='open_webui.access')
    # HTTPX logs full request URLs at INFO; those are client-side test logs, not server audit logs.
    monkeypatch.setattr(logging.getLogger('httpx'), 'disabled', True)

    async def request(method, path, **kwargs):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url='http://testserver',
            headers={'Authorization': 'Bearer test-only', 'X-Request-ID': 'request-4'},
        ) as client:
            return await client.request(method, path, **kwargs)

    try:
        yield SimpleNamespace(user=user, db=db, entries=entries, request=request, logs=caplog)
    finally:
        logger.removeHandler(caplog.handler)


def assert_event(mounted, action, status, object_ref):
    messages = [record.getMessage() for record in mounted.logs.records if record.name == 'open_webui.access']
    event = next(message for message in reversed(messages) if f'action={action} |' in message)
    outcome = 'error' if status >= 500 else 'failure' if status >= 400 else 'success'
    assert f'outcome={outcome}' in event
    assert 'email=actor@example.com' in event
    assert 'correlation_id=request-4' in event
    assert f'object={object_ref} |' in event
    assert ('EXCEPTION' if status == 500 else f'" {status} |') in event
    return event


@pytest.mark.parametrize('authorized', [True, False])
@pytest.mark.parametrize('suffix', ['', 'resource'])
def test_terminal_browser_audit_uses_verified_actor_and_hides_ticket(mounted, monkeypatch, authorized, suffix):
    from fastapi.responses import JSONResponse
    from open_webui.routers import machines as terminals

    async def browser_access(server_id, sid, ticket, request):
        if not authorized:
            raise HTTPException(401, 'Browser session expired')
        return mounted.user, {'relay': {}, 'capability': 'capability-secret', 'exp': time.time() + 60}

    async def proxy_terminal(*args, **kwargs):
        return JSONResponse({'ok': True})

    monkeypatch.setattr(terminals, 'browser_access', browser_access)
    monkeypatch.setattr(terminals, '_proxy_machine', proxy_terminal)
    monkeypatch.setattr(terminals, 'decode_token', lambda token: {'exp': time.time() + 60})
    response = asyncio.run(
        mounted.request('GET', f'/api/v1/machines/server/browser/view/sid/ticket-secret/{suffix}?token=query-secret')
    )
    assert response.status_code == (200 if authorized else 401)
    events = [
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and 'action=TERMINAL_BROWSER_READ |' in record.getMessage()
    ]
    assert len(events) == 1
    event = events[0]
    assert f'email={"actor@example.com" if authorized else "anonymous"} |' in event
    assert f'outcome={"success" if authorized else "failure"} |' in event
    assert 'ticket-secret' not in event and 'query-secret' not in event and 'capability-secret' not in event


@pytest.mark.parametrize(
    'ending', ['expiry', 'revocation', 'complete', 'disconnect', 'scope-cancel', 'lookup-stall', 'error', 'late-start']
)
def test_preview_http_stream_stops_when_access_ends(mounted, monkeypatch, ending):
    import anyio
    from datetime import timedelta
    from open_webui.routers import machines as terminals

    async def scenario():
        revoked = asyncio.Event()
        released = asyncio.Event()
        closed = asyncio.Event()
        received = []
        first_chunk = asyncio.Event()
        statuses = []
        access_checks = 0

        class Content:
            async def iter_any(self):
                yield b'initial'
                if ending == 'complete':
                    yield b'final'
                    return
                if ending == 'error':
                    raise terminals.RelayInterrupted('capability-secret')
                await asyncio.Event().wait()
                yield b'late'

        class Upstream:
            status = 200
            headers = {'content-type': 'image/png'}
            content = Content()

            async def release(self):
                released.set()

        class Client:
            async def request(self, **kwargs):
                if ending == 'late-start':
                    await asyncio.sleep(max(0, expiry - time.time()) + 0.02)
                return Upstream()

            async def close(self):
                closed.set()

        token = auth.create_token({'id': 'actor'}, timedelta(seconds=2 if ending in ('expiry', 'late-start') else 60))
        expiry = auth.decode_token(token)['exp']

        async def access(*args):
            nonlocal access_checks
            access_checks += 1
            if revoked.is_set():
                raise HTTPException(401, 'Browser session expired')
            return mounted.user, {'resource': 'browser', 'capability': 'capability', 'relay': {}, 'exp': expiry}

        async def receive():
            return {'type': 'http.request', 'body': b'', 'more_body': False}

        async def send(message):
            if message['type'] == 'http.response.start':
                statuses.append(message['status'])
            if message['type'] == 'http.response.body' and message.get('body'):
                received.append(message['body'])
                first_chunk.set()

        request = Request(
            {
                'type': 'http',
                'method': 'GET',
                'path': '/synthetic',
                'query_string': b'',
                'headers': [],
                'scheme': 'http',
                'asgi': {'spec_version': '2.4'},
                'server': ('testserver', 80),
                'client': ('127.0.0.1', 1234),
                'state': {},
                'path_params': {},
            },
            receive=receive,
        )
        monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
        monkeypatch.setattr(terminals, 'BROWSER_ACCESS_RECHECK_SECONDS', 0.02)
        monkeypatch.setattr(terminals, 'browser_access', access)
        lookups = 0

        async def connection(*args, **kwargs):
            nonlocal lookups
            lookups += 1
            if ending == 'lookup-stall' and lookups > 1:
                await asyncio.Event().wait()
            return {'id': 'server', 'url': 'http://synthetic.invalid'}

        monkeypatch.setattr(terminals, 'find_machine_connection', connection)
        monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Client())
        if ending == 'late-start':
            with pytest.raises(HTTPException) as error:
                await terminals.browser_http(request, 'server', 'sid', token, 'image')
            assert error.value.status_code == 401
            assert closed.is_set()
            return
        response = await terminals.browser_http(request, 'server', 'sid', token, 'image')
        scope = None

        async def run_response():
            nonlocal scope
            with anyio.CancelScope() as scope:
                await response(request.scope, receive, send)

        task = asyncio.create_task(run_response())
        try:
            await asyncio.wait_for(first_chunk.wait(), timeout=1)
            if ending == 'revocation':
                revoked.set()
            if ending == 'disconnect':
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            elif ending == 'scope-cancel':
                scope.cancel()
                await task
            elif ending == 'error':
                with pytest.raises(RuntimeError, match='Terminal browser stream interrupted') as error:
                    await task
                assert 'capability-secret' not in str(error.value)
            else:
                await asyncio.wait_for(task, timeout=3)
            assert received == ([b'initial', b'final'] if ending == 'complete' else [b'initial'])
            assert released.is_set()
            assert closed.is_set()
            if ending == 'complete':
                assert access_checks == 1
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())


def test_preview_http_stream_expiry_interrupts_blocked_send(mounted, monkeypatch):
    from datetime import timedelta
    from open_webui.routers import machines as terminals

    async def scenario():
        sending = asyncio.Event()
        released = asyncio.Event()
        closed = asyncio.Event()

        class Content:
            async def iter_any(self):
                yield b'initial'

        class Upstream:
            status = 200
            headers = {'content-type': 'image/png'}
            content = Content()

            async def release(self):
                released.set()

        class Client:
            async def request(self, **kwargs):
                return Upstream()

            async def close(self):
                closed.set()

        async def receive():
            return {'type': 'http.request', 'body': b'', 'more_body': False}

        async def send(message):
            if message['type'] == 'http.response.body':
                sending.set()
                await asyncio.Event().wait()

        token = auth.create_token({'id': 'actor'}, timedelta(seconds=2))
        data = {'resource': 'browser', 'capability': 'capability', 'relay': {}, 'exp': auth.decode_token(token)['exp']}
        monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
        monkeypatch.setattr(terminals, 'browser_access', AsyncMock(return_value=(mounted.user, data)))
        monkeypatch.setattr(
            terminals,
            'find_machine_connection',
            AsyncMock(
                return_value={
                    'id': 'server',
                    'url': 'http://synthetic.invalid',
                }
            ),
        )
        monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Client())
        scope = {
            'type': 'http',
            'method': 'GET',
            'path': '/synthetic',
            'query_string': b'',
            'headers': [],
            'scheme': 'http',
            'asgi': {'spec_version': '2.4'},
            'server': ('testserver', 80),
            'client': ('127.0.0.1', 1234),
            'state': {},
            'path_params': {},
        }
        response = await terminals.browser_http(Request(scope, receive=receive), 'server', 'sid', token, 'image')
        task = asyncio.create_task(response(scope, receive, send))
        await asyncio.wait_for(sending.wait(), timeout=1)
        await asyncio.wait_for(task, timeout=3)
        assert released.is_set()
        assert closed.is_set()

    asyncio.run(scenario())


@pytest.mark.parametrize('ending', ['expiry', 'revocation'])
def test_preview_http_stalled_upstream_headers_end_with_access(mounted, monkeypatch, ending):
    from datetime import timedelta
    from open_webui.routers import machines as terminals

    async def scenario():
        revoked = asyncio.Event()
        started = asyncio.Event()
        closed = asyncio.Event()
        token = auth.create_token({'id': 'actor'}, timedelta(seconds=2 if ending == 'expiry' else 60))
        data = {'resource': 'browser', 'capability': 'capability', 'relay': {}, 'exp': auth.decode_token(token)['exp']}

        async def access(*args):
            if revoked.is_set():
                raise HTTPException(401, 'Browser session expired')
            return mounted.user, data

        class Client:
            async def request(self, **kwargs):
                started.set()
                await asyncio.Event().wait()

            async def close(self):
                closed.set()

        request = Request(
            {
                'type': 'http',
                'method': 'GET',
                'path': '/synthetic',
                'query_string': b'',
                'headers': [],
                'scheme': 'http',
                'server': ('testserver', 80),
                'client': ('127.0.0.1', 1234),
                'state': {},
                'path_params': {},
            }
        )
        monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
        monkeypatch.setattr(terminals, 'BROWSER_ACCESS_RECHECK_SECONDS', 0.02)
        monkeypatch.setattr(terminals, 'browser_access', access)
        monkeypatch.setattr(
            terminals,
            'find_machine_connection',
            AsyncMock(
                return_value={
                    'id': 'server',
                    'url': 'http://synthetic.invalid',
                }
            ),
        )
        monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Client())
        task = asyncio.create_task(terminals.browser_http(request, 'server', 'sid', token, 'image'))
        try:
            await asyncio.wait_for(started.wait(), timeout=1)
            if ending == 'revocation':
                revoked.set()
            with pytest.raises(HTTPException) as error:
                await asyncio.wait_for(task, timeout=3)
            assert error.value.status_code == 401
            assert closed.is_set()
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())


def test_preview_http_does_not_connect_when_initial_access_outlives_token(mounted, monkeypatch):
    from datetime import timedelta
    from open_webui.routers import machines as terminals

    async def scenario():
        token = auth.create_token({'id': 'actor'}, timedelta(seconds=2))

        async def stalled_access(*args):
            await asyncio.Event().wait()

        request = Request(
            {
                'type': 'http',
                'method': 'GET',
                'path': '/synthetic',
                'query_string': b'',
                'headers': [],
                'scheme': 'http',
                'server': ('testserver', 80),
                'client': ('127.0.0.1', 1234),
                'state': {},
                'path_params': {},
            }
        )
        proxy = AsyncMock()
        monkeypatch.setattr(terminals, 'browser_access', stalled_access)
        monkeypatch.setattr(terminals, '_proxy_machine', proxy)
        with pytest.raises(HTTPException) as error:
            await asyncio.wait_for(terminals.browser_http(request, 'server', 'sid', token, 'image'), timeout=3)
        assert error.value.status_code == 401
        proxy.assert_not_awaited()

    asyncio.run(scenario())


def test_denied_preview_does_not_attribute_ambient_user_in_structured_audit(mounted, monkeypatch):
    from open_webui.routers import machines as terminals

    monkeypatch.setattr(terminals, 'browser_access', AsyncMock(side_effect=HTTPException(401, 'expired')))
    monkeypatch.setattr(audit.AuditLoggingMiddleware, '_get_authenticated_user', AsyncMock(return_value=mounted.user))
    response = _audit_wrapped_request(
        mounted,
        monkeypatch,
        'GET',
        '/api/v1/machines/server/browser/view/sid/ticket/file',
        None,
    )
    assert response.status_code == 401
    assert mounted.entries[-1]['user'] == {}


@pytest.mark.parametrize('relay', ['http', 'redis'])
def test_preview_credentials_do_not_enter_otel_spans(mounted, monkeypatch, relay):
    from opentelemetry import trace
    from opentelemetry.instrumentation.aiohttp_client import AioHttpClientInstrumentor
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.instrumentation.redis import RedisInstrumentor
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from open_webui.routers import machines as terminals
    from open_webui.utils.telemetry import instrumentors

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(trace, '_TRACER_PROVIDER', provider)
    for instrumentor in (
        instrumentors.SQLAlchemyInstrumentor,
        instrumentors.RequestsInstrumentor,
        instrumentors.LoggingInstrumentor,
        instrumentors.HTTPXClientInstrumentor,
        instrumentors.SystemMetricsInstrumentor,
    ):
        monkeypatch.setattr(instrumentor, 'instrument', lambda *args, **kwargs: None)
    monkeypatch.setattr(
        terminals,
        'browser_access',
        AsyncMock(
            return_value=(
                mounted.user,
                {'resource': 'browser', 'capability': 'upstream-secret', 'relay': {}, 'exp': time.time() + 60},
            )
        ),
    )
    monkeypatch.setattr(terminals, 'decode_token', lambda token: {'exp': time.time() + 60})
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(terminals, 'ENABLE_OTEL', True)
    monkeypatch.setattr(
        terminals,
        'find_machine_connection',
        AsyncMock(
            return_value={
                'id': 'server',
                'url': 'http://127.0.0.1:9',
                'terminal_context': {'user_id': 'actor'},
            }
        ),
    )
    if relay == 'redis':
        import redis.asyncio

        class Relay:
            async def request(self, method, url, **kwargs):
                client = redis.asyncio.Redis(host='127.0.0.1', port=9, socket_connect_timeout=1)
                try:
                    await client.publish('synthetic', url)
                finally:
                    await client.aclose()

            async def close(self):
                pass

        monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Relay())
    try:
        monkeypatch.setattr(app, 'middleware_stack', None)
        instrumentors.Instrumentor(app, None)._instrument()
        response = asyncio.run(
            mounted.request(
                'GET',
                '/api/v1/machines/server/browser/view/sid/ticket-secret/file?query-secret',
            )
        )
        assert response.status_code == 502
        asyncio.run(mounted.request('GET', '/health'))
    finally:
        AioHttpClientInstrumentor().uninstrument()
        RedisInstrumentor().uninstrument()
        FastAPIInstrumentor.uninstrument_app(app)
        provider.shutdown()
    spans = exporter.get_finished_spans()
    assert spans
    serialized = repr([(span.name, dict(span.attributes), list(span.events), span.status) for span in spans])
    assert all(secret not in serialized for secret in ('ticket-secret', 'upstream-secret', 'query-secret'))


def test_remote_tether_frames_do_not_enter_redis_spans(monkeypatch):
    import redis.asyncio
    from opentelemetry import trace
    from opentelemetry.instrumentation.redis import RedisInstrumentor
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from open_webui.utils import tether
    from open_webui.utils.telemetry.instrumentors import redis_request_hook

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(trace, '_TRACER_PROVIDER', provider)

    async def execute(*args, **kwargs):
        return 1

    monkeypatch.setattr(redis.asyncio.Redis, 'execute_command', execute)
    monkeypatch.setattr(tether, 'ENABLE_OTEL', True, raising=False)
    RedisInstrumentor().instrument(request_hook=redis_request_hook)
    try:

        async def scenario():
            hub = tether.Hub()
            hub.redis = redis.asyncio.Redis(host='localhost', port=6379)
            connection = SimpleNamespace(
                routes={'stream': 'remote'},
                presence={'connection': 'connection'},
            )
            await hub.returned(connection, {'type': 'data', 'stream': 'stream'}, b'remote-preview-secret')
            await hub.redis.publish('ordinary-channel', 'nonsecret-positive-control')

        asyncio.run(scenario())
    finally:
        RedisInstrumentor().uninstrument()
        provider.shutdown()
    serialized = repr(
        [(span.name, dict(span.attributes), list(span.events), span.status) for span in exporter.get_finished_spans()]
    )
    assert 'nonsecret-positive-control' in serialized
    assert 'remote-preview-secret' not in serialized


def test_uvicorn_websocket_logging_never_emits_ticket(monkeypatch):
    from open_webui.utils import logger as logger_module

    sink = MagicMock()
    sink.level.return_value.name = 'INFO'
    monkeypatch.setattr(logger_module, 'logger', sink)
    record = logging.LogRecord(
        'uvicorn.error',
        logging.INFO,
        __file__,
        1,
        '%s - "WebSocket %s" [accepted]',
        ('127.0.0.1:1234', '/api/v1/machines/server/browser/view/sid/ticket-secret/ws?query-secret'),
        None,
    )
    logger_module.InterceptHandler().emit(record)
    message = sink.opt.return_value.bind.return_value.log.call_args.args[1]
    assert 'ticket-secret' not in message and 'query-secret' not in message


def test_logger_start_does_not_reenable_raw_uvicorn_access(monkeypatch):
    from open_webui.utils import logger as logger_module

    sink = MagicMock()
    monkeypatch.setattr(logger_module, 'logger', sink)
    monkeypatch.setattr(logging, 'basicConfig', lambda **kwargs: None)
    monkeypatch.setattr(logger_module, 'AUDIT_UVICORN_LOGGER_NAMES', ['uvicorn.access'])
    access = logging.getLogger('uvicorn.access')
    old_level, old_handlers = access.level, access.handlers[:]
    try:
        logger_module.start_logger()
        assert access.level >= logging.WARNING
    finally:
        access.setLevel(old_level)
        access.handlers = old_handlers


def test_logger_suppresses_uvicorn_access_when_omitted_from_optional_list(monkeypatch):
    from open_webui.utils import logger as logger_module

    sink = MagicMock()
    monkeypatch.setattr(logger_module, 'logger', sink)
    monkeypatch.setattr(logging, 'basicConfig', lambda **kwargs: None)
    monkeypatch.setattr(logger_module, 'AUDIT_UVICORN_LOGGER_NAMES', [])
    access = logging.getLogger('uvicorn.access')
    old_level, old_handlers = access.level, access.handlers[:]
    original = MagicMock(spec=logging.Handler)
    try:
        access.handlers = [original]
        logger_module.start_logger()
        assert all(isinstance(handler, logger_module.InterceptHandler) for handler in access.handlers)
        assert access.handlers
    finally:
        access.setLevel(old_level)
        access.handlers = old_handlers


def test_uvicorn_access_handler_drops_raw_url_even_if_level_is_reset(monkeypatch):
    from open_webui.utils import logger as logger_module

    sink = MagicMock()
    monkeypatch.setattr(logger_module, 'logger', sink)
    record = logging.LogRecord(
        'uvicorn.access',
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ('127.0.0.1:1234', 'GET', '/api/v1/machines/server/browser/view/sid/ticket-secret/resource', '1.1', 200),
        None,
    )
    logger_module.InterceptHandler().emit(record)
    sink.opt.assert_not_called()


@pytest.mark.parametrize('outcome', ['success', 'denied', 'upstream-error', 'configuration-error'])
def test_terminal_browser_websocket_handshake_audits_verified_identity(mounted, monkeypatch, outcome):
    from open_webui.routers import machines as terminals

    async def browser_access(server_id, sid, ticket, request):
        if outcome == 'denied':
            raise HTTPException(401, 'Browser session expired')
        return mounted.user, {'relay': {}, 'capability': 'capability-secret', 'chat': 'chat-target'}

    async def finish(*args):
        return None

    class Connection:
        async def __aenter__(self):
            if outcome == 'upstream-error':
                raise RuntimeError('upstream-secret')
            return self

        async def __aexit__(self, *args):
            pass

        def ws_connect(self, *args, **kwargs):
            return self

    ws = SimpleNamespace(accept=AsyncMock(), close=AsyncMock(), headers={'X-Request-ID': 'waf|request'})
    monkeypatch.setattr(terminals, 'browser_access', browser_access)
    monkeypatch.setattr(terminals, 'decode_token', lambda token: {'exp': time.time() + 60})
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(terminals, 'find_machine_connection', AsyncMock(return_value={'id': 'server'}))
    monkeypatch.setattr(
        terminals,
        'get_machine_url',
        lambda *args: None if outcome == 'configuration-error' else 'http://synthetic.invalid',
    )
    monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Connection())
    monkeypatch.setattr(terminals, 'relay_from_browser', finish)
    monkeypatch.setattr(terminals, 'relay_to_browser', finish)
    monkeypatch.setattr(terminals, 'watch_access', finish)

    if outcome == 'configuration-error':
        with pytest.raises(AttributeError):
            asyncio.run(terminals.browser_ws(ws, 'server', 'sid', 'ticket-secret', 'ws'))
    else:
        asyncio.run(terminals.browser_ws(ws, 'server', 'sid', 'ticket-secret', 'ws'))
    records = [
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and 'action=TERMINAL_BROWSER_WS |' in record.getMessage()
    ]
    assert len(records) == 1
    event = records[0]
    assert f'outcome={outcome if outcome == "success" else "failure" if outcome == "denied" else "error"} |' in event
    assert f'email={"anonymous" if outcome == "denied" else "actor@example.com"} |' in event
    assert 'correlation_id=waf%7Crequest |' in event
    assert all(secret not in event for secret in ('ticket-secret', 'capability-secret', 'upstream-secret'))


@pytest.mark.parametrize('connection_error', [True, False])
def test_browser_proxy_errors_hide_upstream_capability(mounted, monkeypatch, connection_error):
    import aiohttp
    from open_webui.routers import machines as terminals

    class Client:
        async def request(self, **kwargs):
            error = 'http://upstream/browser/view/sid/capability-secret/path'
            raise aiohttp.ClientConnectionError(error) if connection_error else ValueError(error)

        async def close(self):
            pass

    async def receive():
        return {'type': 'http.request', 'body': b'', 'more_body': False}

    request = Request(
        {
            'type': 'http',
            'method': 'GET',
            'path': '/synthetic',
            'query_string': b'',
            'headers': [],
            'scheme': 'http',
            'server': ('testserver', 80),
            'client': ('127.0.0.1', 1234),
            'state': {'browser_auth': {}},
            'path_params': {},
        },
        receive=receive,
    )
    log = MagicMock()
    monkeypatch.setattr(terminals, 'log', log)
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(
        terminals,
        'find_machine_connection',
        AsyncMock(return_value={'id': 'server', 'url': 'http://synthetic.invalid'}),
    )
    monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Client())
    response = asyncio.run(
        terminals._proxy_machine(
            'server',
            'browser/view/sid/capability-secret/path',
            request,
            mounted.user,
            context={},
            browser_auth={},
        )
    )
    assert response.status_code == 502
    assert b'capability-secret' not in response.body
    assert 'capability-secret' not in repr(log.mock_calls)


@pytest.mark.parametrize(
    'kind,valid,allowed',
    [
        ('jwt', True, True),
        ('jwt', False, True),
        ('api_key', True, True),
        ('api_key', False, True),
        ('api_key', True, False),
    ],
)
def test_preview_revalidates_issuing_credential(mounted, monkeypatch, kind, valid, allowed):
    from datetime import timedelta
    from fastapi.responses import JSONResponse
    from open_webui.routers import machines as terminals
    from open_webui.utils import browser

    issuer = (
        auth.create_token({'id': 'actor', 'sid': 'session'}, timedelta(minutes=5)) if kind == 'jwt' else 'sk-test-only'
    )
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(
        terminals,
        'find_machine_connection',
        AsyncMock(
            return_value={
                'id': 'server',
                'url': 'http://synthetic.invalid',
                'template_id': 'template',
                'machine_context': {'user_id': 'actor'},
            }
        ),
    )
    monkeypatch.setattr(auth, 'is_valid_token', AsyncMock(return_value=valid))
    monkeypatch.setattr(auth.Users, 'get_user_by_id', AsyncMock(return_value=mounted.user))
    monkeypatch.setattr(auth.Users, 'get_user_by_api_key', AsyncMock(return_value=mounted.user if valid else None))
    monkeypatch.setattr(auth.Users, 'update_last_active_by_id', AsyncMock())
    monkeypatch.setattr(
        auth.Config,
        'get_many',
        AsyncMock(
            return_value={
                'auth.enable_api_keys': True,
                'user.permissions': {},
                'auth.api_key.endpoint_restrictions': True,
                'auth.api_key.allowed_endpoints': '/api/v1/machines' if allowed else '/api/v1/chats',
            }
        ),
    )
    issued = asyncio.run(
        mounted.request(
            'POST',
            '/api/v1/machines/server/files/preview',
            headers={'Authorization': f'Bearer {issuer}'},
        )
    )
    assert issued.status_code == 200
    url = issued.json()['url']
    if kind == 'jwt':
        preview = auth.decode_token(url.split('/')[-2])
        assert preview['exp'] <= auth.decode_token(issuer)['exp']

    async def proxy(*args, **kwargs):
        return JSONResponse({'ok': True})

    monkeypatch.setattr(terminals, '_proxy_machine', proxy)
    response = asyncio.run(mounted.request('GET', url + 'file', headers={'Authorization': ''}))
    assert response.status_code == (200 if valid and allowed else 401 if not valid else 403)
    assert issuer not in mounted.logs.text


@pytest.mark.parametrize('expired', [True, False])
def test_preview_rejects_expired_or_legacy_unbound_token(mounted, monkeypatch, expired):
    import jwt
    from datetime import timedelta
    from open_webui.utils.oauth import encrypt_data

    issuer = auth.create_token({'id': 'actor'}, timedelta(minutes=5))
    payload = {
        'typ': 'browser_view',
        'server': 'server',
        'user': 'actor',
        'session': 'files',
        'resource': 'files',
        'capability': '',
        'relay': encrypt_data({'authorization': None, 'cookies': {}, **({'issuer': issuer} if expired else {})}),
    }
    token = auth.create_token(payload, timedelta(minutes=5))
    if expired:
        claims = auth.decode_token(token)
        claims['exp'] = int(time.time()) - 1
        token = jwt.encode(claims, auth.SESSION_SECRET, algorithm=auth.ALGORITHM)
    monkeypatch.setattr(auth.Users, 'get_user_by_id', AsyncMock(return_value=mounted.user))
    response = asyncio.run(
        mounted.request(
            'GET',
            f'/api/v1/machines/server/browser/view/files/{token}/file',
            headers={'Authorization': ''},
        )
    )
    assert response.status_code == 401
    assert token not in mounted.logs.text and issuer not in mounted.logs.text


@pytest.mark.parametrize('revoked', [False, True])
def test_preview_rechecks_real_renewable_session_revocation(mounted, monkeypatch, revoked):
    from datetime import timedelta
    from fastapi.responses import JSONResponse
    from open_webui.models.auth_sessions import AuthSessions
    from open_webui.routers import machines as terminals
    from open_webui.utils import mfa

    issuer = auth.create_token(
        {
            'id': 'actor',
            'sid': 'session',
            'typ': 'session',
            'session_stamp': 'stamp',
        },
        timedelta(minutes=5),
    )
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(
        terminals,
        'find_machine_connection',
        AsyncMock(
            return_value={
                'id': 'server',
                'url': 'http://synthetic.invalid',
                'template_id': 'template',
                'machine_context': {'user_id': 'actor'},
            }
        ),
    )
    monkeypatch.setattr(mfa, 'get_auth', AsyncMock(return_value=SimpleNamespace(session_stamp='stamp')))
    monkeypatch.setattr(mfa, 'get_mfa_config', AsyncMock(return_value={}))
    monkeypatch.setattr(mfa, 'is_mfa_required', lambda *args: False)
    monkeypatch.setattr(
        AuthSessions,
        'get',
        AsyncMock(
            return_value=(
                None
                if revoked
                else SimpleNamespace(
                    user_id='actor',
                    refresh_token_id='refresh',
                    expires_at=int(time.time()) + 600,
                )
            )
        ),
    )
    monkeypatch.setattr(auth.Users, 'get_user_by_id', AsyncMock(return_value=mounted.user))
    issued = asyncio.run(
        mounted.request(
            'POST',
            '/api/v1/machines/server/files/preview',
            headers={'Authorization': f'Bearer {issuer}'},
        )
    )
    assert issued.status_code == 200

    async def proxy(*args, **kwargs):
        return JSONResponse({'ok': True})

    monkeypatch.setattr(terminals, '_proxy_machine', proxy)
    response = asyncio.run(mounted.request('GET', issued.json()['url'] + 'file', headers={'Authorization': ''}))
    assert response.status_code == (401 if revoked else 200)


def test_preview_rejects_issuer_when_revocation_store_is_unavailable(mounted, monkeypatch):
    from datetime import timedelta
    from fastapi.responses import JSONResponse
    from redis.exceptions import RedisError
    from open_webui.routers import machines as terminals
    from open_webui.utils import mfa

    issuer = auth.create_token({'id': 'actor', 'session_stamp': 'stamp'}, timedelta(minutes=5))
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(
        terminals,
        'find_machine_connection',
        AsyncMock(
            return_value={
                'id': 'server',
                'url': 'http://synthetic.invalid',
                'template_id': 'template',
                'machine_context': {'user_id': 'actor'},
            }
        ),
    )
    monkeypatch.setattr(mfa, 'get_auth', AsyncMock(return_value=SimpleNamespace(session_stamp='stamp')))
    monkeypatch.setattr(mfa, 'get_mfa_config', AsyncMock(return_value={}))
    monkeypatch.setattr(mfa, 'is_mfa_required', lambda *args: False)
    monkeypatch.setattr(auth.Users, 'get_user_by_id', AsyncMock(return_value=mounted.user))
    monkeypatch.setitem(app.state._state, 'redis', SimpleNamespace(get=AsyncMock(return_value=None)))
    issued = asyncio.run(
        mounted.request(
            'POST',
            '/api/v1/machines/server/files/preview',
            headers={'Authorization': f'Bearer {issuer}'},
        )
    )
    assert issued.status_code == 200
    monkeypatch.setitem(
        app.state._state, 'redis', SimpleNamespace(get=AsyncMock(side_effect=RedisError('unavailable')))
    )
    monkeypatch.setattr(terminals, '_proxy_machine', AsyncMock(return_value=JSONResponse({'ok': True})))
    response = asyncio.run(mounted.request('GET', issued.json()['url'] + 'file', headers={'Authorization': ''}))
    assert response.status_code >= 400


def test_preview_rejects_web_jwt_after_signout(mounted, monkeypatch):
    from datetime import timedelta
    from fastapi.responses import JSONResponse
    from open_webui.routers import auths, machines as terminals
    from open_webui.socket import main as socket_main
    from open_webui.utils import mfa

    issuer = auth.create_token({'id': 'actor', 'session_stamp': 'stamp'}, timedelta(minutes=5))
    store = {}

    async def get(key):
        return store.get(key)

    async def set_key(key, value, **kwargs):
        store[key] = value

    monkeypatch.setitem(app.state._state, 'redis', SimpleNamespace(get=get, set=set_key))
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(
        terminals,
        'find_machine_connection',
        AsyncMock(
            return_value={
                'id': 'server',
                'url': 'http://synthetic.invalid',
                'template_id': 'template',
                'machine_context': {'user_id': 'actor'},
            }
        ),
    )
    monkeypatch.setattr(mfa, 'get_auth', AsyncMock(return_value=SimpleNamespace(session_stamp='stamp')))
    monkeypatch.setattr(mfa, 'get_mfa_config', AsyncMock(return_value=SimpleNamespace(ENABLE_MFA=False)))
    monkeypatch.setattr(mfa, 'is_mfa_required', lambda *args: False)
    monkeypatch.setattr(auth.Users, 'get_user_by_id', AsyncMock(return_value=mounted.user))
    monkeypatch.setattr(socket_main, 'disconnect_user_sessions', AsyncMock())
    monkeypatch.setattr(auths, 'publish_event', AsyncMock())

    async def database():
        yield mounted.db

    monkeypatch.setitem(app.dependency_overrides, auths.get_async_session, database)
    issued = asyncio.run(
        mounted.request(
            'POST',
            '/api/v1/machines/server/files/preview',
            headers={'Authorization': f'Bearer {issuer}'},
        )
    )
    assert issued.status_code == 200
    monkeypatch.setattr(terminals, '_proxy_machine', AsyncMock(return_value=JSONResponse({'ok': True})))
    assert (
        asyncio.run(
            mounted.request(
                'GET',
                issued.json()['url'] + 'file',
                headers={'Authorization': ''},
            )
        ).status_code
        == 200
    )
    logout = asyncio.run(
        mounted.request('POST', '/api/v1/auths/signout', headers={'Authorization': f'Bearer {issuer}'})
    )
    assert logout.status_code == 200
    assert (
        asyncio.run(
            mounted.request(
                'GET',
                issued.json()['url'] + 'file',
                headers={'Authorization': ''},
            )
        ).status_code
        == 401
    )


def test_preview_without_sid_requires_redis_at_issue_and_use(mounted, monkeypatch):
    from datetime import timedelta
    from fastapi.responses import JSONResponse
    from redis.exceptions import RedisError
    from open_webui.routers import machines as terminals
    from open_webui.utils import mfa

    issuer = auth.create_token({'id': 'actor', 'session_stamp': 'stamp'}, timedelta(minutes=5))
    monkeypatch.setitem(app.state._state, 'redis', None)
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(
        terminals,
        'find_machine_connection',
        AsyncMock(
            return_value={
                'id': 'server',
                'url': 'http://synthetic.invalid',
                'template_id': 'template',
                'machine_context': {'user_id': 'actor'},
            }
        ),
    )
    monkeypatch.setattr(mfa, 'get_auth', AsyncMock(return_value=SimpleNamespace(session_stamp='stamp')))
    monkeypatch.setattr(mfa, 'get_mfa_config', AsyncMock(return_value={}))
    monkeypatch.setattr(mfa, 'is_mfa_required', lambda *args: False)
    monkeypatch.setattr(auth.Users, 'get_user_by_id', AsyncMock(return_value=mounted.user))
    headers = {'Authorization': f'Bearer {issuer}'}
    path = '/api/v1/machines/server/files/preview'
    assert asyncio.run(mounted.request('POST', path, headers=headers)).status_code == 401

    monkeypatch.setitem(
        app.state._state, 'redis', SimpleNamespace(get=AsyncMock(side_effect=RedisError('unavailable')))
    )
    assert asyncio.run(mounted.request('POST', path, headers=headers)).status_code == 401
    monkeypatch.setitem(app.state._state, 'redis', SimpleNamespace(get=AsyncMock(return_value=None)))
    issued = asyncio.run(mounted.request('POST', path, headers=headers))
    assert issued.status_code == 200
    monkeypatch.setattr(terminals, '_proxy_machine', AsyncMock(return_value=JSONResponse({'ok': True})))
    assert (
        asyncio.run(mounted.request('GET', issued.json()['url'] + 'file', headers={'Authorization': ''})).status_code
        == 200
    )
    monkeypatch.setitem(app.state._state, 'redis', None)
    assert (
        asyncio.run(mounted.request('GET', issued.json()['url'] + 'file', headers={'Authorization': ''})).status_code
        == 401
    )


def test_browser_session_denial_does_not_contact_terminal(mounted, monkeypatch):
    from datetime import timedelta
    from open_webui.routers import machines as terminals

    issuer = auth.create_token({'id': 'actor'}, timedelta(minutes=5))
    monkeypatch.setitem(app.state._state, 'redis', None)
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    resolver = AsyncMock(
        return_value={
            'id': 'server',
            'url': 'http://synthetic.invalid',
            'template_id': 'template',
            'machine_context': {'user_id': 'actor'},
        }
    )
    monkeypatch.setattr(terminals, 'find_machine_connection', resolver)
    client = MagicMock()
    monkeypatch.setattr(terminals, 'get_machine_client', client)
    response = asyncio.run(
        mounted.request(
            'POST',
            '/api/v1/machines/server/browser/sessions',
            headers={'Authorization': f'Bearer {issuer}'},
        )
    )
    assert response.status_code == 401
    client.assert_not_called()
    resolver.assert_not_awaited()


def test_open_browser_websocket_closes_after_issuer_revocation(mounted, monkeypatch):
    from datetime import timedelta
    from open_webui.routers import machines as terminals
    from open_webui.utils.browser import create_browser_token

    issuer = auth.create_token({'id': 'actor', 'sid': 'session'}, timedelta(minutes=5))
    issuing_request = SimpleNamespace(
        headers={'Authorization': f'Bearer {issuer}'},
        cookies={},
        state=SimpleNamespace(),
    )
    token = asyncio.run(
        create_browser_token(
            'server',
            'actor',
            'actor',
            'chat',
            {'id': 'sid', 'token': 'capability-secret'},
            request=issuing_request,
        )
    )
    ws = SimpleNamespace(
        accept=AsyncMock(),
        close=AsyncMock(),
        headers={},
        app=SimpleNamespace(state=SimpleNamespace(redis=None)),
    )
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(terminals, 'find_machine_connection', AsyncMock(return_value={'id': 'server'}))
    monkeypatch.setattr(terminals, 'get_machine_url', lambda connection: 'http://synthetic.invalid')
    monkeypatch.setattr(auth, 'is_valid_token', AsyncMock(side_effect=[True, False]))
    monkeypatch.setattr(auth.Users, 'get_user_by_id', AsyncMock(return_value=mounted.user))

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        def ws_connect(self, *args, **kwargs):
            return self

    async def stalled(*args):
        await asyncio.Event().wait()

    real_sleep = asyncio.sleep

    async def immediate_sleep(seconds):
        await real_sleep(0)

    monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Client())
    monkeypatch.setattr(terminals, 'relay_from_browser', stalled)
    monkeypatch.setattr(terminals, 'relay_to_browser', stalled)
    monkeypatch.setattr(terminals.asyncio, 'sleep', immediate_sleep)
    asyncio.run(terminals.browser_ws(ws, 'server', 'sid', token, 'ws'))
    assert ws.accept.await_count == 1
    assert ws.close.await_count >= 1
    assert auth.is_valid_token.await_count == 2
    assert issuer not in mounted.logs.text and token not in mounted.logs.text


@pytest.mark.parametrize('direction', ['client', 'upstream'])
def test_browser_websocket_does_not_forward_revoked_frame(mounted, monkeypatch, direction):
    import aiohttp
    from open_webui.routers import machines as terminals

    ws = SimpleNamespace(
        accept=AsyncMock(),
        receive=AsyncMock(
            side_effect=[{'type': 'websocket.receive', 'text': 'frame'}, {'type': 'websocket.disconnect'}]
        ),
        send_text=AsyncMock(),
        send_bytes=AsyncMock(),
        close=AsyncMock(),
        headers={},
    )

    class Upstream:
        send_str = AsyncMock()
        send_bytes = AsyncMock()
        close_code = 1000
        emitted = False

        def __aiter__(self):
            return self

        async def __anext__(self):
            if direction == 'client':
                await asyncio.Event().wait()
            if self.emitted:
                raise StopAsyncIteration
            self.emitted = True
            return SimpleNamespace(type=aiohttp.WSMsgType.TEXT, data='frame')

    upstream = Upstream()
    if direction == 'upstream':

        async def stalled_receive():
            await asyncio.Event().wait()

        ws.receive = stalled_receive

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        def ws_connect(self, *args, **kwargs):
            return self

        def __aiter__(self):
            return upstream.__aiter__()

        send_str = upstream.send_str
        send_bytes = upstream.send_bytes
        close_code = 1000

    data = {'resource': 'browser', 'capability': 'secret', 'relay': {}, 'chat': ''}
    monkeypatch.setattr(terminals, 'browser_access', AsyncMock(side_effect=[(mounted.user, data), HTTPException(401)]))
    monkeypatch.setattr(terminals, 'find_machine_connection', AsyncMock(return_value={'id': 'server'}))
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr(terminals, 'get_machine_url', lambda connection: 'http://synthetic.invalid')
    monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Client())
    asyncio.run(terminals.browser_ws(ws, 'server', 'sid', 'ticket', 'ws'))
    upstream.send_str.assert_not_awaited()
    ws.send_text.assert_not_awaited()


@pytest.mark.parametrize('stall', ['handshake', 'authorization'])
def test_browser_websocket_closes_on_expiry_during_stalled_handshake(mounted, monkeypatch, stall):
    from open_webui.routers import machines as terminals

    async def scenario():
        closed = asyncio.Event()
        ws = SimpleNamespace(accept=AsyncMock(), headers={})

        async def close(**kwargs):
            closed.set()

        ws.close = close

        class Client:
            async def __aenter__(self):
                await asyncio.Event().wait()

            async def __aexit__(self, *args):
                return None

        deadline = time.time() + 0.1
        data = {'resource': 'browser', 'capability': 'secret', 'relay': {}, 'chat': ''}

        async def access(*args):
            if time.time() >= deadline:
                if stall == 'authorization':
                    await asyncio.Event().wait()
                raise HTTPException(401, 'expired')
            return mounted.user, data

        monkeypatch.setattr(terminals, 'browser_access', access)
        monkeypatch.setattr(terminals, 'decode_token', lambda token: {'exp': deadline})
        monkeypatch.setattr(terminals, 'find_machine_connection', AsyncMock(return_value={'id': 'server'}))
        monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
        monkeypatch.setattr(terminals, 'get_machine_url', lambda connection: 'http://synthetic.invalid')
        monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Client())
        task = asyncio.create_task(terminals.browser_ws(ws, 'server', 'sid', 'ticket', 'ws'))
        try:
            await asyncio.wait_for(closed.wait(), timeout=0.8)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())


def test_browser_websocket_cancels_handshake_when_close_stalls(mounted, monkeypatch):
    from open_webui.routers import machines as terminals

    async def scenario():
        cancelled = asyncio.Event()
        ws = SimpleNamespace(accept=AsyncMock(), headers={})

        async def close(**kwargs):
            await asyncio.Event().wait()

        ws.close = close

        class Client:
            async def __aenter__(self):
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()

            async def __aexit__(self, *args):
                return None

        deadline = time.time() + 0.1
        data = {'resource': 'browser', 'capability': 'secret', 'relay': {}, 'chat': ''}
        monkeypatch.setattr(terminals, 'browser_access', AsyncMock(return_value=(mounted.user, data)))
        monkeypatch.setattr(terminals, 'decode_token', lambda token: {'exp': deadline})
        monkeypatch.setattr(terminals, 'find_machine_connection', AsyncMock(return_value={'id': 'server'}))
        monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
        monkeypatch.setattr(terminals, 'get_machine_url', lambda connection: 'http://synthetic.invalid')
        monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Client())
        task = asyncio.create_task(terminals.browser_ws(ws, 'server', 'sid', 'ticket', 'ws'))
        try:
            await asyncio.wait_for(cancelled.wait(), timeout=0.8)
        finally:
            task.cancel()
            await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=1)

    asyncio.run(scenario())


def test_browser_websocket_expires_during_stalled_upstream_teardown(mounted, monkeypatch):
    from open_webui.routers import machines as terminals

    async def scenario():
        teardown = asyncio.Event()
        closed = asyncio.Event()
        ws = SimpleNamespace(accept=AsyncMock(), headers={})

        async def close(**kwargs):
            closed.set()

        async def receive():
            return {'type': 'websocket.disconnect'}

        ws.close = close
        ws.receive = receive

        class Upstream:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                teardown.set()
                await asyncio.Event().wait()

            def __aiter__(self):
                return self

            async def __anext__(self):
                await asyncio.Event().wait()

        class Client:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            def ws_connect(self, *args, **kwargs):
                return Upstream()

        deadline = time.time() + 0.3
        data = {'resource': 'browser', 'capability': 'secret', 'relay': {}, 'chat': ''}
        monkeypatch.setattr(terminals, 'browser_access', AsyncMock(return_value=(mounted.user, data)))
        monkeypatch.setattr(terminals, 'decode_token', lambda token: {'exp': deadline})
        monkeypatch.setattr(terminals, 'find_machine_connection', AsyncMock(return_value={'id': 'server'}))
        monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
        monkeypatch.setattr(terminals, 'get_machine_url', lambda connection: 'http://synthetic.invalid')
        monkeypatch.setattr(terminals, 'get_machine_client', lambda *args, **kwargs: Client())
        task = asyncio.create_task(terminals.browser_ws(ws, 'server', 'sid', 'ticket', 'ws'))
        try:
            await asyncio.wait_for(teardown.wait(), timeout=0.2)
            await asyncio.wait_for(closed.wait(), timeout=0.8)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())


def test_browser_websocket_does_not_connect_after_initial_lookup_outlives_token(mounted, monkeypatch):
    from open_webui.routers import machines as terminals

    async def scenario():
        ws = SimpleNamespace(accept=AsyncMock(), close=AsyncMock(), headers={})
        deadline = time.time() + 0.1
        data = {'resource': 'browser', 'capability': 'secret', 'relay': {}, 'chat': ''}

        async def lookup(*args, **kwargs):
            await asyncio.sleep(0.2)
            return {'id': 'server'}

        client = MagicMock(side_effect=RuntimeError('unexpected upstream connection'))
        monkeypatch.setattr(terminals, 'browser_access', AsyncMock(return_value=(mounted.user, data)))
        monkeypatch.setattr(terminals, 'decode_token', lambda token: {'exp': deadline})
        monkeypatch.setattr(terminals, 'find_machine_connection', lookup)
        monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', True)
        monkeypatch.setattr(terminals, 'get_machine_url', lambda connection: 'http://synthetic.invalid')
        monkeypatch.setattr(terminals, 'get_machine_client', client)
        await terminals.browser_ws(ws, 'server', 'sid', 'ticket', 'ws')
        client.assert_not_called()

    asyncio.run(scenario())


@pytest.mark.parametrize('authorized', [True, False])
def test_tether_handshake_audits_verified_actor_without_credentials(mounted, monkeypatch, authorized):
    from open_webui.routers import tether

    hello = {
        'type': 'hello',
        'version': 1,
        'token': 'token-secret',
        'connection_id': 'aaf5bedc-1d3f-4f4d-a19c-9810d35518b9',
        'name': 'device-secret',
    }
    ws = SimpleNamespace(
        accept=AsyncMock(),
        close=AsyncMock(),
        receive_text=AsyncMock(return_value=json.dumps(hello)),
        receive=AsyncMock(return_value={'type': 'websocket.disconnect'}),
        send_json=AsyncMock(),
        app=SimpleNamespace(state=SimpleNamespace(redis=None)),
        headers={'X-Request-ID': 'request-4'},
    )
    monkeypatch.setattr(
        tether, 'get_verified_user_by_token', AsyncMock(return_value=mounted.user if authorized else None)
    )
    monkeypatch.setattr(tether, 'decode_token', lambda token: {'id': 'actor', 'sid': 'session', 'typ': 'session'})
    monkeypatch.setattr(
        tether.AuthSessions,
        'get',
        AsyncMock(
            return_value=SimpleNamespace(
                id='session',
                user_id='actor',
                refresh_token_id='refresh-secret',
            )
        ),
    )
    monkeypatch.setattr(tether, 'changed', AsyncMock())
    monkeypatch.setattr(
        tether,
        'hub',
        SimpleNamespace(
            start=AsyncMock(),
            worker='worker',
            connections={},
            redis=None,
            key=lambda *args: 'unused',
            streams={},
        ),
    )

    asyncio.run(tether.connect(ws))
    events = [
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and 'action=TETHER_CONNECT |' in record.getMessage()
    ]
    assert len(events) == 1
    assert f'email={"actor@example.com" if authorized else "anonymous"} |' in events[0]
    assert f'outcome={"success" if authorized else "failure"} |' in events[0]
    assert 'correlation_id=request-4 |' in events[0]
    assert all(secret not in events[0] for secret in ('token-secret', 'refresh-secret', 'device-secret'))


@pytest.mark.parametrize('kind', ['timeout', 'disconnect', 'malformed', 'internal'])
def test_tether_handshake_reports_client_abort_as_failure(mounted, monkeypatch, kind):
    from fastapi import WebSocketDisconnect
    from open_webui.routers import tether

    error = {
        'timeout': TimeoutError(),
        'disconnect': WebSocketDisconnect(1000),
        'malformed': ValueError('bad-hello-secret'),
        'internal': RuntimeError('internal-secret'),
    }[kind]
    ws = SimpleNamespace(
        accept=AsyncMock(),
        close=AsyncMock(),
        receive_text=AsyncMock(side_effect=error),
        headers={'X-Request-ID': 'request-4'},
    )
    asyncio.run(tether.connect(ws))
    events = [
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and 'action=TETHER_CONNECT |' in record.getMessage()
    ]
    assert len(events) == 1
    assert f'outcome={"error" if kind == "internal" else "failure"} |' in events[0]
    assert 'email=anonymous |' in events[0]
    assert '-secret' not in events[0]


@pytest.mark.parametrize(
    'hello',
    [
        [],
        {'type': 'hello', 'version': 1, 'token': 'token-secret'},
        {'type': 'hello', 'version': 1, 'token': 'token-secret', 'connection_id': None},
    ],
)
def test_tether_invalid_hello_shape_is_client_failure(mounted, monkeypatch, hello):
    from open_webui.routers import tether

    ws = SimpleNamespace(
        accept=AsyncMock(),
        close=AsyncMock(),
        receive_text=AsyncMock(return_value=json.dumps(hello)),
        app=SimpleNamespace(state=SimpleNamespace(redis=None)),
        headers={},
    )
    monkeypatch.setattr(tether, 'get_verified_user_by_token', AsyncMock(return_value=mounted.user))
    monkeypatch.setattr(tether, 'decode_token', lambda token: {'id': 'actor', 'sid': 'session', 'typ': 'session'})
    monkeypatch.setattr(
        tether.AuthSessions,
        'get',
        AsyncMock(
            return_value=SimpleNamespace(
                id='session',
                user_id='actor',
                refresh_token_id='refresh',
            )
        ),
    )
    asyncio.run(tether.connect(ws))
    events = [
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and 'action=TETHER_CONNECT |' in record.getMessage()
    ]
    assert len(events) == 1 and 'outcome=failure |' in events[0]
    assert 'token-secret' not in events[0]


@pytest.mark.parametrize('case', ['rotated', 'retry', 'revoked'])
def test_refresh_session_audits_actor_only_after_session_validation(mounted, monkeypatch, case):
    from datetime import timedelta
    from open_webui.models.auth_sessions import AuthSessionModel
    from open_webui.routers import sessions

    token = auth.create_token(
        {
            'id': mounted.user.id,
            'sid': 'session',
            'typ': 'refresh',
            'auth_time': int(time.time()),
            'auth_method': 'password',
            'session_stamp': 'stamp',
        },
        timedelta(minutes=5),
    )
    claims = auth.decode_token(token)
    request_id = '7fe5e2ff-bad6-4d58-b0d7-87e0a573e68d'
    retry = {
        'token_hash': sessions.digest(token),
        'request_hash': sessions.digest(request_id),
        'issued_at': int(time.time()),
    }
    row = AuthSessionModel(
        id='session',
        user_id=mounted.user.id,
        refresh_token_id=claims['jti'] if case == 'rotated' else 'revoked',
        data={'name': 'device-secret', **({'refresh_retry': retry} if case == 'retry' else {})},
        created_at=1,
        updated_at=1,
        expires_at=int(time.time()) + 600,
    )
    monkeypatch.setattr(sessions, 'throttle', AsyncMock())
    monkeypatch.setattr(sessions, 'is_valid_token', AsyncMock(return_value=True))
    other = mounted.user.model_copy(update={'id': 'other', 'email': 'other@example.com'})
    monkeypatch.setattr(
        sessions.Users,
        'get_user_by_id',
        AsyncMock(
            side_effect=lambda user_id: other if user_id == 'other' else mounted.user,
        ),
    )
    monkeypatch.setattr(auth, 'is_valid_token', AsyncMock(return_value=True))
    monkeypatch.setattr(sessions.AuthSessions, 'get', AsyncMock(return_value=row))
    monkeypatch.setattr(sessions.AuthSessions, 'change', AsyncMock(return_value=True))
    monkeypatch.setattr(sessions, 'idle_expiry', AsyncMock(return_value=int(time.time()) + 600))

    ambient = auth.create_token({'id': 'other'}, timedelta(minutes=5))
    response = _audit_wrapped_request(
        mounted,
        monkeypatch,
        'POST',
        '/api/v1/auths/sessions/refresh',
        {'refresh_token': token, 'request_id': request_id},
        headers={'Authorization': f'Bearer {ambient}'} if case == 'revoked' else None,
        authenticated=False,
    )
    valid_session = case != 'revoked'
    assert response.status_code == (200 if valid_session else 401)
    events = [
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and 'action=AUTH_CLIENT_SESSION_REFRESH |' in record.getMessage()
    ]
    assert len(events) == 1
    assert f'email={"actor@example.com" if valid_session else "anonymous"} |' in events[0]
    assert 'nis2=Y' in events[0]
    assert token not in events[0] and 'device-secret' not in events[0]
    assert len(mounted.entries) == 1
    entry = mounted.entries[0]
    assert entry['response_status_code'] == response.status_code
    assert entry['user'].get('id') == ('actor' if valid_session else None)
    assert entry['request_object'] == entry['response_object'] == ''
    assert token not in json.dumps(entry)


@pytest.mark.parametrize('consumed', [True, False])
def test_session_exchange_audits_actor_only_after_code_consumption(mounted, monkeypatch, consumed):
    from datetime import timedelta
    from open_webui.models.auth_sessions import AuthSessionModel
    from open_webui.routers import sessions

    session_id = 'aaf5bedc-1d3f-4f4d-a19c-9810d35518b9'
    verifier = 'x' * 43
    redirect_uri = 'http://127.0.0.1:12345/'
    token = auth.create_token(
        {
            'id': mounted.user.id,
            'sid': session_id,
            'typ': 'session_code',
            'auth_time': int(time.time()),
            'auth_method': 'password',
            'session_stamp': 'stamp',
        },
        timedelta(minutes=5),
    )
    row = AuthSessionModel(
        id=session_id,
        user_id=mounted.user.id,
        refresh_token_id=None,
        created_at=1,
        updated_at=1,
        expires_at=int(time.time()) + 600,
        data={
            'name': 'device-secret',
            'authorization': {
                'code_hash': sessions.digest(token),
                'redirect_uri': redirect_uri,
                'code_challenge': sessions.challenge(verifier),
            },
        },
    )
    monkeypatch.setattr(sessions, 'throttle', AsyncMock())
    monkeypatch.setattr(sessions, 'is_valid_token', AsyncMock(return_value=True))
    monkeypatch.setattr(sessions.Users, 'get_user_by_id', AsyncMock(return_value=mounted.user))
    monkeypatch.setattr(sessions.AuthSessions, 'get', AsyncMock(return_value=row))
    monkeypatch.setattr(sessions.AuthSessions, 'change', AsyncMock(return_value=consumed))
    monkeypatch.setattr(sessions, 'idle_expiry', AsyncMock(return_value=int(time.time()) + 600))
    response = _audit_wrapped_request(
        mounted,
        monkeypatch,
        'POST',
        '/api/v1/auths/sessions/exchange',
        {
            'session_id': session_id,
            'code': token,
            'code_verifier': verifier,
            'redirect_uri': redirect_uri,
        },
        authenticated=False,
    )
    assert response.status_code == (200 if consumed else 401)
    events = [
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and 'action=AUTH_CLIENT_SESSION_EXCHANGE |' in record.getMessage()
    ]
    assert len(events) == 1
    assert f'email={"actor@example.com" if consumed else "anonymous"} |' in events[0]
    assert 'nis2=Y' in events[0]
    assert token not in events[0] and verifier not in events[0] and 'device-secret' not in events[0]
    assert len(mounted.entries) == 1
    entry = mounted.entries[0]
    assert entry['response_status_code'] == response.status_code
    assert entry['user'].get('id') == ('actor' if consumed else None)
    assert entry['request_object'] == entry['response_object'] == ''
    assert token not in json.dumps(entry)


def test_audit_omits_oidc_assurance_without_verified_login_claims(mounted, monkeypatch):
    from open_webui.routers import machines as terminals

    async def identity(request: Request):
        request.state.user = mounted.user
        return mounted.user

    monkeypatch.setitem(app.dependency_overrides, auth.get_verified_user, identity)
    monkeypatch.setattr(terminals, 'ENABLE_TOOL_SERVERS', False)
    monkeypatch.setattr(
        access_log,
        '_resolve_user_context',
        AsyncMock(
            return_value=access_log._UserContext(
                mounted.user.email,
                'wrong-provider-sub',
                'wrong-provider-mfa',
                mounted.user.role,
            )
        ),
    )
    response = _audit_wrapped_request(mounted, monkeypatch, 'GET', '/api/v1/machines/', None)
    assert response.status_code == 200
    event = next(
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and 'action=TERMINAL_LIST_READ |' in record.getMessage()
    )
    assert 'oidc_sub=- | mfa=- |' in event
    assert len(mounted.entries) == 1 and not mounted.entries[0]['oidc_claims']
    assert 'wrong-provider' not in event + json.dumps(mounted.entries)


def app_payload():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    public_key = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return {
        'slug': 'test-app',
        'url': 'https://app.invalid',
        'api_key': 'api-key-secret',
        'manifest': {
            'id': 'manifest-id',
            'name': 'Application',
            'public_key': public_key,
            'description': 'manifest-content-secret',
            'requested_scopes': [],
        },
        'granted_scopes': [],
    }


@pytest.mark.parametrize('failure', [None, 409, 500])
def test_real_mounted_app_creation_records_returned_id_and_failure(mounted, monkeypatch, failure):
    from sqlalchemy.exc import IntegrityError

    monkeypatch.setattr(apps, 'validate_app_url', MagicMock())
    cipher = MagicMock()
    cipher.encrypt.return_value = b'ciphertext-secret'
    monkeypatch.setattr(apps, 'get_app_encryption_cipher', lambda: cipher)
    monkeypatch.setattr(apps.AccessGrants, 'replace_access_grants', AsyncMock())
    if failure == 409:
        mounted.db.commit.side_effect = IntegrityError('private-query-secret', {}, Exception('private-error-secret'))
    elif failure == 500:
        mounted.db.commit.side_effect = RuntimeError('private-error-secret')

    response = asyncio.run(mounted.request('POST', '/api/v1/apps?key=query-secret', json=app_payload()))
    assert response.status_code == (failure or 200)
    object_ref = 'app:' + response.json()['id'] if not failure else '-:-'
    assert_event(mounted, 'APP_CREATE', response.status_code, object_ref)
    assert response.headers.get('X-Session-ID') or failure == 500
    classes = [item.cls for item in app.user_middleware]
    assert classes.count(access_log.AccessLogMiddleware) == 1
    assert classes.index(AppHTTPMiddleware) < classes.index(access_log.AccessLogMiddleware)
    if audit.AuditLoggingMiddleware in classes:
        assert classes.index(AppHTTPMiddleware) < classes.index(audit.AuditLoggingMiddleware)
        assert classes.index(audit.AuditLoggingMiddleware) < classes.index(access_log.AccessLogMiddleware)
        assert len(mounted.entries) == 1
        entry = mounted.entries[0]
        assert entry['user']['id'] == 'actor'
        assert entry['request_object'] == entry['response_object'] == ''
        assert entry['response_status_code'] == response.status_code
    assert '-secret' not in mounted.logs.text + json.dumps(mounted.entries)


@pytest.mark.parametrize('denied', [False, True])
@pytest.mark.parametrize('method', ['POST', 'DELETE'])
def test_channel_app_logs_both_identifiers_without_context(mounted, monkeypatch, method, denied):
    app_model = SimpleNamespace(
        id='app-target',
        slug='test-app',
        name='Application',
        is_active=True,
        data={'context': 'interaction-context-secret'},
        api_key='api-key-secret',
        created_at=0,
        updated_at=0,
    )
    check = AsyncMock(side_effect=HTTPException(403, 'Denied') if denied else None)
    monkeypatch.setattr(channels, 'check_app_channel_access', check)
    monkeypatch.setattr(channels, 'get_app_by_id', AsyncMock(return_value=app_model))
    monkeypatch.setattr(channels, 'has_app_access', AsyncMock(return_value=True))
    path = '/api/v1/channels/channel-target/apps'
    kwargs = {'json': {'app_id': 'app-target'}} if method == 'POST' else {}
    if method == 'DELETE':
        path += '/app-target'
    response = asyncio.run(mounted.request(method, path, **kwargs))
    assert response.status_code == (403 if denied else 200)
    event = assert_event(
        mounted,
        'CHANNEL_APP_ADD' if method == 'POST' else 'CHANNEL_APP_REMOVE',
        response.status_code,
        'channel:channel-target',
    )
    assert 'app_id=app-target' in event
    assert '-secret' not in mounted.logs.text + json.dumps(mounted.entries)


@pytest.mark.parametrize('suffix', ['search', 'count'])
@pytest.mark.parametrize('status', [200, 403])
def test_file_user_collections_never_log_user_as_file_id(mounted, monkeypatch, suffix, status):
    from open_webui.routers import files

    # Exercise the actual mounted handler, including its non-2xx outcome.
    # Fail at the data boundary, not by replacing the endpoint/router.
    boundary = AsyncMock(
        return_value=[] if suffix == 'search' else 4,
        side_effect=HTTPException(403, 'Denied') if status == 403 else None,
    )
    if suffix == 'search':
        monkeypatch.setattr(files, '_search_files', boundary)
    else:
        monkeypatch.setattr(files.Files, 'count_files_by_user_id', boundary)
    response = asyncio.run(mounted.request('GET', f'/api/v1/files/user/{suffix}?query=query-secret'))
    assert response.status_code == status
    assert_event(
        mounted, 'FILES_SEARCH_READ' if suffix == 'search' else 'FILES_COUNT_READ', response.status_code, '-:-'
    )
    assert 'file:user' not in mounted.logs.text
    assert 'query-secret' not in mounted.logs.text + json.dumps(mounted.entries)


@pytest.mark.parametrize(
    ('method', 'suffix', 'body', 'action'),
    [
        ('POST', 'update', {'name': 'Work', 'data': {'ciphertext': 'ciphertext-secret'}}, 'CHANNEL_UPDATE'),
        ('POST', 'access/update', {'access_grants': []}, 'CHANNEL_ACCESS_UPDATE'),
        ('DELETE', 'delete', None, 'CHANNEL_DELETE'),
        ('POST', 'update/members/remove', {'user_ids': ['former-member']}, 'CHANNEL_MEMBER_REMOVE'),
        ('POST', 'members/active', {'is_active': False}, 'CHANNEL_MEMBER_ACTIVE'),
    ],
)
@pytest.mark.parametrize('denied', [False, True])
def test_channel_mutation_keeps_invalidation_events_and_private_audits(
    mounted, monkeypatch, method, suffix, body, action, denied
):
    channel = ChannelModel(
        id='channel-target',
        user_id='owner' if denied else 'actor',
        type='standard' if suffix == 'access/update' else 'group',
        is_private=True,
        name='Work',
        description='channel-content-secret',
        data={'ciphertext': 'ciphertext-secret'},
        created_at=0,
        updated_at=0,
    )
    if denied:
        mounted.user.role = 'user'
    monkeypatch.setattr(channels, 'has_permission', AsyncMock(return_value=True))
    monkeypatch.setattr(channels.Channels, 'get_channel_by_id', AsyncMock(return_value=channel))
    monkeypatch.setattr(channels.Channels, 'is_user_channel_member', AsyncMock(return_value=not denied))
    monkeypatch.setattr(channels.Channels, 'update_channel_by_id', AsyncMock(return_value=channel))
    monkeypatch.setattr(channels.Channels, 'delete_channel_by_id', AsyncMock(return_value=True))
    monkeypatch.setattr(channels.Channels, 'remove_members_from_channel', AsyncMock(return_value=True))
    monkeypatch.setattr(channels.Channels, 'update_member_active_status', AsyncMock(return_value=True))
    monkeypatch.setattr(channels, 'validate_access_grants', AsyncMock(return_value=[]))
    monkeypatch.setattr(channels.AccessGrants, 'set_access_grants', AsyncMock(return_value=[]))
    monkeypatch.setattr(
        channels.AccessGrants, 'get_revoked_user_ids_by_resource', AsyncMock(return_value={'actor', 'former-member'})
    )
    from open_webui.socket.encryption import Relay

    transport = MagicMock()
    transport.emit = AsyncMock()
    relay = Relay(transport, AsyncMock())
    relay.local['socket-id'] = 'channel-target'
    registry_key = relay.registry.key('channel-target')
    relay.registry.values[registry_key] = json.dumps(
        {
            'channel': 'channel-target',
            'session': 'private-session',
            'expires': time.time() + 90,
            'members': {'participation': {'sid': 'socket-id'}},
        }
    )
    invalidate = AsyncMock(wraps=relay.invalidate)
    monkeypatch.setattr(relay, 'invalidate', invalidate)
    monkeypatch.setattr(channels, 'encryption', relay)
    publish = AsyncMock()
    monkeypatch.setattr(channels, 'publish_event', publish)
    monkeypatch.setattr(channels, 'leave_room_for_users', AsyncMock())
    monkeypatch.setattr(channels.sio, 'close_room', AsyncMock())

    response = asyncio.run(mounted.request(method, f'/api/v1/channels/channel-target/{suffix}', json=body))
    assert response.status_code == (404 if denied and suffix == 'members/active' else 403 if denied else 200)
    assert_event(mounted, action, response.status_code, 'channel:channel-target')
    if denied:
        invalidate.assert_not_awaited()
        publish.assert_not_awaited()
        assert registry_key in relay.registry.values
        assert relay.local == {'socket-id': 'channel-target'}
    else:
        invalidate.assert_awaited_once_with('channel-target')
        publish.assert_awaited_once()
        assert publish.call_args.kwargs['subject_id'] == 'channel-target'
        assert publish.call_args.kwargs['actor'].id == 'actor'
        assert '-secret' not in json.dumps(publish.call_args.kwargs['data'])
        assert registry_key not in relay.registry.values
        assert relay.local == {}
        assert transport.emit.await_count == 2
        for call in transport.emit.await_args_list:
            if call.args[0] == 'encryption:event':
                assert set(call.args[1]) <= {'kind', 'channel', 'session'}
            else:
                assert call.args[0] == 'events'
                assert call.args[1]['data']['type'] == 'encryption:available'
                assert set(call.args[1]['data']['data']) == {'channel', 'session'}
            assert '-secret' not in json.dumps(call.args[1])
    assert '-secret' not in mounted.logs.text + json.dumps(mounted.entries)


@pytest.mark.parametrize(
    ('method', 'template', 'action'),
    [
        (method, path, action)
        for (method, path), action in REQUIRED_ACTIONS.items()
        if action
        in {
            'APP_LIST_READ',
            'APP_READ',
            'APP_MANIFEST_PREVIEW',
            'APP_CREATE',
            'APP_UPDATE',
            'APP_CONNECT',
            'APP_DELETE',
            'APP_INTERACTION',
            'CHANNEL_APPS_READ',
            'CHANNEL_APP_ADD',
            'CHANNEL_APP_REMOVE',
            'CHANNEL_MEMBER_MUTE',
            'CHANNEL_ACCESS_UPDATE',
            'FILES_SEARCH_READ',
            'FILES_COUNT_READ',
            'WORKSPACE_SEARCH_READ',
            'CHAT_PARAMS_UPDATE',
            'CALENDAR_ACCESS_UPDATE',
            'INTERFACE_VISIBILITY_UPDATE',
            'ANALYTICS_SESSIONS_READ',
            'ANALYTICS_SESSION_READ',
            'ANALYTICS_SESSION_EVENTS_READ',
            'ANALYTICS_SESSION_TRACE_READ',
            'CHAT_SEARCH_SNIPPET_READ',
            'NOTE_PAGES_UPDATE',
            'USER_API_KEY_ROTATE',
            'USER_API_KEY_DELETE',
        }
    ],
)
def test_all_appendix_a_mounted_routes_audit_auth_failure(mounted, monkeypatch, method, template, action):
    async def denied():
        raise HTTPException(403, 'Denied')

    monkeypatch.setitem(app.dependency_overrides, auth.get_admin_user, denied)
    monkeypatch.setitem(app.dependency_overrides, auth.get_verified_user, denied)
    path = re.sub(r'\{[^}]+\}', 'target-id', template)
    response = asyncio.run(
        mounted.request(
            method, path + '?key=query-secret', json={'api_key': 'api-key-secret', 'context': 'context-secret'}
        )
    )
    assert response.status_code == 403
    records = [
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and f'action={action} |' in record.getMessage()
    ]
    assert len(records) == 1
    assert 'outcome=failure' in records[0]
    assert 'email=anonymous' in records[0]
    assert 'correlation_id=request-4' in records[0]
    assert '-secret' not in records[0] + json.dumps(mounted.entries)


def _target_user(user_id='target-user', role='user'):
    return UserModel(
        id=user_id,
        email=f'{user_id}@example.com',
        name='Target',
        role=role,
        last_active_at=0,
        updated_at=0,
        created_at=0,
    )


@pytest.mark.parametrize(
    ('method', 'suffix', 'action'),
    [('POST', 'api_key/rotate', 'USER_API_KEY_ROTATE'), ('DELETE', 'api_key', 'USER_API_KEY_DELETE')],
)
@pytest.mark.parametrize('protected_first_user', [False, True])
def test_admin_user_api_key_management_audits_target_without_the_key(
    mounted, monkeypatch, method, suffix, action, protected_first_user
):
    from open_webui.routers import users

    monkeypatch.setattr(users.Users, 'get_user_by_id', AsyncMock(return_value=_target_user()))
    first = _target_user('target-user' if protected_first_user else 'first-admin', 'admin')
    monkeypatch.setattr(users.Users, 'get_first_user', AsyncMock(return_value=first))
    monkeypatch.setattr(users.Config, 'get', AsyncMock(return_value=True))
    monkeypatch.setattr(users, 'has_permission', AsyncMock(return_value=True))
    monkeypatch.setattr(users, 'create_api_key', lambda: 'sk-rotated-secret')
    persist = AsyncMock()
    monkeypatch.setattr(users.Users, 'update_user_api_key_by_id', persist)
    monkeypatch.setattr(users.Users, 'delete_user_api_key_by_id', persist)
    monkeypatch.setattr(users, 'publish_event', AsyncMock())

    response = _audit_wrapped_request(
        mounted,
        monkeypatch,
        method,
        f'/api/v1/users/target-user/{suffix}?token=query-secret',
        None,
        headers={'X-Request-ID': 'request-4'},
    )
    status = 403 if protected_first_user else 200
    assert response.status_code == status
    if not protected_first_user and method == 'POST':
        assert response.json() == {'api_key': 'sk-rotated-secret'}
    assert persist.await_count == (0 if protected_first_user else 1)
    assert_event(mounted, action, status, 'user:target-user')
    assert mounted.entries
    dumped = mounted.logs.text + json.dumps(mounted.entries)
    assert 'sk-rotated' not in dumped and '-secret' not in dumped


@pytest.mark.parametrize(
    ('path', 'boundary', 'result', 'action', 'object_ref'),
    [
        ('/api/v1/analytics/sessions', 'list_sessions', [], 'ANALYTICS_SESSIONS_READ', '-:-'),
        (
            '/api/v1/analytics/sessions/chat-target',
            'session_messages',
            {'messages': [{'content': 'chat-content-secret'}]},
            'ANALYTICS_SESSION_READ',
            'chat:chat-target',
        ),
        (
            '/api/v1/analytics/sessions/chat-target/messages/message-target/events',
            'message_events',
            [{'content': 'chat-content-secret'}],
            'ANALYTICS_SESSION_EVENTS_READ',
            'chat:chat-target',
        ),
        (
            '/api/v1/analytics/sessions/chat-target/trace',
            'session_trace',
            {'trace': 'chat-content-secret'},
            'ANALYTICS_SESSION_TRACE_READ',
            'chat:chat-target',
        ),
    ],
)
def test_admin_session_explorer_audits_chat_target_without_content(
    mounted, monkeypatch, path, boundary, result, action, object_ref
):
    from open_webui import config
    from open_webui.models import analytics_sessions

    monkeypatch.setattr(config, 'ENABLE_ADMIN_CHAT_ACCESS', True)
    monkeypatch.setattr(analytics_sessions, boundary, AsyncMock(return_value=result))
    response = asyncio.run(mounted.request('GET', path + '?query=query-secret&group_id=group-secret'))
    assert response.status_code == 200
    assert_event(mounted, action, 200, object_ref)
    assert '-secret' not in mounted.logs.text + json.dumps(mounted.entries)


def test_admin_session_explorer_disabled_is_a_failed_audited_access(mounted, monkeypatch):
    from open_webui import config

    monkeypatch.setattr(config, 'ENABLE_ADMIN_CHAT_ACCESS', False)
    response = asyncio.run(mounted.request('GET', '/api/v1/analytics/sessions/chat-target/trace'))
    assert response.status_code == 403
    assert_event(mounted, 'ANALYTICS_SESSION_TRACE_READ', 403, 'chat:chat-target')


def test_chat_search_snippet_and_note_pages_never_log_text(mounted, monkeypatch):
    from open_webui.routers import chats, notes

    monkeypatch.setattr(
        chats.Chats, 'get_chat_search_snippets', AsyncMock(return_value={'chat-target': 'chat-content-secret'})
    )
    response = asyncio.run(mounted.request('GET', '/api/v1/chats/chat-target/search/snippet?text=query-secret'))
    assert response.status_code == 200
    assert_event(mounted, 'CHAT_SEARCH_SNIPPET_READ', 200, 'chat:chat-target')

    monkeypatch.setattr(notes.Notes, 'get_note_by_id', AsyncMock(return_value=None))
    response = asyncio.run(
        mounted.request('POST', '/api/v1/notes/note-target/pages/update', json={'pages': [{'content': 'note-secret'}]})
    )
    assert response.status_code >= 400
    assert_event(mounted, 'NOTE_PAGES_UPDATE', response.status_code, 'note:note-target')
    assert '-secret' not in mounted.logs.text + json.dumps(mounted.entries)


def test_mounted_slash_redirect_retains_private_event_without_creating_app(mounted):
    response = asyncio.run(
        mounted.request('POST', '/api/v1/apps/', json={'api_key': 'api-key-secret', 'content': 'body-secret'})
    )
    assert response.status_code == 307
    event = next(record.getMessage() for record in mounted.logs.records if 'action=APP_CREATE |' in record.getMessage())
    assert 'outcome=redirect' in event
    assert 'object=-:-' in event
    mounted.db.commit.assert_not_awaited()
    assert '-secret' not in mounted.logs.text + json.dumps(mounted.entries)


def test_spa_mount_does_not_shadow_api_slash_redirect(mounted, monkeypatch, tmp_path):
    from open_webui.main import SPAStaticFiles, SPAStaticMount

    (tmp_path / 'index.html').write_text('frontend')
    routes = [route for route in app.router.routes if route.name != 'spa-static-files']
    routes.append(SPAStaticMount('/', SPAStaticFiles(directory=tmp_path, html=True), name='spa-static-files'))
    monkeypatch.setattr(app.router, 'routes', routes)
    response = asyncio.run(mounted.request('GET', '/api/v1/chats?query=example'))
    assert response.status_code == 307
    assert response.headers['location'] == 'http://testserver/api/v1/chats/?query=example'
    assert asyncio.run(mounted.request('GET', '/workspace')).text == 'frontend'
    assert asyncio.run(mounted.request('POST', '/workspace')).status_code == 405


def test_excluded_health_probe_remains_an_unmodified_passthrough(mounted):
    sent = []

    async def endpoint(scope, receive, send):
        await send({'type': 'http.response.start', 'status': 200, 'headers': []})
        await send({'type': 'http.response.body', 'body': b'ok'})

    async def scenario():
        async def receive():
            return {'type': 'http.request', 'body': b''}

        async def send(message):
            sent.append(message)

        await access_log.AccessLogMiddleware(endpoint)({'type': 'http', 'path': '/health'}, receive, send)

    asyncio.run(scenario())
    assert sent[0]['headers'] == []
    assert not [record for record in mounted.logs.records if record.name == 'open_webui.access']


@pytest.mark.parametrize('fails_after_start', [False, True])
def test_access_logger_does_not_buffer_stream_or_report_failed_stream_as_success(mounted, fails_after_start):
    sent = []

    async def endpoint(scope, receive, send):
        await send({'type': 'http.response.start', 'status': 200, 'headers': []})
        await send({'type': 'http.response.body', 'body': b'ciphertext-secret', 'more_body': True})
        assert len(sent) == 2  # Already delivered, not buffered for logging.
        if fails_after_start:
            raise RuntimeError('private-error-secret')
        await send({'type': 'http.response.body', 'body': b'last-content-secret', 'more_body': False})

    async def scenario():
        scope = {
            'type': 'http',
            'method': 'GET',
            'path': '/api/v1/channels/channel/messages',
            'query_string': b'token=query-secret',
            'headers': [],
            'scheme': 'http',
            'server': ('testserver', 80),
            'client': ('127.0.0.1', 1234),
        }

        async def receive():
            return {'type': 'http.request', 'body': b''}

        async def send(message):
            sent.append(message)

        await access_log.AccessLogMiddleware(endpoint)(scope, receive, send)

    if fails_after_start:
        with pytest.raises(RuntimeError, match='private-error-secret'):
            asyncio.run(scenario())
    else:
        asyncio.run(scenario())
    events = [
        record.getMessage()
        for record in mounted.logs.records
        if record.name == 'open_webui.access' and 'action=CHANNEL_MESSAGES_READ |' in record.getMessage()
    ]
    assert len(events) == 1
    assert ('outcome=error' if fails_after_start else 'outcome=success') in events[0]
    assert '-secret' not in events[0]
    assert sent[1]['body'] == b'ciphertext-secret'


def test_mounted_trusted_oidc_state_is_still_bounded_and_allowlisted(mounted, monkeypatch):
    from open_webui.routers import files

    async def identity(request: Request):
        request.state.user = mounted.user
        request.state.oidc_audit_claims = {
            'sub': 'subject|\n' + 'x' * 500,
            'mfa': 'pwd|\notp',
            'auth_time': 123,
            'groups': ['group-secret'],
            'token': 'token-secret',
            'recovery_codes': ['recovery-secret'],
        }
        return mounted.user

    monkeypatch.setitem(app.dependency_overrides, auth.get_verified_user, identity)
    monkeypatch.setattr(files.Files, 'count_files_by_user_id', AsyncMock(return_value=4))
    response = asyncio.run(
        mounted.request('GET', '/api/v1/files/user/count', headers={'X-Request-ID': 'correlation|injected'})
    )
    assert response.status_code == 200
    assert 'correlation_id=correlation%7Cinjected' in mounted.logs.text
    assert 'oidc_sub=subject%7C%0A' in mounted.logs.text
    for entry in mounted.entries:
        claims = entry['oidc_claims']
        assert set(claims) == {'sub', 'mfa', 'auth_time'}
        assert all(len(value) <= 600 for value in claims.values())
        assert all('|' not in value and '\n' not in value for value in claims.values())
    assert '-secret' not in mounted.logs.text + json.dumps(mounted.entries)


@pytest.mark.parametrize('level', [audit.AuditLevel.REQUEST, audit.AuditLevel.REQUEST_RESPONSE])
@pytest.mark.parametrize('status', [200, 403, 500])
@pytest.mark.parametrize(
    ('method', 'path'),
    [
        ('GET', '/api/v1/apps/'),
        ('POST', '/api/v1/apps/manifest/preview/'),
        ('PATCH', '/api/v1/apps/app-target/'),
        ('POST', '/api/v1/apps/app-target/connect'),
        ('POST', '/api/v1/apps/app-target/interactions/'),
        ('DELETE', '/api/v1/apps/app-target'),
        ('POST', '/api/v1/channels/channel-target/apps/'),
        ('DELETE', '/api/v1/channels/channel-target/apps/app-target/'),
        ('POST', '/api/v1/channels/channel-target/access/update/'),
        ('POST', '/api/v1/channels/channel-target/members/active/'),
        ('POST', '/api/v1/channels/channel-target/members/mute'),
        ('POST', '/api/v1/channels/channel-target/messages/post/'),
        ('GET', '/api/v1/channels/channel-target/messages'),
        ('POST', '/api/v1/channels/webhooks/webhook-id/webhook-token-secret/'),
        ('GET', '/api/v1/analytics/sessions'),
        ('GET', '/api/v1/analytics/sessions/chat-target'),
        ('GET', '/api/v1/analytics/sessions/chat-target/messages/message-target/events'),
        ('GET', '/api/v1/analytics/sessions/chat-target/trace'),
        ('POST', '/api/v1/notes/note-target/pages/update'),
        ('POST', '/api/v1/users/target-user/api_key/rotate'),
        ('DELETE', '/api/v1/users/target-user/api_key'),
        ('POST', '/api/tasks/chat/chat-target/resume'),
        ('GET', '/api/v1/automations/auto-target/runs/run-target'),
        ('GET', '/api/v1/comments/'),
        ('POST', '/api/v1/comments/'),
        ('PATCH', '/api/v1/comments/comment-target'),
        ('POST', '/api/v1/comments/comment-target/replies'),
        ('GET', '/api/v1/notifications/inbox'),
        ('POST', '/api/v1/knowledge/kb-target/files/validate'),
        ('POST', '/api/v1/machines/server/browser/view/sid/ticket-secret/resource'),
        ('POST', '/api/v1/machines/ssh/authorize'),
        ('GET', '/api/v1/machines/managed/machine-target/logs'),
    ],
)
def test_upstream_audit_protects_both_payloads_but_retains_event(monkeypatch, level, status, method, path):
    monkeypatch.setattr(audit, 'AUDIT_LOG_LEVEL', level.value)
    entries = []
    monkeypatch.setattr(audit.AuditLogger, 'write', lambda self, entry: entries.append(asdict(entry)))
    monkeypatch.setattr(audit.AuditLoggingMiddleware, '_get_authenticated_user', AsyncMock(return_value=None))
    states = []

    async def endpoint(scope, receive, send):
        states.append(scope['state'].copy())
        assert (await receive())['body'] == b'api-key-secret interaction-context-secret ciphertext-secret'
        await send({'type': 'http.response.start', 'status': status, 'headers': []})
        await send({'type': 'http.response.body', 'body': b'response-content-secret', 'more_body': False})

    middleware = audit.AuditLoggingMiddleware(endpoint, audit_level=level, audit_get_requests=True)
    messages = []

    async def scenario():
        scope = {
            'type': 'http',
            'method': method,
            'path': path,
            'query_string': b'token=query-secret',
            'headers': [(b'x-request-id', b'correlation|injected')],
            'scheme': 'http',
            'server': ('testserver', 80),
            'client': ('127.0.0.1', 1234),
            'state': {'token': SimpleNamespace(credentials='token-secret')},
        }

        async def receive():
            return {'type': 'http.request', 'body': b'api-key-secret interaction-context-secret ciphertext-secret'}

        async def send(message):
            messages.append(message)

        await middleware(scope, receive, send)

    asyncio.run(scenario())
    assert len(entries) == 1
    entry = entries[0]
    assert entry['id'] == states[0]['audit_request_id']
    assert states[0]['audit_level'] == level.value
    assert entry['verb'] == method and entry['response_status_code'] == status
    assert entry['correlation_id'] == 'correlation%7Cinjected'
    assert entry['request_object'] == entry['response_object'] == ''
    assert '-secret' not in json.dumps(entry)
    assert messages[-1]['body'] == b'response-content-secret'


def test_model_usage_retains_upstream_state_link_without_query_secrets(monkeypatch):
    from starlette.requests import Request

    entries = []
    monkeypatch.setattr(audit.AuditLogger, 'write', lambda self, entry, **kw: entries.append((asdict(entry), kw)))
    user = UserModel(
        id='actor', email='actor@example.com', name='Actor', role='user', last_active_at=0, updated_at=0, created_at=0
    )
    request = Request(
        {
            'type': 'http',
            'method': 'POST',
            'path': '/api/chat/completions',
            'query_string': b'api_key=query-secret',
            'headers': [],
            'scheme': 'http',
            'server': ('testserver', 80),
            'client': ('127.0.0.1', 1234),
            'state': {'audit_request_id': 'request-link', 'audit_level': 'METADATA'},
        }
    )
    audit.log_model_usage(request, user, 'model-id', {'prompt_tokens': 3, 'completion_tokens': 4, 'total_tokens': 7})
    assert len(entries) == 1
    entry, options = entries[0]
    assert entry['usage'] == {'input_tokens': 3, 'output_tokens': 4, 'total_tokens': 7}
    assert entry['audit_level'] == 'METADATA' and entry['model_id'] == 'model-id'
    assert options['extra'] == {'event': 'model_usage', 'request_id': 'request-link'}
    assert 'query-secret' not in json.dumps(entry)


def _audit_wrapped_request(mounted, monkeypatch, method, path, body, headers=None, authenticated=True):
    monkeypatch.setattr(audit, 'AUDIT_LOG_LEVEL', 'REQUEST_RESPONSE')
    inner = audit.AuditLoggingMiddleware(app, audit_level=audit.AuditLevel.REQUEST_RESPONSE, audit_get_requests=True)

    async def wrapped(scope, receive, send):
        # AppHTTPMiddleware sets the token inside the app, after the audit layer.
        if authenticated:
            scope.setdefault('state', {})['token'] = SimpleNamespace(credentials='token-secret')
        await inner(scope, receive, send)

    async def call():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=wrapped, raise_app_exceptions=False),
            base_url='http://testserver',
            headers={**({'Authorization': '******'} if authenticated else {}), **(headers or {})},
        ) as client:
            return await client.request(method, path, json=body)

    return asyncio.run(call())


@pytest.mark.parametrize(
    ('method', 'path'),
    [
        ('POST', '/openai/config/update'),
        ('POST', '/ollama/config/update'),
        ('POST', '/api/v1/configs/import'),
        ('POST', '/api/v1/retrieval/config/update'),
        ('POST', '/api/v1/audio/config/update'),
        ('POST', '/api/v1/images/config/update'),
        ('POST', '/api/v1/users/user/variables/update'),
    ],
)
def test_config_write_bodies_never_reach_the_audit_log(mounted, monkeypatch, method, path):
    body = {
        'ENABLE_OPENAI_API': True,
        'OPENAI_API_KEYS': ['sk-marker-secret'],
        'config': {'nested': [{'api_key': 'sk-marker-secret'}]},
    }
    _audit_wrapped_request(mounted, monkeypatch, method, path, body)
    assert mounted.entries
    assert 'sk-marker' not in json.dumps(mounted.entries) + mounted.logs.text


@pytest.mark.parametrize('missing', [False, True])
def test_note_page_update_keeps_audit_event_without_page_content(mounted, monkeypatch, missing):
    from open_webui.models.notes import NoteModel
    from open_webui.routers import notes

    note = NoteModel(
        id='note-target',
        user_id=mounted.user.id,
        title='note-title-secret',
        data={'content': {'md': 'note-content-secret'}},
        created_at=0,
        updated_at=0,
    )
    monkeypatch.setattr(notes, 'check_notes_access', AsyncMock())
    monkeypatch.setattr(notes.Notes, 'get_note_by_id', AsyncMock(return_value=None if missing else note))
    monkeypatch.setattr(notes.Notes, 'update_note_by_id', AsyncMock(return_value=note))
    monkeypatch.setattr(notes.Notes, 'get_pinned_note_ids', AsyncMock(return_value=[]))
    monkeypatch.setattr(notes, 'close_changed_note_documents', AsyncMock())
    monkeypatch.setattr(notes.sio, 'emit', AsyncMock())
    monkeypatch.setattr(notes, 'publish_event', AsyncMock())
    response = _audit_wrapped_request(
        mounted,
        monkeypatch,
        'POST',
        '/api/v1/notes/note-target/pages/update',
        {'action': 'rename', 'page_id': 'main', 'title': 'page-title-secret', 'revision': 0},
    )
    assert response.status_code == (404 if missing else 200), response.text
    assert len(mounted.entries) == 1
    entry = mounted.entries[0]
    assert entry['response_status_code'] == response.status_code
    assert entry['request_object'] == entry['response_object'] == ''
    assert '-secret' not in json.dumps(entry)


def test_truncated_api_key_response_never_reaches_audit_log(monkeypatch):
    entries = []
    monkeypatch.setattr(audit, 'AUDIT_LOG_LEVEL', 'REQUEST_RESPONSE')
    monkeypatch.setattr(audit.AuditLogger, 'write', lambda self, entry: entries.append(asdict(entry)))
    monkeypatch.setattr(audit.AuditLoggingMiddleware, '_get_authenticated_user', AsyncMock(return_value=None))

    async def endpoint(scope, receive, send):
        await receive()
        await send({'type': 'http.response.start', 'status': 200, 'headers': []})
        await send({'type': 'http.response.body', 'body': b'{"api_key":"sk-truncated-secret', 'more_body': False})

    async def scenario():
        scope = {
            'type': 'http',
            'method': 'POST',
            'path': '/api/v1/users/target-user/api_key/rotate',
            'query_string': b'',
            'headers': [],
            'scheme': 'http',
            'server': ('testserver', 80),
            'client': ('127.0.0.1', 1234),
            'state': {'token': SimpleNamespace(credentials='token-secret')},
        }

        async def receive():
            return {'type': 'http.request', 'body': b''}

        async def send(message):
            pass

        await audit.AuditLoggingMiddleware(endpoint, audit_level=audit.AuditLevel.REQUEST_RESPONSE)(
            scope, receive, send
        )

    asyncio.run(scenario())
    assert len(entries) == 1
    assert entries[0]['response_status_code'] == 200
    assert entries[0]['response_object'] == ''


@pytest.mark.parametrize(
    'path',
    [
        '/api/v1/videos/generations',
        '/api/v1/videos/connections/verify',
        '/api/v1/knowledge/external/source/stores',
    ],
)
def test_new_sensitive_operations_do_not_capture_bodies(monkeypatch, path):
    entries = []
    monkeypatch.setattr(audit, 'AUDIT_LOG_LEVEL', 'REQUEST_RESPONSE')
    monkeypatch.setattr(audit.AuditLogger, 'write', lambda self, entry: entries.append(asdict(entry)))
    monkeypatch.setattr(audit.AuditLoggingMiddleware, '_get_authenticated_user', AsyncMock(return_value=None))

    async def endpoint(scope, receive, send):
        await receive()
        await send({'type': 'http.response.start', 'status': 200, 'headers': []})
        await send({'type': 'http.response.body', 'body': b'{"value":"response-content-secret"}'})

    async def scenario():
        scope = {
            'type': 'http',
            'method': 'POST',
            'path': path,
            'query_string': b'',
            'headers': [],
            'scheme': 'http',
            'server': ('testserver', 80),
            'client': ('127.0.0.1', 1234),
            'state': {'token': SimpleNamespace(credentials='token-secret')},
        }

        async def receive():
            return {'type': 'http.request', 'body': b'{"prompt":"request-content-secret"}'}

        async def send(message):
            pass

        await audit.AuditLoggingMiddleware(endpoint, audit_level=audit.AuditLevel.REQUEST_RESPONSE)(
            scope, receive, send
        )

    asyncio.run(scenario())
    assert len(entries) == 1
    assert entries[0]['request_object'] == entries[0]['response_object'] == ''


def test_secret_keys_are_redacted_recursively_in_captured_bodies():
    body = json.dumps(
        {
            'OPENAI_API_KEYS': ['sk-marker-secret'],
            'Authorization': 'Bearer sk-marker-secret',
            'items': [{'inner': {'client_secret': 'sk-marker-secret', 'token': 'sk-marker-secret'}}],
            'max_tokens': 128,
            'name': 'kept',
        }
    )
    redacted = audit.redact_passwords(body)
    assert 'sk-marker' not in redacted
    parsed = json.loads(redacted)
    assert parsed['max_tokens'] == 128 and parsed['name'] == 'kept'
    truncated = audit.redact_passwords('{"api_key": "sk-marker-secret", "OPENAI_API_KEYS": ["sk-marker-secret"], "x')
    assert 'sk-marker' not in truncated


def test_audit_identity_claims_ignore_forged_client_tokens(mounted, monkeypatch):
    forged = auth.create_token({'sub': 'forged-sub', 'amr': ['forged-mfa'], 'auth_time': 1})
    monkeypatch.setattr(
        access_log, '_resolve_user_context', AsyncMock(return_value=access_log._UserContext(None, None, None, None))
    )

    async def identity(request: Request):
        request.state.user = mounted.user
        return mounted.user

    monkeypatch.setitem(app.dependency_overrides, auth.get_admin_user, identity)
    monkeypatch.setitem(app.dependency_overrides, auth.get_verified_user, identity)
    _audit_wrapped_request(
        mounted,
        monkeypatch,
        'POST',
        '/api/v1/configs/banners',
        [],
        headers={'Authorization': 'Bearer ' + forged, 'Cookie': f'oauth_id_token={forged}; token={forged}'},
    )
    assert mounted.entries
    dumped = json.dumps(mounted.entries)
    assert 'forged-sub' not in dumped and 'forged-mfa' not in dumped
    assert all(not entry['oidc_claims'] for entry in mounted.entries)


def test_scheduled_activity_log_encodes_email_and_meta(caplog):
    caplog.set_level(logging.WARNING, logger='open_webui.access')
    access_log.log_scheduled_activity(
        action='TASK_AUTOMATION_SCHEDULED',
        user_email='a@b.co\nWARNING forged | action=AUTH_LOGIN',
        user_role='user\n|x',
        object_id='id\n|y',
        object_type='automation',
        status_code=200,
        duration_s=0.1,
        meta='trigger=scheduler|name=Daily\nReport | action=AUTH_LOGIN',
    )
    messages = [r.getMessage() for r in caplog.records if r.name == 'open_webui.access']
    assert len(messages) == 1
    message = messages[0]
    assert '\n' not in message
    assert message.count(' | action=') == 1  # only the real field separator
    assert 'email=a@b.co%0AWARNING%20forged%20%7C%20action' in message
