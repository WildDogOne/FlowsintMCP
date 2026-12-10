"""Client-level tests: login, token cache, 401 auto-relogin, error mapping."""

from __future__ import annotations

import httpx2
import pytest

from flowsint_mcp.client import FlowsintAPIError, FlowsintClient, FlowsintConfigError, FlowsintError


def make_client(handler, **kw) -> FlowsintClient:
    return FlowsintClient(
        base_url="http://flowsint.test",
        username="user@example.com",
        password="secret-pw",  # noqa: S106
        transport=httpx2.MockTransport(handler),
        **kw,
    )


def token_ok(request: httpx2.Request) -> httpx2.Response:
    assert request.headers["content-type"] == "application/x-www-form-urlencoded"
    assert b"username=user%40example.com" in request.content
    return httpx2.Response(200, json={"access_token": "jwt-1", "token_type": "bearer"}, request=request)


def test_login_and_token_cache():
    logins = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/auth/token":
            logins.append(request)
            return token_ok(request)
        assert request.headers["authorization"] == "Bearer jwt-1"
        return httpx2.Response(200, json={"ok": True}, request=request)

    c = make_client(handler)
    assert c.get("/api/auth/me") == {"ok": True}
    assert c.get("/api/auth/me") == {"ok": True}
    assert len(logins) == 1  # token cached


def test_auto_relogin_on_401():
    state = {"logins": 0, "calls": 0}

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/auth/token":
            state["logins"] += 1
            return httpx2.Response(200, json={"access_token": f"jwt-{state['logins']}", "token_type": "bearer"}, request=request)
        state["calls"] += 1
        if state["calls"] == 1:
            return httpx2.Response(401, json={"detail": "Invalid credentials"}, request=request)
        assert request.headers["authorization"] == "Bearer jwt-2"
        return httpx2.Response(200, json={"ok": True}, request=request)

    c = make_client(handler)
    assert c.get("/api/sketches") == {"ok": True}
    assert state["logins"] == 2  # initial + relogin


def test_api_error_detail_is_surfaced():
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/auth/token":
            return token_ok(request)
        return httpx2.Response(404, json={"detail": "Sketch not found"}, request=request)

    c = make_client(handler)
    with pytest.raises(FlowsintAPIError) as exc:
        c.get("/api/sketches/abc/graph")
    assert "HTTP 404" in str(exc.value)
    assert "Sketch not found" in str(exc.value)
    assert exc.value.status_code == 404


def test_validation_error_list_formatted():
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/auth/token":
            return token_ok(request)
        return httpx2.Response(
            422,
            json={"detail": [{"loc": ["body", "type"], "msg": "field required", "type": "missing"}]},
            request=request,
        )

    c = make_client(handler)
    with pytest.raises(FlowsintAPIError) as exc:
        c.post("/api/sketches/s1/relations/add")
    assert "body.type: field required" in str(exc.value)


def test_login_failure_message_has_no_password():
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(400, json={"detail": "Incorrect email or password"}, request=request)

    c = make_client(handler)
    with pytest.raises(FlowsintAPIError) as exc:
        c.login()
    assert "Incorrect email or password" in str(exc.value)
    assert "secret-pw" not in str(exc.value)


def test_missing_credentials_config_error():
    c = FlowsintClient(
        base_url="http://flowsint.test",
        username="",
        password="",
        transport=httpx2.MockTransport(lambda r: httpx2.Response(500, request=r)),
    )
    with pytest.raises(FlowsintConfigError):
        c.login()


def test_connection_error_is_actionable():
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("connection refused", request=request)

    c = make_client(handler)
    with pytest.raises(FlowsintError) as exc:
        c.login()
    assert "http://flowsint.test" in str(exc.value)
