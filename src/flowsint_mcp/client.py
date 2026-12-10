"""Thin, robust HTTP client for the Flowsint REST API.

Handles:
- OAuth2 password login (POST /api/auth/token, form-encoded) with JWT caching
- automatic re-login and one retry on HTTP 401
- readable error messages built from FastAPI's {"detail": ...} bodies
- timeouts and connection errors with actionable hints
- no secrets (password / token) in any log or error message
"""

from __future__ import annotations

import json
import os
from typing import Any, Optional

import httpx2


class FlowsintError(Exception):
    """User-facing error with a clear message (never contains secrets)."""


class FlowsintConfigError(FlowsintError):
    """Missing or invalid configuration."""


class FlowsintAPIError(FlowsintError):
    """The API answered with a non-2xx status."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _format_detail(detail: Any) -> str:
    """Turn a FastAPI error body into a compact single-line string."""
    if detail is None:
        return ""
    if isinstance(detail, str):
        return detail
    if isinstance(detail, list):
        # FastAPI validation errors: [{loc, msg, type}, ...]
        parts = []
        for item in detail:
            if isinstance(item, dict):
                loc = ".".join(str(x) for x in item.get("loc", []))
                parts.append(f"{loc}: {item.get('msg', '?')}" if loc else str(item.get("msg", item)))
            else:
                parts.append(str(item))
        return "; ".join(parts)
    return json.dumps(detail, ensure_ascii=False)


class FlowsintClient:
    """Small wrapper around httpx2 for the Flowsint API."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        timeout: Optional[float] = None,
        transport: Optional[httpx2.BaseTransport] = None,
    ) -> None:
        self.base_url = (
            base_url
            or os.environ.get("FLOWSINT_BASE_URL")
            or "http://localhost:5173"
        ).rstrip("/")
        self.username = username if username is not None else os.environ.get("FLOWSINT_USERNAME", "")
        self.password = password if password is not None else os.environ.get("FLOWSINT_PASSWORD", "")
        try:
            self.timeout = float(timeout) if timeout is not None else float(os.environ.get("FLOWSINT_TIMEOUT", "30"))
        except ValueError as exc:
            raise FlowsintConfigError(
                f"FLOWSINT_TIMEOUT must be a number of seconds, got {os.environ.get('FLOWSINT_TIMEOUT')!r}"
            ) from exc

        self._token: Optional[str] = None
        self._http = httpx2.Client(
            base_url=self.base_url,
            timeout=self.timeout,
            transport=transport,
        )

    # -- auth ---------------------------------------------------------------

    def login(self) -> None:
        """Acquire a JWT via POST /api/auth/token (OAuth2 password form)."""
        if not self.username or not self.password:
            raise FlowsintConfigError(
                "FLOWSINT_USERNAME and FLOWSINT_PASSWORD must be set "
                "(export them or put them in a .env next to the server process)."
            )
        try:
            resp = self._http.post(
                "/api/auth/token",
                data={"username": self.username, "password": self.password},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        except httpx2.TimeoutException as exc:
            raise FlowsintError(
                f"Login timed out after {self.timeout:.0f}s while contacting {self.base_url}."
            ) from exc
        except httpx2.HTTPError as exc:
            raise FlowsintError(
                f"Cannot reach Flowsint at {self.base_url} ({exc.__class__.__name__}). "
                "Check FLOWSINT_BASE_URL and that the deployment is running "
                "(nginx proxy usually listens on http://localhost:5173)."
            ) from exc

        if resp.status_code != 200:
            detail = _format_detail(_safe_detail(resp))
            raise FlowsintAPIError(
                f"Login at {self.base_url}/api/auth/token failed (HTTP {resp.status_code}): "
                f"{detail or 'no detail in response'}",
                status_code=resp.status_code,
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise FlowsintError(
                "Login response was not valid JSON — is the base URL really the Flowsint API?"
            ) from exc

        token = payload.get("access_token") or payload.get("token")
        if not token:
            raise FlowsintError(
                f"Login response contained no access token (keys: {sorted(payload)!r})."
            )
        self._token = str(token)

    def _ensure_token(self) -> str:
        if self._token is None:
            self.login()
        assert self._token is not None
        return self._token

    # -- requests -----------------------------------------------------------

    def request(self, method: str, path: str, *, timeout: Optional[float] = None, **kwargs: Any) -> Any:
        """Authenticated request; returns parsed JSON (None for empty/204)."""
        token = self._ensure_token()
        # 401 -> re-login once, then retry.
        for attempt in (1, 2):
            try:
                resp = self._http.request(
                    method,
                    path,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=timeout if timeout is not None else self.timeout,
                    **kwargs,
                )
            except httpx2.TimeoutException as exc:
                raise FlowsintError(
                    f"{method} {path} timed out after "
                    f"{(timeout if timeout is not None else self.timeout):.0f}s at {self.base_url}. "
                    "The operation may still be running server-side; check sketch logs."
                ) from exc
            except httpx2.HTTPError as exc:
                raise FlowsintError(
                    f"Cannot reach Flowsint at {self.base_url} while calling "
                    f"{method} {path} ({exc.__class__.__name__})."
                ) from exc

            if resp.status_code == 401 and attempt == 1:
                self.login()
                token = self._token  # type: ignore[assignment]
                continue

            if resp.status_code >= 400:
                detail = _format_detail(_safe_detail(resp))
                raise FlowsintAPIError(
                    f"Flowsint API error HTTP {resp.status_code} on {method} {path}: "
                    f"{detail or resp.reason_phrase or 'no detail in response'}",
                    status_code=resp.status_code,
                )

            if resp.status_code == 204 or not resp.content:
                return None
            try:
                return resp.json()
            except ValueError:
                text = resp.text[:500]
                raise FlowsintError(
                    f"{method} {path} returned non-JSON content: {text!r}"
                )
        # Safety net: unreachable today (every loop path returns or raises), kept
        # so future control-flow changes can't silently fall through.
        raise FlowsintError(f"{method} {path}: authentication kept failing (401).")

    def get(self, path: str, **kwargs: Any) -> Any:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> Any:
        return self.request("POST", path, **kwargs)

    def close(self) -> None:
        self._http.close()


def build_flowsint_client(transport: Optional[httpx2.BaseTransport] = None) -> FlowsintClient:
    """Build the shared client from the environment (after .env is loaded)."""
    return FlowsintClient(transport=transport)


def _safe_detail(resp: httpx2.Response) -> Any:
    """Extract FastAPI's detail field without assuming a JSON body."""
    try:
        body = resp.json()
    except ValueError:
        return resp.text[:300] or None
    if isinstance(body, dict):
        return body.get("detail", body)
    return body
