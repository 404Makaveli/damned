"""Helpers de request a nivel de módulo y re-exports de Session.

    from damned import requests

    r = requests.get("https://example.com", impersonate="chrome")

Cada helper crea y cierra su propia sesión.
"""

from __future__ import annotations

from typing import Any, Optional

from .async_session import AsyncSession
from .models import CaseInsensitiveHeaders, Response
from .session import CookieJar, Session

__all__ = [
    "Session",
    "AsyncSession",
    "Response",
    "CaseInsensitiveHeaders",
    "CookieJar",
    "request",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
]

DEFAULT_IMPERSONATE = "chrome"


def request(
    method: str,
    url: str,
    *,
    impersonate: Optional[str] = None,
    proxy: Optional[Any] = None,
    proxies: Any = None,
    timeout: Any = 30.0,
    verify: Any = True,
    headers: Any = None,
    http_version: str = "auto",
    default_headers: bool = True,
    **kwargs: Any,
) -> Response:
    """Hace un request en una sesión nueva."""

    with Session(
        impersonate=impersonate or DEFAULT_IMPERSONATE,
        proxy=proxy,
        proxies=proxies,
        timeout=timeout,
        verify=verify,
        headers=headers,
        http_version=http_version,
        default_headers=default_headers,
    ) as session:
        return session.request(method, url, **kwargs)


def get(url: str, **kwargs: Any) -> Response:
    return request("GET", url, **kwargs)


def post(url: str, **kwargs: Any) -> Response:
    return request("POST", url, **kwargs)


def put(url: str, **kwargs: Any) -> Response:
    return request("PUT", url, **kwargs)


def patch(url: str, **kwargs: Any) -> Response:
    return request("PATCH", url, **kwargs)


def delete(url: str, **kwargs: Any) -> Response:
    return request("DELETE", url, **kwargs)


def head(url: str, **kwargs: Any) -> Response:
    return request("HEAD", url, **kwargs)


def options(url: str, **kwargs: Any) -> Response:
    return request("OPTIONS", url, **kwargs)
