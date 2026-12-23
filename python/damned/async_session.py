"""Wrapper async sobre Session; los requests corren en un thread de executor."""

from __future__ import annotations

import asyncio
import functools
from typing import Any, Optional

from .diagnose import DEFAULT_DIAGNOSE_URL, Diagnosis
from .models import Response
from .session import CookieJar, Session, _CancelScope

__all__ = ["AsyncSession"]


class AsyncSession:
    """Versión async de Session."""

    def __init__(
        self,
        impersonate: str = "chrome_155",
        proxy: Optional[str] = None,
        timeout: Any = 30.0,
        verify: Any = True,
        headers: Any = None,
        http_version: str = "auto",
        ech: bool = False,
        doh: Optional[str] = None,
        ech_config: Any = None,
        **kwargs: Any,
    ) -> None:
        self._session = Session(
            impersonate=impersonate,
            proxy=proxy,
            timeout=timeout,
            verify=verify,
            headers=headers,
            http_version=http_version,
            ech=ech,
            doh=doh,
            ech_config=ech_config,
            **kwargs,
        )

    # -- estado compartido ----------------------------------------------
    @property
    def headers(self) -> dict:
        return self._session.headers

    @property
    def cookies(self) -> CookieJar:
        return self._session.cookies

    @property
    def impersonate(self) -> str:
        return self._session.impersonate

    @property
    def proxy(self) -> Optional[str]:
        return self._session.proxy

    @property
    def proxies(self) -> Any:
        return self._session.proxies

    @property
    def max_redirects(self) -> int:
        return self._session.max_redirects

    @property
    def timeout(self) -> Any:
        return self._session.timeout

    @property
    def verify(self) -> bool:
        return self._session.verify

    @property
    def ca_cert(self):
        return self._session.ca_cert

    @property
    def http_version(self) -> str:
        return self._session.http_version

    @property
    def closed(self) -> bool:
        return self._session.closed

    # -- requests ---------------------------------------------------------
    async def request(self, method: str, url: str, **kwargs: Any) -> Response:
        scope = _CancelScope()
        kwargs["_cancel_scope"] = scope
        loop = asyncio.get_running_loop()
        call = functools.partial(self._session.request, method, url, **kwargs)
        future = loop.run_in_executor(None, call)

        def _consume(fut: "asyncio.Future[Any]") -> None:
            # Recupera la excepción del worker para que asyncio no avise.
            try:
                if not fut.cancelled():
                    fut.exception()
            except BaseException:
                pass

        future.add_done_callback(_consume)
        try:
            return await future
        except asyncio.CancelledError:
            scope.cancel()
            raise

    async def get(self, url: str, **kwargs: Any) -> Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Response:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> Response:
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any) -> Response:
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> Response:
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> Response:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> Response:
        return await self.request("OPTIONS", url, **kwargs)

    # -- cookies ----------------------------------------------------------
    async def save_cookies(self, path: Any) -> None:
        await asyncio.to_thread(self._session.save_cookies, path)

    async def load_cookies(self, path: Any, *, replace: bool = False) -> int:
        return await asyncio.to_thread(
            self._session.load_cookies, path, replace=replace
        )

    # -- diagnóstico / ciclo de vida --------------------------------------
    async def diagnose(
        self, url: str = DEFAULT_DIAGNOSE_URL, **kwargs: Any
    ) -> Diagnosis:
        """Versión async de Session.diagnose()."""

        return await asyncio.to_thread(self._session.diagnose, url, **kwargs)

    async def websocket(self, url: str, **kwargs: Any):
        """Versión async de Session.websocket(); devuelve un AsyncWebSocket."""

        from .websocket import AsyncWebSocket

        ws = await asyncio.to_thread(self._session.websocket, url, **kwargs)
        return AsyncWebSocket(ws)

    async def close(self) -> None:
        await asyncio.to_thread(self._session.close)

    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    def __repr__(self) -> str:
        return f"<AsyncSession {self._session!r}>"
