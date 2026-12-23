# Copyright 2026 404Makaveli
# Licensed under the Apache License, Version 2.0; ver LICENSE en la raíz del repo.

"""Caché HTTP condicional (ETag / Last-Modified) en memoria, para ``Session(cache=...)``.

Guarda por URL la última respuesta 200 con ``ETag`` y/o ``Last-Modified``.
En el próximo ``GET`` a esa URL agrega automáticamente ``If-None-Match`` y/o
``If-Modified-Since``; si la respuesta es ``304 Not Modified`` devuelve la
copia cacheada con status 200 real y el body guardado (el caller nunca ve un
304, como hacen los navegadores).

Limitaciones a propósito, para no sobre-arquitectar esto:
- la clave es la URL tal cual la mandó el caller (no normaliza, no mira
  ``Vary``): dos respuestas distintas por ``Vary`` para la misma URL van a
  pisarse en la misma entrada;
- no hay ``max-age``/frescura: toda entrada cacheada se revalida en
  **cada** GET (equivale a tratar todo como ``Cache-Control: no-cache``);
  ``Cache-Control: no-store`` sí se respeta (no se guarda esa respuesta, y
  se borra la entrada previa si había una).
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

from .models import Response

__all__ = ["SimpleCache", "CacheHandler"]


class _CacheEntry:
    __slots__ = ("etag", "last_modified", "status", "headers", "content", "url", "stored_at")

    def __init__(
        self,
        etag: Optional[str],
        last_modified: Optional[str],
        status: int,
        headers: List[Tuple[str, str]],
        content: bytes,
        url: str,
    ) -> None:
        self.etag = etag
        self.last_modified = last_modified
        self.status = status
        self.headers = headers
        self.content = content
        self.url = url
        self.stored_at = time.time()


class SimpleCache:
    """Caché condicional en memoria, pensada para pasarse a ``Session(cache=...)``."""

    def __init__(self) -> None:
        self._entries: Dict[str, _CacheEntry] = {}

    def clear(self) -> None:
        self._entries.clear()

    def __len__(self) -> int:
        return len(self._entries)

    # -- enganche con Session.request() ----------------------------------
    def prepare_headers(
        self, method: str, url: str, headers: List[Tuple[str, str]]
    ) -> List[Tuple[str, str]]:
        """Agrega If-None-Match/If-Modified-Since si hay una entrada para esa URL."""

        if method.upper() != "GET":
            return headers
        entry = self._entries.get(url)
        if entry is None:
            return headers

        existing = {name.lower() for name, _ in headers}
        extra: List[Tuple[str, str]] = []
        if entry.etag and "if-none-match" not in existing:
            extra.append(("if-none-match", entry.etag))
        if entry.last_modified and "if-modified-since" not in existing:
            extra.append(("if-modified-since", entry.last_modified))
        if not extra:
            return headers
        return list(headers) + extra

    def store(self, method: str, url: str, response: Response) -> Response:
        """Guarda la respuesta si corresponde y resuelve un 304 contra la caché."""

        if method.upper() != "GET":
            return response

        if response.status_code == 304:
            entry = self._entries.get(url)
            if entry is None:
                # 304 sin nada guardado (p.ej. el caller mandó su propio
                # If-None-Match): no hay con qué completarlo, se devuelve tal cual.
                return response
            return Response(
                entry.status,
                entry.headers,
                entry.content,
                entry.url,
                response.http_version,
                response.conn_info,
                history=response.history,
                elapsed=response.elapsed,
            )

        cache_control = (response.headers.get("cache-control") or "").lower()
        directives = {part.strip() for part in cache_control.split(",") if part.strip()}
        if "no-store" in directives:
            self._entries.pop(url, None)
            return response

        if response.status_code == 200:
            etag = response.headers.get("etag")
            last_modified = response.headers.get("last-modified")
            if etag or last_modified:
                self._entries[url] = _CacheEntry(
                    etag=etag,
                    last_modified=last_modified,
                    status=response.status_code,
                    headers=list(response.raw_headers),
                    content=response.content,
                    url=response.url,
                )
            else:
                self._entries.pop(url, None)

        return response


# Alias: a algunos les resulta más claro este nombre al pasarlo a Session(cache=...).
CacheHandler = SimpleCache
