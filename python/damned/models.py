"""Contenedores de respuesta y headers."""

from __future__ import annotations

import codecs
import json as _json
import re
from collections.abc import Mapping
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from .cookies import parse_set_cookie
from .exceptions import HTTPError, DamnedError
from .sse import ServerSentEvent, parse_sse_lines

__all__ = ["CaseInsensitiveHeaders", "Response", "Timings"]

_HeaderInput = Union[
    Mapping[str, Any],
    Sequence[Tuple[str, Any]],
    "CaseInsensitiveHeaders",
    None,
]


class CaseInsensitiveHeaders:
    """Headers HTTP ordenados, insensibles a mayúsculas, que preservan valores repetidos."""

    def __init__(self, headers: _HeaderInput = None) -> None:
        self._items: List[Tuple[str, str]] = []
        # Nombres ya en minúsculas, en paralelo a _items, para evitar lower()
        # repetidos en las búsquedas.
        self._lower: List[str] = []
        if headers is None:
            return
        if isinstance(headers, CaseInsensitiveHeaders):
            self._items = list(headers._items)
            self._lower = list(headers._lower)
            return
        if type(headers) is dict:
            source = headers.items()
        elif isinstance(headers, Mapping):
            source = headers.items()
        else:
            source = headers
        items = self._items
        lower = self._lower
        for name, value in source:
            if value is None:
                continue
            name = str(name)
            items.append((name, str(value)))
            lower.append(name.lower())

    @classmethod
    def _from_pairs(cls, pairs: List[Tuple[str, str]]) -> "CaseInsensitiveHeaders":
        """Arma el objeto a partir de pares (name, value) ya convertidos a str."""

        inst = cls.__new__(cls)
        inst._items = list(pairs)
        inst._lower = [name.lower() for name, _ in pairs]
        return inst

    # -- búsqueda -------------------------------------------------------
    def get_all(self, name: str) -> List[str]:
        low = str(name).lower()
        return [
            value
            for low_name, (_, value) in zip(self._lower, self._items)
            if low_name == low
        ]

    def get(self, name: str, default: Any = None) -> Any:
        low = str(name).lower()
        if low not in self._lower:
            return default
        found = [
            value
            for low_name, (_, value) in zip(self._lower, self._items)
            if low_name == low
        ]
        return found[0] if len(found) == 1 else ", ".join(found)

    def __getitem__(self, name: str) -> str:
        values = self.get_all(name)
        if not values:
            raise KeyError(name)
        return ", ".join(values)

    def __contains__(self, name: object) -> bool:
        if not isinstance(name, str):
            return False
        return name.lower() in self._lower

    # -- iteración ------------------------------------------------------
    def __iter__(self) -> Iterator[str]:
        seen = set()
        for name, _ in self._items:
            low = name.lower()
            if low not in seen:
                seen.add(low)
                yield name

    def __len__(self) -> int:
        return len(set(self._lower))

    def __bool__(self) -> bool:
        return bool(self._items)

    def keys(self) -> List[str]:
        return list(self)

    def values(self) -> List[str]:
        return [value for _, value in self._items]

    def items(self) -> Iterator[Tuple[str, str]]:
        """Itera todos los pares (name, value), incluyendo nombres repetidos."""

        for pair in self._items:
            yield pair

    def to_list(self) -> List[Tuple[str, str]]:
        return list(self._items)

    def as_dict(self) -> Dict[str, str]:
        return {name: self[name] for name in self}

    # -- dunder -----------------------------------------------------------
    def __eq__(self, other: object) -> bool:
        if isinstance(other, CaseInsensitiveHeaders):
            return self._items == other._items
        if isinstance(other, Mapping):
            return self.as_dict() == {str(k): str(v) for k, v in other.items()}
        return NotImplemented

    def __repr__(self) -> str:
        pairs = ", ".join(f"{k!r}: {v!r}" for k, v in self._items)
        return f"CaseInsensitiveHeaders({{{pairs}}})"


_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?([^;\"'\s]+)", re.IGNORECASE)


class Timings:
    """Tiempos reales por fase de UN request (no límites de timeout), en
    segundos para ser consistente con :attr:`Response.elapsed`.

    Ver ``core.Timings``: en una conexión reusada
    (keep-alive) ``dns``/``connect``/``tls_handshake`` quedan en 0.0 porque no
    hubo dial; en HTTP/3 también quedan en 0.0 porque ese transporte no pasa
    por el dialer instrumentado.
    """

    __slots__ = ("dns", "connect", "tls_handshake", "ttfb", "total")

    def __init__(
        self,
        dns: float = 0.0,
        connect: float = 0.0,
        tls_handshake: float = 0.0,
        ttfb: float = 0.0,
        total: float = 0.0,
    ) -> None:
        self.dns = dns
        self.connect = connect
        self.tls_handshake = tls_handshake
        self.ttfb = ttfb
        self.total = total

    @classmethod
    def _from_ms(cls, data: Optional[Dict[str, Any]]) -> "Timings":
        """Arma un Timings a partir del dict en milisegundos que decodifica
        _ffi._decode_meta (claves dns_ms/connect_ms/tls_handshake_ms/ttfb_ms/total_ms)."""

        data = data or {}
        return cls(
            dns=float(data.get("dns_ms", 0.0)) / 1000.0,
            connect=float(data.get("connect_ms", 0.0)) / 1000.0,
            tls_handshake=float(data.get("tls_handshake_ms", 0.0)) / 1000.0,
            ttfb=float(data.get("ttfb_ms", 0.0)) / 1000.0,
            total=float(data.get("total_ms", 0.0)) / 1000.0,
        )

    def __repr__(self) -> str:
        return (
            f"Timings(dns={self.dns!r}, connect={self.connect!r}, "
            f"tls_handshake={self.tls_handshake!r}, ttfb={self.ttfb!r}, total={self.total!r})"
        )


class Response:
    """Respuesta HTTP devuelta por :class:`Session`."""

    # Tamaño de chunk usado al leer el body del lado nativo.
    _READ_SIZE = 1 << 20

    def __init__(
        self,
        status_code: int,
        raw_headers: Optional[Sequence[Tuple[str, str]]] = None,
        content: Optional[bytes] = None,
        url: str = "",
        http_version: str = "",
        conn_info: Optional[Dict[str, Any]] = None,
        *,
        history: Optional[Sequence["Response"]] = None,
        elapsed: Any = None,
        trailers: Optional[Sequence[Tuple[str, str]]] = None,
        timings: Optional[Dict[str, Any]] = None,
        _lib: Any = None,
        _handle: Optional[int] = None,
        _on_close: Any = None,
        _prefix: bytes = b"",
        _owned: bool = False,
    ) -> None:
        self.status_code = int(status_code)
        if _owned:
            # session.py ya entrega pares y dicts de str recién creados.
            self.raw_headers: List[Tuple[str, str]] = raw_headers or []
            self.headers = CaseInsensitiveHeaders._from_pairs(self.raw_headers)
            self.conn_info: Dict[str, Any] = conn_info or {}
            self.history: List["Response"] = list(history) if history else []
        else:
            self.raw_headers = [
                (str(name), str(value)) for name, value in (raw_headers or [])
            ]
            self.headers = CaseInsensitiveHeaders._from_pairs(self.raw_headers)
            self.conn_info = dict(conn_info or {})
            self.history = list(history or [])
        self.url = url or ""
        self.http_version = http_version or ""
        #: Tiempo total de la cadena de request, en segundos.
        self.elapsed = elapsed
        #: Headers que llegaron después del body (HTTP/2 y HTTP/1.1 chunked).
        #: Vacío hasta que el body se agota por completo; para una respuesta
        #: leída en streaming se completa recién al terminar de consumirla
        #: (ver Response._refresh_trailers).
        self.trailers = CaseInsensitiveHeaders(trailers)
        #: Tiempos reales por fase de este request (core.Timings, en segundos).
        self.timings = Timings._from_ms(timings)

        self._lib = _lib
        self._handle = _handle
        self._content: Optional[bytes] = content
        self._closed = _handle is None
        self._on_close = _on_close
        # Bytes que ya devolvió inline la llamada de metadata.
        self._prefix: bytes = _prefix

    # -- body -------------------------------------------------------------
    @property
    def content(self) -> bytes:
        if self._content is None:
            self._content = self._read_all()
        return self._content

    def _read_all(self) -> bytes:
        if self._handle is None or self._lib is None:
            return b""
        chunks: List[bytes] = []
        try:
            while True:
                chunk = self._lib.response_read(self._handle, self._READ_SIZE)
                if not chunk:
                    break
                chunks.append(chunk)
            self._refresh_trailers()
        finally:
            self.close()
        if self._prefix:
            chunks.insert(0, self._prefix)
            self._prefix = b""
        return b"".join(chunks)

    def _refresh_trailers(self) -> None:
        """Vuelve a pedir la metadata nativa tras agotar el body en streaming.

        Los trailers (y los timings finales, por si TotalMs no estaba cerrado
        todavía) sólo existen una vez que el body se leyó por completo; para
        una respuesta que llegó con el body ya inline esto no hace falta
        (ya vinieron en el primer meta). Es best-effort: si falla, se queda
        con lo que ya tenía.
        """

        if self._handle is None or self._lib is None:
            return
        try:
            meta, _ = self._lib.response_meta(self._handle)
        except Exception:
            return
        trailers = meta.get("trailers")
        if trailers:
            self.trailers = CaseInsensitiveHeaders(trailers)
        timings = meta.get("timings")
        if timings:
            self.timings = Timings._from_ms(timings)

    @property
    def encoding(self) -> str:
        content_type = self.headers.get("content-type", "") or ""
        match = _CHARSET_RE.search(content_type)
        candidate = match.group(1) if match else "utf-8"
        try:
            codecs.lookup(candidate)
        except LookupError:
            return "utf-8"
        return candidate

    @property
    def text(self) -> str:
        return self.content.decode(self.encoding, errors="replace")

    def json(self, **kwargs: Any) -> Any:
        return _json.loads(self.text, **kwargs)

    @property
    def cookies(self) -> Dict[str, str]:
        """Las cookies que fijó esta respuesta, como un dict name -> value."""

        out: Dict[str, str] = {}
        for name, value in self.raw_headers:
            if name.lower() != "set-cookie":
                continue
            parsed = parse_set_cookie(value)
            if parsed is not None:
                out[parsed.name] = parsed.value
        return out

    def iter_lines(self, chunk_size: int = 8192) -> Iterator[bytes]:
        """Itera las líneas del body sin el salto de línea final."""

        pending = b""
        for chunk in self.iter_content(chunk_size):
            pending += chunk
            while True:
                index = pending.find(b"\n")
                if index < 0:
                    break
                line, pending = pending[:index], pending[index + 1 :]
                yield line.rstrip(b"\r")
        if pending:
            yield pending.rstrip(b"\r")

    def iter_content(self, chunk_size: int = 8192) -> Iterator[bytes]:
        """Itera el body en chunks y cierra el reader nativo al final."""

        if chunk_size is None or int(chunk_size) <= 0:
            raise ValueError("chunk_size must be a positive integer")
        chunk_size = int(chunk_size)

        if self._content is not None:
            for offset in range(0, len(self._content), chunk_size):
                yield self._content[offset : offset + chunk_size]
            return

        if self._handle is None or self._lib is None:
            return

        try:
            if self._prefix:
                prefix, self._prefix = self._prefix, b""
                yield prefix
            while True:
                chunk = self._lib.response_read(self._handle, chunk_size)
                if not chunk:
                    break
                yield chunk
            self._refresh_trailers()
        finally:
            self.close()

    def iter_sse(self) -> Iterator[ServerSentEvent]:
        """Parsea el body como ``text/event-stream`` (Server-Sent Events).

        No valida ``content-type``: si quien llama sabe que la respuesta es
        un stream de eventos, esto sirve sin importar qué dijo el header.
        """

        return parse_sse_lines(self.iter_lines())

    def close(self) -> None:
        if self._handle is not None and self._lib is not None:
            handle, self._handle = self._handle, None
            self._lib.response_close(handle)
        self._closed = True
        callback, self._on_close = self._on_close, None
        if callback is not None:
            callback()

    # -- status -------------------------------------------------------------
    @property
    def ok(self) -> bool:
        return self.status_code < 400

    def raise_for_status(self) -> None:
        if 400 <= self.status_code < 600:
            raise HTTPError(
                f"HTTP {self.status_code} for url: {self.url}",
                response=self,
            )

    # -- context ------------------------------------------------------------
    def __enter__(self) -> "Response":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __bool__(self) -> bool:
        return self.ok

    def __repr__(self) -> str:
        return f"<Response [{self.status_code}]>"

    def __del__(self) -> None:  # pragma: no cover - best effort cleanup
        try:
            self.close()
        except Exception:
            pass
