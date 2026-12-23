"""Tipos de excepción y decodificación de errores nativos."""

from __future__ import annotations

import json as _json
import re
from typing import NamedTuple, Optional

__all__ = [
    "DamnedError",
    "DamnedTimeout",
    "DamnedConnectError",
    "DamnedTLSError",
    "DamnedProxyError",
    "DamnedRedirectError",
    "DamnedCancelled",
    "WebSocketClosed",
    "HTTPError",
    "ErrorPayload",
    "parse_error",
    "error_from_payload",
    "error_from_message",
]


class DamnedError(Exception):
    """Excepción base."""

    def __init__(
        self,
        message: str = "",
        *,
        url: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> None:
        self.message = message or ""
        self.url = url
        self.kind = kind
        # Solo en kind "redirect": status HTTP y Location sin seguir.
        self.status: Optional[int] = None
        self.location: Optional[str] = None
        super().__init__(self.message)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


class DamnedTimeout(DamnedError):
    """El request superó el timeout."""


class DamnedConnectError(DamnedError):
    """Falló la conexión."""


class DamnedTLSError(DamnedError):
    """Error de handshake TLS o de certificado."""


class DamnedProxyError(DamnedError):
    """Error de conexión o túnel de proxy."""


class DamnedRedirectError(DamnedError):
    """Demasiados redirects o redirect prohibido."""


class DamnedCancelled(DamnedError):
    """Request cancelado."""


class WebSocketClosed(DamnedError):
    """WebSocket cerrado por cualquiera de los dos extremos."""

    def __init__(
        self,
        code: int = 1005,
        reason: str = "",
        *,
        url: Optional[str] = None,
    ) -> None:
        self.code = int(code)
        self.reason = str(reason or "")
        message = f"websocket closed ({self.code})"
        if self.reason:
            message += f": {self.reason}"
        super().__init__(message, url=url, kind="connect")


class HTTPError(DamnedError):
    """Respuesta no-2xx lanzada por raise_for_status()."""

    def __init__(
        self,
        message: str = "",
        *,
        response=None,
        url: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> None:
        if url is None and response is not None:
            url = getattr(response, "url", None)
        super().__init__(message, url=url, kind=kind)
        self.response = response


_KNOWN_KINDS = (
    "redirect",
    "too_many_redirects",
    "timeout",
    "connect",
    "tls",
    "proxy",
    "invalid_url",
    "read",
    "cancelled",
    "unknown",
)

_KIND_TO_EXC = {
    "redirect": DamnedRedirectError,
    "timeout": DamnedTimeout,
    "connect": DamnedConnectError,
    "tls": DamnedTLSError,
    "proxy": DamnedProxyError,
    "too_many_redirects": DamnedRedirectError,
    "invalid_url": DamnedError,
    "read": DamnedError,
    "cancelled": DamnedCancelled,
    "unknown": DamnedError,
}


def _kind_from_message(message: str) -> str:
    text = (message or "").strip()
    low = text.lower()

    # "kind: timeout ..."
    match = re.match(r"kind\s*:\s*([a-z_]+)", low)
    if match:
        candidate = match.group(1)
        if candidate in _KNOWN_KINDS:
            return candidate

    # "timeout: ..." / "connect: ..."
    match = re.match(r"([a-z_]+)\s*:", low)
    if match and match.group(1) in _KNOWN_KINDS:
        return match.group(1)

    # Palabra clave en cualquier parte, con límites de palabra para que "already" no sea "read".
    for kind in _KNOWN_KINDS:
        if re.search(r"\b" + re.escape(kind) + r"\b", low):
            return kind

    return "unknown"


class ErrorPayload(NamedTuple):


    kind: str
    msg: str
    url: str


def parse_error(text: Optional[str]) -> ErrorPayload:
    """Parsea un string de error nativo; la entrada no-JSON pasa a ser un mensaje plano."""

    if text is None:
        return ErrorPayload("", "", "")
    raw = str(text).strip()
    if not raw:
        return ErrorPayload("", "", "")

    try:
        parsed = _json.loads(raw)
    except (TypeError, ValueError):
        return ErrorPayload("", raw, "")

    if not isinstance(parsed, dict):
        return ErrorPayload("", raw, "")

    kind = parsed.get("kind") or ""
    msg = parsed.get("msg") or ""
    url = parsed.get("url") or ""
    return ErrorPayload(str(kind), str(msg), str(url))


_KIND_DEFAULTS = {
    "redirect": "redirect",
    "timeout": "timeout",
    "connect": "connect",
    "tls": "tls",
    "proxy": "proxy",
    "too_many_redirects": "too_many_redirects",
    "invalid_url": "invalid_url",
    "read": "read",
    "cancelled": "cancelled",
    "unknown": "unknown",
}


def error_from_payload(
    text: Optional[str], url: Optional[str] = None
) -> DamnedError:
    """Arma la excepción correspondiente a un payload de error nativo."""

    payload = parse_error(text)
    kind = payload.kind.strip().lower()
    message = payload.msg
    effective_url = payload.url or url

    if kind:
        resolved_kind = kind
    else:
        # String simple (o un bridge más viejo): clasifica por su texto.
        resolved_kind = _kind_from_message(message)

    cls = _KIND_TO_EXC.get(resolved_kind, DamnedError)
    if not message:
        if resolved_kind and resolved_kind != "unknown":
            message = _KIND_DEFAULTS.get(resolved_kind, resolved_kind)
        else:
            message = "unknown: request failed without an error message"
    exc = cls(message, url=effective_url, kind=resolved_kind or None)
    if resolved_kind == "redirect" and text:
        # parse_error conserva la tupla pública de 3 campos; los metadatos de
        # redirección se leen aparte del mismo JSON.
        try:
            raw = _json.loads(str(text))
        except (TypeError, ValueError):
            raw = None
        if isinstance(raw, dict):
            try:
                status = int(raw.get("status") or 0)
            except (TypeError, ValueError):
                status = 0
            if status:
                exc.status = status
            location = raw.get("location")
            if location:
                exc.location = str(location)
    return exc


def error_from_message(message: str, url: Optional[str] = None) -> DamnedError:
    """Alias de error_from_payload()."""

    return error_from_payload(message, url=url)


from_message = error_from_payload
