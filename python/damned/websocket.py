"""Cliente WebSocket sobre el motor nativo (RFC 6455)."""

from __future__ import annotations

import asyncio
import json as _json
import struct
import threading
from typing import Any, Dict, List, Optional, Tuple

from .exceptions import DamnedError, WebSocketClosed
from .models import CaseInsensitiveHeaders

__all__ = [
    "WebSocket",
    "AsyncWebSocket",
    "OP_CONT",
    "OP_TEXT",
    "OP_BINARY",
    "OP_CLOSE",
    "OP_PING",
    "OP_PONG",
]

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


def _to_ms(value: Any, default: Any) -> int:
    if value is None:
        value = default
    if value is None:
        return 0
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise TypeError(f"timeout must be a number of seconds, got {value!r}") from exc
    if seconds < 0:
        raise ValueError("timeout cannot be negative")
    return int(round(seconds * 1000))


def _parse_close(payload: bytes) -> Tuple[int, str]:
    if len(payload) < 2:
        return 1005, ""
    code = struct.unpack("!H", payload[:2])[0]
    reason = payload[2:].decode("utf-8", "replace")
    return code, reason


class WebSocket:
    """Conexión WebSocket abierta usando el perfil de navegador de la sesión."""

    def __init__(
        self,
        lib: Any,
        handle: int,
        url: str,
        info: Dict[str, Any],
        timeout: Any = None,
        *,
        on_close: Any = None,
    ) -> None:
        self._lib = lib
        self._handle = int(handle)
        self.url = url
        self._timeout = timeout
        self.status_code = int(info.get("status") or 101)
        pairs = info.get("headers") or []
        self.raw_headers: List[Tuple[str, str]] = [
            (str(name), str(value))
            for name, value in pairs
            if isinstance(name, (str, bytes))
        ]
        self.headers = CaseInsensitiveHeaders(self.raw_headers)
        self.conn_info: Dict[str, Any] = dict(info.get("conn") or {})
        self.compression = bool(info.get("compression"))
        self.extensions: List[str] = [str(item) for item in (info.get("extensions") or [])]
        self._on_close = on_close
        self._lock = threading.RLock()
        self._closed = False
        self._close_sent = False
        self._peer_closed = False
        self._close_code: Optional[int] = None
        self._close_reason = ""
        self._subprotocol = (self.headers.get("sec-websocket-protocol") or "").strip() or None

    @property
    def subprotocol(self) -> Optional[str]:
        return self._subprotocol

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed or not self._handle

    def _active_handle(self) -> int:
        with self._lock:
            handle = self._handle
            closed = self._closed
        if not handle or closed:
            raise WebSocketClosed(
                self._close_code or 1006,
                self._close_reason or "websocket is closed",
                url=self.url,
            )
        return handle

    def _release_handle(
        self,
        *,
        send_close: bool,
        code: int = 1000,
        reason: str = "",
    ) -> None:
        with self._lock:
            handle = self._handle
            if not handle:
                self._closed = True
                return
            self._handle = 0
            self._closed = True
            if send_close:
                if not self._close_sent:
                    self._close_sent = True
                    encoded = reason.encode("utf-8")
                    while len(encoded) > 123:
                        reason = reason[:-1]
                        encoded = reason.encode("utf-8")
                    self._lib.ws_close(handle, int(code), encoded)
            else:
                self._close_sent = True
            self._lib.ws_free(handle)
            callback, self._on_close = self._on_close, None
        if callback is not None:
            try:
                callback(self)
            except Exception:
                pass

    def _send_frame(self, opcode: int, payload: bytes, timeout: Any = None) -> None:
        handle = self._active_handle()
        self._lib.ws_send(handle, opcode, payload, _to_ms(timeout, self._timeout))

    def send(self, data: Any, timeout: Any = None) -> None:
        """Manda un mensaje de texto (str) o binario (bytes-like)."""

        if isinstance(data, str):
            self._send_frame(OP_TEXT, data.encode("utf-8"), timeout)
        elif isinstance(data, (bytes, bytearray, memoryview)):
            self._send_frame(OP_BINARY, bytes(data), timeout)
        else:
            raise TypeError("websocket data must be str or bytes")

    def send_text(self, text: str, timeout: Any = None) -> None:
        self._send_frame(OP_TEXT, str(text).encode("utf-8"), timeout)

    def send_bytes(self, data: Any, timeout: Any = None) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("send_bytes expects bytes")
        self._send_frame(OP_BINARY, bytes(data), timeout)

    def send_json(self, value: Any, timeout: Any = None) -> None:
        self.send_text(_json.dumps(value, ensure_ascii=False), timeout)

    def ping(self, data: Any = b"", timeout: Any = None) -> None:
        payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if len(payload) > 125:
            raise ValueError("websocket control frame payload exceeds 125 bytes")
        self._send_frame(OP_PING, payload, timeout)

    def pong(self, data: Any = b"", timeout: Any = None) -> None:
        payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if len(payload) > 125:
            raise ValueError("websocket control frame payload exceeds 125 bytes")
        self._send_frame(OP_PONG, payload, timeout)

    def recv_frame(self, timeout: Any = None) -> Tuple[int, bytes]:
        """Recibe un frame crudo como ``(opcode, payload)``."""

        handle = self._active_handle()
        opcode, payload = self._lib.ws_recv(handle, _to_ms(timeout, self._timeout))
        if opcode == OP_CLOSE:
            code, reason = _parse_close(payload)
            with self._lock:
                self._peer_closed = True
                self._close_code = code
                self._close_reason = reason
            self._release_handle(send_close=False)
        return opcode, payload

    def recv(self, timeout: Any = None) -> Any:
        """Recibe un mensaje completo de texto (str) o binario (bytes)."""

        while True:
            opcode, payload = self.recv_frame(timeout)
            if opcode == OP_TEXT:
                return payload.decode("utf-8")
            if opcode == OP_BINARY:
                return payload
            if opcode == OP_CLOSE:
                raise WebSocketClosed(
                    self._close_code if self._close_code is not None else 1005,
                    self._close_reason,
                    url=self.url,
                )
            if opcode in (OP_PING, OP_PONG, OP_CONT):
                continue
            raise DamnedError(
                f"websocket: unexpected opcode {opcode}", url=self.url, kind="connect"
            )

    def recv_json(self, timeout: Any = None) -> Any:
        return _json.loads(self.recv(timeout))

    def close(self, code: int = 1000, reason: str = "") -> None:
        """Manda un frame de cierre y libera la conexión."""

        if not self._close_code:
            self._close_code = int(code)
            self._close_reason = str(reason or "")
        self._release_handle(send_close=True, code=int(code), reason=str(reason or ""))

    @property
    def close_code(self) -> Optional[int]:
        return self._close_code

    @property
    def close_reason(self) -> str:
        return self._close_reason

    def __iter__(self) -> "WebSocket":
        return self

    def __next__(self) -> Any:
        try:
            return self.recv()
        except WebSocketClosed:
            raise StopIteration from None

    def __enter__(self) -> "WebSocket":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:  # pragma: no cover - best effort cleanup
        try:
            self.close()
        except Exception:
            pass

    def __repr__(self) -> str:
        state = "closed" if self.closed else "open"
        return f"<WebSocket url={self.url!r} {state}>"


class AsyncWebSocket:
    """Wrapper async sobre :class:`WebSocket`."""

    def __init__(self, ws: WebSocket) -> None:
        self._ws = ws
        self._recv_lock = asyncio.Lock()
        self._send_lock = asyncio.Lock()

    @property
    def url(self) -> str:
        return self._ws.url

    @property
    def status_code(self) -> int:
        return self._ws.status_code

    @property
    def headers(self) -> CaseInsensitiveHeaders:
        return self._ws.headers

    @property
    def raw_headers(self) -> List[Tuple[str, str]]:
        return self._ws.raw_headers

    @property
    def conn_info(self) -> Dict[str, Any]:
        return self._ws.conn_info

    @property
    def subprotocol(self) -> Optional[str]:
        return self._ws.subprotocol

    @property
    def compression(self) -> bool:
        return self._ws.compression

    @property
    def extensions(self) -> List[str]:
        return list(self._ws.extensions)

    @property
    def closed(self) -> bool:
        return self._ws.closed

    @property
    def close_code(self) -> Optional[int]:
        return self._ws.close_code

    @property
    def close_reason(self) -> str:
        return self._ws.close_reason

    async def send(self, data: Any, timeout: Any = None) -> None:
        async with self._send_lock:
            await asyncio.to_thread(self._ws.send, data, timeout)

    async def send_text(self, text: str, timeout: Any = None) -> None:
        async with self._send_lock:
            await asyncio.to_thread(self._ws.send_text, text, timeout)

    async def send_bytes(self, data: Any, timeout: Any = None) -> None:
        async with self._send_lock:
            await asyncio.to_thread(self._ws.send_bytes, data, timeout)

    async def send_json(self, value: Any, timeout: Any = None) -> None:
        async with self._send_lock:
            await asyncio.to_thread(self._ws.send_json, value, timeout)

    async def ping(self, data: Any = b"", timeout: Any = None) -> None:
        async with self._send_lock:
            await asyncio.to_thread(self._ws.ping, data, timeout)

    async def pong(self, data: Any = b"", timeout: Any = None) -> None:
        async with self._send_lock:
            await asyncio.to_thread(self._ws.pong, data, timeout)

    async def recv_frame(self, timeout: Any = None) -> Tuple[int, bytes]:
        async with self._recv_lock:
            return await asyncio.to_thread(self._ws.recv_frame, timeout)

    async def recv(self, timeout: Any = None) -> Any:
        async with self._recv_lock:
            return await asyncio.to_thread(self._ws.recv, timeout)

    async def recv_json(self, timeout: Any = None) -> Any:
        return _json.loads(await self.recv(timeout))

    async def close(self, code: int = 1000, reason: str = "") -> None:
        async with self._send_lock:
            await asyncio.to_thread(self._ws.close, code, reason)

    def __aiter__(self) -> "AsyncWebSocket":
        return self

    async def __anext__(self) -> Any:
        try:
            return await self.recv()
        except WebSocketClosed:
            raise StopAsyncIteration from None

    async def __aenter__(self) -> "AsyncWebSocket":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    def __repr__(self) -> str:
        state = "closed" if self.closed else "open"
        return f"<AsyncWebSocket url={self.url!r} {state}>"
