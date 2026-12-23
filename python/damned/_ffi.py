"""Bindings de ctypes para el ABI nativo de libdamned.

Las funciones que devuelven strings asignados usan c_void_p para que el
puntero se pueda pasar de vuelta a damned_free_string().
"""

from __future__ import annotations

import base64
import ctypes
import json as _json
import os
import struct
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .exceptions import DamnedError, error_from_payload, parse_error

__all__ = ["load_library", "get_lib", "LibError", "_Lib", "library_path"]

def _library_basename() -> str:
    """Nombre de archivo de la biblioteca nativa para esta plataforma."""

    if sys.platform == "darwin":
        return "libdamned.dylib"
    if os.name == "nt":
        return "damned.dll"
    return "libdamned.so"


_LIB_BASENAME = _library_basename()
_LIB_ENV = "DAMNED_LIB"

_lib_singleton: Optional["_Lib"] = None

_U64 = struct.Struct("<Q")
_U32 = struct.Struct("<I")
_U8 = struct.Struct("<B")
_I32 = struct.Struct("<i")
# 5 float64 LE: dns_ms, connect_ms, tls_handshake_ms, ttfb_ms, total_ms (ver
# responseMeta.appendBinary en bridge/response.go, bloque de timings v3).
_TIMINGS5 = struct.Struct("<5d")
_TIMING_KEYS = ("dns_ms", "connect_ms", "tls_handshake_ms", "ttfb_ms", "total_ms")
_UTF8 = "utf-8"
_LATIN1 = "latin-1"

_CONN_KEYS = ("tls_version", "cipher_suite", "alpn", "server_name", "ja3", "profile")

# Versión del formato binario que espera damned_request_meta (ver
# decodeRequestBinary en bridge/session.go). Súbela junto con el decoder Go
# si el layout cambia.
_REQUEST_BIN_VERSION = 1


def _encode_fields(
    method: Any,
    url: Any,
    headers: Any,
    body: Any,
    timeout_ms: Any,
    connect_ms: Any,
    allow_redirects: Any,
    max_redirects: Any,
    proxy: Any,
    http_version: Any,
    stream: Any,
) -> bytes:
    """Codifica la forma simple de request en el formato binario de wire de damned_request_meta.

    u8 version; u32 timeout_ms; u32 connect_timeout_ms; u32 max_redirects;
    u8 allow_redirects; u8 stream; después method, url, proxy, http_version
    con prefijo de longitud, los pares de headers y finalmente el body crudo
    (sin base64, sin JSON/reflection del lado Go — ver decodeRequestBinary).
    """

    if headers:
        if type(headers) is not list and type(headers) is not tuple:
            raise TypeError
        for item in headers:
            kind = type(item)
            if kind is not list and kind is not tuple:
                raise TypeError
    else:
        headers = ()
    if (
        type(timeout_ms) is not int
        or type(connect_ms) is not int
        or type(max_redirects) is not int
        or type(allow_redirects) is not bool
        or type(stream) is not bool
    ):
        raise TypeError

    if type(body) is bytes:
        body_b = body
    elif type(body) is str:
        body_b = body.encode(_UTF8)
    else:
        raise TypeError

    method_b = str(method).encode(_UTF8)
    url_b = str(url).encode(_UTF8)
    proxy_b = str(proxy).encode(_UTF8)
    http_version_b = str(http_version).encode(_UTF8)

    parts: List[bytes] = [
        _U8.pack(_REQUEST_BIN_VERSION),
        _U32.pack(timeout_ms),
        _U32.pack(connect_ms),
        _U32.pack(max_redirects),
        _U8.pack(1 if allow_redirects else 0),
        _U8.pack(1 if stream else 0),
        _U32.pack(len(method_b)),
        method_b,
        _U32.pack(len(url_b)),
        url_b,
        _U32.pack(len(proxy_b)),
        proxy_b,
        _U32.pack(len(http_version_b)),
        http_version_b,
        _U32.pack(len(headers)),
    ]
    append = parts.append
    for name, value in headers:
        name_b = str(name).encode(_UTF8)
        value_b = str(value).encode(_UTF8)
        append(_U32.pack(len(name_b)))
        append(name_b)
        append(_U32.pack(len(value_b)))
        append(value_b)
    append(_U32.pack(len(body_b)))
    append(body_b)
    return b"".join(parts)


def _encode_request(payload: Dict[str, Any]) -> bytes:
    """Serializa a JSON un payload de damned_request (no damned_request_meta).

    Este call site siempre lleva claves extra (uploads en streaming,
    cancel_id, mode, client_hints, omit_headers) además de la forma simple,
    así que nunca se beneficia del camino rápido binario que usa request_meta().
    """

    return _json.dumps(
        payload, ensure_ascii=False, separators=(",", ":")
    ).encode(_UTF8)


def _decode_request_binary(raw: bytes) -> Dict[str, Any]:
    """Reconstruye el payload JSON de damned_request desde la forma binaria de _encode_fields.

    Sólo se usa cuando la biblioteca cargada no tiene el export fusionado
    damned_request_meta (p.ej. el mock de test, o un build viejo) y
    request_meta() tiene que caer de vuelta a damned_request +
    damned_response_meta. No es un camino caliente.
    """

    if not raw or raw[0] != _REQUEST_BIN_VERSION:
        raise DamnedError("unsupported request binary version")
    off = 1
    timeout_ms = _U32.unpack_from(raw, off)[0]
    off += 4
    connect_ms = _U32.unpack_from(raw, off)[0]
    off += 4
    max_redirects = _U32.unpack_from(raw, off)[0]
    off += 4
    allow_redirects = raw[off] != 0
    off += 1
    stream = raw[off] != 0
    off += 1

    def read_bytes() -> bytes:
        nonlocal off
        n = _U32.unpack_from(raw, off)[0]
        off += 4
        chunk = raw[off : off + n]
        off += n
        return chunk

    method = read_bytes().decode(_UTF8)
    url = read_bytes().decode(_UTF8)
    proxy = read_bytes().decode(_UTF8)
    http_version = read_bytes().decode(_UTF8)
    header_count = _U32.unpack_from(raw, off)[0]
    off += 4
    headers = []
    for _ in range(header_count):
        name = read_bytes().decode(_UTF8)
        value = read_bytes().decode(_UTF8)
        headers.append([name, value])
    body = read_bytes()

    return {
        "method": method,
        "url": url,
        "headers": headers,
        "body_b64": base64.b64encode(body).decode("ascii") if body else "",
        "timeout_ms": timeout_ms,
        "connect_timeout_ms": connect_ms,
        "allow_redirects": allow_redirects,
        "max_redirects": max_redirects,
        "proxy": proxy,
        "http_version": http_version,
        "stream": stream,
    }


def _decode_meta(buf: bytes, start: int, end: int) -> Dict[str, Any]:
    """Decodifica la metadata binaria de damned_response_meta()."""

    if end > len(buf) or end - start < 5:
        raise DamnedError("damned_response_meta returned invalid metadata")
    unpack_u32 = _U32.unpack_from
    flags = buf[start]
    status = _I32.unpack_from(buf, start + 1)[0]
    offset = start + 5
    conn: Dict[str, Any]
    if flags & 4:
        # Formato v2: cabeceras y campos fijos como bloques separados por NUL.
        size = unpack_u32(buf, offset)[0]
        offset += 4
        if size:
            parts = buf[offset : offset + size].decode(_LATIN1).split("\x00")
            offset += size
            headers = list(zip(parts[0::2], parts[1::2]))
        else:
            headers = []
        size = unpack_u32(buf, offset)[0]
        offset += 4
        if size:
            fields = buf[offset : offset + size].decode(_UTF8).split("\x00")
            offset += size
        else:
            fields = [""] * 8
        if len(fields) < 8:
            fields += [""] * (8 - len(fields))
        url = fields[0]
        proto = fields[1]
        conn = dict(zip(_CONN_KEYS, fields[2:8]))
        conn["resumed"] = bool(buf[offset])
        conn["ech"] = bool(buf[offset + 1])
        offset += 2
    else:
        count = unpack_u32(buf, offset)[0]
        offset += 4
        headers = []
        append = headers.append
        for _ in range(count):
            size = unpack_u32(buf, offset)[0]
            offset += 4
            if size:
                name = buf[offset : offset + size].decode(_LATIN1)
                offset += size
            else:
                name = ""
            size = unpack_u32(buf, offset)[0]
            offset += 4
            if size:
                value = buf[offset : offset + size].decode(_LATIN1)
                offset += size
            else:
                value = ""
            append((name, value))
        size = unpack_u32(buf, offset)[0]
        offset += 4
        url = buf[offset : offset + size].decode(_UTF8) if size else ""
        offset += size
        size = unpack_u32(buf, offset)[0]
        offset += 4
        proto = buf[offset : offset + size].decode(_UTF8) if size else ""
        offset += size
        conn = {}
        for key in _CONN_KEYS:
            size = unpack_u32(buf, offset)[0]
            offset += 4
            conn[key] = buf[offset : offset + size].decode(_UTF8) if size else ""
            offset += size
        conn["resumed"] = bool(buf[offset])
        conn["ech"] = bool(buf[offset + 1])
        offset += 2
    meta: Dict[str, Any] = {
        "status": status,
        "headers": headers,
        "url": url,
        "proto": proto,
        "conn": conn,
        "eof": bool(flags & 1),
    }
    if flags & 2:
        size = unpack_u32(buf, offset)[0]
        offset += 4
        meta["error"] = buf[offset : offset + size].decode(_UTF8) if size else ""
    # v3: campos apendados al final, después de error. Una
    # metadata v1/v2 vieja no trae estos bits y queda sin tocar: trailers y
    # timings simplemente no aparecen en el dict.
    if flags & 8:
        size = unpack_u32(buf, offset)[0]
        offset += 4
        if size:
            parts = buf[offset : offset + size].decode(_LATIN1).split("\x00")
            offset += size
            meta["trailers"] = list(zip(parts[0::2], parts[1::2]))
        else:
            meta["trailers"] = []
    if flags & 16:
        size = unpack_u32(buf, offset)[0]
        offset += 4
        if size >= _TIMINGS5.size:
            values = _TIMINGS5.unpack_from(buf, offset)
            meta["timings"] = dict(zip(_TIMING_KEYS, values))
        offset += size
    return meta
_lib_path: Optional[str] = None


class LibError(DamnedError):
    """No se pudo cargar la biblioteca nativa."""


def _repo_root() -> Path:
    # <repo>/python/damned/_ffi.py -> <repo>
    return Path(__file__).resolve().parents[2]


def _expand(path: Union[os.PathLike[str], str]) -> Path:
    p = Path(path).expanduser()
    if p.is_dir():
        p = p / _LIB_BASENAME
    return p


def _candidate_paths() -> List[Path]:
    candidates: List[Path] = []

    env_value = os.environ.get(_LIB_ENV)
    if env_value:
        candidates.append(_expand(env_value))

    candidates.append(_repo_root() / "dist" / _LIB_BASENAME)
    candidates.append(Path(__file__).resolve().parent / "_lib" / _LIB_BASENAME)

    # Las rutas de búsqueda propias del loader dinámico, con el nombre que use la plataforma.
    for variable in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "PATH"):
        for directory in os.environ.get(variable, "").split(os.pathsep):
            if directory:
                candidates.append(Path(directory) / _LIB_BASENAME)

    unique: List[Path] = []
    seen = set()
    for path in candidates:
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique


def _load_error_message(tried: Sequence[str], errors: Sequence[str]) -> str:
    lines = [
        f"Could not load the damned native library ({_LIB_BASENAME}).",
        "Searched:",
    ]
    for path in tried:
        lines.append(f"  - {path}")
    if errors:
        lines.append("Loader errors:")
        for err in errors:
            lines.append(f"  - {err}")
    lines += [
        "",
        "Install the compiled wheel instead of running from source:",
        "  pip install damned",
        "",
        "If the library lives elsewhere, point DAMNED_LIB at it:",
        f"  export DAMNED_LIB=/absolute/path/to/{_LIB_BASENAME}",
    ]
    return "\n".join(lines)


def _configure(lib: ctypes.CDLL) -> None:
    required = (
        "damned_version",
        "damned_last_error",
        "damned_session_new",
        "damned_session_free",
        "damned_session_error",
        "damned_session_id",
        "damned_request",
        "damned_request_cancel",
        "damned_upload_new",
        "damned_upload_write",
        "damned_upload_close",
        "damned_upload_fail",
        "damned_upload_release",
        "damned_response_status",
        "damned_response_headers",
        "damned_response_url",
        "damned_response_proto",
        "damned_response_conn",
        "damned_response_meta",
        "damned_response_read",
        "damned_response_error",
        "damned_response_close",
        "damned_ws_open",
        "damned_ws_info",
        "damned_ws_error",
        "damned_ws_send",
        "damned_ws_recv",
        "damned_ws_close",
        "damned_ws_free",
        "damned_free_string",
    )
    missing = [name for name in required if not hasattr(lib, name)]
    if missing:
        raise LibError(
            f"{_LIB_BASENAME} is missing required symbols: "
            + ", ".join(missing)
            + ". Install the matching wheel for your platform (pip install damned)."
        )

    void_p = ctypes.c_void_p
    char_p = ctypes.c_char_p
    longlong = ctypes.c_longlong

    signatures = {
        "damned_version": ([], void_p),
        "damned_last_error": ([], void_p),
        "damned_session_new": ([char_p], void_p),
        "damned_session_free": ([void_p], None),
        "damned_session_error": ([void_p], void_p),
        "damned_session_id": ([void_p], void_p),
        "damned_request": ([void_p, char_p], void_p),
        "damned_request_cancel": ([void_p, char_p], None),
        "damned_upload_new": ([], void_p),
        "damned_upload_write": ([void_p, char_p, longlong], longlong),
        "damned_upload_close": ([void_p], None),
        "damned_upload_fail": ([void_p, char_p], None),
        "damned_upload_release": ([void_p], None),
        "damned_response_status": ([void_p], ctypes.c_int),
        "damned_response_headers": ([void_p], void_p),
        "damned_response_url": ([void_p], void_p),
        "damned_response_proto": ([void_p], void_p),
        "damned_response_conn": ([void_p], void_p),
        "damned_response_meta": ([void_p, ctypes.POINTER(longlong)], void_p),
        "damned_response_read": ([void_p, void_p, longlong], longlong),
        "damned_response_error": ([void_p], void_p),
        "damned_response_close": ([void_p], None),
        "damned_ws_open": ([void_p, char_p], void_p),
        "damned_ws_info": ([void_p], void_p),
        "damned_ws_error": ([void_p], void_p),
        "damned_ws_send": (
            [void_p, ctypes.c_int, char_p, longlong, longlong],
            longlong,
        ),
        "damned_ws_recv": (
            [void_p, longlong, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(longlong)],
            void_p,
        ),
        "damned_ws_close": ([void_p, ctypes.c_int, char_p], None),
        "damned_ws_free": ([void_p], None),
        "damned_free_string": ([void_p], None),
    }
    for name, (argtypes, restype) in signatures.items():
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = restype

    # Export fusionado de request+meta, opcional (sólo bridges nuevos). Recibe
    # el payload binario más su longitud de forma explícita, ya que el body
    # puede tener bytes NUL embebidos (ya no hay JSON terminado en NUL acá).
    if hasattr(lib, "damned_request_meta"):
        fn = lib.damned_request_meta
        fn.argtypes = [void_p, char_p, longlong, ctypes.POINTER(longlong)]
        fn.restype = void_p


def load_library(path: Optional[Union[os.PathLike[str], str]] = None) -> ctypes.CDLL:
    """Carga la biblioteca nativa y resuelve sus símbolos."""

    global _lib_path

    if path is not None:
        candidates = [_expand(path)]
    else:
        candidates = _candidate_paths()

    tried: List[str] = []
    errors: List[str] = []
    for candidate in candidates:
        tried.append(str(candidate))
        if not candidate.is_file():
            continue
        try:
            if os.name == "nt" and hasattr(os, "add_dll_directory"):
                try:
                    os.add_dll_directory(str(candidate.parent))
                except OSError:  # pragma: no cover - directory already gone
                    pass
            mode = getattr(ctypes, "RTLD_GLOBAL", 0)
            try:
                lib = ctypes.CDLL(str(candidate), mode=mode)
            except TypeError:  # pragma: no cover - non-POSIX ctypes
                lib = ctypes.CDLL(str(candidate))
        except OSError as exc:
            errors.append(f"{candidate}: {exc}")
            continue

        try:
            _configure(lib)
        except LibError as exc:
            errors.append(f"{candidate}: {exc}")
            continue

        _lib_path = str(candidate)
        return lib

    raise LibError(_load_error_message(tried, errors))


# Buffer de lectura thread-local.
_read_buffers = threading.local()

# Thread-local c_longlong + byref para damned_response_meta.
_meta_totals = threading.local()


def _read_buffer(size: int) -> ctypes.Array:
    buffer = getattr(_read_buffers, "buffer", None)
    if buffer is None or ctypes.sizeof(buffer) < size:
        buffer = ctypes.create_string_buffer(max(size, 65536))
        _read_buffers.buffer = buffer
    return buffer


def _cstr(lib: ctypes.CDLL, pointer: Optional[int]) -> str:
    """Decodifica un C string asignado y lo libera."""
    if not pointer:
        return ""
    try:
        raw = ctypes.cast(pointer, ctypes.c_char_p).value or b""
    finally:
        lib.damned_free_string(pointer)
    return raw.decode("utf-8", "replace")


def _has_error(text: str) -> bool:


    payload = parse_error(text)
    return bool(payload.kind.strip() or payload.msg.strip())


class _Lib:
    """Wrapper alrededor de las funciones de ctypes cargadas."""

    def __init__(self, path: Optional[Union[os.PathLike[str], str]] = None) -> None:
        self.cdll = load_library(path)
        self.path = _lib_path
        # Resuelve los símbolos calientes una sola vez en vez de pagar CDLL.__getattr__ en cada llamada.
        self._fn_request = self.cdll.damned_request
        self._fn_request_meta = getattr(self.cdll, "damned_request_meta", None)
        self._fn_response_meta = self.cdll.damned_response_meta
        self._fn_response_read = self.cdll.damned_response_read
        self._fn_response_close = self.cdll.damned_response_close
        self._fn_free_string = self.cdll.damned_free_string
        self._string_at = ctypes.string_at

    # -- varios ---------------------------------------------------------
    def version(self) -> str:
        return _cstr(self.cdll, self.cdll.damned_version())

    def last_error(self) -> str:
        """Devuelve damned_last_error() (string JSON, "" si no hay ninguno)."""

        return _cstr(self.cdll, self.cdll.damned_last_error())

    # -- sesiones -------------------------------------------------------
    def session_new(self, config: Dict[str, Any]) -> int:
        raw = _json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        handle = self.cdll.damned_session_new(raw)
        if not handle:
            # Sin un handle de sesión, el error sólo está disponible globalmente.
            message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"damned_session_new returned NULL and '
                    'damned_last_error() was empty","url":""}'
                )
            raise error_from_payload(message)
        return handle

    def session_close(self, handle: int) -> None:
        if handle:
            self.cdll.damned_session_free(handle)

    def session_error(self, handle: int) -> str:
        if not handle:
            return ""
        return _cstr(self.cdll, self.cdll.damned_session_error(handle))

    def session_id(self, handle: int) -> str:
        if not handle:
            return ""
        return _cstr(self.cdll, self.cdll.damned_session_id(handle))

    # -- requests ---------------------------------------------------------
    def request_raw(self, handle: int, raw: bytes, url: Any = "") -> int:
        """Manda un payload de request ya codificado."""

        response = self._fn_request(handle, raw)
        if not response:
            message = self.session_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message, url=url or None)
        return response

    def request_meta(
        self, handle: int, raw: bytes, url: Any = ""
    ) -> Tuple[Dict[str, Any], int, bytes]:
        """Request bloqueante que devuelve (meta, response_handle, inline_body).

        `raw` es el payload binario que arma _encode_fields(). Las
        bibliotecas sin el export fusionado damned_request_meta (el mock de
        test, o un build viejo) caen de vuelta a damned_request +
        damned_response_meta, reconstruyendo el payload JSON desde `raw`;
        ese camino no es caliente, así que pagar el decode ahí no molesta.
        """

        fn = self._fn_request_meta
        if fn is None:
            payload = _decode_request_binary(raw)
            response = self.request_raw(handle, _encode_request(payload), url)
            meta, prefix = self.response_meta(response)
            return meta, response, prefix

        total = ctypes.c_longlong(0)
        pointer = fn(handle, raw, len(raw), ctypes.byref(total))
        if not pointer:
            message = self.session_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message, url=url or None)
        try:
            raw_bytes = self._string_at(pointer, int(total.value))
        finally:
            self._fn_free_string(pointer)
        if len(raw_bytes) < 16:
            raise DamnedError("damned_request_meta returned a short buffer")
        meta_len = _U64.unpack_from(raw_bytes, 0)[0]
        if 16 + meta_len > len(raw_bytes):
            raise DamnedError("damned_request_meta returned a truncated buffer")
        response_handle = _U64.unpack_from(raw_bytes, 8 + meta_len)[0]
        meta = _decode_meta(raw_bytes, 8, 8 + meta_len)
        return meta, int(response_handle), raw_bytes[16 + meta_len :]

    def request(self, handle: int, payload: Dict[str, Any]) -> int:
        return self.request_raw(handle, _encode_request(payload), payload.get("url"))

    def request_cancel(self, handle: int, cancel_id: str) -> None:
        if not handle or not cancel_id:
            return
        try:
            self.cdll.damned_request_cancel(handle, cancel_id.encode("utf-8"))
        except Exception:
            pass

    # -- upload en streaming ----------------------------------------------
    def upload_new(self) -> int:
        handle = self.cdll.damned_upload_new()
        if not handle:
            message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"damned_upload_new returned NULL",'
                    '"url":""}'
                )
            raise error_from_payload(message)
        return int(handle)

    def upload_write(self, handle: int, chunk: bytes) -> None:
        if not chunk:
            return
        written = int(self.cdll.damned_upload_write(handle, chunk, len(chunk)))
        if written != len(chunk):
            message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"upload was aborted",'
                    '"url":""}'
                )
            raise error_from_payload(message)

    def upload_close(self, handle: int) -> None:
        if handle:
            self.cdll.damned_upload_close(handle)

    def upload_fail(self, handle: int, message: str) -> None:
        if handle:
            self.cdll.damned_upload_fail(handle, str(message or "upload aborted").encode("utf-8"))

    def upload_release(self, handle: int) -> None:
        if handle:
            self.cdll.damned_upload_release(handle)

    # -- respuestas -------------------------------------------------------
    def response_status(self, handle: int) -> int:
        return int(self.cdll.damned_response_status(handle))

    def response_headers(self, handle: int) -> List[Tuple[str, str]]:
        raw = _cstr(self.cdll, self.cdll.damned_response_headers(handle))
        if not raw:
            return []
        try:
            parsed = _json.loads(raw)
        except ValueError as exc:
            raise DamnedError(f"invalid response headers JSON from libdamned: {exc}") from exc
        pairs: List[Tuple[str, str]] = []
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    pairs.append((str(item[0]), str(item[1])))
        return pairs

    def response_url(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.damned_response_url(handle))

    def response_proto(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.damned_response_proto(handle))

    def response_conn(self, handle: int) -> Dict[str, Any]:
        raw = _cstr(self.cdll, self.cdll.damned_response_conn(handle))
        if not raw:
            return {}
        try:
            parsed = _json.loads(raw)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def response_meta(self, handle: int) -> Tuple[Dict[str, Any], bytes]:
        """Devuelve la metadata y cualquier body inline en una sola llamada nativa.

        El payload es [u64 meta_len][meta][body].
        """

        total = getattr(_meta_totals, "value", None)
        if total is None:
            total = ctypes.c_longlong(0)
            _meta_totals.value = total
            _meta_totals.ref = ctypes.byref(total)
        pointer = self._fn_response_meta(handle, _meta_totals.ref)
        if not pointer:
            message = self.last_error()
            if _has_error(message):
                raise error_from_payload(message)
            raise DamnedError("damned_response_meta returned no data")
        try:
            raw = self._string_at(pointer, int(total.value))
        finally:
            self._fn_free_string(pointer)
        if len(raw) < 8:
            raise DamnedError("damned_response_meta returned a short buffer")
        meta_len = _U64.unpack_from(raw, 0)[0]
        meta = _decode_meta(raw, 8, 8 + meta_len)
        return meta, raw[8 + meta_len :]

    def response_read(self, handle: int, size: int) -> bytes:
        if size <= 0:
            raise ValueError("size must be greater than zero")
        buffer = _read_buffer(size)
        read = self._fn_response_read(
            handle, ctypes.cast(buffer, ctypes.c_void_p), size
        )
        if read < 0:
            message = self.response_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message)
        if read == 0:
            return b""
        return ctypes.string_at(buffer, read)

    def response_error(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.damned_response_error(handle))

    def response_close(self, handle: int) -> None:
        if handle:
            self._fn_response_close(handle)

    # -- websockets -------------------------------------------------------
    def ws_open(self, session_handle: int, config: Dict[str, Any]) -> int:
        raw = _json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        handle = self.cdll.damned_ws_open(session_handle, raw)
        if not handle:
            message = self.session_error(session_handle)
            if not _has_error(message):
                message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"damned_ws_open returned NULL",'
                    '"url":""}'
                )
            raise error_from_payload(message, url=config.get("url"))
        return int(handle)

    def ws_info(self, handle: int) -> Dict[str, Any]:
        raw = _cstr(self.cdll, self.cdll.damned_ws_info(handle))
        if not raw:
            return {}
        try:
            parsed = _json.loads(raw)
        except ValueError as exc:
            raise DamnedError(f"invalid websocket info JSON from libdamned: {exc}") from exc
        return parsed if isinstance(parsed, dict) else {}

    def ws_error(self, handle: int) -> str:
        if not handle:
            return ""
        return _cstr(self.cdll, self.cdll.damned_ws_error(handle))

    def ws_send(self, handle: int, opcode: int, data: bytes, timeout_ms: int) -> None:
        written = int(
            self.cdll.damned_ws_send(
                handle, int(opcode), data, len(data), int(timeout_ms)
            )
        )
        if written < 0:
            message = self.ws_error(handle)
            if not _has_error(message):
                message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"websocket send failed",'
                    '"url":""}'
                )
            raise error_from_payload(message)

    def ws_recv(self, handle: int, timeout_ms: int) -> Tuple[int, bytes]:
        opcode = ctypes.c_int(0)
        length = ctypes.c_longlong(0)
        pointer = self.cdll.damned_ws_recv(
            handle,
            int(timeout_ms),
            ctypes.byref(opcode),
            ctypes.byref(length),
        )
        if not pointer:
            message = self.ws_error(handle)
            if not _has_error(message):
                message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"websocket receive failed",'
                    '"url":""}'
                )
            raise error_from_payload(message)
        try:
            size = int(length.value)
            data = ctypes.string_at(pointer, size) if size > 0 else b""
        finally:
            self.cdll.damned_free_string(pointer)
        return int(opcode.value), data

    def ws_close(self, handle: int, code: int, reason: Union[str, bytes] = b"") -> None:
        if not handle:
            return
        payload = reason.encode("utf-8") if isinstance(reason, str) else bytes(reason)
        self.cdll.damned_ws_close(handle, int(code), payload)

    def ws_free(self, handle: int) -> None:
        if handle:
            self.cdll.damned_ws_free(handle)


def get_lib() -> _Lib:
    """Devuelve la instancia de _Lib compartida por todo el proceso."""

    global _lib_singleton
    if _lib_singleton is None:
        _lib_singleton = _Lib()
    return _lib_singleton


def library_path() -> Optional[str]:
    """Ruta de la biblioteca cargada, o None."""

    return _lib_path
