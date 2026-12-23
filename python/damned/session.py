"""Sesión HTTP síncrona."""

from __future__ import annotations

import base64
import json as _json
import mimetypes
import os
import stat
import threading
import time
import uuid
from collections.abc import Mapping
from datetime import timedelta
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

from ._auth import AuthBase
from ._ffi import _Lib, _encode_fields, get_lib
from .cookies import CookieJar, registrable_domain
from .diagnose import DEFAULT_DIAGNOSE_URL, Diagnosis, diagnose_payload
from .exceptions import (
    DamnedCancelled,
    DamnedConnectError,
    DamnedError,
    DamnedProxyError,
    DamnedRedirectError,
    DamnedTimeout,
    error_from_payload,
)
from .models import Response

__all__ = ["Session", "CookieJar"]

_HeaderPairs = List[Tuple[str, str]]


def _headers_to_pairs(headers: Any) -> _HeaderPairs:
    """Convierte headers en una lista ordenada de pares, sin reordenar."""

    if headers is None:
        return []
    if hasattr(headers, "to_list"):
        source = headers.to_list()
    elif isinstance(headers, Mapping):
        source = headers.items()
    else:
        source = headers
    pairs: _HeaderPairs = []
    for name, value in source:
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            for item in value:
                if item is not None:
                    pairs.append((str(name), str(item)))
        else:
            pairs.append((str(name), str(value)))
    return pairs


def _has_header(headers: Any, wanted: str) -> bool:
    wanted = wanted.lower()
    if hasattr(headers, "to_list"):
        headers = headers.to_list()
    if isinstance(headers, Mapping):
        return any(str(key).lower() == wanted for key in headers)
    for name, _ in headers or ():
        if str(name).lower() == wanted:
            return True
    return False


def _apply_params(url: str, params: Any) -> str:
    if not params:
        return url
    if isinstance(params, bytes):
        query = params.decode("utf-8", "replace")
    elif isinstance(params, str):
        query = params
    else:
        query = urlencode(params, doseq=True)
    if not query:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    combined = "&".join(part for part in (parts.query, query) if part)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, combined, parts.fragment))


_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


def _url_origin(url: str) -> str:
    """Devuelve scheme://host[:puerto] sin los puertos por defecto, o ""."""

    try:
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    if not scheme or not host:
        return ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port is not None and not default:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def _ws_origin(url: str) -> str:
    """Origen normalizado de una URL ws:// o wss:// (puertos por defecto incluidos)."""

    try:
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    if scheme not in ("ws", "wss") or not host:
        return ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if port is None:
        port = 443 if scheme == "wss" else 80
    default = (scheme == "ws" and port == 80) or (scheme == "wss" and port == 443)
    return f"{scheme}://{host}" if default else f"{scheme}://{host}:{port}"


def _ws_authority(url: str) -> str:
    """host[:puerto] sin el puerto por defecto de ws/wss."""

    origin = _ws_origin(url)
    if not origin:
        return ""
    return origin.split("://", 1)[1]


def _ws_default_origin(url: str) -> str:
    """Devuelve el Origin estilo navegador para una URL ws:// o wss://."""

    try:
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        if scheme == "ws":
            scheme = "http"
        elif scheme == "wss":
            scheme = "https"
        else:
            return ""
        return _url_origin(urlunsplit((scheme, parts.netloc, "", "", "")))
    except ValueError:
        return ""


def _url_authority(url: str) -> str:
    """Devuelve host[:puerto] sin el puerto por defecto."""

    try:
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port is not None and not default:
        return f"{host}:{port}"
    return host


def _fetch_site(from_url: str, to_url: str) -> str:
    if _url_origin(from_url) and _url_origin(from_url) == _url_origin(to_url):
        return "same-origin"
    try:
        a, b = urlsplit(from_url), urlsplit(to_url)
    except ValueError:
        return "cross-site"
    if (
        (a.scheme or "").lower() == (b.scheme or "").lower()
        and a.hostname
        and b.hostname
        and registrable_domain(a.hostname) == registrable_domain(b.hostname)
    ):
        return "same-site"
    return "cross-site"


def _referer_for(current_url: str, next_url: str) -> str:
    """Valor de Referer bajo la política strict-origin-when-cross-origin."""

    try:
        parts = urlsplit(current_url)
    except ValueError:
        return ""
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return ""
    if _url_origin(current_url) != _url_origin(next_url):
        return _url_origin(current_url)
    authority = _url_authority(current_url)
    return urlunsplit((scheme, authority, parts.path or "/", parts.query, ""))


def _set_header(pairs: _HeaderPairs, name: str, value: str) -> _HeaderPairs:
    low = name.lower()
    out: _HeaderPairs = []
    placed = False
    for key, val in pairs:
        if key.lower() == low:
            if not placed:
                out.append((name, value))
                placed = True
            continue
        out.append((key, val))
    if not placed:
        out.append((name, value))
    return out


def _drop_headers(pairs: _HeaderPairs, *names: str) -> _HeaderPairs:
    wanted = {name.lower() for name in names}
    return [(key, val) for key, val in pairs if key.lower() not in wanted]


def _ech_config_b64(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(value)).decode("ascii")
    text = str(value).strip()
    if not text:
        return ""
    try:
        base64.b64decode(text, validate=True)
    except Exception as exc:
        raise ValueError("ech_config must be bytes or a base64 string") from exc
    return text


def _profile_uses_fetch_headers(profile: str) -> bool:
    """True si los valores por defecto del perfil incluyen headers Sec-Fetch-*."""

    key = str(profile or "").strip().lower().replace("-", "_")
    families = ("chrome", "firefox", "safari", "opera", "brave", "edge")
    if key in families or key in ("ios", "ipad", "default"):
        return True
    return key.startswith(families)


def _basic_auth(auth: Any) -> str:
    if isinstance(auth, (tuple, list)) and len(auth) == 2:
        user, password = str(auth[0]), str(auth[1])
    elif isinstance(auth, str):
        user, _, password = auth.partition(":")
    else:
        raise TypeError("auth must be a (user, password) tuple or 'user:password'")
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return "Basic " + token


def _cookie_pairs(cookies: Any) -> List[Tuple[str, str]]:
    if not cookies:
        return []
    if isinstance(cookies, CookieJar):
        return list(cookies.items())
    if isinstance(cookies, Mapping):
        return [(str(name), str(value)) for name, value in cookies.items()]
    return [(str(name), str(value)) for name, value in cookies]


def _cookie_header(pairs: List[Tuple[str, str]]) -> str:
    return "; ".join(f"{name}={value}" for name, value in pairs)


def _clean_disposition(value: str) -> str:
    return str(value).replace('"', "%22").replace("\r", "").replace("\n", "")


_UPLOAD_CHUNK = 64 * 1024


class _FileSegment:
    __slots__ = ("source", "start", "remaining")

    def __init__(self, source: Any, start: Optional[int], remaining: Optional[int]) -> None:
        self.source = source
        self.start = start
        self.remaining = remaining


class _StreamBody:
    """Body mandado en chunks a través de un pipe de upload nativo."""

    def __init__(
        self,
        content_type: str,
        segments: List[Any],
        content_length: Optional[int],
        replayable: bool,
    ) -> None:
        self.content_type = content_type
        self._segments = segments
        self.content_length = content_length
        self.replayable = replayable
        self._attempts = 0
        self._lock = threading.Lock()

    def start_attempt(self) -> None:
        with self._lock:
            if self._attempts > 0 and not self.replayable:
                raise DamnedError(
                    "cannot replay a non-seekable streaming upload (redirect/retry)"
                )
            self._attempts += 1

    def chunks(self) -> Iterator[bytes]:
        for segment in self._segments:
            if isinstance(segment, (bytes, bytearray, memoryview)):
                if segment:
                    yield bytes(segment)
                continue
            source = segment.source
            if segment.start is not None:
                source.seek(segment.start)
            while True:
                chunk = source.read(_UPLOAD_CHUNK)
                if not chunk:
                    break
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                yield bytes(chunk)


class _UploadRun:
    """Corre un upload de _StreamBody en un thread productor."""

    def __init__(self, lib: Any, handle: int, body: _StreamBody) -> None:
        self._lib = lib
        self._handle = handle
        self._body = body
        self.error: Optional[BaseException] = None
        self._lock = threading.Lock()
        self._ended = False
        self._thread = threading.Thread(
            target=self._pump, name="damned-upload", daemon=True
        )
        self._thread.start()

    def _end(self, failed: bool = False, message: str = "") -> None:
        with self._lock:
            if self._ended:
                return
            self._ended = True
        try:
            if failed:
                self._lib.upload_fail(self._handle, message or "upload failed")
            else:
                self._lib.upload_close(self._handle)
        except Exception:
            pass

    def _pump(self) -> None:
        try:
            for chunk in self._body.chunks():
                view = memoryview(chunk)
                for offset in range(0, len(view), _UPLOAD_CHUNK):
                    self._lib.upload_write(
                        self._handle, bytes(view[offset : offset + _UPLOAD_CHUNK])
                    )
        except BaseException as exc:  # abortar el request cierra el pipe
            self.error = exc
            self._end(True, str(exc))
        else:
            self._end(False)

    def abort(self) -> None:
        self._end(False)

    def finish(self, timeout: float = 5.0) -> None:
        self._thread.join(timeout)
        if self._thread.is_alive():
            self.abort()
            self._thread.join(1.0)

class _CancelScope:
    """Rastrea los requests nativos activos de una llamada y los cancela."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancelled = False
        self._active: Dict[str, Tuple[Any, int]] = {}

    @property
    def cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    def register(self, lib: Any, native_handle: int, cancel_id: str) -> bool:
        with self._lock:
            if self._cancelled:
                return False
            self._active[cancel_id] = (lib, native_handle)
            return True

    def unregister(self, cancel_id: str) -> None:
        with self._lock:
            self._active.pop(cancel_id, None)

    def cancel(self) -> None:
        with self._lock:
            if self._cancelled:
                return
            self._cancelled = True
            active = list(self._active.items())
        for cancel_id, (lib, native_handle) in active:
            try:
                lib.request_cancel(native_handle, cancel_id)
            except Exception:
                pass


def _body_replayable(body: Any) -> bool:
    if isinstance(body, _StreamBody):
        return body.replayable
    return True


def _split_timeout(
    value: Any, default_connect: Any
) -> Tuple[Any, Any]:
    """Descompone un timeout numérico o un par (connect, read)."""

    if isinstance(value, (tuple, list)):
        if len(value) != 2:
            raise ValueError("timeout tuple must be (connect, read)")
        return value[1], value[0]
    if value is None:
        return None, default_connect
    return value, default_connect


def _inspect_upload_source(source: Any) -> Tuple[Optional[int], Optional[int], bool]:
    """Devuelve (start_offset, remaining_bytes, seekable) para un archivo."""

    start: Optional[int] = None
    remaining: Optional[int] = None
    seekable = False
    try:
        if hasattr(source, "tell"):
            start = int(source.tell())
        if hasattr(source, "seek") and start is not None:
            seekable = True
        if hasattr(source, "getbuffer"):
            remaining = max(0, source.getbuffer().nbytes - (start or 0))
        elif hasattr(source, "fileno"):
            mode = getattr(source, "mode", "")
            if isinstance(mode, str) and "b" in mode:
                st = os.fstat(source.fileno())
                if stat.S_ISREG(st.st_mode):
                    remaining = max(0, st.st_size - (start or 0))
    except Exception:
        remaining = None
    return start, remaining, seekable


class _MultipartBuilder:
    def __init__(self, data: Any, files: Any) -> None:
        self.boundary = "----damned" + uuid.uuid4().hex
        self.content_type = f"multipart/form-data; boundary={self.boundary}"
        self.segments: List[Any] = []
        self.content_length: Optional[int] = 0
        self.replayable = True

        if data:
            fields = (
                [(str(k), str(v)) for k, v in data.items()]
                if isinstance(data, Mapping)
                else [(str(k), str(v)) for k, v in data]
            )
            for name, value in fields:
                self._add_bytes(
                    (
                        f"--{self.boundary}\r\n"
                        f'Content-Disposition: form-data; name="{_clean_disposition(name)}"'
                        "\r\n\r\n"
                    ).encode("utf-8")
                )
                self._add_bytes(value.encode("utf-8"))
                self._add_bytes(b"\r\n")

        source = list(files.items()) if isinstance(files, Mapping) else list(files)
        for name, spec in source:
            self._add_file(str(name), spec)

        self._add_bytes(f"--{self.boundary}--\r\n".encode("utf-8"))

    def _add_bytes(self, value: bytes) -> None:
        if not value:
            return
        if self.content_length is not None:
            self.content_length += len(value)
        self.segments.append(value)

    def _add_source(self, source: Any) -> None:
        if isinstance(source, str):
            source = source.encode("utf-8")
        if isinstance(source, (bytes, bytearray, memoryview)):
            self._add_bytes(bytes(source))
            return
        start, remaining, seekable = _inspect_upload_source(source)
        if not seekable:
            self.replayable = False
        self.segments.append(_FileSegment(source, start, remaining))
        if remaining is None:
            self.content_length = None
        elif self.content_length is not None:
            self.content_length += remaining

    def _add_file(self, field: str, spec: Any) -> None:
        filename: Optional[str] = None
        content_type: Optional[str] = None

        if hasattr(spec, "read"):
            source = spec
            filename = os.path.basename(getattr(spec, "name", "") or field)
        elif isinstance(spec, (tuple, list)):
            if len(spec) < 2:
                raise TypeError("file tuple must be (filename, data[, content_type])")
            filename = str(spec[0])
            raw = spec[1]
            if len(spec) > 2 and spec[2]:
                content_type = str(spec[2])
            if hasattr(raw, "read"):
                source = raw
            elif isinstance(raw, str):
                source = raw.encode("utf-8")
            else:
                source = bytes(raw)
        else:
            filename = field
            if isinstance(spec, str):
                source = spec.encode("utf-8")
            else:
                source = bytes(spec)

        filename = filename or field
        if not content_type:
            content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"

        self._add_bytes(
            (
                f"--{self.boundary}\r\n"
                f'Content-Disposition: form-data; name="{_clean_disposition(field)}"; '
                f'filename="{_clean_disposition(filename)}"\r\n'
                f"Content-Type: {content_type}\r\n\r\n"
            ).encode("utf-8")
        )
        self._add_source(source)
        self._add_bytes(b"\r\n")

    def build(self) -> _StreamBody:
        return _StreamBody(
            self.content_type,
            self.segments,
            self.content_length,
            self.replayable,
        )


def _prepare_multipart(data: Any, files: Any) -> _StreamBody:
    return _MultipartBuilder(data, files).build()


def _encode_body(data: Any, json_value: Any) -> Tuple[bytes, Optional[str]]:
    if json_value is not None:
        if data is not None:
            raise ValueError("pass either 'data' or 'json', not both")
        payload = _json.dumps(json_value, ensure_ascii=False).encode("utf-8")
        return payload, "application/json"

    if data is None:
        return b"", None
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data), None
    if isinstance(data, str):
        return data.encode("utf-8"), None
    if hasattr(data, "read"):
        payload = data.read()
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        return bytes(payload), None

    is_pairs = (
        isinstance(data, (list, tuple))
        and all(isinstance(item, (list, tuple)) and len(item) == 2 for item in data)
    )
    if isinstance(data, Mapping) or is_pairs:
        encoded = urlencode(data, doseq=True).encode("ascii")
        return encoded, "application/x-www-form-urlencoded"

    raise TypeError(
        "data must be a dict, a sequence of (name, value) pairs, bytes, str "
        "or a file-like object"
    )


def _to_ms(value: Any) -> int:
    if value is None:
        return 0
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise TypeError(f"timeout must be a number of seconds, got {value!r}") from exc
    if seconds < 0:
        raise ValueError("timeout cannot be negative")
    return int(round(seconds * 1000))


_HTTP_VERSION_ALIASES = {
    "": "auto",
    "auto": "auto",
    "1": "1.1",
    "1.1": "1.1",
    "http/1.1": "1.1",
    "http1": "1.1",
    "h1": "1.1",
    "2": "2",
    "2.0": "2",
    "http/2": "2",
    "http/2.0": "2",
    "h2": "2",
    "3": "3",
    "3.0": "3",
    "http/3": "3",
    "http/3.0": "3",
    "h3": "3",
    "3only": "3only",
    "h3only": "3only",
    "http/3only": "3only",
    "http/3-only": "3only",
}


def _normalize_http_version(value: Any) -> str:
    if value is None:
        return "auto"
    if type(value) is not str:
        value = str(value)
    text = value.strip().lower()
    return _HTTP_VERSION_ALIASES.get(text, text)


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _read_pem_file(path: Any) -> str:
    """Lee un archivo PEM (cert o key) como texto; la ruta la resuelve Python, no Go."""

    text_path = os.fsdecode(os.fspath(path))
    with open(text_path, "r", encoding="utf-8") as fh:
        return fh.read()


def _cert_to_pem_pair(cert: Any) -> Tuple[str, str, str]:
    """Normaliza el parámetro cert= de Session a (cert_pem, key_pem, key_password).

    Acepta una sola ruta (cert+key combinados en un PEM) o una tupla
    (cert, key) / (cert, key, password), estilo requests.
    """

    if isinstance(cert, (str, bytes, os.PathLike)):
        combined = _read_pem_file(cert)
        return combined, combined, ""
    if isinstance(cert, (tuple, list)):
        if len(cert) == 2:
            cert_path, key_path = cert
            password = ""
        elif len(cert) == 3:
            cert_path, key_path, password = cert
            password = "" if password is None else str(password)
        else:
            raise ValueError("cert debe ser una ruta, o (cert, key) / (cert, key, password)")
        return _read_pem_file(cert_path), _read_pem_file(key_path), password
    raise TypeError("cert debe ser una ruta (str/Path) o una tupla (cert, key[, password])")


def _scheme_proxy(mapping: Any, url: str) -> Optional[Any]:
    """Elige el proxy para el esquema de una URL desde un dict estilo requests/curl_cffi."""

    if not isinstance(mapping, Mapping):
        return None
    try:
        scheme = (urlsplit(url).scheme or "").lower()
    except ValueError:
        scheme = ""
    fallback = "https" if scheme in ("https", "wss") else "http"
    for key in (scheme, "all", fallback):
        if key and mapping.get(key):
            return mapping[key]
    return None


class Session:
    """Sesión HTTP con impersonación de fingerprint de navegador."""

    def __init__(
        self,
        impersonate: str = "chrome_155",
        proxy: Optional[str] = None,
        timeout: Any = 30.0,
        verify: Any = True,
        headers: Any = None,
        http_version: str = "auto",
        default_headers: bool = True,
        ech: bool = False,
        doh: Optional[str] = None,
        ech_config: Any = None,
        cert: Any = None,
        resolve: Any = None,
        unix_socket: Any = None,
        cache: Any = None,
        **kwargs: Any,
    ) -> None:
        self.impersonate = impersonate or "chrome_155"
        self.proxy = proxy
        self.proxies = kwargs.pop("proxies", None)
        self._proxy_lock = threading.Lock()
        self._proxy_index = 0
        self.proxy_failover = bool(kwargs.pop("proxy_failover", True))
        self.proxy_cooldown = max(0.0, float(kwargs.pop("proxy_cooldown", 60.0)))
        self.proxy_fail_threshold = max(
            1, int(kwargs.pop("proxy_fail_threshold", 2) or 2)
        )
        self._proxy_health: Dict[str, Dict[str, float]] = {}
        self.max_redirects = int(kwargs.pop("max_redirects", 10))
        self.retries = int(kwargs.pop("retries", 0) or 0)
        self.retry_delay = kwargs.pop("retry_delay", None)
        self.http_version = _normalize_http_version(http_version)
        # verify es un bool, o una ruta a un bundle de CA en PEM (como requests).
        self.ca_cert: Optional[str] = None
        if isinstance(verify, (str, bytes, os.PathLike)):
            self.ca_cert = os.fsdecode(os.fspath(verify))
            self.verify = True
        else:
            self.verify = bool(verify)
        # cert=ruta combinada o (cert, key[, password]) estilo requests; el PEM
        # se lee acá y sólo el contenido viaja al bridge nativo.
        self._client_cert_pem = ""
        self._client_key_pem = ""
        self._client_key_password = ""
        if cert is not None:
            (
                self._client_cert_pem,
                self._client_key_pem,
                self._client_key_password,
            ) = _cert_to_pem_pair(cert)
        # resolve= fija "host:puerto" -> "ip"[":puerto"] sin tocar DNS real.
        self.resolve: Dict[str, str] = {}
        if resolve is not None:
            if not isinstance(resolve, Mapping):
                raise TypeError("resolve debe ser un dict {'host:puerto': 'ip'[':puerto']}")
            self.resolve = {str(k): str(v) for k, v in resolve.items()}
        # unix_socket= dialea ese socket en vez de TCP para toda la sesión.
        self.unix_socket: Optional[str] = None
        if unix_socket is not None:
            self.unix_socket = os.fsdecode(os.fspath(unix_socket))
        self.default_headers = bool(default_headers)
        self._uses_fetch_headers = _profile_uses_fetch_headers(self.impersonate)
        self._default_pairs = _headers_to_pairs(headers)
        self.headers: Dict[str, Any] = {
            name: value for name, value in self._default_pairs
        }
        self.cookies = CookieJar()
        initial_cookies = kwargs.pop("cookies", None)
        if initial_cookies is not None:
            self.cookies.update(initial_cookies)
        # cache=True usa una SimpleCache() por defecto; también se puede pasar
        # una instancia propia (o compartirla entre sesiones).
        if cache is True:
            from .caching import SimpleCache as _SimpleCache

            cache = _SimpleCache()
        self._cache = cache
        self._closed = False
        self._handle: Optional[int] = None
        self._alt_handles: Dict[str, int] = {}
        self._base_config: Dict[str, Any] = {}
        self._ws_lock = threading.Lock()
        self._websockets: set = set()

        connect_timeout = kwargs.pop("connect_timeout", None)
        if isinstance(timeout, (tuple, list)):
            if len(timeout) != 2:
                raise ValueError("timeout tuple must be (connect, read)")
            connect_timeout = timeout[0]
            timeout = timeout[1]
        self.timeout = timeout
        self._connect_timeout = connect_timeout if connect_timeout is not None else timeout

        self._lib: _Lib = get_lib()

        # Los kwargs desconocidos se pasan tal cual al bridge nativo.
        config_proxy = proxy if isinstance(proxy, str) else ""
        config: Dict[str, Any] = {
            "profile": self.impersonate,
            "proxy": config_proxy,
            "timeout_ms": _to_ms(timeout),
            "connect_timeout_ms": _to_ms(self._connect_timeout),
            "verify": self.verify,
            "ca_cert": self.ca_cert or "",
            "default_headers": [],
            "header_order": _as_list(kwargs.pop("header_order", None)),
            "ja3": kwargs.pop("ja3", "") or "",
            "alpn": _as_list(kwargs.pop("alpn", None)),
            "http_version": self.http_version,
            "disable_http2": bool(
                kwargs.pop("disable_http2", self.http_version == "1.1")
            ),
            "disable_default_headers": not default_headers,
            "ech": bool(ech),
            "doh": str(doh or ""),
            "ech_config_b64": _ech_config_b64(ech_config),
            "client_cert_pem": self._client_cert_pem,
            "client_key_pem": self._client_key_pem,
            "client_key_password": self._client_key_password,
            "resolve": dict(self.resolve),
            "unix_socket": self.unix_socket or "",
        }
        config.update(kwargs)

        self._base_config = dict(config)
        self._handle = self._lib.session_new(config)

    # -- proxies ----------------------------------------------------------
    def _proxy_available(self, url: str, now: float) -> bool:
        state = self._proxy_health.get(url)
        return state is None or state["until"] <= now

    def _rotate_proxy(self, value: Any) -> str:
        """Resuelve un proxy a partir de un string o una secuencia round-robin.

        Con proxy_failover activado, los proxies en cooldown por fallos
        repetidos se saltan; si todos los candidatos están en cooldown
        vuelven a quedar todos elegibles, así los requests nunca se bloquean
        por culpa del tracker.
        """

        if isinstance(value, (list, tuple)):
            choices = [str(item) for item in value if item]
            if not choices:
                return ""
            now = time.monotonic()
            with self._proxy_lock:
                if self.proxy_failover:
                    healthy = [
                        choice
                        for choice in choices
                        if self._proxy_available(choice, now)
                    ]
                    if healthy:
                        choices = healthy
                choice = choices[self._proxy_index % len(choices)]
                self._proxy_index += 1
            return choice
        return str(value or "")

    def _note_proxy_result(self, proxy: Optional[str], ok: bool) -> None:
        if not proxy or not self.proxy_failover:
            return
        with self._proxy_lock:
            state = self._proxy_health.setdefault(proxy, {"fails": 0, "until": 0.0})
            if ok:
                state["fails"] = 0
                state["until"] = 0.0
                return
            state["fails"] += 1
            if state["fails"] >= self.proxy_fail_threshold:
                state["until"] = time.monotonic() + self.proxy_cooldown
                state["fails"] = 0

    def proxy_health(self) -> Dict[str, Dict[str, float]]:
        """Snapshot del seguimiento de fallos por proxy (cooldown restante, fails)."""

        now = time.monotonic()
        with self._proxy_lock:
            return {
                url: {
                    "fails": state["fails"],
                    "cooldown_remaining": max(0.0, state["until"] - now),
                }
                for url, state in self._proxy_health.items()
            }

    def _proxy_for_url(
        self,
        url: str,
        proxy: Optional[Any] = None,
        proxies: Any = None,
    ) -> str:
        if (
            proxy is None
            and proxies is None
            and self.proxies is None
            and self.proxy is None
        ):
            return ""
        if proxy is not None:
            return self._rotate_proxy(proxy)
        explicit = _scheme_proxy(proxies, url)
        if explicit is not None:
            return self._rotate_proxy(explicit)
        session_mapped = _scheme_proxy(self.proxies, url)
        if session_mapped is not None:
            return self._rotate_proxy(session_mapped)
        if proxies and not isinstance(proxies, Mapping):
            return self._rotate_proxy(proxies)
        if self.proxy is not None:
            return self._rotate_proxy(self.proxy)
        return ""

    # -- request ------------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        headers: Any = None,
        params: Any = None,
        data: Any = None,
        json: Any = None,
        content: Any = None,
        timeout: Any = None,
        allow_redirects: bool = True,
        stream: bool = False,
        proxy: Optional[Any] = None,
        proxies: Any = None,
        auth: Any = None,
        cookies: Any = None,
        files: Any = None,
        retries: Optional[int] = None,
        retry_delay: Optional[float] = None,
        max_redirects: Optional[int] = None,
        referer: Optional[str] = None,
        impersonate: Optional[str] = None,
        mode: Optional[str] = None,
        client_hints: Optional[str] = None,
        cancel_event: Any = None,
        _cancel_scope: Optional[_CancelScope] = None,
        **kwargs: Any,
    ) -> Response:
        """Hace un request, siguiendo redirects y manejando challenges.

        ``mode`` elige un preset de headers de navegador ("navigate", "fetch",
        "xhr", "image", "script"). ``client_hints`` activa los headers
        Sec-CH-UA-* de alta entropía de Chromium ("all", "none" o una lista
        de tokens separados por coma).
        """

        if self._closed or self._handle is None:
            raise DamnedError("session is closed")

        method = str(method).upper()
        if params is None:
            target = url if type(url) is str else str(url)
        else:
            target = _apply_params(str(url), params)

        if content is not None:
            if data is not None:
                raise ValueError("pass either 'data' or 'content', not both")
            if isinstance(content, (bytes, bytearray, memoryview)):
                data = bytes(content)
            else:
                data = str(content)

        pairs = [] if headers is None else _headers_to_pairs(headers)
        if files:
            body = _prepare_multipart(data, files)
            content_type = body.content_type
        elif data is None and json is None:
            body, content_type = b"", None
        else:
            body, content_type = _encode_body(data, json)
        if content_type and not _has_header(pairs, "content-type"):
            pairs.append(("content-type", content_type))
        # auth= soporta el tuple/string de siempre (Basic inmediato) y además
        # objetos AuthBase (HTTPDigestAuth/HTTPNtlmAuth) que necesitan ver el
        # 401 con el challenge antes de poder armar el Authorization correcto;
        # challenge_auth queda seteado solo para esos últimos.
        challenge_auth: Optional[AuthBase] = None
        if auth is not None and not _has_header(pairs, "authorization"):
            if isinstance(auth, AuthBase):
                preemptive = auth.preemptive_header(method, target)
                if preemptive:
                    pairs.append(("authorization", preemptive))
                if getattr(auth, "max_attempts", 0) > 0:
                    challenge_auth = auth
            else:
                pairs.append(("authorization", _basic_auth(auth)))
        if referer is not None and not _has_header(pairs, "referer"):
            pairs.append(("referer", str(referer)))

        cache_method = method == "GET" and self._cache is not None and not stream
        if cache_method:
            pairs = self._cache.prepare_headers(method, target, pairs)

        def _finish(resp: Response) -> Response:
            if cache_method:
                return self._cache.store(method, target, resp)
            return resp

        extra_cookies = None if cookies is None else _cookie_pairs(cookies)
        if max_redirects is None:
            max_redirects = self.max_redirects
        else:
            max_redirects = int(max_redirects)
        if timeout is None:
            request_timeout = self.timeout
            request_connect_timeout = self._connect_timeout
        else:
            request_timeout, request_connect_timeout = _split_timeout(
                timeout, self._connect_timeout
            )
            if request_timeout is None:
                request_timeout = self.timeout
            if request_connect_timeout is None:
                request_connect_timeout = self._connect_timeout
        request_http_version = kwargs.pop("http_version", None)
        if mode is not None:
            kwargs["mode"] = str(mode)
        if client_hints is not None:
            kwargs["client_hints"] = str(client_hints)
        if retries is None:
            retries = self.retries
        retry_count = max(0, int(retries or 0))
        if retry_delay is None:
            retry_delay = self.retry_delay
        backoff = 0.0 if retry_delay is None else max(0.0, float(retry_delay))
        if proxy is not None and not isinstance(proxy, str):
            proxy = self._rotate_proxy(proxy)

        if cancel_event is not None and _cancel_scope is not None:
            raise ValueError("pass either cancel_event or _cancel_scope, not both")
        scope = _cancel_scope
        watcher: Optional[threading.Thread] = None
        watcher_stop: Optional[threading.Event] = None
        if cancel_event is not None:
            if not callable(getattr(cancel_event, "is_set", None)):
                raise TypeError("cancel_event must be a threading.Event-like object")
            scope = _CancelScope()
            if cancel_event.is_set():
                scope.cancel()
            else:
                watcher_stop = threading.Event()

                def _watch() -> None:
                    assert watcher_stop is not None and scope is not None
                    while not watcher_stop.is_set():
                        if cancel_event.wait(0.05):
                            scope.cancel()
                            return

                watcher = threading.Thread(
                    target=_watch, name="damned-cancel", daemon=True
                )
                watcher.start()

        if (
            watcher is None
            and retry_count == 0
            and scope is None
            and challenge_auth is None
        ):
            return _finish(
                self._send(
                    method,
                    target,
                    pairs,
                    body,
                    timeout=request_timeout,
                    connect_timeout=request_connect_timeout,
                    allow_redirects=allow_redirects,
                    stream=stream,
                    proxy=proxy,
                    proxies=proxies,
                    max_redirects=max_redirects,
                    http_version=request_http_version,
                    cookies_extra=extra_cookies,
                    impersonate=impersonate,
                    cancel_scope=scope,
                    **kwargs,
                )
            )

        try:
            idempotent = method in {"GET", "HEAD", "OPTIONS", "PUT", "DELETE"}
            attempt = 0
            while True:
                try:
                    response = self._send(
                        method,
                        target,
                        pairs,
                        body,
                        timeout=request_timeout,
                        connect_timeout=request_connect_timeout,
                        allow_redirects=allow_redirects,
                        stream=stream,
                        proxy=proxy,
                        proxies=proxies,
                        max_redirects=max_redirects,
                        http_version=request_http_version,
                        cookies_extra=extra_cookies,
                        impersonate=impersonate,
                        cancel_scope=scope,
                        **kwargs,
                    )
                    break
                except DamnedConnectError:
                    if attempt >= retry_count or not _body_replayable(body):
                        raise
                except DamnedTimeout:
                    if (
                        not idempotent
                        or attempt >= retry_count
                        or not _body_replayable(body)
                    ):
                        raise
                attempt += 1
                if backoff:
                    time.sleep(backoff * attempt)

            if (
                challenge_auth is not None
                and not stream
                and response.status_code == 401
                and _body_replayable(body)
            ):
                body_bytes = body if isinstance(body, (bytes, bytearray)) else b""
                attempts = 0
                while attempts < challenge_auth.max_attempts and response.status_code == 401:
                    candidates = response.headers.get_all("www-authenticate") or [
                        response.headers.get("www-authenticate") or ""
                    ]
                    auth_header = None
                    for candidate in candidates:
                        auth_header = challenge_auth.challenge_header(
                            candidate, method, target, body_bytes
                        )
                        if auth_header:
                            break
                    if not auth_header:
                        break
                    pairs = _set_header(list(pairs), "authorization", auth_header)
                    response = self._send(
                        method,
                        target,
                        pairs,
                        body,
                        timeout=request_timeout,
                        connect_timeout=request_connect_timeout,
                        allow_redirects=allow_redirects,
                        stream=stream,
                        proxy=proxy,
                        proxies=proxies,
                        max_redirects=max_redirects,
                        http_version=request_http_version,
                        cookies_extra=extra_cookies,
                        impersonate=impersonate,
                        cancel_scope=scope,
                        **kwargs,
                    )
                    attempts += 1

            return _finish(response)
        finally:
            if watcher is not None:
                assert watcher_stop is not None
                watcher_stop.set()
                watcher.join(1.0)

    def _send(
        self,
        method: str,
        url: str,
        headers: List[Tuple[str, str]],
        body: Any,
        *,
        timeout: Any,
        connect_timeout: Any = None,
        allow_redirects: bool,
        stream: bool,
        proxy: Optional[Any],
        proxies: Any = None,
        max_redirects: int = 10,
        http_version: Optional[str],
        cookies_extra: Optional[List[Tuple[str, str]]],
        impersonate: Optional[str] = None,
        cancel_scope: Optional[_CancelScope] = None,
        **kwargs: Any,
    ) -> Response:
        started = time.perf_counter()
        history: List[Response] = []
        current_method = method
        current_url = url
        current_body = body
        current_headers = list(headers)
        active_cookies = cookies_extra
        omit_headers: List[str] = []

        browser_headers = self.default_headers and self._uses_fetch_headers
        if headers and any(name.lower().startswith("sec-fetch-") for name, _ in headers):
            browser_headers = True

        fixed_proxy = proxy
        if fixed_proxy is None and proxies is None and self.proxies is None and self.proxy is not None:
            fixed_proxy = self._rotate_proxy(self.proxy)

        while True:
            if fixed_proxy is not None and not isinstance(fixed_proxy, str):
                base_proxy = self._rotate_proxy(fixed_proxy)
            else:
                base_proxy = fixed_proxy
            hop_proxy = self._proxy_for_url(current_url, base_proxy, proxies)
            response = self._request_once(
                current_method,
                current_url,
                headers=current_headers,
                data=current_body,
                timeout=timeout,
                connect_timeout=connect_timeout,
                proxy=hop_proxy,
                http_version=http_version,
                cookies_extra=active_cookies,
                impersonate=impersonate,
                omit_headers=omit_headers,
                cancel_scope=cancel_scope,
                stream=stream,
                **kwargs,
            )

            location = response.headers.get("location")
            if not (
                allow_redirects
                and response.status_code in _REDIRECT_CODES
                and location
            ):
                response.elapsed = timedelta(seconds=time.perf_counter() - started)
                response.history = history
                if not stream:
                    if response._handle is not None:
                        response._content = response._read_all()
                    elif response._content is None:
                        response._content = b""
                return response

            if len(history) >= max_redirects:
                response.close()
                raise DamnedRedirectError(
                    f"exceeded {max_redirects} redirects", url=current_url
                )

            if response._handle is not None:
                response._content = response._read_all()
            elif response._content is None:
                response._content = b""
            history.append(response)

            last_url = response.url or current_url
            next_url = urljoin(last_url, str(location))
            last_parts, next_parts = urlsplit(last_url), urlsplit(next_url)
            if last_parts.scheme == "https" and next_parts.scheme == "http":
                raise DamnedRedirectError(
                    "refusing https -> http redirect", url=next_url
                )

            old_origin = _url_origin(last_url)
            new_origin = _url_origin(next_url)
            cross_origin = old_origin != new_origin
            hop_omit: List[str] = []

            if cross_origin:
                # Descarta credenciales y headers Cookie en redirects cross-origin.
                current_headers = _drop_headers(
                    current_headers,
                    "authorization",
                    "proxy-authorization",
                    "cookie",
                    "host",
                )
                active_cookies = None
                for default_name in (
                    "authorization",
                    "proxy-authorization",
                    "cookie",
                    "host",
                ):
                    if _has_header(self.headers, default_name):
                        hop_omit.append(default_name)
            elif _url_authority(last_url) != _url_authority(next_url):
                current_headers = _drop_headers(current_headers, "host")

            status = response.status_code
            next_method = current_method
            if status == 303 or (
                status in (301, 302) and current_method not in ("GET", "HEAD")
            ):
                next_method = "HEAD" if current_method == "HEAD" else "GET"
                if next_method in ("GET", "HEAD"):
                    current_body = b""
                    current_headers = _drop_headers(
                        current_headers, "content-type", "content-length"
                    )

            if browser_headers:
                current_headers = _set_header(
                    current_headers,
                    "sec-fetch-site",
                    _fetch_site(last_url, next_url),
                )
                current_headers = _drop_headers(current_headers, "sec-fetch-user")
                hop_omit.append("sec-fetch-user")

                referer = _referer_for(last_url, next_url)
                if referer:
                    current_headers = _set_header(current_headers, "referer", referer)

                if next_method not in ("GET", "HEAD") and new_origin:
                    current_headers = _set_header(
                        current_headers, "origin", new_origin
                    )
                else:
                    current_headers = _drop_headers(current_headers, "origin")

            current_method = next_method
            current_url = next_url
            omit_headers = sorted(set(omit_headers) | set(hop_omit))

    def _request_once(
        self,
        method: str,
        url: str,
        *,
        headers: Any = None,
        data: Any = None,
        timeout: Any = None,
        connect_timeout: Any = None,
        proxy: Optional[str] = None,
        http_version: Optional[str] = None,
        cookies_extra: Optional[List[Tuple[str, str]]] = None,
        impersonate: Optional[str] = None,
        omit_headers: Optional[List[str]] = None,
        cancel_scope: Optional[_CancelScope] = None,
        stream: bool = False,
        **kwargs: Any,
    ) -> Response:
        if self._closed or self._handle is None:
            raise DamnedError("session is closed")

        pairs = headers if headers is not None else []
        body = data if data is not None else b""
        stream_body = body if isinstance(body, _StreamBody) else None
        if omit_headers:
            omit = [str(name).lower() for name in omit_headers]
            omit_set = set(omit)
        else:
            omit = None
            omit_set = set()

        session_headers = self.headers
        if session_headers:
            session_pairs = _headers_to_pairs(session_headers)
        else:
            session_pairs = []
        if not session_pairs and not omit_headers:
            merged = list(pairs) if pairs else []
        else:
            request_names = {name.lower() for name, _ in pairs}
            merged = [
                (name, value)
                for name, value in session_pairs
                if name.lower() not in omit_set and name.lower() not in request_names
            ] + list(pairs)

        if (cookies_extra or self.cookies) and not _has_header(merged, "cookie"):
            jar_pairs = self.cookies.pairs_for(url)
            extra_pairs = list(cookies_extra) if cookies_extra else []
            if jar_pairs and extra_pairs:
                overridden = {name for name, _ in extra_pairs}
                cookie_pairs = [
                    (name, value)
                    for name, value in jar_pairs
                    if name not in overridden
                ] + extra_pairs
            else:
                cookie_pairs = jar_pairs or extra_pairs
            if cookie_pairs:
                merged.append(("cookie", _cookie_header(cookie_pairs)))

        if stream_body is not None or not body:
            body_b64 = ""
        else:
            body_b64 = base64.b64encode(body).decode("ascii")
        timeout_ms = _to_ms(self.timeout if timeout is None else timeout)
        connect_ms = _to_ms(
            self._connect_timeout if connect_timeout is None else connect_timeout
        )
        version = _normalize_http_version(http_version or self.http_version)

        native_handle = self._handle_for(impersonate)
        cancel_id: Optional[str] = None
        if cancel_scope is not None:
            if cancel_scope.cancelled:
                raise DamnedCancelled(
                    "request was cancelled", url=url, kind="cancelled"
                )
            cancel_id = uuid.uuid4().hex
            if not cancel_scope.register(self._lib, native_handle, cancel_id):
                cancel_id = None
                raise DamnedCancelled(
                    "request was cancelled", url=url, kind="cancelled"
                )

        # Camino rápido: el request usual no necesita payload en dict ni claves extra.
        raw_payload: Optional[bytes] = None
        if (
            stream_body is None
            and not omit
            and not kwargs
            and cancel_id is None
        ):
            try:
                raw_payload = _encode_fields(
                    str(method).upper(),
                    url,
                    merged,
                    body,
                    timeout_ms,
                    connect_ms,
                    False,
                    0,
                    proxy if proxy is not None else "",
                    version,
                    bool(stream),
                )
            except TypeError:
                raw_payload = None

        payload: Optional[Dict[str, Any]] = None
        if raw_payload is None:
            payload = {
                "method": str(method).upper(),
                "url": url,
                "headers": merged,
                "body_b64": body_b64,
                "timeout_ms": timeout_ms,
                "connect_timeout_ms": connect_ms,
                "allow_redirects": False,
                "max_redirects": 0,
                "proxy": proxy if proxy is not None else "",
                "http_version": version,
                "stream": bool(stream),
            }
            if omit:
                payload["omit_headers"] = omit
            if kwargs:
                payload.update(kwargs)
            if cancel_id is not None:
                payload["cancel_id"] = cancel_id

        run: Optional[_UploadRun] = None
        handle: Optional[int] = None
        upload_handle: Optional[int] = None
        upload_handed_off = False
        try:
            if stream_body is not None:
                assert payload is not None
                stream_body.start_attempt()
                upload_handle = self._lib.upload_new()
                try:
                    run = _UploadRun(self._lib, upload_handle, stream_body)
                except BaseException:
                    try:
                        self._lib.upload_close(upload_handle)
                    except Exception:
                        pass
                    raise
                payload["body_upload"] = str(upload_handle)
                if stream_body.content_length is not None:
                    payload["content_length"] = int(stream_body.content_length)

            try:
                if raw_payload is not None:
                    # Camino fusionado: request + metadata + body inline, una sola llamada FFI.
                    meta, handle, prefix = self._lib.request_meta(
                        native_handle, raw_payload, url
                    )
                else:
                    assert payload is not None
                    handle = self._lib.request(native_handle, payload)
                    if upload_handle is not None:
                        upload_handed_off = True
                    if run is not None:
                        run.finish(1.0)
                    meta, prefix = self._lib.response_meta(handle)
                error = meta.get("error")
                if error:
                    raise error_from_payload(str(error))
            except DamnedError as exc:
                if isinstance(exc, (DamnedProxyError, DamnedConnectError)):
                    self._note_proxy_result(proxy, False)
                raise
            self._note_proxy_result(proxy, True)
            status = int(meta.get("status") or 0)
            raw_headers = meta.get("headers") or []
            final_url = meta.get("url") or url
            proto = meta.get("proto") or ""
            conn_info = meta.get("conn") or {}
            body_done = bool(meta.get("eof"))
            trailers = meta.get("trailers")
            timings = meta.get("timings")

            for name, value in raw_headers:
                if name == "set-cookie" or name.lower() == "set-cookie":
                    self.cookies.set_from_set_cookie(value, final_url)

            on_close = None
            if cancel_scope is not None and cancel_id is not None:
                scope_ref = cancel_scope
                cancel_ref = cancel_id
                on_close = lambda: scope_ref.unregister(cancel_ref)

            if body_done:
                self._lib.response_close(handle)
                handle = None
                response = Response(
                    status,
                    raw_headers,
                    prefix,
                    final_url,
                    proto,
                    conn_info,
                    trailers=trailers,
                    timings=timings,
                    _lib=self._lib,
                    _handle=None,
                    _on_close=None,
                    _owned=True,
                )
                if on_close is not None:
                    on_close()
                return response

            response = Response(
                status,
                raw_headers,
                None,
                final_url,
                proto,
                conn_info,
                trailers=trailers,
                timings=timings,
                _lib=self._lib,
                _handle=handle,
                _on_close=on_close,
                _prefix=prefix,
                _owned=True,
            )
            handle = None  # la ownership pasa a Response
            return response
        except BaseException:
            if handle is not None:
                try:
                    self._lib.response_close(handle)
                except Exception:
                    pass
            if run is not None:
                run.abort()
                run.finish(1.0)
            if cancel_scope is not None and cancel_id is not None:
                cancel_scope.unregister(cancel_id)
            raise
        finally:
            if upload_handle is not None and not upload_handed_off:
                try:
                    self._lib.upload_release(upload_handle)
                except Exception:
                    pass

    # -- atajos -------------------------------------------------------------
    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> Response:
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> Response:
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Response:
        return self.request("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Response:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> Response:
        return self.request("OPTIONS", url, **kwargs)

    # -- websockets -----------------------------------------------------
    def websocket(
        self,
        url: str,
        *,
        headers: Any = None,
        timeout: Any = None,
        proxy: Optional[Any] = None,
        proxies: Any = None,
        impersonate: Optional[str] = None,
        origin: Optional[str] = None,
        subprotocols: Any = None,
        cookies: Any = None,
        omit_headers: Any = None,
        compression: bool = True,
        allow_redirects: bool = True,
        max_redirects: Optional[int] = None,
    ) -> Any:
        """Abre un WebSocket (ws:// o wss://) con el perfil de la sesión.

        ``compression=True`` ofrece ``permessage-deflate`` y lo negocia si el
        servidor lo acepta; pasá ``compression=False`` para no ofrecerlo.
        Sigue redirecciones HTTP hasta ``max_redirects`` (10 por defecto) y
        recalcula cookies, proxy y cabeceras por salto.
        """

        if self._closed or self._handle is None:
            raise DamnedError("session is closed")
        if not isinstance(compression, bool):
            raise TypeError("compression must be a bool")
        from .websocket import WebSocket

        raw_url = str(url or "").strip()
        try:
            parsed = urlsplit(raw_url)
            scheme = (parsed.scheme or "").lower()
        except ValueError:
            scheme = ""
        if scheme not in ("ws", "wss") or not parsed.hostname:
            raise DamnedError(
                f"invalid websocket url: {raw_url}", url=raw_url, kind="invalid_url"
            )
        if max_redirects is None:
            max_redirects = self.max_redirects
        max_redirects = int(max_redirects)
        if max_redirects < 0:
            raise ValueError("max_redirects cannot be negative")

        pairs = _headers_to_pairs(headers)
        omit = [str(name).lower() for name in (omit_headers or ())]
        omit_set = set(omit)
        session_pairs = _headers_to_pairs(self.headers)
        request_names = {name.lower() for name, _ in pairs}
        base_pairs: _HeaderPairs = [
            (name, value)
            for name, value in session_pairs
            if name.lower() not in omit_set and name.lower() not in request_names
        ] + pairs
        explicit_cookie = _has_header(base_pairs, "cookie")
        active_cookies: Optional[List[Tuple[str, str]]] = list(_cookie_pairs(cookies))

        if origin is not None:
            if origin == "":
                base_pairs = _drop_headers(base_pairs, "origin")
            else:
                base_pairs = _set_header(base_pairs, "origin", str(origin))
        elif not _has_header(base_pairs, "origin"):
            default_origin = _ws_default_origin(raw_url)
            if default_origin:
                base_pairs.append(("origin", default_origin))

        offered: List[str] = []
        if subprotocols is not None:
            if isinstance(subprotocols, str):
                raw_protocols = [subprotocols]
            else:
                raw_protocols = [str(item) for item in subprotocols]
            for item in raw_protocols:
                for token in item.split(","):
                    token = token.strip()
                    if token:
                        offered.append(token)
            if not offered:
                raise ValueError("subprotocols cannot be empty")
            for token in offered:
                if any(
                    ord(ch) <= 0x20
                    or ord(ch) >= 0x7F
                    or ch in '()<>@,:;\\"/[]?={}'
                    for ch in token
                ):
                    raise ValueError(f"invalid websocket subprotocol: {token!r}")
            base_pairs = _set_header(
                base_pairs, "sec-websocket-protocol", ", ".join(offered)
            )
        else:
            for name, value in base_pairs:
                if name.lower() == "sec-websocket-protocol":
                    offered.extend(
                        token.strip() for token in value.split(",") if token.strip()
                    )

        request_timeout, request_connect_timeout = _split_timeout(
            timeout, self._connect_timeout
        )
        if request_timeout is None:
            request_timeout = self.timeout
        if request_connect_timeout is None:
            request_connect_timeout = self._connect_timeout

        native_handle = self._handle_for(impersonate)
        current_url = raw_url
        current_scheme = scheme
        current_omit = list(omit)
        redirects = 0

        while True:
            hop_pairs = list(base_pairs)
            if not explicit_cookie:
                jar_pairs = self.cookies.pairs_for(current_url)
                extra_pairs = list(active_cookies or ())
                if jar_pairs or extra_pairs:
                    overridden = {name for name, _ in extra_pairs}
                    cookie_pairs = [
                        (name, value)
                        for name, value in jar_pairs
                        if name not in overridden
                    ] + extra_pairs
                    hop_pairs.append(("cookie", _cookie_header(cookie_pairs)))

            hop_proxy = self._proxy_for_url(current_url, proxy, proxies)
            config: Dict[str, Any] = {
                "url": current_url,
                "headers": [[name, value] for name, value in hop_pairs],
                "timeout_ms": _to_ms(request_timeout),
                "connect_timeout_ms": _to_ms(request_connect_timeout),
                "proxy": hop_proxy,
                "proxy_override": True,
                "compression": bool(compression),
                "follow_redirects": False,
            }
            if current_omit:
                config["omit_headers"] = current_omit

            try:
                handle = self._lib.ws_open(native_handle, config)
            except DamnedRedirectError as exc:
                location = getattr(exc, "location", None)
                if not allow_redirects or not location:
                    raise
                if redirects >= max_redirects:
                    raise DamnedRedirectError(
                        f"exceeded {max_redirects} redirects", url=current_url
                    ) from None
                next_url = urljoin(current_url, str(location))
                try:
                    next_parts = urlsplit(next_url)
                    next_scheme = (next_parts.scheme or "").lower()
                except ValueError:
                    next_scheme = ""
                if next_scheme not in ("ws", "wss") or not next_parts.hostname:
                    raise DamnedRedirectError(
                        f"invalid websocket redirect: {location}", url=current_url
                    ) from None
                if current_scheme == "wss" and next_scheme == "ws":
                    raise DamnedRedirectError(
                        "refusing wss -> ws redirect", url=next_url
                    ) from None
                if _ws_origin(current_url) != _ws_origin(next_url):
                    # Cambio de origen: descarta credenciales y cookies explícitas.
                    base_pairs = _drop_headers(
                        base_pairs,
                        "authorization",
                        "proxy-authorization",
                        "cookie",
                        "host",
                    )
                    explicit_cookie = False
                    active_cookies = None
                    for default_name in (
                        "authorization",
                        "proxy-authorization",
                        "cookie",
                        "host",
                    ):
                        if (
                            _has_header(self.headers, default_name)
                            and default_name not in current_omit
                        ):
                            current_omit.append(default_name)
                elif _ws_authority(current_url) != _ws_authority(next_url):
                    base_pairs = _drop_headers(base_pairs, "host")
                current_url = next_url
                current_scheme = next_scheme
                redirects += 1
                continue
            break

        handed_off = False
        try:
            info = self._lib.ws_info(handle)
            raw_headers = info.get("headers") or []
            selected_values = [
                str(value).strip()
                for name, value in raw_headers
                if str(name).lower() == "sec-websocket-protocol"
            ]
            if selected_values:
                selected = selected_values[-1]
                if not selected or "," in selected or selected not in offered:
                    raise DamnedError(
                        f"websocket: server selected unoffered subprotocol {selected!r}",
                        url=current_url,
                        kind="connect",
                    )
            for name, value in raw_headers:
                if str(name).lower() == "set-cookie":
                    self.cookies.set_from_set_cookie(str(value), current_url)

            ws = WebSocket(
                self._lib,
                handle,
                current_url,
                info,
                timeout=request_timeout,
                on_close=self._unregister_websocket,
            )
            handed_off = True
            with self._ws_lock:
                self._websockets.add(ws)
            return ws
        except BaseException:
            if not handed_off:
                try:
                    self._lib.ws_close(handle, 1002, "handshake failed")
                except Exception:
                    pass
                try:
                    self._lib.ws_free(handle)
                except Exception:
                    pass
            raise

    def _unregister_websocket(self, ws: Any) -> None:
        with self._ws_lock:
            self._websockets.discard(ws)

    # -- diagnóstico ------------------------------------------------------
    def diagnose(
        self,
        url: str = DEFAULT_DIAGNOSE_URL,
        *,
        profile: Optional[str] = None,
        timeout: Any = None,
        headers: Any = None,
        baseline: Optional[dict] = None,
    ) -> Diagnosis:
        """Pide un echo de fingerprint y lo compara con la baseline del perfil."""

        target_profile = profile or self.impersonate
        response = self.get(
            url,
            timeout=timeout,
            headers=headers,
            impersonate=profile,
        )
        if response.status_code != 200:
            raise DamnedError(
                f"diagnose: {url} answered HTTP {response.status_code}"
            )
        canonical = str(response.conn_info.get("profile") or "").strip()
        if canonical:
            target_profile = canonical
        try:
            payload = response.json()
        except Exception as exc:
            raise DamnedError(
                f"diagnose: {url} did not return a JSON fingerprint: {exc}"
            ) from exc
        return diagnose_payload(
            payload,
            profile=target_profile,
            url=str(response.url or url),
            baseline=baseline,
        )

    def _handle_for(self, profile: Optional[str]) -> int:
        """Handle nativo para un perfil, o el handle de la sesión."""

        if not profile or str(profile).strip().lower() == self.impersonate.strip().lower():
            if self._handle is None:
                raise DamnedError("session is closed")
            return self._handle
        key = str(profile).strip().lower()
        cached = self._alt_handles.get(key)
        if cached is not None:
            return cached
        config = dict(self._base_config)
        config["profile"] = str(profile)
        handle = self._lib.session_new(config)
        self._alt_handles[key] = handle
        return handle

    def save_cookies(self, path: Any) -> None:
        """Escribe las cookies a un archivo cookies.txt estilo Netscape."""

        self.cookies.save(path)

    def load_cookies(self, path: Any, *, replace: bool = False) -> int:
        """Carga cookies desde un archivo cookies.txt estilo Netscape."""

        return self.cookies.load(path, replace=replace)

    # -- ciclo de vida ------------------------------------------------------
    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with self._ws_lock:
            sockets = list(self._websockets)
            self._websockets.clear()
        for ws in sockets:
            try:
                ws.close(1001, "session closed")
            except Exception:
                pass
        handles = list(self._alt_handles.values())
        self._alt_handles.clear()
        handle, self._handle = self._handle, None
        if handle:
            handles.append(handle)
        for item in handles:
            if item:
                self._lib.session_close(item)

    @property
    def closed(self) -> bool:
        return self._closed

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if self._closed else "open"
        return (
            f"<Session impersonate={self.impersonate!r} proxy={self.proxy!r} "
            f"timeout={self.timeout!r} {state}>"
        )

    def __del__(self) -> None:  # pragma: no cover - best effort cleanup
        try:
            self.close()
        except Exception:
            pass
