"""Cookie jar al estilo navegador (RFC 6265bis) con una lista de sufijos públicos incluida."""

from __future__ import annotations

import gzip
import ipaddress
import os
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

__all__ = [
    "CookieJar",
    "ParsedSetCookie",
    "parse_set_cookie",
    "parse_cookie_date",
    "registrable_domain",
]

_SEPARATORS = re.compile(r'[\x00-\x20\x7f()<>@,;:\\"/\[\]?={}]')
_YEAR_RE = re.compile(r"^(\d{2,4})(?:\D.*)?$")
_DAY_RE = re.compile(r"^(\d{1,2})(?:\D.*)?$")
_TIME_RE = re.compile(r"^(\d{1,2}):(\d{1,2}):(\d{1,2})(?:\D.*)?$")
_DATE_DELIM = re.compile(r"[\x09\x20-\x2f\x3b-\x40\x5b-\x60\x7b-\x7e]+")
_MONTHS = (
    "jan", "feb", "mar", "apr", "may", "jun",
    "jul", "aug", "sep", "oct", "nov", "dec",
)
_MAX_AGE_RE = re.compile(r"^-?\d+$")

#: Hosts tratados como contexto seguro aunque sea HTTP plano.
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_MAX_COOKIES = 3000
_MAX_COOKIES_PER_DOMAIN = 180


# fechas (RFC 6265 §5.1.1)
def parse_cookie_date(value: str) -> Optional[float]:
    """Parsea una fecha de cookie a un timestamp UTC."""

    if not value:
        return None
    found_time = found_day = found_month = found_year = None

    for token in _DATE_DELIM.split(value):
        if not token:
            continue
        if found_time is None:
            match = _TIME_RE.match(token)
            if match:
                found_time = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
                continue
        if found_day is None:
            match = _DAY_RE.match(token)
            if match:
                found_day = int(match.group(1))
                continue
        if found_month is None:
            prefix = token[:3].lower()
            if prefix in _MONTHS:
                found_month = _MONTHS.index(prefix) + 1
                continue
        if found_year is None:
            match = _YEAR_RE.match(token)
            if match:
                year = int(match.group(1))
                if 70 <= year <= 99:
                    year += 1900
                elif 0 <= year <= 69:
                    year += 2000
                found_year = year
                continue

    if None in (found_time, found_day, found_month, found_year):
        return None

    hour, minute, second = found_time  # type: ignore[misc]
    try:
        parsed = datetime(  # type: ignore[arg-type]
            found_year, found_month, found_day, hour, minute, second,
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    return parsed.timestamp()


# lista de sufijos públicos
class _PublicSuffixList:
    _instance: Optional["_PublicSuffixList"] = None
    _lock = threading.Lock()

    def __init__(self) -> None:
        self.rules: set[str] = set()
        self.wildcards: set[str] = set()
        self.exceptions: set[str] = set()
        path = Path(__file__).with_name("_data") / "public_suffix_list.dat.gz"
        try:
            with gzip.open(path, "rt", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("//"):
                        continue
                    if line.startswith("!"):
                        self.exceptions.add(line[1:].lower())
                    elif line.startswith("*."):
                        self.wildcards.add(line[2:].lower())
                    else:
                        self.rules.add(line.lower())
        except OSError:
            # Sin el archivo de datos, trata los dominios de una sola etiqueta como sufijos.
            pass

    @classmethod
    def get(cls) -> "_PublicSuffixList":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def is_public_suffix(self, domain: str) -> bool:
        domain = _ascii_domain(domain.strip("."))
        if not domain:
            return True
        if "." not in domain:
            return True
        labels = domain.split(".")
        # Las reglas de excepción ganan: !www.ck significa que www.ck es registrable.
        for i in range(len(labels)):
            if ".".join(labels[i:]) in self.exceptions:
                return False

        matched = 0
        for i in range(len(labels)):
            candidate = ".".join(labels[i:])
            if candidate in self.rules:
                matched = max(matched, len(labels) - i)
            if i + 1 < len(labels) and ".".join(labels[i + 1:]) in self.wildcards:
                matched = max(matched, len(labels) - i)
        return matched == len(labels)


def _ascii_domain(domain: str) -> str:
    if not domain or all(ord(ch) < 128 for ch in domain):
        return domain
    try:
        return domain.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return domain


def registrable_domain(host: str) -> str:
    """Devuelve el dominio registrable (eTLD+1) de un host."""

    host = _ascii_domain((host or "").strip(".").lower())
    if not host or "." not in host or _is_ip(host):
        return host
    labels = host.split(".")
    psl = _PublicSuffixList.get()
    suffix_len = 1
    for i in range(len(labels)):
        suffix = ".".join(labels[i:])
        if psl.is_public_suffix(suffix):
            suffix_len = max(suffix_len, len(labels) - i)
    if suffix_len >= len(labels):
        return host
    return ".".join(labels[-(suffix_len + 1):])


# parseo de Set-Cookie
@dataclass
class ParsedSetCookie:
    name: str
    value: str
    expires: Optional[float] = None
    max_age: Optional[int] = None
    domain: Optional[str] = None
    path: Optional[str] = None
    secure: bool = False
    http_only: bool = False
    same_site: Optional[str] = None
    partitioned: bool = False


def parse_set_cookie(header_value: str) -> Optional[ParsedSetCookie]:
    """Parsea el valor de un header Set-Cookie."""

    if not header_value:
        return None
    # Un Set-Cookie es una sola línea de header; nunca dejar pasar CR/LF.
    text = header_value.replace("\r", "").replace("\n", "")
    head, _, attributes = text.partition(";")
    name, sep, value = head.partition("=")
    if not sep:
        return None
    name = name.strip()
    value = value.strip()
    if not name or _SEPARATORS.search(name):
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return None

    parsed = ParsedSetCookie(name=name, value=value)
    for part in attributes.split(";"):
        if not part.strip():
            continue
        key, eq, raw = part.partition("=")
        key = key.strip().lower()
        val = raw.strip() if eq else ""
        if key == "expires":
            timestamp = parse_cookie_date(val)
            if timestamp is not None:
                parsed.expires = timestamp
        elif key == "max-age":
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            if _MAX_AGE_RE.match(val):
                parsed.max_age = int(val)
        elif key == "domain":
            dom = val.strip()
            if dom.endswith("."):
                dom = dom[:-1]
            dom = dom.lstrip(".").lower()
            if dom:
                parsed.domain = dom
        elif key == "path":
            if val.startswith("/"):
                parsed.path = val
        elif key == "secure":
            parsed.secure = True
        elif key == "httponly":
            parsed.http_only = True
        elif key == "samesite":
            lowered = val.lower()
            if lowered in ("lax", "strict", "none"):
                parsed.same_site = lowered
        elif key == "partitioned":
            parsed.partitioned = True
    return parsed


# helpers de URL
def _url_parts(url: str) -> Tuple[str, str, str]:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    path = parts.path or "/"
    return host, path, (parts.scheme or "").lower()


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_secure_context(scheme: str, host: str) -> bool:
    return scheme in ("https", "wss") or host in _LOCAL_HOSTS


def _default_path(path: str) -> str:
    if not path or not path.startswith("/"):
        return "/"
    index = path.rfind("/")
    if index <= 0:
        return "/"
    return path[:index]


def _domain_matches(host: str, domain: str) -> bool:
    if not domain:
        return True
    host = host.lower()
    domain = domain.lower()
    return host == domain or host.endswith("." + domain)


def _path_matches(request_path: str, cookie_path: str) -> bool:
    if not request_path:
        request_path = "/"
    if request_path == cookie_path:
        return True
    if not request_path.startswith(cookie_path):
        return False
    if cookie_path.endswith("/"):
        return True
    return len(request_path) > len(cookie_path) and request_path[len(cookie_path)] == "/"


# CookieJar
class CookieJar:
    """Cookie jar thread-safe con acceso tipo dict."""

    def __init__(
        self,
        max_cookies: int = _MAX_COOKIES,
        max_per_domain: int = _MAX_COOKIES_PER_DOMAIN,
    ) -> None:
        self._cookies: List[Dict[str, Any]] = []
        self._seq = 0
        self._clock = 0
        self._max = max(1, int(max_cookies))
        self._max_per_domain = max(1, int(max_per_domain))
        self._lock = threading.RLock()

    # -- internos -------------------------------------------------------
    def _tick(self) -> int:
        with self._lock:
            self._clock += 1
            return self._clock

    def _paper(self, now: float) -> None:
        self._cookies = [
            cookie
            for cookie in self._cookies
            if cookie["expires"] is None or cookie["expires"] > now
        ]

    def _find(self, name: str, domain: str, path: str) -> Optional[Dict[str, Any]]:
        for cookie in self._cookies:
            if (
                cookie["name"] == name
                and cookie["domain"] == domain
                and cookie["path"] == path
            ):
                return cookie
        return None

    def _store(self, record: Dict[str, Any], existing: Optional[Dict[str, Any]]) -> None:
        if existing is not None:
            # Mantiene el tiempo de creación original al reemplazar (RFC 6265 5.3).
            record["seq"] = existing["seq"]
            record["created"] = existing["created"]
            self._cookies[self._cookies.index(existing)] = record
        else:
            self._seq += 1
            record["seq"] = self._seq
            self._cookies.append(record)

        record["last_access"] = self._tick()
        self._paper(time.time())
        while True:
            same_domain = [
                c for c in self._cookies
                if c["domain"] == record["domain"]
                and c["host_only"] == record["host_only"]
            ]
            if len(same_domain) <= self._max_per_domain:
                break
            victim = min(same_domain, key=lambda c: (c["last_access"], c["seq"]))
            if victim is record:
                break
            self._cookies.remove(victim)
        while len(self._cookies) > self._max:
            victim = min(self._cookies, key=lambda c: (c["last_access"], c["seq"]))
            if victim is record:
                break
            self._cookies.remove(victim)

    # -- ingesta --------------------------------------------------------
    def set_from_set_cookie(self, header_value: str, request_url: str) -> bool:
        """Aplica un header Set-Cookie desde request_url; True si se aceptó."""

        parsed = parse_set_cookie(header_value)
        if parsed is None:
            return False
        try:
            host, url_path, scheme = _url_parts(request_url)
        except ValueError:
            return False
        if not host:
            return False
        now = time.time()

        expires: Optional[float] = None
        if parsed.max_age is not None:
            expires = now + parsed.max_age if parsed.max_age > 0 else 0.0
        elif parsed.expires is not None:
            expires = parsed.expires

        secure_context = _is_secure_context(scheme, host)

        # Prefijos de nombre de cookie (RFC 6265bis 4.1.3).
        if parsed.name.startswith("__Secure-") or parsed.name.startswith("__Host-"):
            if not parsed.secure or not secure_context:
                return False
        if parsed.name.startswith("__Host-"):
            if parsed.domain is not None or parsed.path != "/":
                return False

        # Las cookies secure requieren un origen seguro.
        if parsed.secure and not secure_context:
            return False

        host_is_ip = _is_ip(host)
        if parsed.domain is None or host_is_ip:
            if host_is_ip and parsed.domain is not None and parsed.domain != host:
                return False
            domain, host_only = host, True
        else:
            domain = parsed.domain
            if not _domain_matches(host, domain):
                return False
            if domain != host and _PublicSuffixList.get().is_public_suffix(domain):
                return False
            host_only = False

        path = parsed.path if parsed.path else _default_path(url_path)

        record = {
            "name": parsed.name,
            "value": parsed.value,
            "domain": domain,
            "path": path,
            "host_only": host_only,
            "secure": parsed.secure,
            "http_only": parsed.http_only,
            "same_site": parsed.same_site,
            "expires": expires,
            "created": now,
            "seq": 0,
            "last_access": 0,
        }

        with self._lock:
            existing = self._find(parsed.name, domain, path)
            if expires is not None and expires <= now:
                if existing is not None:
                    self._cookies.remove(existing)
                return True
            self._store(record, existing)
        return True

    # -- salida -----------------------------------------------------------
    def pairs_for(self, url: str) -> List[Tuple[str, str]]:
        """Pares ``(name, value)`` que coinciden con ``url``, en orden de wire."""

        if not self._cookies:  # caso común: nada que mandar, sin parsear la URL
            return []
        try:
            host, path, scheme = _url_parts(url)
        except ValueError:
            return []
        if not host:
            return []
        secure_context = _is_secure_context(scheme, host)
        host_is_ip = _is_ip(host)
        now = time.time()

        with self._lock:
            self._paper(now)
            matches: List[Dict[str, Any]] = []
            for cookie in self._cookies:
                domain = cookie["domain"]
                if domain:
                    if cookie["host_only"]:
                        if host != domain:
                            continue
                    elif host_is_ip or not _domain_matches(host, domain):
                        continue
                if not _path_matches(path, cookie["path"]):
                    continue
                if cookie["secure"] and not secure_context:
                    continue
                matches.append(cookie)
            # Primero el path más largo, después el orden de creación.
            matches.sort(key=lambda c: (-len(c["path"]), c["seq"]))
            for cookie in matches:
                cookie["last_access"] = self._tick()
            return [(cookie["name"], cookie["value"]) for cookie in matches]

    def header_for(self, url: str) -> str:
        return "; ".join(f"{name}={value}" for name, value in self.pairs_for(url))

    # -- API pública (tipo dict, compatible con curl_cffi) -----------------
    def set(
        self,
        name: str,
        value: Any,
        domain: str = "",
        path: str = "/",
        secure: bool = False,
        expires: Any = None,
        http_only: bool = False,
        same_site: Optional[str] = None,
        host_only: Optional[bool] = None,
    ) -> None:
        """Guarda una cookie; un punto inicial en domain la hace válida para subdominios."""

        name = str(name)
        if not name or _SEPARATORS.search(name):
            raise ValueError(f"invalid cookie name: {name!r}")
        value = str(value)
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            raise ValueError("cookie value contains control characters")

        raw_domain = (domain or "").strip().lower()
        domain_cookie = raw_domain.startswith(".")
        clean_domain = raw_domain.strip(".").lower()
        if host_only is None:
            host_only = bool(clean_domain) and not domain_cookie
        path = path or "/"
        if not path.startswith("/"):
            path = "/" + path

        expiry: Optional[float] = None
        if expires is not None:
            if hasattr(expires, "timestamp"):
                expiry = float(expires.timestamp())  # type: ignore[union-attr]
            else:
                expiry = float(expires)

        now = time.time()
        record = {
            "name": name,
            "value": value,
            "domain": clean_domain,
            "path": path,
            "host_only": bool(host_only),
            "secure": bool(secure),
            "http_only": bool(http_only),
            "same_site": same_site,
            "expires": expiry,
            "created": now,
            "seq": 0,
            "last_access": 0,
        }
        with self._lock:
            existing = self._find(name, clean_domain, path)
            if expiry is not None and expiry <= now:
                if existing is not None:
                    self._cookies.remove(existing)
                return
            self._store(record, existing)

    def update(self, cookies: Any = None) -> None:
        if cookies is None:
            return
        if isinstance(cookies, CookieJar):
            for record in cookies.to_list():
                self.set(
                    record["name"],
                    record["value"],
                    domain=("." if not record["host_only"] else "") + record["domain"]
                    if record["domain"] else "",
                    path=record["path"],
                    secure=record["secure"],
                    expires=record["expires"],
                    http_only=record["http_only"],
                    same_site=record["same_site"],
                    host_only=record["host_only"],
                )
            return
        if isinstance(cookies, Mapping):
            for name, value in cookies.items():
                self.set(name, value)
            return
        for name, value in cookies:
            self.set(name, value)

    def delete(self, name: str, domain: Optional[str] = None, path: Optional[str] = None) -> None:
        name = str(name)
        wanted_domain = domain.strip(".").lower() if domain else None
        with self._lock:
            self._cookies = [
                cookie
                for cookie in self._cookies
                if not (
                    cookie["name"] == name
                    and (wanted_domain is None or cookie["domain"] == wanted_domain)
                    and (path is None or cookie["path"] == path)
                )
            ]

    def clear(self, domain: Optional[str] = None, path: Optional[str] = None) -> None:
        if domain is None and path is None:
            with self._lock:
                self._cookies.clear()
            return
        wanted_domain = domain.strip(".").lower() if domain else None
        with self._lock:
            self._cookies = [
                cookie
                for cookie in self._cookies
                if not (
                    (wanted_domain is None or cookie["domain"] == wanted_domain)
                    and (path is None or cookie["path"] == path)
                )
            ]

    def get(
        self,
        name: str,
        default: Any = None,
        domain: Optional[str] = None,
        path: Optional[str] = None,
    ) -> Any:
        wanted_domain = domain.strip(".").lower() if domain else None
        with self._lock:
            for cookie in self._cookies:
                if (
                    cookie["name"] == name
                    and (wanted_domain is None or cookie["domain"] == wanted_domain)
                    and (path is None or cookie["path"] == path)
                ):
                    return cookie["value"]
        return default

    def get_dict(
        self, domain: Optional[str] = None, path: Optional[str] = None
    ) -> Dict[str, str]:
        wanted_domain = domain.strip(".").lower() if domain else None
        out: Dict[str, str] = {}
        with self._lock:
            for cookie in self._cookies:
                if (
                    (wanted_domain is None or cookie["domain"] == wanted_domain)
                    and (path is None or cookie["path"] == path)
                ):
                    out[cookie["name"]] = cookie["value"]
        return out

    def as_dict(self) -> Dict[str, str]:
        return self.get_dict()

    def to_list(self) -> List[Dict[str, Any]]:
        """Devuelve copias de todos los registros de cookies guardados."""

        with self._lock:
            return [dict(cookie) for cookie in self._cookies]

    # -- persistencia (Netscape cookies.txt) ----------------------------
    def save(self, path: Any) -> None:
        """Escribe el jar en formato Netscape cookies.txt."""

        now = time.time()
        with self._lock:
            self._paper(now)
            records = sorted(
                self._cookies,
                key=lambda c: (c["domain"], c["path"], c["name"]),
            )
            lines = [
                "# Netscape HTTP Cookie File",
                "# https://curl.se/docs/http-cookies.html",
                "# This file was generated by damned! Edit at your own risk.",
                "",
            ]
            for cookie in records:
                domain = cookie["domain"]
                if not domain:
                    # Las cookies de sesión no tienen valor en la columna de host.
                    domain_text = ""
                else:
                    domain_text = domain if cookie["host_only"] else "." + domain
                include_sub = "FALSE" if cookie["host_only"] else "TRUE"
                expires = cookie["expires"]
                expires_text = "0" if expires is None else str(int(expires))
                prefix = "#HttpOnly_" if cookie["http_only"] else ""
                row = [
                    domain_text,
                    include_sub,
                    cookie["path"] or "/",
                    "TRUE" if cookie["secure"] else "FALSE",
                    expires_text,
                    cookie["name"],
                    cookie["value"],
                ]
                lines.append(
                    prefix + "\t".join(part.replace("\t", " ").replace("\n", " ") for part in row)
                )
        target = Path(os.fspath(path))
        if target.parent and str(target.parent) not in ("", "."):
            target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def load(self, path: Any, *, replace: bool = False) -> int:
        """Carga cookies desde un archivo Netscape cookies.txt; devuelve la cantidad."""

        target = Path(os.fspath(path))
        raw = target.read_text(encoding="utf-8", errors="replace")
        if replace:
            self.clear()
        now = time.time()
        loaded = 0
        for line in raw.splitlines():
            line = line.strip("\r\n")
            if not line.strip():
                continue
            http_only = False
            if line.startswith("#HttpOnly_"):
                http_only = True
                line = line[len("#HttpOnly_"):]
            elif line.lstrip().startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 7:
                parts = line.split()
                if len(parts) < 6:
                    continue
                if len(parts) > 7:
                    parts = parts[:6] + [" ".join(parts[6:])]
                if len(parts) == 6:
                    parts.append("")
            domain_raw, include_raw, path_raw, secure_raw, expires_raw, name, value = parts
            domain_raw = domain_raw.strip()
            name = name.strip()
            if not name:
                continue
            domain_cookie = domain_raw.startswith(".")
            clean_domain = domain_raw.strip(".").lower()
            include_subdomains = include_raw.strip().upper() == "TRUE" or domain_cookie
            host_only = not include_subdomains
            try:
                expires_val = float(expires_raw.strip() or 0)
            except ValueError:
                expires_val = 0.0
            expires: Optional[float] = None
            if expires_val > 0:
                if expires_val <= now:
                    continue
                expires = expires_val
            secure = secure_raw.strip().upper() == "TRUE"
            self.set(
                name,
                value,
                domain=clean_domain,
                path=path_raw.strip() or "/",
                secure=secure,
                expires=expires,
                http_only=http_only,
                host_only=host_only,
            )
            loaded += 1
        return loaded

    def names(self) -> List[str]:
        with self._lock:
            seen: set[str] = set()
            out: List[str] = []
            for cookie in self._cookies:
                if cookie["name"] not in seen:
                    seen.add(cookie["name"])
                    out.append(cookie["name"])
            return out

    def keys(self) -> List[str]:
        return self.names()

    def values(self) -> List[Any]:
        return [self[name] for name in self.names()]

    def items(self) -> List[Tuple[str, Any]]:
        return [(name, self[name]) for name in self.names()]

    def __getitem__(self, name: str) -> Any:
        value = self.get(name)
        if value is None:
            raise KeyError(name)
        return value

    def __setitem__(self, name: str, value: Any) -> None:
        self.set(name, value)

    def __delitem__(self, name: str) -> None:
        if self.get(name) is None:
            raise KeyError(name)
        self.delete(name)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.get(name) is not None

    def __iter__(self) -> Iterator[str]:
        return iter(self.names())

    def __len__(self) -> int:
        return len(self._cookies)

    def __bool__(self) -> bool:
        return bool(self._cookies)

    def __repr__(self) -> str:
        return f"CookieJar({self.get_dict()!r})"
