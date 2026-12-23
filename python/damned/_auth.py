# Copyright 2026 404Makaveli
# Licensed under the Apache License, Version 2.0; ver LICENSE en la raíz del repo.

"""Esquemas de autenticación para ``Session(auth=...)``.

``auth=("user", "pass")`` o ``auth="user:pass"`` se siguen resolviendo como
siempre (Basic inmediato, ver ``_basic_auth`` en ``session.py``): estas
clases son para los esquemas que necesitan ver un 401 con un challenge antes
de poder calcular el header correcto.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from typing import Optional
from urllib.parse import urlsplit

from . import _ntlm

__all__ = ["AuthBase", "HTTPBasicAuth", "HTTPDigestAuth", "HTTPNtlmAuth"]


class AuthBase:
    """Interfaz duck-typed que ``Session.request()`` reconoce.

    ``max_attempts`` > 0 le dice a la sesión que, si la primera respuesta es
    401, debe llamar a ``challenge_header()`` con cada ``WWW-Authenticate``
    recibido y reintentar con el ``Authorization`` devuelto, hasta
    ``max_attempts`` veces (se corta antes si ``challenge_header`` devuelve
    ``None``).
    """

    max_attempts = 0

    def preemptive_header(self, method: str, url: str) -> Optional[str]:
        """Header ``Authorization`` para el primer intento, o ``None``."""

        return None

    def challenge_header(
        self, www_authenticate: str, method: str, url: str, body: bytes = b""
    ) -> Optional[str]:
        """Header ``Authorization`` para el reintento tras un 401, o ``None``."""

        return None


class HTTPBasicAuth(AuthBase):
    """Igual que pasar ``auth=(user, password)``, como clase explícita."""

    def __init__(self, username: str, password: str) -> None:
        self.username = str(username)
        self.password = str(password)

    def preemptive_header(self, method: str, url: str) -> Optional[str]:
        token = base64.b64encode(
            f"{self.username}:{self.password}".encode("utf-8")
        ).decode("ascii")
        return "Basic " + token


def _parse_challenge_params(value: str, scheme: str) -> Optional[dict]:
    """Parsea los parámetros clave=valor de un WWW-Authenticate de un esquema."""

    text = (value or "").strip()
    if not text:
        return None
    if not text.lower().startswith(scheme.lower()):
        return None
    rest = text[len(scheme) :].strip()
    params: dict = {}
    i, n = 0, len(rest)
    while i < n:
        while i < n and rest[i] in " \t,":
            i += 1
        j = i
        while j < n and rest[j] != "=":
            j += 1
        if j >= n:
            break
        key = rest[i:j].strip().lower()
        j += 1
        if j < n and rest[j] == '"':
            j += 1
            k = j
            while k < n and rest[k] != '"':
                k += 1
            value_part = rest[j:k]
            i = k + 1
        else:
            k = j
            while k < n and rest[k] != ",":
                k += 1
            value_part = rest[j:k].strip()
            i = k
        if key:
            params[key] = value_part
    return params


class HTTPDigestAuth(AuthBase):
    """Digest Authentication (RFC 7616).

    No manda nada en el primer intento (podría mandarse Basic especulativo,
    pero no lo hacemos: evita filtrar la contraseña en claro a un servidor
    que ni siquiera pidió Basic). Al recibir 401 con
    ``WWW-Authenticate: Digest ...`` calcula la respuesta y reintenta UNA
    vez. Soporta ``algorithm=MD5`` (por defecto), ``MD5-sess``, ``SHA-256``
    y ``SHA-256-sess``; con ``qop=auth`` arma ``cnonce``/``nc``, sin ``qop``
    usa la fórmula legacy (RFC 2069).
    """

    max_attempts = 1

    def __init__(self, username: str, password: str) -> None:
        self.username = str(username)
        self.password = str(password)
        self._nonce_count = 0

    def challenge_header(
        self, www_authenticate: str, method: str, url: str, body: bytes = b""
    ) -> Optional[str]:
        params = _parse_challenge_params(www_authenticate, "digest")
        if not params or "realm" not in params or "nonce" not in params:
            return None

        parts = urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query

        algorithm = (params.get("algorithm") or "MD5").upper()
        sess = algorithm.endswith("-SESS")
        base_algo = algorithm[: -len("-SESS")] if sess else algorithm
        digestmod = hashlib.sha256 if base_algo == "SHA-256" else hashlib.md5

        def digest_hex(data: str) -> str:
            return digestmod(data.encode("utf-8")).hexdigest()

        realm = params.get("realm", "")
        nonce = params.get("nonce", "")
        qop_options = [q.strip() for q in params.get("qop", "").split(",") if q.strip()]
        qop = "auth" if "auth" in qop_options else (qop_options[0] if qop_options else "")

        cnonce = uuid.uuid4().hex[:16]
        ha1 = digest_hex(f"{self.username}:{realm}:{self.password}")
        if sess:
            ha1 = digest_hex(f"{ha1}:{nonce}:{cnonce}")

        ha2 = digest_hex(f"{method.upper()}:{path}")

        self._nonce_count += 1
        nc = f"{self._nonce_count:08x}"

        if qop:
            response = digest_hex(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
        else:
            response = digest_hex(f"{ha1}:{nonce}:{ha2}")

        header_parts = [
            f'username="{self.username}"',
            f'realm="{realm}"',
            f'nonce="{nonce}"',
            f'uri="{path}"',
            f'response="{response}"',
        ]
        if "algorithm" in params:
            header_parts.append(f"algorithm={algorithm}")
        if qop:
            header_parts.append(f"qop={qop}")
            header_parts.append(f"nc={nc}")
            header_parts.append(f'cnonce="{cnonce}"')
        if "opaque" in params:
            header_parts.append(f'opaque="{params["opaque"]}"')

        return "Digest " + ", ".join(header_parts)


class HTTPNtlmAuth(AuthBase):
    """NTLM (NTLMv2 únicamente, NTLMv1 está obsoleto).

    Handshake de 2 vueltas sobre 401 sucesivos: el primer 401 trae
    ``WWW-Authenticate: NTLM`` (vacío) y se responde con el mensaje Type1
    (negotiate); el segundo 401 trae ``WWW-Authenticate: NTLM <Type2 en
    base64>`` y se responde con el Type3 (authenticate) calculado con
    NTLMv2.

    Limitación conocida: NTLM está atado a la conexión TCP, no es stateless
    como Basic/Digest. Esto solo completa si los dos reintentos viajan por
    la misma conexión (lo normal con keep-alive a un único host); contra un
    proxy o balanceador que reparta cada request a un backend/conexión
    distinta, el handshake no cierra y el servidor vuelve a pedir Type1.

    ``username`` acepta ``"DOMINIO\\usuario"`` o solo ``"usuario"``
    (``domain=""`` en ese caso), salvo que se pase ``domain=`` explícito.
    """

    max_attempts = 2

    def __init__(self, username: str, password: str, domain: Optional[str] = None) -> None:
        raw = str(username)
        if "\\" in raw:
            auto_domain, raw = raw.split("\\", 1)
        else:
            auto_domain = ""
        self.domain = str(domain) if domain is not None else auto_domain
        self.username = raw
        self.password = str(password)

    def challenge_header(
        self, www_authenticate: str, method: str, url: str, body: bytes = b""
    ) -> Optional[str]:
        text = (www_authenticate or "").strip()
        if not text.lower().startswith("ntlm"):
            return None
        rest = text[len("ntlm") :].strip()
        if not rest:
            message = _ntlm.build_negotiate(self.domain)
            return "NTLM " + base64.b64encode(message).decode("ascii")
        try:
            type2 = base64.b64decode(rest)
        except Exception:
            return None
        try:
            message = _ntlm.build_authenticate(type2, self.username, self.password, self.domain)
        except ValueError:
            return None
        return "NTLM " + base64.b64encode(message).decode("ascii")
