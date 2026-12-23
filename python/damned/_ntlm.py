# Copyright 2026 404Makaveli
# Licensed under the Apache License, Version 2.0; ver LICENSE en la raíz del repo.

"""Mensajes NTLMSSP (Type1/Type2/Type3) para NTLM Authentication (MS-NLMP).

Implementa NTLMv2 a mano porque no hay nada de NTLM en la stdlib. El hash de
contraseña NTLM necesita MD4; ``hashlib.new("md4")`` depende del proveedor
OpenSSL del sistema y muchas builds "FIPS"/modernas lo deshabilitan, así que
acá hay un MD4 puro en Python como fallback (RFC 1320; es viejo e inseguro
para cualquier otro uso, pero el protocolo NTLM lo exige).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
from typing import Dict, Optional

__all__ = [
    "md4",
    "md4_digest",
    "ntowfv2",
    "build_negotiate",
    "parse_challenge",
    "build_authenticate",
]


# ---------------------------------------------------------------------
# MD4 (RFC 1320)
# ---------------------------------------------------------------------

_MASK = 0xFFFFFFFF


def _lrot(x: int, c: int) -> int:
    x &= _MASK
    return ((x << c) | (x >> (32 - c))) & _MASK


def _f(x: int, y: int, z: int) -> int:
    return (x & y) | (~x & z)


def _g(x: int, y: int, z: int) -> int:
    return (x & y) | (x & z) | (y & z)


def _h(x: int, y: int, z: int) -> int:
    return x ^ y ^ z


def _ff(a: int, b: int, c: int, d: int, x: int, s: int) -> int:
    return _lrot((a + _f(b, c, d) + x) & _MASK, s)


def _gg(a: int, b: int, c: int, d: int, x: int, s: int) -> int:
    return _lrot((a + _g(b, c, d) + x + 0x5A827999) & _MASK, s)


def _hh(a: int, b: int, c: int, d: int, x: int, s: int) -> int:
    return _lrot((a + _h(b, c, d) + x + 0x6ED9EBA1) & _MASK, s)


def md4(data: bytes) -> bytes:
    """MD4 puro en Python (sin dependencias nativas)."""

    msg = bytearray(data)
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", bytes(msg[off : off + 64]))
        a, b, c, d = a0, b0, c0, d0

        order1 = list(range(16))
        s1 = (3, 7, 11, 19)
        for i in range(0, 16, 4):
            a = _ff(a, b, c, d, x[order1[i]], s1[0])
            d = _ff(d, a, b, c, x[order1[i + 1]], s1[1])
            c = _ff(c, d, a, b, x[order1[i + 2]], s1[2])
            b = _ff(b, c, d, a, x[order1[i + 3]], s1[3])

        order2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        s2 = (3, 5, 9, 13)
        for i in range(0, 16, 4):
            a = _gg(a, b, c, d, x[order2[i]], s2[0])
            d = _gg(d, a, b, c, x[order2[i + 1]], s2[1])
            c = _gg(c, d, a, b, x[order2[i + 2]], s2[2])
            b = _gg(b, c, d, a, x[order2[i + 3]], s2[3])

        order3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        s3 = (3, 9, 11, 15)
        for i in range(0, 16, 4):
            a = _hh(a, b, c, d, x[order3[i]], s3[0])
            d = _hh(d, a, b, c, x[order3[i + 1]], s3[1])
            c = _hh(c, d, a, b, x[order3[i + 2]], s3[2])
            b = _hh(b, c, d, a, x[order3[i + 3]], s3[3])

        a0 = (a0 + a) & _MASK
        b0 = (b0 + b) & _MASK
        c0 = (c0 + c) & _MASK
        d0 = (d0 + d) & _MASK

    return struct.pack("<4I", a0, b0, c0, d0)


def md4_digest(data: bytes) -> bytes:
    """MD4 vía OpenSSL si está disponible, si no el fallback puro de arriba."""

    try:
        hasher = hashlib.new("md4")
        hasher.update(data)
        return hasher.digest()
    except (ValueError, TypeError):
        return md4(data)


# ---------------------------------------------------------------------
# Hashes NTLM
# ---------------------------------------------------------------------


def ntowfv1(password: str) -> bytes:
    return md4_digest(password.encode("utf-16-le"))


def ntowfv2(password: str, username: str, domain: str = "") -> bytes:
    """ResponseKeyNT/LM de NTLMv2: HMAC-MD5(MD4(pass), UPPER(user)+domain)."""

    ntlm_hash = md4_digest(password.encode("utf-16-le"))
    identity = (username.upper() + (domain or "")).encode("utf-16-le")
    return hmac.new(ntlm_hash, identity, hashlib.md5).digest()


# ---------------------------------------------------------------------
# Flags NTLMSSP (MS-NLMP 2.2.2.5), solo los que usamos
# ---------------------------------------------------------------------

NTLMSSP_NEGOTIATE_UNICODE = 0x00000001
NTLMSSP_REQUEST_TARGET = 0x00000004
NTLMSSP_NEGOTIATE_NTLM = 0x00000200
NTLMSSP_NEGOTIATE_ALWAYS_SIGN = 0x00008000
NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NTLMSSP_NEGOTIATE_128 = 0x20000000
NTLMSSP_NEGOTIATE_56 = 0x80000000

_DEFAULT_NEGOTIATE_FLAGS = (
    NTLMSSP_NEGOTIATE_UNICODE
    | NTLMSSP_REQUEST_TARGET
    | NTLMSSP_NEGOTIATE_NTLM
    | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
    | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NTLMSSP_NEGOTIATE_128
    | NTLMSSP_NEGOTIATE_56
)


def build_negotiate(domain: str = "", workstation: str = "") -> bytes:
    """Mensaje Type 1 (negotiate), sin bloque Version."""

    domain_b = (domain or "").encode("ascii", "ignore")
    workstation_b = (workstation or "").encode("ascii", "ignore")

    header = b"NTLMSSP\x00" + struct.pack("<I", 1)
    fixed_len = 32  # sig(8)+type(4)+flags(4)+domainfields(8)+wsfields(8)
    offset = fixed_len
    domain_field = struct.pack("<HHI", len(domain_b), len(domain_b), offset)
    offset += len(domain_b)
    workstation_field = struct.pack("<HHI", len(workstation_b), len(workstation_b), offset)

    return (
        header
        + struct.pack("<I", _DEFAULT_NEGOTIATE_FLAGS)
        + domain_field
        + workstation_field
        + domain_b
        + workstation_b
    )


def parse_challenge(data: bytes) -> Dict[str, object]:
    """Parsea un mensaje Type 2 (challenge) del servidor."""

    if len(data) < 32 or data[:8] != b"NTLMSSP\x00":
        raise ValueError("not an NTLMSSP message")
    msg_type = struct.unpack_from("<I", data, 8)[0]
    if msg_type != 2:
        raise ValueError(f"expected NTLM type 2, got {msg_type}")

    flags = struct.unpack_from("<I", data, 20)[0]
    server_challenge = data[24:32]

    target_info = b""
    if len(data) >= 48:
        ti_len, _ti_maxlen, ti_offset = struct.unpack_from("<HHI", data, 40)
        if ti_len and ti_offset + ti_len <= len(data):
            target_info = data[ti_offset : ti_offset + ti_len]

    return {
        "flags": flags,
        "server_challenge": server_challenge,
        "target_info": target_info,
    }


def build_authenticate(
    type2: bytes,
    username: str,
    password: str,
    domain: str = "",
    workstation: str = "",
    *,
    client_challenge: Optional[bytes] = None,
    timestamp: Optional[bytes] = None,
) -> bytes:
    """Mensaje Type 3 (authenticate) con respuesta NTLMv2.

    ``client_challenge``/``timestamp`` solo existen para poder fijarlos en
    tests; en uso normal se generan solos (nonce aleatorio y hora actual).
    """

    challenge = parse_challenge(type2)
    server_challenge = challenge["server_challenge"]
    target_info = challenge["target_info"]
    assert isinstance(server_challenge, (bytes, bytearray))
    assert isinstance(target_info, (bytes, bytearray))

    response_key_nt = ntowfv2(password, username, domain)
    client_challenge = client_challenge if client_challenge is not None else os.urandom(8)
    if timestamp is None:
        # Intervalos de 100ns desde 1601-01-01 (FILETIME) hasta ahora.
        epoch_diff = 11644473600
        ts_value = int((time.time() + epoch_diff) * 10**7)
        timestamp = struct.pack("<Q", ts_value)

    temp = (
        b"\x01\x01\x00\x00\x00\x00\x00\x00"
        + timestamp
        + client_challenge
        + b"\x00\x00\x00\x00"
        + bytes(target_info)
        + b"\x00\x00\x00\x00"
    )
    nt_proof = hmac.new(response_key_nt, bytes(server_challenge) + temp, hashlib.md5).digest()
    nt_response = nt_proof + temp
    lm_response = b""  # no se manda respuesta LM (obsoleta); NTLMv2 alcanza

    domain_b = (domain or "").encode("utf-16-le")
    user_b = (username or "").encode("utf-16-le")
    workstation_b = (workstation or "").encode("utf-16-le")

    fixed_len = 64  # sig(8)+type(4)+6 campos de 8 bytes + flags(4)
    offset = fixed_len
    domain_field = struct.pack("<HHI", len(domain_b), len(domain_b), offset)
    offset += len(domain_b)
    user_field = struct.pack("<HHI", len(user_b), len(user_b), offset)
    offset += len(user_b)
    workstation_field = struct.pack("<HHI", len(workstation_b), len(workstation_b), offset)
    offset += len(workstation_b)
    lm_field = struct.pack("<HHI", len(lm_response), len(lm_response), offset)
    offset += len(lm_response)
    nt_field = struct.pack("<HHI", len(nt_response), len(nt_response), offset)
    offset += len(nt_response)
    session_key_field = struct.pack("<HHI", 0, 0, offset)

    header = b"NTLMSSP\x00" + struct.pack("<I", 3)
    return (
        header
        + lm_field
        + nt_field
        + domain_field
        + user_field
        + workstation_field
        + session_key_field
        + struct.pack("<I", int(challenge["flags"]))
        + domain_b
        + user_b
        + workstation_b
        + lm_response
        + nt_response
    )
