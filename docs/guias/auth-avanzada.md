# Autenticación avanzada: Digest y NTLM

Además de `auth=("user", "pass")` / `auth="user:pass"` (que siempre mandan `Authorization: Basic` de una, como siempre), `damned` trae clases para los esquemas que necesitan ver primero el `401` del servidor con su challenge.

```python
from damned import Session, HTTPDigestAuth, HTTPNtlmAuth

with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com/protegido", auth=HTTPDigestAuth("user", "pass"))
    r = s.get("https://example.com/protegido", auth=HTTPNtlmAuth("DOMINIO\\user", "pass"))
```

`auth=` también se puede pasar por `Session(auth=...)` para que aplique a todas las peticiones de la sesión, o por petición en `s.get(..., auth=...)` (gana sobre el de la sesión).

## Digest Authentication (RFC 7616)

`HTTPDigestAuth(username, password)` no manda nada en el primer intento (no especula con Basic: evitamos mandar un hash o la contraseña a un servidor que ni pidió Basic). Si la respuesta es `401` con:

```
WWW-Authenticate: Digest realm="...", nonce="...", qop="auth", ...
```

`damned` calcula la respuesta Digest y reintenta **una vez** con el `Authorization: Digest ...` correcto. Soporta:

- `algorithm=MD5` (por defecto), `MD5-sess`, `SHA-256` y `SHA-256-sess`.
- `qop=auth` (arma `cnonce`/`nc`, incrementando `nc` en cada llamada del mismo objeto `HTTPDigestAuth`); sin `qop` usa la fórmula legacy de RFC 2069.
- `opaque`, si el servidor lo manda, se devuelve igual en el reintento.

Si el segundo intento también da `401` (credenciales incorrectas, nonce vencido, etc.), `damned` no insiste: devuelve esa respuesta tal cual.

## NTLM

`HTTPNtlmAuth(username, password, domain=None)` acepta `"DOMINIO\\usuario"` como `username` (se separa domain/user solos) o un `domain=` explícito. Es un handshake NTLMv2 de **dos** vueltas sobre 401 sucesivos:

1. Primer `401` con `WWW-Authenticate: NTLM` (vacío) → `damned` responde con el mensaje **Type 1** (negotiate).
2. Segundo `401` con `WWW-Authenticate: NTLM <Type2 en base64>` → `damned` calcula la respuesta NTLMv2 (HMAC-MD5 sobre el challenge del servidor) y responde con el mensaje **Type 3** (authenticate).

```
request 1  ──────────────────────────────▶  401 WWW-Authenticate: NTLM
request 2  (Authorization: NTLM <Type1>) ──▶  401 WWW-Authenticate: NTLM <Type2>
request 3  (Authorization: NTLM <Type3>) ──▶  200
```

NTLMv1 no está implementado (está obsoleto); solo NTLMv2. El hash de contraseña NTLM necesita MD4: si el `hashlib` del sistema no lo trae (pasa en bastantes builds de OpenSSL), `damned` usa un MD4 puro en Python como fallback automático — no hace falta configurar nada.

### Limitación: NTLM está atado a la conexión TCP

A diferencia de Basic/Digest (que son *stateless*, cada request se autentica solo), NTLM negocia una sesión sobre una conexión concreta: el Type 1 y el Type 3 tienen que viajar por la **misma** conexión TCP que vio el Type 2. Con un solo servidor y keep-alive normal esto funciona solo; contra un proxy o un balanceador que reparta cada request a un backend o conexión distinta, el handshake no cierra y el servidor vuelve a pedir Type 1 en cada intento. `damned` no fuerza "pinning" de conexión explícito: hace el mejor esfuerzo reusando el socket normal de la sesión.

## Reintentos y redirecciones

El reintento de Digest/NTLM pasa por el mismo camino de redirecciones, cookies y jar que una petición normal: si el `401` original venía con `Set-Cookie`, se aplica antes de calcular el challenge. `stream=True` desactiva el reintento automático: si estás leyendo el body en streaming, `damned` no intenta reconstruirlo para reintentar.
