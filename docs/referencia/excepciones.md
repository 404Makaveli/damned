# Excepciones

Todas las excepciones de la librería heredan de `DamnedError`, que expone `.message`, `.url` y `.kind` cuando aplica.

```python
from damned import DamnedError, DamnedTimeout, HTTPError

try:
    r = s.get("https://example.com")
    r.raise_for_status()
except HTTPError as exc:
    print(exc.response.status_code)
except DamnedTimeout:
    ...
except DamnedError as exc:
    print(exc.kind, exc.url)
```

## Jerarquía

| Excepción | Cuándo se lanza |
| --- | --- |
| `DamnedError` | Base de todas; también errores genéricos y de protocolo. |
| `DamnedTimeout` | Se agotó el timeout de conexión o de inactividad. |
| `DamnedConnectError` | Fallo de DNS, TCP o socket. |
| `DamnedTLSError` | Fallo de handshake TLS, certificado o ALPN. |
| `DamnedProxyError` | Fallo del proxy (conexión, autenticación, túnel o falta de CONNECT-UDP). |
| `DamnedRedirectError` | Demasiadas redirecciones, redirección prohibida (`https` → `http`, `wss` → `ws`) o redirección no seguida con `allow_redirects=False`. |
| `DamnedCancelled` | Petición cancelada con `cancel_event` o cancelación de tarea async. |
| `WebSocketClosed` | Socket WebSocket cerrado (tiene `.code` y `.reason`). |
| `HTTPError` | `Response.raise_for_status()` en estados 400–599 (tiene `.response`). |

## `DamnedError`

```python
class DamnedError(Exception):
    message: str
    url: Optional[str]
    kind: Optional[str]
```

Kinds nativos: `redirect`, `too_many_redirects`, `timeout`, `connect`, `tls`, `proxy`, `invalid_url`, `read`, `cancelled`, `unknown`. Con kind `redirect` (redirección no seguida en una petición o WebSocket), `DamnedRedirectError` expone además `.status` y `.location`.

## `HTTPError`

```python
class HTTPError(DamnedError):
    response: Optional[Response]
```

Se lanza solo desde `raise_for_status()`. Un 404 normal no lanza nada hasta que lo pides.

## `WebSocketClosed`

```python
class WebSocketClosed(DamnedError):
    code: int      # por defecto 1005 si no hubo código
    reason: str
```

Se lanza al recibir en `recv()` un cierre enviado por el servidor, o al operar sobre un socket cerrado. En un `for`/`async for` el cierre termina la iteración limpiamente.
