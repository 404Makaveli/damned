# WebSockets

`Session.websocket()` y `AsyncSession.websocket()` abren conexiones `ws://` y `wss://` con el perfil de la sesión, sus cabeceras, cookies, proxy y timeout.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    with s.websocket("wss://example.com/socket", subprotocols=["chat"]) as ws:
        ws.send("hola")
        reply = ws.recv()          # str o bytes según la trama
        ws.send_json({"ping": 1})
        data = ws.recv_json()
```

## Parámetros

`websocket(url, *, headers=None, timeout=None, proxy=None, proxies=None, impersonate=None, origin=None, subprotocols=None, cookies=None, omit_headers=None, compression=True, allow_redirects=True, max_redirects=None)`

- `origin=`: por defecto `http(s)://host[:puerto]`; `origin=""` omite la cabecera.
- `subprotocols=`: lista o cadena; se valida que el servidor elija uno ofrecido.
- `header`/`omit_headers=`: cabeceras extra o cabeceras del perfil omitidas.
- `proxy=`/`proxies=`: un mapa `proxies={"https": ...}` cubre también `wss://`.
- `timeout=`: timeout del handshake y de las operaciones.
- `compression=True` (defecto): ofrece `permessage-deflate`.
- `allow_redirects=True` y `max_redirects=` (10 por defecto): comportamiento del handshake ante redirecciones.

## Redirecciones y reintentos

El handshake sigue redirecciones `301`/`302`/`303`/`307`/`308` hasta `max_redirects` (10 por defecto). Cada salto recalcula cookies, proxy y cabeceras de navegación; al cambiar de origen se quitan `authorization`, `cookie`, `proxy-authorization` y `host`. Una redirección `wss://` → `ws://` se rechaza. Con `allow_redirects=False` se lanza `DamnedRedirectError` con `.status` y `.location`.

Si el fallo ocurre en el transporte antes de recibir el `101` (EOF, reset de conexión), se reintenta una vez; los errores TLS, proxy, timeout o de respuesta HTTP no se reintentan.

## Compresión

Con `compression=True` se ofrece `permessage-deflate; client_max_window_bits`. Si el servidor lo acepta, se valida estrictamente la respuesta (RFC 7692: parámetros conocidos, bits 8..15, `server_max_window_bits`/`client_max_window_bits` solo si se ofrecieron) y los mensajes se comprimen con los parámetros negociados (`server_no_context_takeover`, `client_no_context_takeover`, `*_max_window_bits`). La ventana deslizante es de 32 KiB y el límite de 64 MiB se aplica al mensaje descomprimido.

```python
with s.websocket("wss://example.com/ws") as ws:
    print(ws.compression, ws.extensions)
```

`compression=False` desactiva la oferta. Si pasas tu propia cabecera `Sec-WebSocket-Extensions`, no se añade la oferta por defecto.

## Métodos y propiedades

- Envío: `send(data)`, `send_text`, `send_bytes`, `send_json`, `ping`, `pong`.
- Recepción: `recv()` (mensaje completo, `str` o `bytes`), `recv_frame()` (tupla `(opcode, payload)`), `recv_json()`.
- Cierre: `close(code=1000, reason="")` envía cierre limpio. `closed`, `close_code`, `close_reason`.
- Iteración: `for message in ws:` recibe mensajes hasta que el servidor cierre.
- Propiedades: `status_code`, `headers`, `raw_headers`, `url`, `conn_info`, `subprotocol`, `compression`, `extensions`.

Los `Set-Cookie` del handshake se guardan en `session.cookies`. Al cerrar la sesión se cierran los WebSockets abiertos. El handshake sigue redirecciones y reintenta fallos de transporte según se describe arriba.

## Async

```python
from damned import AsyncSession

async with AsyncSession(impersonate="safari_27_0") as s:
    async with await s.websocket("wss://example.com/socket") as ws:
        await ws.send("hola")
        print(await ws.recv())
```

`AsyncWebSocket` expone los mismos métodos en `async` y soporta `async for`.

## Errores

- `WebSocketClosed` (con `.code` y `.reason`) cuando el socket se cierra, propio o del servidor.
- `DamnedRedirectError` si no se siguen redirecciones, si se supera `max_redirects` o si se intenta `wss` → `ws`; en el primer caso expone `status` y `location`.
- `DamnedTLSError`, `DamnedProxyError`, `DamnedConnectError`, `DamnedTimeout` y el resto de `Damned*` en el handshake.

El cierre iniciado por el servidor se expone al recibir la trama de cierre o al iterar. Un mensaje puede ocupar hasta 64 MiB.
