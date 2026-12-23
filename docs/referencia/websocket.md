# WebSocket

`damned.WebSocket` es el objeto devuelto por `Session.websocket()`. `damned.AsyncWebSocket` es la variante `async` devuelta por `AsyncSession.websocket()`.

## Atributos

| Atributo | Descripción |
| --- | --- |
| `status_code` | Código HTTP del handshake (`101`). |
| `headers` | Cabeceras de la respuesta del handshake (`CaseInsensitiveHeaders`). |
| `raw_headers` | Lista `(nombre, valor)` de cabeceras. |
| `url` | URL del WebSocket. |
| `conn_info` | Información de la conexión TLS. |
| `subprotocol` | Subprotocolo elegido por el servidor, o `None`. |
| `compression` | `True` si se negoció `permessage-deflate`. |
| `extensions` | Lista de extensiones negociadas. |
| `closed` | `True` si el socket está cerrado. |
| `close_code` | Código de cierre, o `None`. |
| `close_reason` | Motivo de cierre. |

## Métodos síncronos

| Método | Descripción |
| --- | --- |
| `send(data)` | Envía texto si `data` es `str` o binario si es bytes-like. |
| `send_text(text)` / `send_bytes(data)` | Envío explícito de texto o bytes. |
| `send_json(value)` | Serializa `value` como JSON y lo envía como texto. |
| `ping(data=b"")` / `pong(data=b"")` | Envía un frame de control. |
| `recv(timeout=None)` | Devuelve el siguiente mensaje completo (`str` o `bytes`). Lanza `WebSocketClosed` al recibir cierre. |
| `recv_frame(timeout=None)` | Devuelve `(opcode, payload)` de una trama. |
| `recv_json(timeout=None)` | Parsea el siguiente mensaje como JSON. |
| `close(code=1000, reason="")` | Envía cierre y libera la conexión. |

Todos los métodos de recepción y envío aceptan `timeout=` en segundos; si se omite usa el timeout de la sesión.

## Iteración y context manager

```python
with s.websocket("wss://example.com/socket") as ws:
    for message in ws:
        print(message)
```

La iteración termina cuando el servidor cierra. `with` cierra el socket al salir.

## AsyncWebSocket

`AsyncWebSocket` ofrece los mismos atributos y métodos en versión `async`:

```python
async with AsyncSession(impersonate="chrome_155") as s:
    async with await s.websocket("wss://example.com/socket") as ws:
        await ws.send("hola")
        print(await ws.recv())
        async for message in ws:
            ...
```

Métodos: `await send`, `send_text`, `send_bytes`, `send_json`, `ping`, `pong`, `recv`, `recv_frame`, `recv_json`, `close`; soporta `async for` y `async with`.

## Constantes de opcode

El paquete exporta `OP_CONT` (`0x0`), `OP_TEXT` (`0x1`), `OP_BINARY` (`0x2`), `OP_CLOSE` (`0x8`), `OP_PING` (`0x9`) y `OP_PONG` (`0xA`) para interpretar `recv_frame()`.

## Errores

- `WebSocketClosed`: cierre del socket (`.code`, `.reason`).
- `DamnedError` o subclases para errores de handshake, TLS, proxy o protocolo.

Los `ping`/`pong` y los mensajes fragmentados se gestionan internamente. El tamaño máximo de un mensaje es 64 MiB.
