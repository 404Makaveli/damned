# Redirecciones, tiempo y streaming

## Redirecciones

Las redirecciones se siguen en Python, no en el motor nativo. Así `response.history` y `response.elapsed` son exactos y cada salto puede actualizar el jar de cookies y las cabeceras de navegación.

```python
with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com/antiguo")
    print(r.url)                    # URL final
    print(len(r.history))           # saltos intermedios
    print(r.elapsed)                # segundos del recorrido completo
    print(r.history[0].status_code)
```

Reglas:

- `301`/`302` con `POST` y `303` pasan a `GET` sin cuerpo.
- `307`/`308` conservan método y cuerpo.
- Una redirección `https` → `http` se rechaza con `DamnedRedirectError`.
- `max_redirects` es 10 por defecto.
- Al cambiar de host se quitan `authorization`, `cookie`, `proxy-authorization` y `host`.
- Cada salto recalcula `referer`, `sec-fetch-site`, `sec-fetch-user` y `origin`.

Los WebSockets siguen las mismas reglas en el handshake (`allow_redirects=`, `max_redirects=`, sin `wss` → `ws`); ver [WebSockets](websockets.md#redirecciones-y-reintentos).

Para no seguir redirecciones:

```python
r = s.get("https://example.com", allow_redirects=False)
```

## Timeouts y cancelación

`timeout=` acepta segundos o `(connect, read)`:

- `connect`: DNS, TCP, proxy, TLS y handshake QUIC.
- `read`: inactividad de la conexión. Se reinicia con cada trozo de subida y con cada lectura del cuerpo.

```python
r = s.get("https://example.com", timeout=(5, 30))
```

`cancel_event` (`threading.Event`) aborta una petición en vuelo con `DamnedCancelled`:

```python
import threading

stop = threading.Event()
r = s.get("https://example.com", cancel_event=stop)
```

## Reintentos

`retries=` reintenta errores `connect` en cualquier método y errores `timeout` solo en métodos idempotentes. `retry_delay=` es la espera base en segundos, multiplicada por el número de intento. Se pueden configurar en la sesión o en la petición.

## Cuerpos grandes

`files=` y `data=<fichero o iterable>` se envían por streaming en trozos de 64 KiB a través de la tubería nativa; el archivo no se carga entero en memoria.

```python
with open("grande.bin", "rb") as fh:
    r = s.post("https://example.com/upload", data=fh)
```

Las fuentes seekable se rebobinan en reintentos y redirecciones 307/308. Una fuente no seekable no se puede reenviar y lanza `DamnedError` en lugar de mandar datos truncados.

## Descargas en streaming

Con `stream=True`, el cuerpo no se lee hasta que lo pides:

```python
with s.get("https://example.com/archivo.zip", stream=True) as r:
    for chunk in r.iter_content(chunk_size=65536):
        handle(chunk)
```

`iter_lines()` entrega líneas sin el salto de línea. Al terminar o cerrar la respuesta se libera el lector nativo.
