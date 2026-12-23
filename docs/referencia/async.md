# AsyncSession

`damned.AsyncSession` es la variante asíncrona de `Session`. Ejecuta la ABI bloqueante en un executor y traduce la cancelación de la tarea a la cancelación nativa de la petición.

```python
import asyncio
from damned import AsyncSession

async def main():
    async with AsyncSession(impersonate="safari_27_0") as s:
        r = await s.get("https://example.com")
        print(r.status_code)

asyncio.run(main())
```

## Constructor

Acepta los mismos parámetros que `Session`:

```python
AsyncSession(
    impersonate="chrome_155",
    proxy=None,
    timeout=30.0,
    verify=True,
    headers=None,
    http_version="auto",
    ech=False,
    doh=None,
    ech_config=None,
    **kwargs,
)
```

Propiedades equivalentes: `headers`, `cookies`, `impersonate`, `proxy`, `proxies`, `max_redirects`, `timeout`, `verify`, `ca_cert`, `http_version`, `closed`. `headers` y `cookies` apuntan a los objetos de la sesión interna.

## Métodos asíncronos

| Método | Descripción |
| --- | --- |
| `await request(method, url, **kwargs)` | Petición con las mismas opciones que `Session.request`. |
| `await get(url, **kwargs)` | Atajo `GET`. |
| `await post` / `put` / `patch` / `delete` / `head` / `options` | Atajos por método. |
| `await websocket(url, **kwargs)` | Devuelve un `AsyncWebSocket`. |
| `await diagnose(url=..., **kwargs)` | Igual que `Session.diagnose`. |
| `await save_cookies(path)` | Guarda cookies en Netscape. |
| `await load_cookies(path, *, replace=False)` | Carga cookies; devuelve cuántas. |
| `await close()` | Cierra la sesión. |

## Cancelación

Si cancelas la tarea que espera una petición, el `CancelledError` se propaga y la petición nativa se aborta con `damned_request_cancel`.

```python
task = asyncio.create_task(s.get("https://example.com/lento"))
await asyncio.sleep(0.1)
task.cancel()
```

## WebSockets

```python
async with AsyncSession(impersonate="chrome_155") as s:
    async with await s.websocket("wss://example.com/socket") as ws:
        await ws.send_json({"ping": 1})
        reply = await ws.recv_json()
        async for message in ws:
            ...
```

`AsyncWebSocket` expone los mismos métodos que `WebSocket` en versión `async`, además de `async for`. Ver [WebSocket](websocket.md).
