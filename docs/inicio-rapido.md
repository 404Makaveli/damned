# Inicio rápido

## Primera petición

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com")
    print(r.status_code)          # 200
    print(r.http_version)         # HTTP/2.0
    print(r.headers["content-type"])
    print(r.text[:200])
```

`Session` es un context manager: al salir cierra conexiones, handles alternativos y WebSockets abiertos.

## Enviar datos

```python
with Session(impersonate="firefox_148", timeout=30) as s:
    # Query string
    r = s.get("https://example.com/search", params={"q": "python", "page": [1, 2]})

    # JSON
    r = s.post("https://example.com/api", json={"hello": "world"})

    # Formulario
    r = s.post("https://example.com/form", data={"a": "1", "b": "2"})

    # Multipart por streaming
    r = s.post(
        "https://example.com/upload",
        files={"doc": ("informe.pdf", pdf_bytes, "application/pdf")},
    )
```

## Async

```python
import asyncio
from damned import AsyncSession

async def main():
    async with AsyncSession(impersonate="safari_27_0") as s:
        r = await s.get("https://example.com")
        print(r.status_code)

asyncio.run(main())
```

`AsyncSession` ejecuta la ABI bloqueante en un executor; cancelar la tarea cancela también la petición nativa.

## Estilo `curl_cffi`

```python
from damned import requests

r = requests.get("https://example.com/", impersonate="firefox_155")
print(r.status_code)
```

Cada llamada crea y cierra su propia sesión. Para reutilizar conexiones, cookies y cache de sesión TLS usa `Session`.

## WebSocket

```python
with Session(impersonate="chrome_155") as s:
    with s.websocket("wss://example.com/socket", subprotocols=["chat"]) as ws:
        ws.send("hola")
        print(ws.recv())
```

## HTTP/3

```python
with Session(impersonate="chrome_155", http_version="3") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version, r.conn_info["alpn"])   # HTTP/3.0 h3
```

Con `http_version="3"` intenta QUIC y cae a TCP si falla. Con `"3only"` no hay fallback. Más en [HTTP/2 y HTTP/3](guias/http3.md).
