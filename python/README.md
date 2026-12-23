# D4MN3D

Cliente HTTP en Python que imita a un navegador real: misma huella de red y mismas cabeceras, no solo el `User-Agent`. El paquete se importa como `damned`.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com")
    print(r.status_code, r.http_version)       # 200 HTTP/2.0
```

La API sigue la de `requests`. El motor nativo viaja compilado en la rueda; el paquete Python usa solo la stdlib y `ctypes`.

Documentación: <https://404Makaveli.github.io/damned/>

## Instalación

```bash
pip install damned
```

Ruedas para Linux (x86_64, aarch64), macOS (x86_64, arm64) y Windows (x64), Python 3.9+.

El paquete busca la librería en `$DAMNED_LIB`, `python/damned/_lib/` (donde la deja la rueda) y las rutas del sistema.

## Uso

```python
from damned import Session

with Session(impersonate="firefox_148", timeout=30) as s:
    r = s.get("https://example.com/search", params={"q": "python", "page": [1, 2]})
    r = s.post("https://example.com/api", json={"hello": "world"})
    r = s.post("https://example.com/form", data={"a": "1", "b": "2"})
    r = s.post("https://example.com/upload",
               files={"doc": ("informe.pdf", pdf_bytes, "application/pdf")})
```

- `headers=` conserva el orden de inserción. `params`, `data`, `json`, `files`, `auth`, `cookies`, `timeout` (número o `(connect, read)`), `allow_redirects`, `max_redirects`, `stream`, `iter_content`, `iter_lines` y `verify=` (`bool` o ruta a un PEM de CA) funcionan como en `requests`.
- `timeout` es un timeout de inactividad: se reinicia con cada trozo de subida y cada lectura del cuerpo. `cancel_event=` (un `threading.Event`) aborta una petición en curso con `DamnedCancelled`.
- `files=` se lee en trozos de 64 KiB y se envía por streaming; las fuentes seekable se rebobinan en reintentos y redirects 307/308, las no seekable dan error en vez de enviar datos truncados.
- Las redirecciones se siguen en Python, con `response.history` y `response.elapsed`. Reglas de navegador: 303 → GET, 307/308 conservan método y cuerpo, `https` → `http` se rechaza con `DamnedRedirectError`. Al cambiar de host se quitan `authorization` y `cookie`.
- Las cookies usan un jar con reglas de navegador: `session.cookies` es dict-like (`set`, `get`, `get_dict`, `update`, `delete`, `clear`, `to_list`), y `save_cookies()` / `load_cookies()` usan formato Netscape.
- `proxy=` acepta una URL o una lista que rota round-robin; `proxies=` acepta el dict estilo requests. Esquemas: `http`, `https`, `socks5`, `socks5h`.
- `impersonate=` se puede pasar en cada petición. `retries=` y `retry_delay=` reintentan errores de conexión; `default_headers=False` no envía las cabeceras del perfil.
- `mode=` elige el juego de cabeceras según el tipo de petición (`navigate`/`document`, `fetch`/`xhr`/`api`, `image`, `script`). `client_hints=` pide Client Hints de alta entropía en perfiles Chromium (`all`, `none` o tokens como `arch,full-version`); sin argumento se aplica lo aceptado por el origen vía `Accept-CH`. Las cabeceras manuales del usuario tienen prioridad.
- Las conexiones nuevas de una misma sesión reanudan TLS con PSK/tickets; `response.conn_info["resumed"]` dice si se reutilizó la sesión anterior. Cada `Session` tiene su propia cache.
- `ech=True` usa Encrypted Client Hello en perfiles Chrome y Firefox (HTTP/1.1, HTTP/2 y HTTP/3): resuelve el registro HTTPS/SVCB por DoH (`doh=`, por defecto `https://cloudflare-dns.com/dns-query`) o acepta `ech_config=` (bytes o base64). Si el origen no publica ECH o lo rechaza, la petición continúa sin ECH. `response.conn_info["ech"]` indica si se aceptó.
- En modo `auto`, un `Alt-Svc: h3` del mismo host y puerto cambia las siguientes peticiones del origen a HTTP/3 con `Alt-Used` (si falla, vuelve a TCP). En HTTP/3, `GET`/`HEAD` sin cuerpo pueden usar 0-RTT cuando el servidor lo acepta.

Perfiles propios:

```
chrome_155
firefox_144  firefox_147  firefox_148  firefox_153  firefox_154  firefox_155
safari_26_0  safari_26_0_1  safari_27_0  safari_27_2  safari_ios_27_0
```

Alias: `chrome`, `firefox`, `safari`, `ios`, `default`, y formas tipo curl_cffi (`chrome155`, `safari27_2`).

### Estilo curl_cffi

```python
from damned import requests

r = requests.get("https://example.com/", impersonate="chrome")
print(r.status_code)
```

Cada llamada crea y cierra su propia sesión. Para reutilizar conexiones usa `Session`.

### Async

```python
from damned import AsyncSession

async with AsyncSession(impersonate="safari_27_0") as s:
    r = await s.get("https://example.com")
```

`AsyncSession` ejecuta la ABI bloqueante en un executor; al cancelar la tarea se cancela también la petición nativa.

### WebSockets

```python
with Session(impersonate="chrome_155") as s:
    with s.websocket("wss://example.com/socket", subprotocols=["chat"]) as ws:
        ws.send("hola")
        print(ws.recv(), ws.subprotocol, ws.status_code)
```

`Session.websocket()` / `AsyncSession.websocket()` usan `ws://` o `wss://` con las cabeceras, cookies, proxy y timeout de la sesión. Aceptan `headers=`, `origin=` (`""` lo omite), `subprotocols=`, `cookies=`, `proxy=`/`proxies=`, `timeout=`, `impersonate=`, `omit_headers=` y `compression=` (por defecto `True`). Con `compression=True` se ofrece `permessage-deflate` y, si el servidor acepta, se comprimen los mensajes con los parámetros negociados (`server_no_context_takeover`, `client_no_context_takeover`, `*_max_window_bits`); `ws.compression` y `ws.extensions` indican el resultado. Un mapa `proxies={"https": ...}` cubre también `wss://`. El handshake guarda sus cookies en el jar y cerrar la sesión cierra los sockets. Métodos: `send`, `send_text`, `send_bytes`, `send_json`, `ping`, `pong`, `recv`, `recv_frame`, `recv_json`, `close`, más iteración y context managers. Los cierres del servidor lanzan `WebSocketClosed` con `.code` y `.reason`.

### HTTP/3

```python
with Session(impersonate="chrome_155", http_version="3") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version, r.conn_info["alpn"])   # HTTP/3.0 h3

# Solo HTTP/3, sin fallback
with Session(impersonate="firefox_155", http_version="3only") as s:
    r = s.get("https://cloudflare-quic.com/")
```

`auto` (defecto) usa TCP (HTTP/2 → HTTP/1.1). `"3"` intenta QUIC y cae a HTTP/2/1.1 por TCP si falla; `"3only"` no hace fallback. Los proxies `socks5://`/`socks5h://` usan UDP ASSOCIATE y los `http://`/`https://` usan MASQUE CONNECT-UDP sobre HTTP/2. Nunca se manda UDP directo: si el proxy no ofrece túnel, `"3"` reintenta por el mismo proxy y `"3only"` falla con `DamnedProxyError`.

### Autodiagnóstico

```python
with Session(impersonate="chrome_155") as s:
    diag = s.diagnose()
    print(diag.summary, diag.verdict)
    print(diag.to_dict())
```

`diagnose()` compara lo que ve un endpoint de eco con el baseline del perfil. En Chromium algunas filas se marcan `SKIP` porque cambian en cada conexión; el resto se compara. También hay `AsyncSession.diagnose()`.

### Errores

```python
from damned import DamnedError, DamnedTimeout, HTTPError

try:
    r = s.get("https://example.com")
    r.raise_for_status()
except HTTPError as exc:
    print(exc.response.status_code)
except DamnedTimeout:
    ...
```

Excepciones: `DamnedError` (base), `DamnedTimeout`, `DamnedConnectError`, `DamnedTLSError`, `DamnedProxyError`, `DamnedRedirectError`, `DamnedCancelled`, `WebSocketClosed`, `HTTPError`.
