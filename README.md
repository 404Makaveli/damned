# D4MN3D

Cliente HTTP en Python que imita a un navegador real: misma huella de red y mismas cabeceras, no solo el `User-Agent`. El paquete se llama `damned`.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com")
    print(r.status_code, r.http_version)
```

El motor nativo se compila una vez y viaja en la rueda. La API Python usa solo la stdlib y `ctypes`; no hace falta Go ni compilador.

Documentación: <https://404Makaveli.github.io/damned/>

## Instalación

```bash
pip install damned
```

Ruedas para Linux (x86_64, aarch64), macOS (x86_64, arm64) y Windows (x64), Python 3.9+.

## Perfiles

```
chrome_155
firefox_144  firefox_147  firefox_148  firefox_153  firefox_154  firefox_155
safari_26_0  safari_26_0_1  safari_27_0  safari_27_2  safari_ios_27_0
```

Alias: `chrome`, `firefox`, `safari`, `ios`, `default`, y formas tipo curl_cffi (`chrome155`, `safari27_2`).

## API

`Session` y `AsyncSession` siguen la API de `requests`: `params`, `data`, `json`, `files`, `auth`, `cookies`, `headers`, `timeout` (segundos o `(connect, read)`), `allow_redirects`, `stream`, `iter_content`, `iter_lines`. Además:

- `impersonate=` por sesión o por petición, `http_version=`, `proxy=` (URL o lista round-robin), `proxies=`, `verify=` (`bool` o ruta a un PEM de CA), `default_headers=False`.
- Redirecciones en Python (`response.history`, `response.elapsed`): 303 → GET, 307/308 conservan método y cuerpo, `https` → `http` se rechaza.
- Cookies con reglas de navegador, `save_cookies()` / `load_cookies()` en formato Netscape.
- `files=` se envía en multipart por streaming (64 KiB); los cuerpos grandes tampoco se cargan enteros en memoria.
- `retries=`, `retry_delay=`, `cancel_event=`, `max_redirects=`.
- `mode=` adapta las cabeceras al tipo de petición (`navigate`/`document` por defecto, `fetch`/`xhr`/`api`, `image`, `script`): `Accept`, `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`, `Priority` y `Cache-Control`/`Upgrade-Insecure-Requests`/`Sec-Fetch-User` según corresponda. Las cabeceras explícitas del usuario siguen ganando.
- `client_hints=` envía Client Hints de alta entropía en perfiles Chromium: `all`, `none` o una lista de tokens (`arch`, `bitness`, `full-version`, `full-version-list`, `model`, `platform-version`, `wow64`, con o sin prefijo `sec-ch-ua-`). Sin argumento se respeta `Accept-CH` recordado por origen; en otros perfiles da error.
- La sesión reutiliza TLS con PSK/tickets entre conexiones nuevas: `r.conn_info["resumed"]` indica si el handshake se reanudó. La cache es por `Session`.
- `ech=True` activa Encrypted Client Hello en perfiles Chrome y Firefox (HTTP/1.1, HTTP/2 y HTTP/3): resuelve el registro HTTPS/SVCB por DoH (`doh=`, por defecto Cloudflare) o usa un `ech_config` explícito (bytes o base64), reintenta con la config que sugiera el servidor y sigue sin ECH si el origen no lo publica o lo rechaza. `r.conn_info["ech"]` confirma que el servidor aceptó ECH. La reanudación TLS (PSK) funciona también con ECH: el PSK viaja cifrado dentro del ClientHelloInner.
- En modo `http_version="auto"`, un `Alt-Svc: h3` del mismo host y puerto hace que las siguientes peticiones al origen usen HTTP/3 con `Alt-Used` (y caigan a TCP si falla). En HTTP/3 los `GET`/`HEAD` sin cuerpo pueden viajar en 0-RTT si el servidor lo acepta.

`from damned import requests` ofrece las funciones de módulo (`get`, `post`, `put`, `patch`, `delete`, `head`, `options`), creando una sesión por llamada como `curl_cffi.requests`.

```python
from damned import requests

r = requests.get("https://example.com/", impersonate="firefox_155")
```

## WebSockets

`Session.websocket()` abre `ws://` y `wss://` con el perfil de la sesión, sus cabeceras, cookies, proxy y timeout:

```python
with Session(impersonate="chrome_155") as s:
    with s.websocket("wss://example.com/socket", subprotocols=["chat"]) as ws:
        ws.send("hola")
        reply = ws.recv()          # str o bytes según la trama
        ws.send_json({"ping": 1})
        data = ws.recv_json()
```

- `origin=` se calcula del destino si no se pasa (`""` lo omite); `subprotocols=` negocia el protocolo y se valida que el servidor elija uno ofrecido.
- `headers=`, `cookies=`, `timeout=`, `proxy=`/`proxies=` (un mapa `https` cubre `wss://`), `impersonate=` y `omit_headers=` funcionan como en `request()`.
- `compression=True` (por defecto) ofrece `permessage-deflate`; si el servidor lo acepta, las tramas se comprimen y se negocian `no_context_takeover` y `*_max_window_bits` (`compression=False` lo desactiva). `ws.compression` y `ws.extensions` exponen lo negociado.
- Los `Set-Cookie` del handshake se guardan en `session.cookies`; al cerrar la sesión se cierran los WebSockets abiertos.
- El handshake sigue redirecciones HTTP (`allow_redirects=True`, `max_redirects=` 10 por defecto; con `allow_redirects=False` lanza `DamnedRedirectError` con `.status` y `.location`) y reintenta una vez los fallos de transporte antes del `101`. No pasa de `wss://` a `ws://` ni reenvía credenciales al cambiar de origen.
- `AsyncSession.websocket()` devuelve un `AsyncWebSocket` con los mismos métodos en `async`.
- Errores: `WebSocketClosed` (`.code`, `.reason`) y los mismos `Damned*` de las peticiones; el cierre del servidor se expone al recibir y `close()` envía cierre limpio.

## HTTP/3

```python
with Session(impersonate="chrome_155", http_version="3") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version, r.conn_info["alpn"])  # HTTP/3.0 h3
```

`http_version="auto"` (defecto) usa TCP (HTTP/2 → HTTP/1.1). `"3"` intenta QUIC y cae a HTTP/2/1.1 por TCP si falla; `"3only"` no hace fallback. Con proxies `socks5://`/`socks5h://` usa UDP ASSOCIATE; con `http://`/`https://`, MASQUE CONNECT-UDP sobre HTTP/2. Si el proxy no ofrece túnel no se manda UDP directo: en `"3"` se reintenta por el mismo proxy y en `"3only"` se devuelve error.

## Diagnóstico

`Session.diagnose()` consulta un endpoint de eco y compara lo que ve el servidor con el baseline del perfil:

```python
with Session(impersonate="chrome_155") as s:
    d = s.diagnose()
    print(d.summary, d.verdict)
    for row in d.critical_differences:
        print(row["path"], row["baseline"], row["actual"])
```

En Chromium algunas filas se marcan `SKIP` porque cambian en cada conexión; el resto se compara.

## Licencia

Apache 2.0 (`LICENSE`, `NOTICE.md`). Sin telemetría.
