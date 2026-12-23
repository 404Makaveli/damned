# D4MN3D

Cliente HTTP en Python que imita a un navegador real: misma huella de red y mismas cabeceras, no solo el `User-Agent`. El paquete se llama `damned`.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com")
    print(r.status_code, r.http_version)
```

El motor nativo se compila una vez y viaja en la rueda. La API Python usa solo la stdlib y `ctypes`; no hace falta Go ni compilador en tiempo de ejecución.

## Qué incluye

- **Perfiles propios** de Chrome, Firefox y Safari (escritorio, macOS, iOS) con ClientHello, ajustes HTTP/2, pseudo-cabeceras y orden de cabeceras de cada uno.
- **API estilo `requests`**: `Session`, `AsyncSession` y `damned.requests` con `params`, `data`, `json`, `files`, `auth`, `cookies`, `headers` y `timeout`.
- **Cabeceras por tipo de petición** con `mode=` y **Client Hints** de alta entropía en Chromium.
- **HTTP/2 y HTTP/3**: `http_version="auto"`, `"3"` o `"3only"`, con Alt-Svc, `Alt-Used` y proxies SOCKS5 UDP / MASQUE.
- **TLS realista**: reanudación por PSK/tickets y Encrypted Client Hello (`ech=True`) en HTTP/1.1, HTTP/2, HTTP/3 y WebSocket seguro.
- **WebSockets** `ws://` y `wss://` con `permessage-deflate`, subprotocolos, cookies y proxy.
- **Cookies de navegador** con reglas RFC 6265bis, Public Suffix List y persistencia Netscape.
- **Sin telemetría.**

## Siguientes pasos

- [Instalación](instalacion.md)
- [Inicio rápido](inicio-rapido.md)
- [Sesiones y peticiones](guias/sesiones.md)
- [HTTP/3](guias/http3.md)
- [Referencia de Session](referencia/session.md)

## Enlaces

- [Repositorio en GitHub](https://github.com/404Makaveli/damned)
- [Paquete en PyPI](https://pypi.org/project/damned/)
- [Licencia Apache 2.0](https://github.com/404Makaveli/damned/blob/master/LICENSE)
