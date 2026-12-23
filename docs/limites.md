# Límites y compatibilidad

Lo que D4MN3D no hace o hace con un alcance concreto:

## HTTP y TLS

- **0-RTT solo en HTTP/3.** En HTTP/3, `GET`/`HEAD` sin cuerpo pueden usar early data si el servidor lo acepta; si lo rechaza, la petición se reintenta sin 0-RTT. En TCP la reanudación TLS es 1-RTT.
- **Alt-Svc solo en modo `auto`** y solo acepta alternativas `h3` del mismo host y mismo puerto que el origen. Las alternativas hacia otro host o puerto se ignoran; `Alt-Svc: clear` y `ma=0` desactivan la entrada. Los modos explícitos `"1.1"`, `"2"` y `"3"` no se cambian por Alt-Svc.
- **ECH** solo aplica a perfiles con extensión ECH (Chrome y Firefox). En otros perfiles se ignora. ECH también usa la cache de reanudación TLS de la sesión: el PSK viaja dentro del ClientHelloInner. Si el servidor rechaza ECH se reintenta con la config de reintento si es válida; si no, se sigue sin ECH.
- **Timeout de conexión en HTTP/2**: el dial de `fhttp2` no recibe el contexto de la petición; ahí se aplica el timeout de conexión de la sesión. El timeout de lectura sí es por petición.
- **`timeout` es de inactividad**, no una duración máxima total: una descarga lenta pero que sigue recibiendo datos no expira.
- **Descompresión**: `gzip`, `deflate`, `br` y `zstd` según el `Accept-Encoding` del perfil.

## Cabeceras y perfiles

- **Client Hints de alta entropía** solo en perfiles Chromium. En Firefox, Safari o iOS un valor distinto de `none` (o vacío) da error. `client_hints="none"` los desactiva.
- **Modos de petición** (`mode=`): `navigate`/`document`, `fetch`/`xhr`/`api`, `image` y `script`. Las cabeceras explícitas del usuario siempre ganan.
- **Sin actualización automática de perfiles**: los perfiles son un catálogo propio del proyecto y no se descargan de ningún servicio.

## Redes y proxies

- **HTTP/3 con proxy** depende de que el proxy ofrezca túnel:
  - SOCKS5 (`socks5://`/`socks5h://`) debe aceptar `UDP ASSOCIATE`.
  - HTTP/HTTPS debe anunciar `SETTINGS_ENABLE_CONNECT_PROTOCOL` y soportar MASQUE CONNECT-UDP sobre HTTP/2.
  - Nunca se abre UDP directo cuando hay proxy. Si el túnel no está disponible, `"3only"` falla con `DamnedProxyError` y `"3"` cae a HTTP/2/HTTP/1.1 por el mismo proxy.
- `"3"` y `"3only"` aplican a URLs `https`; `http://` no usa QUIC.

## WebSockets

- El handshake es HTTP/1.1 con ALPN `http/1.1` (no hay WebSocket sobre HTTP/2 extendido).
- El handshake sigue redirecciones `301`/`302`/`303`/`307`/`308` hasta `max_redirects` (10 por defecto) y reintenta una vez fallos de transporte antes del `101`; TLS, proxy, timeout y errores HTTP no se reintentan. No permite `wss` → `ws` ni reenvía credenciales al cambiar de origen.
- Tamaño máximo de mensaje: 64 MiB (descomprimido si hay compresión).
- `wss://` usa TLS con la huella del perfil; `ws://` no lleva TLS.

## Motor y plataformas

- La API Python usa solo la stdlib y `ctypes`. El motor nativo viaja compilado en la rueda para Linux (x86_64, aarch64), macOS (x86_64, arm64) y Windows (x64).
- Python 3.9+.
- Sin telemetría.
