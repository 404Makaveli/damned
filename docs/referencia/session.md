# Session

`damned.Session` es una sesión HTTP síncrona con un perfil de navegador, pool de conexiones, jar de cookies y caches propios.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com")
```

## Constructor

```python
Session(
    impersonate="chrome_155",
    proxy=None,
    timeout=30.0,
    verify=True,
    headers=None,
    http_version="auto",
    default_headers=True,
    ech=False,
    doh=None,
    ech_config=None,
    **kwargs,
)
```

| Parámetro | Tipo | Descripción |
| --- | --- | --- |
| `impersonate` | `str` | Perfil o alias. Por defecto `chrome_155`. |
| `proxy` | `str` o lista | URL de proxy o lista con rotación round-robin. |
| `timeout` | número o tupla | Segundos de inactividad, o `(connect, read)`. |
| `verify` | `bool` o ruta | Validar TLS, desactivarlo o usar un PEM de CA. |
| `headers` | dict o pares | Cabeceras de sesión; se fusionan bajo las de cada petición. |
| `http_version` | `str` | `auto`, `1.1`, `2`, `3` o `3only` (y alias). |
| `default_headers` | `bool` | `False` omite las cabeceras por defecto del perfil. |
| `ech` | `bool` | Activa Encrypted Client Hello en perfiles compatibles. |
| `doh` | `str` | Endpoint DoH `https://` para resolver ECH. Por defecto Cloudflare. |
| `ech_config` | bytes o base64 | `ECHConfigList` explícita; evita la consulta DoH. |

Argumentos adicionales (`kwargs`):

| Parámetro | Descripción |
| --- | --- |
| `proxies` | Mapa por esquema estilo `requests`. |
| `cookies` | Cookies iniciales para el jar. |
| `connect_timeout` | Timeout de conexión en segundos si no se pasa tupla en `timeout`. |
| `max_redirects` | Máximo de redirecciones (10 por defecto). |
| `retries` / `retry_delay` | Reintentos y espera base. |
| `header_order` | Orden de cabeceras personalizado. |
| `alpn` | Lista ALPN explícita. |
| `ja3` | JA3 crudo que sustituye al perfil. |
| `proxy_failover` | `False` desactiva el health-check de proxies (por defecto `True`). |
| `proxy_cooldown` | Segundos que un proxy fallido permanece en cooldown (60 por defecto). |
| `proxy_fail_threshold` | Fallos consecutivos de proxy antes de activarlo en cooldown (2 por defecto). |

## Propiedades

`impersonate`, `proxy`, `proxies` (si se pasó), `max_redirects`, `timeout`, `verify`, `ca_cert`, `http_version`, `closed`, `headers`, `cookies`.

`headers` y `cookies` son mutables y compartidos por las peticiones de la sesión.

## Métodos

### `request(method, url, **kwargs)`

```python
Session.request(
    method,
    url,
    headers=None,
    params=None,
    data=None,
    json=None,
    content=None,
    timeout=None,
    allow_redirects=True,
    stream=False,
    proxy=None,
    proxies=None,
    auth=None,
    cookies=None,
    files=None,
    retries=None,
    retry_delay=None,
    max_redirects=None,
    referer=None,
    impersonate=None,
    mode=None,
    client_hints=None,
    cancel_event=None,
    **kwargs,
)
```

Devuelve un `Response`. `http_version=` se puede pasar en `kwargs` para esa petición. Detalles de cada opción en [Sesiones y peticiones](../guias/sesiones.md).

Atajos: `get(url, **kwargs)`, `post`, `put`, `patch`, `delete`, `head`, `options`.

### `websocket(url, **kwargs)`

```python
websocket(
    url,
    *,
    headers=None,
    timeout=None,
    proxy=None,
    proxies=None,
    impersonate=None,
    origin=None,
    subprotocols=None,
    cookies=None,
    omit_headers=None,
    compression=True,
    allow_redirects=True,
    max_redirects=None,
)
```

Devuelve un `WebSocket`. Ver [WebSockets](../guias/websockets.md).

### `diagnose(url=..., *, profile=None, timeout=None, headers=None, baseline=None)`

Devuelve un `Diagnosis` comparando el fingerprint observado con el baseline del perfil. Ver [Diagnóstico](../guias/diagnostico.md).

### `proxy_health()`

Devuelve una foto del health-check de proxies: `{url: {"fails": int, "cooldown_remaining": float}}`. Solo proxies con fallos registrados aparecen; el contador se reinicia tras un éxito. Ver [Proxies](../guias/proxies.md).

### `save_cookies(path)` / `load_cookies(path, *, replace=False)`

Guardan y cargan el jar en formato Netscape. `load_cookies` devuelve el número de cookies cargadas.

### `close()` y context manager

`close()` cierra WebSockets abiertos, handles alternativos de perfil y el handle nativo. Usa `with Session(...) as s:` para cerrar automáticamente. `s.closed` indica el estado.

## `conn_info`

`response.conn_info` es un dict con la información de la conexión:

| Clave | Descripción |
| --- | --- |
| `tls_version` | `TLS 1.3`, `TLS 1.2`, etc. |
| `cipher_suite` | Nombre del cipher suite negociado. |
| `alpn` | Protocolo negociado (`h2`, `http/1.1`, `h3`). |
| `server_name` | SNI usado. |
| `profile` | Perfil canónico que hizo la conexión. |
| `resumed` | `True` si se reanudó la sesión TLS. |
| `ech` | `True` si el servidor aceptó ECH. |
