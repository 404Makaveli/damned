# Sesiones y peticiones

## Crear una sesión

```python
from damned import Session

s = Session(
    impersonate="chrome_155",   # perfil de navegador
    timeout=30.0,               # segundos, o (connect, read)
    verify=True,                # True, False o ruta a un PEM de CA
    headers={"accept-language": "es-ES,es;q=0.9"},  # cabeceras de sesión
    http_version="auto",        # auto | 1.1 | 2 | 3 | 3only
    default_headers=True,       # False: solo envía tus cabeceras
    proxy=None,                 # URL o lista round-robin
    proxies=None,               # dict estilo requests
    ech=False,                  # Encrypted Client Hello
    doh=None,                   # endpoint DoH para resolver ECH
    ech_config=None,            # ECHConfigList en bytes o base64
)
```

También acepta `cookies={...}` para sembrar el jar y parámetros de reintentos y redirecciones (`retries=`, `retry_delay=`, `max_redirects=`). Se puede usar como context manager:

```python
with Session(impersonate="firefox_155") as s:
    ...
```

## Peticiones

```python
r = s.request(
    "POST",
    "https://example.com/api",
    params=None,
    headers=None,
    data=None,
    json=None,
    content=None,
    files=None,
    auth=None,
    cookies=None,
    timeout=None,
    allow_redirects=True,
    max_redirects=None,
    stream=False,
    proxy=None,
    proxies=None,
    retries=None,
    retry_delay=None,
    referer=None,
    impersonate=None,
    mode=None,
    client_hints=None,
    cancel_event=None,
    http_version=None,
)
```

Atajos: `s.get`, `s.post`, `s.put`, `s.patch`, `s.delete`, `s.head` y `s.options`.

- `params=` añade la query string.
- `json=` serializa JSON y pone `content-type: application/json`.
- `data=` con un dict envía `application/x-www-form-urlencoded`; con bytes o texto envía el cuerpo tal cual.
- `content=` es la alternativa a `data=` para un cuerpo explícito.
- `files=` construye un `multipart/form-data` leído en trozos de 64 KiB.
- `auth=(usuario, contraseña)` añade `Authorization: Basic`.
- `headers=` conserva el orden de inserción; las cabeceras explícitas ganan sobre las del perfil.
- `stream=True` devuelve la respuesta sin leer el cuerpo entero; usa `iter_content()` / `iter_lines()` y cierra la respuesta.
- `referer=` fija la cabecera `Referer` de la primera petición.

`session.headers` es un diccionario mutable que se fusiona con las cabeceras de cada petición; las de la petición ganan.

## Datos y streaming

```python
with open("grande.bin", "rb") as fh:
    r = s.post("https://example.com/upload", data=fh)
```

`files=` y `data=<fichero o iterable>` se envían por streaming a través de la tubería nativa, sin cargar todo el archivo en memoria. Las fuentes seekable se rebobinan en reintentos y redirecciones 307/308; una fuente no seekable que habría que reenviar lanza `DamnedError` en lugar de mandar datos truncados.

Para descargar por partes:

```python
with s.get("https://example.com/video.mp4", stream=True) as r:
    with open("video.mp4", "wb") as out:
        for chunk in r.iter_content(chunk_size=65536):
            out.write(chunk)
```

## Timeouts

`timeout=` acepta segundos o una tupla `(connect, read)`:

- `connect` cubre DNS, TCP, proxy, TLS y handshake QUIC.
- `read` es un timeout de inactividad: se reinicia con cada avance de subida y con cada lectura del cuerpo. Una transferencia lenta pero activa no expira.

```python
r = s.get("https://example.com", timeout=(5, 30))
```

En HTTP/2, el dial interno no recibe el contexto de la petición: ahí se aplica el `ConnectTimeoutMS` de la sesión (ver [Límites](../limites.md)).

## Cancelación

```python
import threading

cancel = threading.Event()
# desde otro hilo:
cancel.set()
```

Pasa `cancel_event=cancel` a la petición para abortar una operación en curso (cabeceras, cuerpo o subida) con `DamnedCancelled`. En `AsyncSession`, cancelar la tarea cancela la petición nativa.

## Reintentos

`retries=` reintenta errores de tipo `connect` en cualquier método y errores de tipo `timeout` solo en métodos idempotentes. `retry_delay=` es la espera base en segundos, multiplicada por el número de intento. Se pueden pasar en la sesión o por petición.

## `.requests` frente a `Session`

`damned.requests` crea y cierra una sesión por llamada, como `curl_cffi.requests`. Si haces varias peticiones al mismo host, usa `Session`: conserva cookies, conexiones, cache de sesión TLS y Entries de Alt-Svc.
