# Response

`Response` es el objeto que devuelve `Session.request()` y los atajos. Sigue la API de `requests` con información extra de conexión.

## Atributos

| Atributo | Tipo | Descripción |
| --- | --- | --- |
| `status_code` | `int` | Código HTTP. |
| `headers` | `CaseInsensitiveHeaders` | Cabeceras con acceso insensible a mayúsculas y valores múltiples. |
| `raw_headers` | `list[tuple[str, str]]` | Cabeceras en orden y con repeticiones. |
| `content` | `bytes` | Cuerpo completo. |
| `text` | `str` | Cuerpo decodificado con el charset de `Content-Type` o `utf-8`. |
| `encoding` | `str` | Codificación usada para `text`. |
| `url` | `str` | URL final tras redirecciones. |
| `http_version` | `str` | `HTTP/1.1`, `HTTP/2.0` o `HTTP/3.0`. |
| `conn_info` | `dict` | Información TLS/ALPN/perfil de la conexión. |
| `history` | `list[Response]` | Respuestas intermedias de redirecciones, de la más antigua a la más reciente. |
| `elapsed` | `timedelta` | Tiempo total del recorrido de redirecciones. |
| `cookies` | `dict[str, str]` | Cookies `Set-Cookie` de esta respuesta. |
| `ok` | `bool` | `True` si `status_code < 400`. |

## Métodos

### `json(**kwargs)`

Parsea `text` con `json.loads` y reenvía los kwargs (`parse_float`, `object_hook`, etc.).

### `raise_for_status()`

Lanza `HTTPError` (con `.response`) si el estado está entre 400 y 599.

```python
try:
    s.get("https://example.com/no-existe").raise_for_status()
except HTTPError as exc:
    print(exc.response.status_code)
```

### `iter_content(chunk_size=8192)`

Itera el cuerpo en bloques de bytes. Si el cuerpo ya estaba en memoria, lo trocea; si la respuesta se abrió con `stream=True`, lee del motor nativo y libera el lector al terminar o cerrar. `chunk_size` debe ser un entero positivo.

### `iter_lines(chunk_size=8192)`

Itera líneas en bytes sin el salto `\n` (y sin `\r\n`).

### `close()`

Libera el lector nativo si sigue abierto. `Response` es context manager y `__bool__` devuelve `ok`.

```python
with s.get("https://example.com") as r:
    print(r.status_code)
```

## Cabeceras

`CaseInsensitiveHeaders` se comporta como un dict de un valor por nombre, pero conserva todas las repeticiones:

```python
r.headers["content-type"]
r.headers.get("x-request-id")
r.headers.get_all("set-cookie")     # lista de valores
r.headers.to_list()                 # [(nombre, valor), ...]
r.headers.as_dict()
"server" in r.headers
```

## `conn_info`

Claves: `tls_version`, `cipher_suite`, `alpn`, `server_name`, `profile`, `resumed` y `ech`. Ver [Session](session.md#conn_info).
