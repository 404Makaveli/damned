# Trailers HTTP y tiempos por fase

## Trailers (`Response.trailers`)

HTTP/2 y HTTP/1.1 *chunked* permiten mandar headers **después** del body: los
*trailers*. `Response.trailers` los expone con la misma interfaz que
`Response.headers` (case-insensitive, multi-valor):

```python
with Session() as s:
    r = s.get("https://example.com/con-trailers")
    print(r.content)             # el body, como siempre
    print(r.trailers.get("x-checksum"))
    print(r.trailers.to_list())  # [(name, value), ...]
```

`Response.trailers` queda vacío hasta que el body se agota por completo. Si
el servidor manda trailers pero el body nunca se termina de leer, no los vas
a ver.

En una respuesta normal (sin `stream=True`, body chico) esto no importa:
`request()` ya devuelve el body completo, así que `.trailers` está listo
desde el principio. Con `stream=True` (o un body que no entró en el
*prefetch* de 64 KiB), `.trailers` llega vacío hasta terminar de consumir el
body:

  ```python
  r = s.get("https://example.com/stream", stream=True)
  print(r.trailers.to_list())      # [] todavía
  data = b"".join(r.iter_content())
  print(r.trailers.to_list())      # ahora sí, si el servidor mandó alguno
  ```

  Lo mismo aplica con `.content`, `.iter_lines()` e `.iter_sse()`: cualquiera
  de esos métodos que agote el body deja `.trailers` listo al terminar.
- Si el servidor no manda ningún trailer, `.trailers` queda vacío igual
  (`CaseInsensitiveHeaders` vacío, no `None`).

## Tiempos por fase (`Response.timings`)

`Response.timings` da los tiempos reales (no límites de timeout) de la
petición que produjo esa respuesta, en **segundos** (misma unidad que
`Response.elapsed`):

```python
r = s.get("https://example.com/")
t = r.timings
print(t.dns, t.connect, t.tls_handshake, t.ttfb, t.total)
```

| atributo | qué mide |
|---|---|
| `dns` | resolución DNS del host (dial nuevo únicamente) |
| `connect` | conexión TCP (dial nuevo únicamente) |
| `tls_handshake` | handshake TLS (sólo `https://`, dial nuevo únicamente) |
| `ttfb` | desde que se mandó el request hasta que llegaron las cabeceras de la respuesta |
| `total` | duración completa de ESTE request contra el servidor |

Si la sesión ya tenía una conexión abierta a ese host (keep-alive), no hay
dial de por medio, así que `dns`, `connect` y `tls_handshake` quedan en
`0.0` — es lo esperado, no un error. Para HTTP/3 también quedan en `0.0`
por ahora (ese transporte no pasa por el mismo código de dial que H1/H2);
`ttfb` y `total` sí están bien medidos ahí. Por SOCKS5, `dns`/`connect`
pueden quedar en `0.0` si la librería de turno no propaga el tiempo de dial.

`Response.timings` es por request individual, no por cadena de
redirecciones: si seguiste un `302`, cada `Response` de `r.history` tiene su
propio `.timings`, y `r.elapsed` sigue siendo la referencia para cuánto
tardó todo.

### Ejemplo: medir sólo el handshake TLS de un host nuevo

```python
with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com/")   # conexión nueva
    print(f"TLS handshake: {r.timings.tls_handshake * 1000:.1f} ms")

    r2 = s.get("https://example.com/otra-ruta")  # reusa la conexión
    assert r2.timings.tls_handshake == 0.0
```
