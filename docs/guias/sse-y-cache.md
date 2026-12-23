# Server-Sent Events y caché HTTP condicional

## Server-Sent Events (`text/event-stream`)

`Response.iter_sse()` parsea el body como un stream de eventos SSE (formato WHATWG), apoyándose en `iter_lines()` igual que `iter_content()`:

```python
with Session() as s:
    r = s.get("https://example.com/stream", stream=True)
    for event in r.iter_sse():
        print(event.event, event.data)
```

Cada evento es un `ServerSentEvent`:

```python
from damned import ServerSentEvent

ServerSentEvent(
    event="message",  # por defecto "message" si el servidor no manda "event:"
    data="...",       # las líneas "data:" del bloque, unidas con "\n"
    id=None,          # "id:" del bloque, si lo mandó (persiste entre eventos)
    retry=None,       # "retry:" en milisegundos, si lo mandó
)
```

Reglas aplicadas (formato WHATWG):

- Una línea que empieza con `:` es un comentario y se ignora.
- Un campo sin `:` (por ejemplo una línea `event` sola) es ese nombre con valor vacío.
- `data:` multi-línea se concatena con `\n`, no se pisa.
- `id` persiste entre eventos de la misma conexión hasta que el servidor manda uno nuevo (si el valor trae `\0` se ignora, como manda la spec).
- Un bloque termina en línea vacía; ahí se arma y se entrega el `ServerSentEvent`.

`iter_sse()` no valida el `content-type` de la respuesta: si sabés que el body es un stream de eventos, lo parsea sin importar qué dijo el header.

## Caché HTTP condicional (ETag / Last-Modified)

`damned` trae una caché en memoria opcional para `GET`, con revalidación automática vía `ETag`/`Last-Modified`:

```python
from damned import Session

with Session(cache=True) as s:          # usa una SimpleCache() por defecto
    s.get("https://example.com/data.json")   # 200, se guarda el ETag
    s.get("https://example.com/data.json")   # manda If-None-Match; si el
                                               # servidor contesta 304, acá
                                               # ves un 200 con el body cacheado
```

También se puede pasar una instancia propia (por ejemplo para compartirla entre sesiones):

```python
from damned import Session, SimpleCache

cache = SimpleCache()
with Session(cache=cache) as s1, Session(cache=cache) as s2:
    ...
```

En un `GET 200` con `ETag` y/o `Last-Modified`, guarda la respuesta
(status, headers y body) en memoria, indexada por URL. En el siguiente
`GET` a esa misma URL agrega `If-None-Match`/`If-Modified-Since`
automáticamente (si ya mandaste esos headers a mano, no los pisa). Si la
respuesta es `304 Not Modified`, `damned` nunca te la entrega así: devuelve
la copia cacheada con status `200` real y el body guardado, como un
navegador. `Cache-Control: no-store` se respeta — esa respuesta no se
guarda y borra cualquier entrada previa para esa URL.

### Limitaciones

- La clave es la URL tal cual, sin normalizar y sin mirar `Vary`: dos
  respuestas distintas por `Vary` para la misma URL se pisan entre sí.
- No hay frescura por `max-age`: toda entrada se revalida en cada `GET`
  (equivale a `Cache-Control: no-cache`). Si la URL no cambió, esto ahorra
  transferencia de body, no la ida y vuelta de red.
- Solo `GET`; otros métodos no tocan la caché.
- No aplica a `stream=True`.

`SimpleCache` y `CacheHandler` son el mismo objeto (dos nombres, el que te resulte más claro al pasarlo a `Session(cache=...)`).
