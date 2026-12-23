# Cookies

Las cookies las gestiona Python con un jar propio que replica reglas de navegador. Cada `Session` tiene su `CookieJar` en `session.cookies`; las respuestas actualizan el jar y las peticiones siguientes al mismo host lo usan para construir la cabecera `Cookie`.

```python
with Session(impersonate="chrome_155") as s:
    s.get("https://example.com/login")
    print(s.cookies.get_dict())
    print(s.cookies.get("session_id"))
```

## Reglas aplicadas

- Parser propio de `Set-Cookie`: varios valores por respuesta, valores entrecomillados, `=` dentro del valor y fechas RFC 6265.
- Cookie host-only frente a cookie de dominio; matching de `Path` y path por defecto.
- `Secure`, `HttpOnly`, `SameSite`, `Expires` y `Max-Age` (incluido borrado).
- Prefijos `__Host-` y `__Secure-`.
- Rechazo de `Domain` que sea sufijo público (se usa la Public Suffix List incluida en el paquete) o que cruce de host.
- Reemplazo conservando el orden de creación.
- Orden de envío por path más largo y luego por creación, como Chromium.
- Límites de 180 cookies por dominio y 3000 globales con desalojo LRU.

## API del jar

```python
s.cookies.set("a", "1", domain="example.com", path="/")
s.cookies.get("a")
s.cookies.get_dict()
s.cookies.update({"b": "2"})
s.cookies.delete("a")
s.cookies.clear()
s.cookies.to_list()
```

`cookies=` en una petición añade o sobrescribe cookies para esa petición encima del jar; `cookies={...}` al crear la `Session` siembra el jar inicial. `Response.cookies` devuelve un dict con las cookies producidas por esa respuesta usando el mismo parser.

## Persistencia

```python
s.save_cookies("cookies.txt")        # formato Netscape
n = s.load_cookies("cookies.txt")    # devuelve cuántas cargó
```

`load_cookies(path, replace=True)` sustituye el jar actual en lugar de fusionarlo. Las cookies `HttpOnly` se guardan con el prefijo `#HttpOnly_` y las expiradas se ignoran al cargar. `CookieJar.save()` y `CookieJar.load()` ofrecen lo mismo sobre el jar directamente.

## Redirecciones y cambios de host

Un `Set-Cookie` recibido en un salto de redirección se aplica antes de seguir al siguiente salto. Si la redirección cambia de host, se eliminan `authorization`, `proxy-authorization` y una cabecera `cookie` manual antes de continuar. Las cookies del jar se envían según las reglas de dominio y path del jar.
