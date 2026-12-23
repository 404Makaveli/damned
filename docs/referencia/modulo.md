# damned.requests

Fachada de funciones de módulo estilo `curl_cffi.requests`, pensada para migrar scripts sin cambios. Cada llamada crea una sesión efímera con el perfil indicado, realiza la petición y la cierra.

```python
from damned import requests

r = requests.get("https://example.com/", impersonate="firefox_155")
print(r.status_code, r.http_version)
```

## Funciones

```python
requests.request(method, url, *, impersonate=None, proxy=None, proxies=None,
                 timeout=30.0, verify=True, headers=None, http_version="auto",
                 default_headers=True, **kwargs)
requests.get(url, **kwargs)
requests.post(url, **kwargs)
requests.put(url, **kwargs)
requests.patch(url, **kwargs)
requests.delete(url, **kwargs)
requests.head(url, **kwargs)
requests.options(url, **kwargs)
```

El perfil por defecto es `chrome`. Los `kwargs` se pasan a `Session.request()` (`params`, `data`, `json`, `files`, `auth`, `cookies`, `allow_redirects`, `stream`, `mode`, `client_hints`, `retries`, etc.).

```python
r = requests.post(
    "https://example.com/api",
    json={"hello": "world"},
    impersonate="chrome155",
    timeout=15,
)
```

## Diferencias con `Session`

- Cada llamada abre y cierra su propia sesión: no se comparten cookies, conexiones, cache TLS ni entradas Alt-Svc entre llamadas.
- Para varias peticiones al mismo host usa `Session` o `AsyncSession`.

## Reexportaciones

`damned.requests` también expone `Session`, `AsyncSession`, `Response`, `CaseInsensitiveHeaders` y `CookieJar`.
