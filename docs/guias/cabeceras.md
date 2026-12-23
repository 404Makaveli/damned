# Cabeceras y Client Hints

El orden de las cabeceras forma parte de la huella. D4MN3D envía primero las del perfil en su orden canónico; si pasas una cabecera propia con el mismo nombre, sustituye al valor por defecto **en su mismo sitio**; las desconocidas se añaden al final en el orden en que las escribes.

```python
with Session(
    impersonate="chrome_155",
    headers={"accept-language": "es-ES,es;q=0.9", "x-trace": "1"},
) as s:
    r = s.get("https://example.com", headers={"x-trace": "2"})
```

`headers` acepta dict, lista de pares o estructura equivalente y conserva el orden de inserción. Con `default_headers=False` solo se envían tus cabeceras (más las obligatorias del protocolo).

## Modos de petición

`mode=` adapta las cabeceras al tipo de petición que haría el navegador:

| Modo | Alias | Efecto |
| --- | --- | --- |
| `navigate` | `navigation`, `document` (defecto) | Mantiene los valores de documento del perfil. |
| `fetch` | `xhr`, `api` | `Accept: */*`, `Sec-Fetch-Dest: empty`, `Sec-Fetch-Mode: cors`, `Sec-Fetch-Site: same-origin`; quita `Upgrade-Insecure-Requests`, `Sec-Fetch-User` y `Cache-Control`. En Chrome y Firefox ajusta `Priority` a `u=1, i`; en Safari la quita. |
| `image` | | `Accept` de imágenes, `Sec-Fetch-Dest: image`, `Sec-Fetch-Mode: no-cors`, `Sec-Fetch-Site: same-origin`; quita `Upgrade-Insecure-Requests`, `Sec-Fetch-User`, `Cache-Control` y `Priority`. |
| `script` | | `Accept: */*`, `Sec-Fetch-Dest: script`, `Sec-Fetch-Mode: no-cors`, `Sec-Fetch-Site: same-origin`; quita `Upgrade-Insecure-Requests`, `Sec-Fetch-User`, `Cache-Control` y `Priority`. |

```python
with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com/api/data", mode="fetch")
```

Una cabecera explícita tuya siempre gana sobre el modo. En cada salto de redirección se recalculan `referer`, `sec-fetch-site`, `sec-fetch-user` y `origin` como lo haría un navegador.

## Client Hints de alta entropía

Solo existen en perfiles Chromium. Se activan con `client_hints=` en la sesión o por petición:

```python
with Session(impersonate="chrome_155", client_hints="all") as s:
    r = s.get("https://example.com")
```

Valores aceptados:

| Valor | Efecto |
| --- | --- |
| `"all"` | Envía todas las cabeceras `Sec-CH-UA-*` de alta entropía. |
| `"none"` | Desactiva los Client Hints. |
| `"arch,full-version"` | Envía solo los tokens indicados (con o sin prefijo `sec-ch-ua-`). |
| Omitido o vacío | Aplica lo que el origen haya recordado mediante `Accept-CH` en respuestas anteriores de la sesión. |

Tokens disponibles: `arch`, `bitness`, `full-version`, `full-version-list`, `model`, `platform-version` y `wow64`.

La sesión recuerda `Accept-CH` por origen: si un servidor responde con `Accept-CH: Sec-CH-UA-Arch, Sec-CH-UA-Full-Version`, las siguientes peticiones a ese origen desde la misma `Session` incluirán esas cabeceras sin pasar `client_hints=`. En perfiles no Chromium un valor distinto de `none` (o vacío) lanza error.

```python
with Session(impersonate="safari_27_0") as s:
    # client_hints="all" daría error en Safari
    r = s.get("https://example.com")
```

## WebSocket

`websocket()` acepta `headers=` y `omit_headers=`; las cabeceras de la sesión se fusionan con las de la petición igual que en HTTP. El handshake usa HTTP/1.1 con ALPN `http/1.1`.
