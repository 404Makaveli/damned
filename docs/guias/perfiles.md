# Perfiles

Cada perfil define el ClientHello TLS, los ajustes y pseudo-cabeceras HTTP/2, los ajustes HTTP/3, el orden canónico de cabeceras y las cabeceras por defecto.

## Catálogo

| Familia | Perfiles |
| --- | --- |
| Chrome | `chrome_155` |
| Firefox | `firefox_144`, `firefox_147`, `firefox_148`, `firefox_153`, `firefox_154`, `firefox_155` |
| Safari | `safari_26_0`, `safari_26_0_1`, `safari_27_0`, `safari_27_2` |
| Safari iOS | `safari_ios_27_0` |

Alias disponibles: `chrome`, `firefox`, `safari`, `ios`, `default`, y formas tipo `curl_cffi` como `chrome155` o `safari27_2`.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    ...
```

`impersonate=` también se puede pasar por petición:

```python
with Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com", impersonate="firefox_155")
    print(r.conn_info["profile"])   # firefox_155
```

La sesión mantiene handles alternativos cacheados para los perfiles pedidos por petición y los cierra con `close()`.

## Elegir perfil

- **Chrome** (`chrome_155`): Client Hints, HTTP/2 y HTTP/3 con ajustes Chrome, ECH disponible.
- **Firefox** (`firefox_144`–`firefox_155`): sin Client Hints, orden de cabeceras propio, HTTP/3 y ECH disponibles.
- **Safari** (`safari_26_*`, `safari_27_*`): huella de Safari de escritorio; HTTP/3 disponible; sin ECH ni Client Hints. `safari_27_2` usa el orden clásico de cabeceras (`accept` primero, sin `priority`) y `accept-encoding: gzip, deflate, br`.
- **Safari iOS** (`safari_ios_27_0`): versión móvil de Safari.

Los perfiles se definen en un catálogo propio del proyecto, no se descargan de servicios externos ni de `curl_cffi`.

## Verificación

`Session.diagnose()` compara la huella observada por un endpoint de eco con el baseline del perfil:

```python
with Session(impersonate="firefox_155") as s:
    d = s.diagnose()
    print(d.verdict)
    for row in d.critical_differences:
        print(row["path"], row["baseline"], row["actual"])
```

Detalles en [Diagnóstico](diagnostico.md).
