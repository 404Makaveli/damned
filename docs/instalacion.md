# Instalación

## Desde PyPI

```bash
pip install damned
```

Ruedas disponibles:

| Plataforma | Arquitectura |
| --- | --- |
| Linux | `x86_64`, `aarch64` (manylinux_2_28) |
| macOS | `x86_64`, `arm64` (macOS 11+) |
| Windows | `win_amd64` |

Python 3.9 o superior. La rueda ya incluye la librería nativa; no se necesita Go, compilador ni dependencias externas de Python.

## Comprobar la instalación

```python
import damned

with damned.Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com")
    print(r.status_code, r.http_version, r.conn_info.get("profile"))
```

Para verificar la huella contra un endpoint de eco:

```python
with damned.Session(impersonate="chrome_155") as s:
    d = s.diagnose()
    print(d.verdict)
```

