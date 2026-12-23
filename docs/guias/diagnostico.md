# Diagnóstico

`Session.diagnose()` consulta un endpoint de eco de fingerprint (por defecto `https://tls.peet.ws/api/all`) y compara lo que ve el servidor con el baseline del perfil.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    d = s.diagnose()
    print(d.summary)      # {'OK': .., 'DIFF': .., 'SKIP': ..}
    print(d.verdict)
    for row in d.critical_differences:
        print(row["path"], row["baseline"], row["actual"])
```

La impresión por defecto muestra una tabla comparativa y el veredicto:

```python
print(d)
```

## Firma

`diagnose(url="https://tls.peet.ws/api/all", *, profile=None, timeout=None, headers=None, baseline=None)`

- `url=`: endpoint que devuelve un JSON de fingerprint (formato peet.ws).
- `profile=`: perfil a diagnosticar; por defecto el de la sesión.
- `baseline=`: baseline explícito en lugar del guardado para el perfil.
- `timeout=` y `headers=`: se pasan a la petición.

`AsyncSession.diagnose()` hace lo mismo en `async`.

## Resultado

`Diagnosis` es un objeto con:

| Miembro | Descripción |
| --- | --- |
| `profile` | Perfil diagnosticado. |
| `url` | URL final consultada. |
| `baseline_profile` | Perfil del baseline aplicado, o `None` si no hay. |
| `fingerprint` | JSON normalizado recibido. |
| `rows` | Lista de filas comparadas (`path`, `label`, `level`, `status`, `baseline`, `actual`). |
| `summary` | Conteo de estados `OK`, `DIFF`, `MISSING`, `SKIP`. |
| `differences` | Filas con estado `DIFF` o `MISSING`. |
| `critical_differences` | Filas críticas con estado `DIFF` o `MISSING`. |
| `ok` | `True` si hay baseline y todos los campos críticos coinciden. |
| `verdict` | Texto de veredicto. |
| `to_dict()` | Resultado serializable. |

## Normalización

Los valores GREASE se normalizan antes de comparar. En perfiles Chromium, `tls.ja3_hash` se marca como `SKIP`/informativo porque Chromium permuta las extensiones en cada conexión (el hash cambia aunque la huella sea la correcta); `ja4` y el resto de campos críticos siguen siendo bloqueantes. Si el perfil no tiene baseline, `verdict` indica que se muestra el fingerprint medido sin comparación.

También puedes comparar un JSON ya obtenido con `damned.diagnose.diagnose_payload(payload, profile, url, baseline=None)`.
