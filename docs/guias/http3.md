# HTTP/2 y HTTP/3

El perfil elige los ajustes de HTTP/2 (SETTINGS, orden de pseudo-cabeceras, ventana, prioridades) y de HTTP/3 (SETTINGS, orden, `PRIORITY_UPDATE`, longitud de connection ID, GREASE). El protocolo se controla con `http_version=`.

| Valor | Comportamiento |
| --- | --- |
| `"auto"` (defecto) | HTTP/2 sobre TCP, con caída a HTTP/1.1. Sigue Alt-Svc para cambiar a HTTP/3 si el origen lo anuncia. |
| `"1.1"` | Fuerza HTTP/1.1 (alias: `1`, `http/1.1`, `h1`). |
| `"2"` | Fuerza HTTP/2 si el perfil lo soporta (alias: `2.0`, `http/2`, `h2`). |
| `"3"` | Intenta QUIC/HTTP/3 y, si falla, cae a HTTP/2 o HTTP/1.1 por TCP (alias: `3.0`, `http/3`, `h3`). |
| `"3only"` | Solo HTTP/3, sin fallback (alias: `h3only`, `http/3only`, `http/3-only`). Rechaza `http://`. |

```python
with Session(impersonate="chrome_155", http_version="3only") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version, r.conn_info["alpn"])   # HTTP/3.0 h3
```

`http_version` también se puede pasar por petición.

## Alt-Svc

En modo `"auto"`, si una respuesta incluye `Alt-Svc` con una alternativa `h3` válida, la sesión la recuerda para ese origen (`scheme://host:port`) y las siguientes peticiones al mismo origen intentan HTTP/3. La petición lleva `Alt-Used: host:port` al final del orden de cabeceras.

- Solo se aceptan alternativas `h3` del **mismo host y mismo puerto** que el origen; las que apuntan a otro host o puerto se ignoran.
- `ma=` fija el tiempo de vida, con tope de 24 horas. `ma=0` desactiva la entrada.
- `Alt-Svc: clear` borra la entrada del origen.
- Si el intento HTTP/3 falla, se borra la entrada y la petición sigue por TCP.
- Los modos explícitos `"1.1"`, `"2"` y `"3"` no se alteran por Alt-Svc.

```python
with Session(impersonate="chrome_155") as s:
    r1 = s.get("https://servidor.example/")      # HTTP/2 con Alt-Svc: h3=":443"
    r2 = s.get("https://servidor.example/otra")  # intenta HTTP/3 con Alt-Used
```

## HTTP/3 con proxy

No se manda UDP directo cuando hay proxy configurado:

- `socks5://` y `socks5h://` usan UDP ASSOCIATE para abrir el túnel QUIC.
- `http://` y `https://` usan MASQUE CONNECT-UDP (RFC 9298) sobre HTTP/2: h2c para `http://` y TLS con ALPN `h2` para `https://`. El proxy debe anunciar `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220).
- Cada conexión QUIC tiene su túnel, con el contexto 0 apuntando siempre al destino.
- Si el proxy no ofrece túnel: `"3only"` devuelve `DamnedProxyError` y `"3"` cae a HTTP/2 o HTTP/1.1 **por el mismo proxy**.

```python
with Session(
    impersonate="chrome_155",
    http_version="3only",
    proxy="socks5h://127.0.0.1:1080",
) as s:
    r = s.get("https://cloudflare-quic.com/")
```

## HTTP/3 y TLS

Las conexiones QUIC usan el perfil de fingerprint del navegador (ClientHello de uTLS), reanudación de sesión por PSK/ticket de la cache de la sesión (con 0-RTT para `GET`/`HEAD` sin cuerpo cuando el servidor lo acepta) y ECH si está activado. `conn_info` expone `alpn`, `tls_version`, `resumed`, `ech` y `profile`:

```python
r = s.get("https://cloudflare-quic.com/")
print(r.conn_info)
# {'tls_version': 'TLS 1.3', 'cipher_suite': ..., 'alpn': 'h3',
#  'server_name': 'cloudflare-quic.com', 'profile': 'chrome_155',
#  'resumed': False, 'ech': True}
```

`"3"` y `"3only"` solo aplican a URLs `https`; con `http://` se comportan como HTTP/1.1 o devuelven `DamnedTLSError`/`DamnedError` según el modo.
