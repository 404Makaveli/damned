# Proxies

`proxy=` acepta una URL o una lista de URLs (rotación round-robin por petición), y `proxies=` acepta un mapa estilo `requests` por esquema:

```python
with Session(
    impersonate="chrome_155",
    proxy=["http://user:pass@proxy1:8080", "http://proxy2:8080"],
) as s:
    r = s.get("https://example.com")

with Session(
    impersonate="chrome_155",
    proxies={"https": "socks5h://127.0.0.1:1080", "http": "http://127.0.0.1:8080"},
) as s:
    ...
```

También se pueden pasar `proxy=` o `proxies=` por petición y en `websocket()`. En un mapa `proxies=`, la clave `https` cubre también `wss://` y la clave `http` cubre `ws://`.

## Failover y salud del proxy

Cuando `proxy=` recibe una lista, la sesión lleva un health-check por URL: tras `proxy_fail_threshold` fallos consecutivos de proxy (`DamnedProxyError`/`DamnedConnectError`) el proxy entra en cooldown durante `proxy_cooldown` segundos y la rotación lo salta. Si todos los proxies están en cooldown se usan igualmente, así que nunca se bloquea una petición por el tracker. Un exito reinicia el contador.

```python
with Session(
    impersonate="chrome_155",
    proxy=["http://a:8080", "http://b:8080", "http://c:8080"],
    proxy_fail_threshold=2,   # fallos seguidos antes del cooldown
    proxy_cooldown=60.0,      # segundos fuera de rotación
    proxy_failover=True,      # False desactiva el health-check
) as s:
    ...

s.proxy_health()  # {"http://a:8080": {"fails": 1, "cooldown_remaining": 0.0}, ...}
```

## Esquemas

| Esquema | Uso |
| --- | --- |
| `http://`, `https://` | Proxy HTTP con `CONNECT` para destinos HTTPS/WSS. En HTTP/3 usa MASQUE CONNECT-UDP sobre HTTP/2 si el proxy lo anuncia. |
| `socks5://` | SOCKS5 con resolución local; en HTTP/3 abre el túnel UDP con `UDP ASSOCIATE`. |
| `socks5h://` | SOCKS5 con resolución del nombre en el proxy; en HTTP/3 abre el túnel UDP con `UDP ASSOCIATE`. |

## HTTP/3 con proxy

Con `http_version="3"` o `"3only"` y proxy:

- `socks5://` / `socks5h://`: UDP ASSOCIATE por el proxy; nunca se abre un socket UDP directo al destino.
- `http://` / `https://`: MASQUE CONNECT-UDP (RFC 9298) sobre HTTP/2 (h2c para `http://`, TLS con ALPN `h2` para `https://`). El proxy debe anunciar `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220).
- Si el proxy no ofrece túnel: `"3"` cae a HTTP/2 o HTTP/1.1 por el mismo proxy; `"3only"` lanza `DamnedProxyError`.

```python
with Session(
    impersonate="firefox_155",
    http_version="3only",
    proxy="http://127.0.0.1:8080",
) as s:
    r = s.get("https://cloudflare-quic.com/")
```

## Errores

Fallos de conexión, autenticación o túnel del proxy se reportan como `DamnedProxyError`. Un fallo de TLS contra el destino es `DamnedTLSError`, y un fallo de socket o DNS es `DamnedConnectError`.
