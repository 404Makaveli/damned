# TLS, reanudación y ECH

El motor usa uTLS con los ClientHello de cada perfil. Cada `Session` mantiene su propia cache de sesiones TLS (tamaño 64) por nombre de servidor y la usa en HTTP/1.1, HTTP/2 y HTTP/3.

## Reanudación de sesión

Los perfiles ofrecen reanudación con PSK (`pre_shared_key` al final de extensiones, omitida si la cache está vacía) y, cuando el perfil lo lleva, `session_ticket`. El resultado se expone en `conn_info`:

```python
with Session(impersonate="chrome_155") as s:
    r1 = s.get("https://example.com/")
    r2 = s.get("https://example.com/otra")
    print(r1.conn_info["resumed"], r2.conn_info["resumed"])
```

La cache es por `Session`: dos sesiones distintas no comparten tickets. En HTTP/3, `GET`/`HEAD` sin cuerpo pueden usar 0-RTT si el servidor lo acepta; si lo rechaza, la petición se reintenta sin early data. En TCP la reanudación es 1-RTT.

## Encrypted Client Hello

`ech=True` activa ECH en perfiles Chrome y Firefox (en perfiles sin extensión ECH se ignora). Funciona en HTTP/1.1, HTTP/2, HTTP/3 y WebSocket seguro (`wss://`).

```python
with Session(impersonate="chrome_155", ech=True) as s:
    r = s.get("https://crypto.cloudflare.com/cdn-cgi/trace")
    print(r.conn_info["ech"])   # True si el servidor aceptó ECH
```

### De dónde sale la configuración

1. Si pasas `ech_config=` (bytes o cadena base64 con la `ECHConfigList`), se usa directamente y no se consulta DNS.
2. Si no, la sesión resuelve el registro DNS `HTTPS`/`SVCB` del host mediante DoH. `doh=` debe ser una URL `https://`; por defecto se usa `https://cloudflare-dns.com/dns-query`.
3. El SvcParam `ech` (clave 5, binario o tolerado en base64) se valida y se compone la `ECHConfigList`. La respuesta se cachea por host en la sesión según el TTL del registro (entre 60 y 3600 segundos; 300 por defecto).

```python
with Session(
    impersonate="firefox_155",
    ech=True,
    doh="https://dns.google/dns-query",
) as s:
    r = s.get("https://crypto.cloudflare.com/cdn-cgi/trace")
```

### Rechazo y reintento

Si el servidor rechaza ECH, el cliente reintenta una vez con la `RetryConfigList` que haya enviado el servidor si es válida. Si no hay config de reintento válida, conecta sin ECH para no romper la petición. La reanudación TLS funciona también con ECH: el PSK viaja dentro del ClientHelloInner y la segunda conexión con ECH reanuda (`conn_info["resumed"]` es `True`) en HTTP/1.1, HTTP/2 y HTTP/3.

`Doh` y la cache de ECH son por sesión. Un host que no publica ECH o responde sin claves simplemente sigue con handshake plano y `conn_info["ech"]` queda en `False`.

## Verificación de certificados

`verify=True` valida contra las raíces del sistema. `verify=False` lo desactiva. `verify="ruta/ca.pem"` valida contra ese PEM de CA (se expone en `session.ca_cert`).

```python
with Session(impersonate="chrome_155", verify="/etc/ssl/mi-ca.pem") as s:
    ...
```
