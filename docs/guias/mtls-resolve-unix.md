# mTLS, override de DNS y socket unix

Tres parámetros de `Session`/`AsyncSession` pensados para hablar con backends
propios o daemons locales: certificado de cliente (mTLS), fijar un host a una
IP sin tocar DNS real (estilo `curl --resolve`), y dialear un socket unix en
vez de TCP/IP.

## Certificado de cliente (mTLS)

`cert=` acepta lo mismo que `requests`: una ruta a un PEM combinado (cert +
key en el mismo archivo), o una tupla `(cert, key)`. Si la clave privada está
cifrada, una tupla de tres elementos agrega la contraseña.

```python
from damned import Session

# cert + key en archivos separados
with Session(impersonate="chrome_155", cert=("client.pem", "client.key")) as s:
    r = s.get("https://mtls.internal.example.com/")

# cert + key combinados en un solo archivo
with Session(impersonate="chrome_155", cert="combined.pem") as s:
    r = s.get("https://mtls.internal.example.com/")

# clave privada cifrada (formato PEM clásico, cabecera DEK-Info)
with Session(impersonate="chrome_155", cert=("client.pem", "client.key", "s3cret")) as s:
    r = s.get("https://mtls.internal.example.com/")
```

Python lee los archivos del disco (la ruta nunca viaja a la capa nativa) y
manda el contenido PEM al core en Go, que arma el par con `tls.X509KeyPair` y
lo agrega a `Certificates` en la configuración TLS. El certificado se manda
igual en conexiones HTTP/1.1, HTTP/2 (vía uTLS) y HTTP/3 (QUIC usa su propio
`tls.Config`, pero comparte el mismo par cert/key).

El soporte de clave cifrada cubre el formato PEM clásico (`DEK-Info` +
cifrado simétrico de OpenSSL); claves PKCS#8 cifradas (`ENCRYPTED PRIVATE
KEY`) no están soportadas todavía — descifralas antes con `openssl pkcs8` si
hace falta.

## Override de DNS (`resolve=`)

`resolve=` fija un `"host:puerto"` a una IP (opcionalmente con otro puerto),
sin resolver DNS de verdad — igual que `--resolve` de curl o `/etc/hosts` por
petición. Sirve para probar contra un servidor sin publicarlo en DNS, o para
fijar la IP de un backend que cambia de resolución según la red.

```python
with Session(
    impersonate="chrome_155",
    resolve={
        "example.com:443": "203.0.113.10",       # mismo puerto que el pedido
        "example.com:80": "203.0.113.10:8080",    # puerto distinto
    },
) as s:
    r = s.get("https://example.com/")  # dialea 203.0.113.10:443
```

El `Host` header y el SNI del `ClientHello` siguen siendo `example.com`: sólo
cambia la IP real a la que se conecta el socket TCP, así que el fingerprint
TLS no se altera y el servidor de destino ve el nombre esperado. Esto es
distinto de `doh=` (resuelve registros HTTPS/SVCB para ECH vía DNS-over-HTTPS)
y no lo reemplaza.

`resolve=` sólo aplica a conexiones directas (sin `proxy=`/`proxies=`) y a
transporte TCP (HTTP/1.1, HTTP/2 y WebSocket); no aplica a HTTP/3 (QUIC
resuelve por su cuenta) ni cuando hay un proxy de por medio (ahí la
resolución queda del lado del proxy).

## Socket unix (`unix_socket=`)

`unix_socket=` dialea ese socket unix para todas las requests de la sesión en
vez de abrir TCP/IP — pensado para hablar con daemons locales como el socket
de Docker, igual que `requests-unixsocket` en Python o `--unix-socket` de
curl. La URL de cada petición sigue siendo una URL `http://host/ruta`
normal: el host de la URL sólo se usa para el `Host` header (y el SNI si
fuera `https`), nunca para resolver una dirección real.

```python
with Session(impersonate="chrome_155", unix_socket="/var/run/docker.sock") as s:
    r = s.get("http://localhost/v1.41/containers/json")
    print(r.json())
```

**Limitación:** HTTP/3 no tiene sentido sobre un socket unix (QUIC es UDP).
Si la sesión pide `http_version="3"` o `"3only"` junto con `unix_socket=`, la
sesión cae automáticamente a HTTP/2 o HTTP/1.1 sobre el socket; forzar H3 por
petición (`http_version="3only"` en un `request()` puntual) devuelve error en
vez de intentar abrir QUIC.
