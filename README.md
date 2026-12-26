# voop

A small password gate and reverse proxy for services inside a Kubernetes
cluster. One shared password opens a list of internal services, and listed IP
networks can skip the password. Routes and the allowlist live in a ConfigMap.
Browsers can reach voop over HTTP/3 (QUIC) or HTTP/1.1. Upstreams are always
reached over HTTP/1.1. Built with Rust, tokio, axum, hyper, quinn and h3. The UI
is server-rendered HTML and one stylesheet, with no JavaScript.

- **Stateless.** A session is a signed cookie (`v1.<expiry>.<HMAC-SHA256>`).
  Nothing is stored on the server, so any number of replicas can serve any user.
- **Small image.** `FROM scratch` with one static musl binary (thin LTO), cross-compiled
  on the host. It runs as UID 65532 on a read-only root filesystem.
- **Live routes.** The ConfigMap is re-read every 10 seconds. An invalid edit is
  logged and ignored, and the previous routes stay live.

## How requests flow

```
browser ──TCP 443, TLS──> Traefik ──HTTP/1.1──┐
browser ──UDP 443, QUIC (HTTP/3)──────────────┴─> voop (2 replicas) ──HTTP/1.1──> svc.ns.svc.cluster.local
                              │
                              ├─ /_voop/login     sign-in form (POST checks argon2id)
                              ├─ /_voop/logout    clears the cookie (POST)
                              ├─ /_voop/          service list
                              ├─ /_voop/healthz   probes
                              └─ everything else  needs a valid cookie, then proxied
```

The browser's first request goes over TCP through Traefik. voop answers with
`Alt-Svc: h3=":443"`, and later requests switch to HTTP/3 on UDP 443 of the same
host, which goes straight to voop (Service `voop-h3`). voop terminates QUIC
with the certificate cert-manager issues for the Ingress. If UDP is blocked,
browsers stay on TCP.

The first matching route wins. Routes tied to the request's host beat routes
without a host, and after that the longest `prefix` wins. If no route matches
`/`, the service list is shown there.

## Security model

| Concern | What voop does |
| --- | --- |
| Password storage | Only an argon2id hash is configured (`voop hash`). At startup the hash must meet an OWASP Argon2id setting (for example m=19456 KiB, t=2) with a salt of at least 16 bytes and a 32–64-byte output. It may cost at most 64 MiB, 10 passes and 8 lanes, so a sign-in attempt cannot exhaust the pod. |
| IP allowlist | `ip_allowlist` skips the password and is checked against the real client address. For HTTP/3 that is the QUIC peer: the handshake proves the client receives packets there, connection migration is off, and 0-RTT is off. For HTTP/1.1 it is the `X-Forwarded-For` hop added by a `trusted_proxies` peer. Forwarding headers from anyone else, and all of them on HTTP/3, are ignored. A client whose address cannot be worked out matches no entry. In both lists, entries broader than /8 (IPv4) or /16 (IPv6), or containing `0.0.0.0` or `::`, are rejected. |
| HTTP/3 TLS | TLS 1.3 only, full certificate chain, post-quantum hybrid key exchange (X25519MLKEM768, aws-lc-rs), no 0-RTT replay window. Certificates are hot-reloaded when cert-manager renews them. |
| QUIC abuse | Each connection is capped at 100 concurrent requests, with 15 s to send request headers, a 64 KiB header limit and a 30 s idle timeout. At most 4096 connections are open; above 256, unvalidated clients get a stateless Retry first. |
| Brute force | 10 password checks per client address per 15 min, then HTTP 429; a correct password resets the count. An attempt is counted when it starts, so a burst of parallel requests gets no more than 10 checks either. IPv6 is counted per /64. The table holds up to 100,000 clients. When it is full, new clients are refused until entries expire; tracked clients keep their counts, so filling it frees no one. At most 2 argon2 checks run at once, even if clients disconnect mid-check, so login floods cannot use up CPU or memory. |
| Session forgery | HMAC-SHA256 with a key derived from `VOOP_SESSION_KEY` and the password hash, checked in constant time. Tokens claiming more than `session_ttl` are rejected. |
| Revocation | Stateless sessions cannot be revoked one at a time. Rotating the session key or the password signs everyone out. |
| Cookie | `HttpOnly`, `Secure`, `SameSite=Lax`. Uses the `__Host-` prefix, or `__Secure-` when `cookie_domain` is set. |
| Cookie leakage | The voop cookie is removed from requests before they reach upstreams. |
| CSRF | Login and logout are POST forms. `Origin` must be exactly the scheme and host the form was sent to. HTTP/3 is HTTPS, behind a trusted proxy its `X-Forwarded-Proto` decides, and a direct TCP client is plain HTTP. While cookies are Secure, only HTTPS is accepted. Without `Origin`, a request needs `Sec-Fetch-Site: same-origin`, and one with neither is refused. |
| Open redirects | `next=` only accepts local paths: no `//host`, backslashes or control characters. |
| Own pages | CSP `default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'`, plus `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `no-store` and HSTS. These are on every response under `/_voop/`, including form errors and timeouts. Malformed `Host` headers get 400. Upstream `Alt-Svc` headers are removed, since they would speak for voop's whole origin. |
| Slowloris | Request headers must arrive within 15 s, which also closes keep-alive connections idle that long, and header buffers are capped at 64 KiB. A request body that sends nothing for 30 s is cut off. voop's own pages, including reading the sign-in form, must finish within 20 s. At most 4096 TCP connections, WebSocket tunnels included, are open at once; beyond that new ones wait in the listen backlog for a free slot. By design, uploads, downloads, server-sent events and WebSocket tunnels have no size cap or total time limit and stream straight through; the connection cap bounds them. |
| Path traversal | Paths with `.` or `..` segments are refused with 400 before route matching. This covers percent-encoded and double-encoded forms, forms hidden behind `%2f`, `%5c` or `;`, raw backslashes, control characters and malformed escapes. So a request cannot leave the matched prefix or the upstream's base path. An encoded slash on its own (`a%2Fb`) is passed on. |
| SSRF | Upstreams come only from the ConfigMap and must be `http://` with no credentials. Users cannot choose an upstream. Whoever edits the ConfigMap is trusted. The egress NetworkPolicy, not voop, keeps upstreams inside the cluster. |
| Network | NetworkPolicy allows TCP in only from Traefik; UDP (HTTP/3) is open to all. Outbound traffic may only go to DNS and cluster pods (no internet, nodes or API server). |
| Forwarding headers | Every incoming `X-Forwarded-*`, `Forwarded`, `X-Real-IP` and similar client-address header (`True-Client-IP`, `X-Original-URL`, …) is removed, on HTTP/3 and HTTP/1.1 alike. voop then sets `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`, `-Host` and `-Port` itself. `X-Forwarded-For` starts at the client voop identified, followed by the trusted proxies and the connection's peer. Hops a client wrote before that are dropped. `X-Forwarded-Proto` from a trusted proxy is kept, and is `https` for HTTP/3. `CONNECT` is refused. |
| Pod | Runs as non-root, read-only root filesystem, all capabilities dropped, seccomp `RuntimeDefault`, no service-account token, PSA `restricted`. |

Set `trusted_proxies` to the networks the ingress proxy runs in (the pod CIDR
here). The bundled NetworkPolicy makes sure only Traefik can reach the TCP port.
A trusted proxy must strip or overwrite forwarding headers from its own clients,
and pass on the original `Host` header. Traefik does both by default. voop
reads only `X-Forwarded-For` and `X-Forwarded-Proto` from it. A proxy that
rewrites `Host` and moves the original into `X-Forwarded-Host` is not supported.

Use a long random password, e.g. `openssl rand -base64 24`.

## Configuration

Secrets come from environment variables, which the Deployment fills from a Secret:

| Variable | |
| --- | --- |
| `VOOP_PASSWORD_HASH` | argon2id hash from `voop hash` (required) |
| `VOOP_SESSION_KEY` | base64 key of at least 32 bytes, from `voop keygen` (required) |
| `VOOP_CONFIG` | config file, default `/etc/voop/config.toml` |
| `VOOP_LISTEN` | default `0.0.0.0:8080` |
| `VOOP_LOG` | `error`, `warn`, `info` (default), `debug` (per-request lines) |
| `VOOP_H3_LISTEN` | UDP address for HTTP/3, e.g. `0.0.0.0:8443`. Unset means HTTP/3 is off. |
| `VOOP_TLS_CERT` / `VOOP_TLS_KEY` | PEM chain and key for QUIC, default `/etc/voop/tls/tls.{crt,key}` |
| `VOOP_ALT_SVC` | `Alt-Svc` value sent on HTTP/1.1 responses, default `h3=":443"; ma=86400`; empty disables it. Upstream `Alt-Svc` headers are always removed. |

The ConfigMap holds `config.toml`:

```toml
title = "voop"                  # page title
session_ttl = 43200              # seconds, 60 s to 30 days
# cookie_domain = "gate.example.com"  # share sign-in with *.gate.example.com host routes
# cookie_secure = true           # false only for plain-HTTP local testing
# same_site = "lax"              # or "strict"
ip_allowlist = ["203.0.113.7", "198.51.100.0/24"]  # skip the password from here
trusted_proxies = ["10.244.0.0/16"]  # whose X-Forwarded-For is believed
# upstream_timeout = 60          # seconds to wait for response headers

[[route]]
name = "grafana"                 # a-z, 0-9, -
title = "Grafana"                # shown in the list (defaults to name)
description = "Dashboards"       # optional
prefix = "/grafana"              # path prefix (default "/")
# host = "grafana.gate.example.com"   # optional: match this host only
upstream = "http://grafana.monitoring.svc.cluster.local"  # may include a base path
strip_prefix = false             # true: /grafana/x reaches the upstream as /x
preserve_host = true             # false: send the upstream's own Host header
```

Apps behind a path prefix must either work with relative links
(`strip_prefix = true`) or be told their sub-path, for example Grafana's
`root_url` with `serve_from_sub_path`. Apps that only work at `/` can get their
own `host`. WebSockets and server-sent events are proxied. Browsers open WebSockets over
HTTP/1.1, because voop does not offer WebSockets over HTTP/3. Request trailers
are not passed on to upstreams on either protocol. Response trailers reach
HTTP/3 clients only.

## Build

The image is `FROM scratch` plus one binary. Nothing is compiled inside the
image build: the static linux/amd64 binary is cross-compiled on the host with
[cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild), and the image
is built in under a second.

```sh
brew install zig && cargo install cargo-zigbuild   # once
cargo test
scripts/build-image.sh git.seamon.eu/voop/voop:0.3.0     # zigbuild -j 6 + container build
REGISTRY_USER=forgejo-admin REGISTRY_PASSWORD=<write:package token> \
  scripts/push.sh git.seamon.eu/voop/voop:0.3.0
```

The release profile uses `lto = "thin"`, `codegen-units = 1` and `strip = true`.
The binary is 6.3 MB, statically linked against musl, and includes aws-lc for
QUIC TLS. A first build takes about 2.5 min; later builds take about 25 s.

`scripts/push.sh` uploads through the registry API with curl instead of
`container image push`. Apple `container` uploads the platform manifest and
then the index under the same tag, and Forgejo keeps only the index. That
deletes the platform manifest and its blobs, so pulls fail with
`manifest … not found`. The script uploads blobs and the platform manifest by
digest, then tags the index, the same order `docker buildx` uses. It also
avoids `container`'s keychain prompt.

## Deploy

voop is deployed by Argo CD from the GitOps catalog (`vyrti/seamon-gitops`,
`apps/voop`), at https://voop.seamon.eu:

- **Chart:** `apps/voop` holds the Deployment, Services (TCP for Traefik,
  UDP 443 for HTTP/3), Ingress, cert-manager Certificate (Let's Encrypt,
  DNS-01), NetworkPolicies and two demo upstreams. `clusters/ovh/templates/voop.yaml`
  is the Application.
- **Config:** routes and `ip_allowlist` are the `config` value in
  `apps/voop/values.yaml`. Push to `main` and the pods reload the file within
  about a minute, with no restart.
- **New version:** run `scripts/build-image.sh` and `scripts/push.sh` with a new
  tag, then change `image.tag` in `apps/voop/values.yaml` and push.
- **Secrets:** `voop-secret` (password hash, session key) and `voop-registry`
  (pull secret) are created once with kubectl. See `apps/voop/README.md`.
- **DNS:** the `voop.seamon.eu` A record comes from Terraform
  (`application_hostnames` in `ovh-kube/terraform/main.tf`).

## Checking HTTP/3

curl on macOS has no HTTP/3, so the repository includes a small client:

```sh
security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain > /tmp/roots.pem
cargo run --example h3probe -- https://voop.seamon.eu/_voop/login --ca /tmp/roots.pem
# Secrets come from files or stdin (@file, @-), never the command line:
printf 'origin: https://localhost:8443\n' > headers.txt
printf 'password=%s' "$PASSWORD" | cargo run --example h3probe -- \
    https://localhost:8443/_voop/login --connect 127.0.0.1:8443 --insecure \
    --header @headers.txt --data @-
```

`--insecure` skips certificate checks and is refused for anything but a
loopback address.

## Local run

```sh
printf 'some long password\n' | cargo run -q -- hash   # -> $HASH
VOOP_PASSWORD_HASH="$HASH" VOOP_SESSION_KEY="$(cargo run -q -- keygen)" \
VOOP_CONFIG=./config.toml VOOP_LISTEN=127.0.0.1:8080 cargo run
```

Set `cookie_secure = false` in the local config when using plain HTTP.
