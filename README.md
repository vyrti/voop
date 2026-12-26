# voop

A small password gate and reverse proxy for services inside a Kubernetes
cluster. One shared password — or an IP allowlist — guards internal services;
routes live in a ConfigMap and reload live. Browsers use HTTP/3 (QUIC) or
HTTP/1.1 via Traefik; upstreams are always plain HTTP/1.1. Stateless signed-cookie
sessions, server-rendered HTML, no JavaScript. `FROM scratch` image, one static
musl binary (UID 65532, read-only root). Rust/tokio/axum/hyper/quinn/h3.

## Run locally

```sh
export VOOP_PASSWORD_HASH=$(printf 'some long password\n' | cargo run -q -- hash)
export VOOP_SESSION_KEY=$(cargo run -q -- keygen)
VOOP_CONFIG=./config.toml VOOP_LISTEN=127.0.0.1:8080 cargo run
```

Set `cookie_secure = false` in the local config for plain HTTP.

## Configuration

Secrets come from the environment (the Deployment fills them from a Secret):
`VOOP_PASSWORD_HASH` (argon2id, required), `VOOP_SESSION_KEY` (base64 ≥ 32
bytes, required), `VOOP_CONFIG` (`/etc/voop/config.toml`), `VOOP_LISTEN`
(`0.0.0.0:8080`), `VOOP_LOG` (`info`), `VOOP_H3_LISTEN` (e.g. `0.0.0.0:8443`;
unset disables HTTP/3), `VOOP_TLS_CERT`/`VOOP_TLS_KEY` (`/etc/voop/tls/tls.{crt,key}`),
`VOOP_ALT_SVC` (`h3=":443"; ma=86400`; empty disables it).

The ConfigMap holds `config.toml`:

```toml
title = "voop"
session_ttl = 43200                     # seconds, 60 s to 30 days
# cookie_domain = "gate.example.com"    # share sign-in with *.gate.example.com
# cookie_secure = true                  # false only for plain-HTTP local testing
ip_allowlist = ["203.0.113.7"]          # skip the password from here
trusted_proxies = ["10.244.0.0/16"]     # whose X-Forwarded-For is believed

[[route]]
name = "grafana"
prefix = "/grafana"                     # default "/"
# host = "grafana.gate.example.com"     # optional: match this host only
upstream = "http://grafana.monitoring.svc.cluster.local"
strip_prefix = false                    # true: /grafana/x → upstream /x
preserve_host = true                    # false: send the upstream's Host
```

Re-read every 10 s; an invalid edit is logged and ignored. First match wins:
host routes beat hostless, then longest `prefix`. `trusted_proxies` are the
ingress networks — such a proxy must strip client forwarding headers and
preserve `Host`; voop reads only `X-Forwarded-For`/`-Proto` from it
(`X-Forwarded-Host` is not supported). Apps behind a prefix need relative
links or sub-path config (e.g. Grafana `root_url`); `/`-only apps use `host`.

## Security model

See `bugs.txt` for still-open items. In brief: argon2id only, OWASP minimums
and hard maximums enforced at startup; 10 checks/client/15 min (IPv6 per /64,
counted at attempt start), ≤ 2 concurrent, full limiter refuses new clients.
Sessions are HMAC-SHA256 cookies (`HttpOnly`, `Secure`, `SameSite=Lax`,
`__Host-`/`__Secure-`), stripped before upstream; rotating key/password
revokes everyone. POST forms require exact-scheme+host `Origin` or
`Sec-Fetch-Site: same-origin`; `next=` is local-paths only. Client IP is the
QUIC peer (HTTP/3) or the trusted proxy's hop (TCP); all incoming forwarding
headers are stripped and rebuilt. `.`/`..` paths (any encoding) get 400 before
routing; `CONNECT` is refused. Upstreams are operator ConfigMap only
(`http://`, no credentials) — egress NetworkPolicy is the SSRF boundary.
Limits: 15 s/64 KiB headers, 30 s body idle, 20 s own pages, ≤ 4096 TCP
connections; HTTP/3 is TLS 1.3 (post-quantum hybrid, no 0-RTT) with hot-reloaded
certs. Proxied streams are uncapped by design. Own pages send strict CSP,
`X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `no-store` and HSTS.

## Build & deploy

```sh
cargo test
scripts/build-image.sh git.seamon.eu/voop/voop:0.3.0   # zigbuild + container build
REGISTRY_USER=… REGISTRY_PASSWORD=… scripts/push.sh git.seamon.eu/voop/voop:0.3.0
```

Production: behind Traefik (TCP) plus direct UDP 443 for HTTP/3, configured
from the GitOps catalog (`apps/voop`); config edits reload without a restart.
`examples/h3probe.rs` probes HTTP/3 (`--insecure` is loopback-only).

## License

Dual-licensed under the MIT License or the Apache License, Version 2.0, at
your option. Copyright © 2026 voop contributors. See
[`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).
