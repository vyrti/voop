//! Reverse proxy for signed-in requests, including WebSocket/HTTP upgrades.

use std::{borrow::Cow, net::IpAddr, time::Instant};

use axum::{
    Extension,
    body::Body,
    extract::{Request, State},
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version,
        header::{
            ACCEPT, ALLOW, ALT_SVC, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, COOKIE, HOST,
            LOCATION, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING,
            UPGRADE,
        },
    },
    response::{IntoResponse, Response},
};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tracing::{debug, warn};

use crate::{
    app::{Access, Peer, Shared, Via, encode_component, request_host, request_scheme},
    auth,
    config::{Config, Route},
    pages,
};

pub async fn handle(
    State(app): State<Shared>,
    Extension(peer): Extension<Peer>,
    req: Request,
) -> Response {
    let cfg = app.config.get();
    let path = req.uri().path();

    if path == "/_voop" || path.starts_with("/_voop/") {
        return pages::not_found(&cfg, path);
    }
    if !path_is_safe(path) {
        return pages::message(
            &cfg,
            StatusCode::BAD_REQUEST,
            "Address not accepted",
            "The address has . or .. segments (perhaps encoded), a backslash or a broken % escape. The gateway does not pass such addresses on.",
            true,
        );
    }
    let access = app.access(&cfg, req.headers(), &peer);
    if access == Access::Denied {
        return sign_in_required(&req);
    }
    // voop is not a forward proxy; CONNECT tunnels are never passed on.
    if req.method() == Method::CONNECT {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(ALLOW, "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")],
        )
            .into_response();
    }

    let Some(host) = request_host(req.headers(), req.uri()) else {
        return pages::message(
            &cfg,
            StatusCode::BAD_REQUEST,
            "Address not accepted",
            "The host name in the request is malformed.",
            false,
        );
    };
    let Some(route) = cfg.route_for(&host, path) else {
        return if path == "/" {
            pages::portal(&cfg, access == Access::Session)
        } else {
            pages::not_found(&cfg, path)
        };
    };

    // `/app` -> `/app/` so relative links inside a stripped app resolve correctly.
    if route.strip_prefix && route.prefix != "/" && path == route.prefix {
        let mut location = format!("{}/", route.prefix);
        if let Some(q) = req.uri().query() {
            location.push('?');
            location.push_str(q);
        }
        let mut res = StatusCode::PERMANENT_REDIRECT.into_response();
        if let Ok(v) = HeaderValue::from_str(&location) {
            res.headers_mut().insert(LOCATION, v);
        }
        return res;
    }

    forward(&app, &cfg, route, peer, req).await
}

/// Browsers navigating get sent to the sign-in page; API calls get a bare 401.
fn sign_in_required(req: &Request) -> Response {
    let navigating = matches!(*req.method(), Method::GET | Method::HEAD)
        && req
            .headers()
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/html"));
    if navigating {
        let target = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
        return crate::app::redirect(
            &format!("/_voop/login?next={}", encode_component(target)),
            None,
        );
    }
    (
        StatusCode::UNAUTHORIZED,
        [(CACHE_CONTROL, "no-store")],
        "sign-in required\n",
    )
        .into_response()
}

async fn forward(
    app: &Shared,
    cfg: &Config,
    route: &Route,
    peer: Peer,
    mut req: Request,
) -> Response {
    let started = Instant::now();
    let method = req.method().clone();
    let original_path = req.uri().path().to_string();

    let uri = match upstream_uri(route, req.uri()) {
        Some(u) => u,
        None => return pages::not_found(cfg, &original_path),
    };

    let upgrade = upgrade_protocol(req.headers());
    let client_upgrade = upgrade
        .as_ref()
        .and_then(|_| req.extensions_mut().remove::<OnUpgrade>());

    let (parts, mut body) = req.into_parts();
    let mut headers = parts.headers;
    // HTTP/3 carries the host in `:authority` rather than a Host header.
    let original_host = headers.get(HOST).cloned().or_else(|| {
        parts
            .uri
            .authority()
            .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
    });
    // Read before the client's forwarding headers are thrown away.
    let forwarding = Forwarding {
        chain: auth::forwarding_chain(cfg, &headers, &peer),
        proto: request_scheme(cfg, &headers, &peer),
        host: original_host.clone(),
    };

    strip_hop_by_hop(&mut headers);
    strip_cookie(&mut headers, cfg.cookie.name.as_bytes());
    if let Some(proto) = &upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(UPGRADE, proto.clone());
    }
    strip_forwarding(&mut headers);
    forwarding.apply(&mut headers);
    // An HTTP/3 request does not say up front whether a body follows;
    // without this, body-less GETs would reach HTTP/1.1 upstreams chunked.
    if peer.via == Via::H3
        && !headers.contains_key(CONTENT_LENGTH)
        && matches!(method, Method::GET | Method::HEAD)
    {
        body = Body::empty();
    }
    // Set explicitly: HTTP/3 requests have no Host header to keep, and the
    // client would otherwise fill in the upstream's own address.
    match original_host {
        Some(host) if route.preserve_host => headers.insert(HOST, host),
        _ => headers.insert(HOST, route.authority.clone()),
    };

    let mut upstream_req = axum::http::Request::new(body);
    *upstream_req.method_mut() = method.clone();
    *upstream_req.uri_mut() = uri;
    *upstream_req.version_mut() = Version::HTTP_11;
    *upstream_req.headers_mut() = headers;

    let result = tokio::time::timeout(cfg.upstream_timeout, app.client.request(upstream_req)).await;
    let mut res = match result {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => {
            warn!(route = %route.name, error = %e, "upstream request failed");
            return upstream_error(cfg, route, StatusCode::BAD_GATEWAY);
        }
        Err(_) => {
            warn!(route = %route.name, "upstream did not answer in time");
            return upstream_error(cfg, route, StatusCode::GATEWAY_TIMEOUT);
        }
    };
    debug!(
        route = %route.name, %method, path = %original_path, status = res.status().as_u16(),
        ms = started.elapsed().as_millis() as u64, "proxied"
    );
    // Alt-Svc speaks for the whole origin, which is voop's, not the upstream's.
    // voop adds its own (VOOP_ALT_SVC) on the way out.
    res.headers_mut().remove(ALT_SVC);

    if res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(client_upgrade) = client_upgrade else {
            return upstream_error(cfg, route, StatusCode::BAD_GATEWAY);
        };
        let upstream_upgrade = hyper::upgrade::on(&mut res);
        let name = route.name.clone();
        tokio::spawn(async move {
            match tokio::try_join!(client_upgrade, upstream_upgrade) {
                Ok((client, upstream)) => {
                    let mut client = TokioIo::new(client);
                    let mut upstream = TokioIo::new(upstream);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
                Err(e) => debug!(route = %name, error = %e, "upgrade failed"),
            }
        });
        let (mut parts, _) = res.into_parts();
        parts.version = Version::HTTP_11;
        return Response::from_parts(parts, Body::empty());
    }

    let (mut parts, body) = res.into_parts();
    // Our side of the connection speaks HTTP/1.1 whatever the upstream used.
    parts.version = Version::HTTP_11;
    strip_hop_by_hop(&mut parts.headers);
    Response::from_parts(parts, Body::new(body))
}

fn upstream_uri(route: &Route, original: &Uri) -> Option<Uri> {
    let path = original.path();
    let rest = if route.strip_prefix && route.prefix != "/" {
        &path[route.prefix.len()..]
    } else {
        path
    };
    let mut target =
        String::with_capacity(route.origin.len() + route.base_path.len() + path.len() + 1);
    target.push_str(&route.origin);
    target.push_str(&route.base_path);
    if rest.is_empty() {
        target.push('/');
    } else {
        target.push_str(rest);
    }
    if let Some(q) = original.query() {
        target.push('?');
        target.push_str(q);
    }
    target.parse().ok()
}

fn upstream_error(cfg: &Config, route: &Route, status: StatusCode) -> Response {
    let text = if status == StatusCode::GATEWAY_TIMEOUT {
        format!(
            "{} took longer than {} seconds to answer. Try again shortly.",
            route.title,
            cfg.upstream_timeout.as_secs()
        )
    } else {
        format!(
            "{} could not be reached. It may be restarting or down; try again shortly.",
            route.title
        )
    };
    pages::message(cfg, status, "The service did not answer", &text, true)
}

/// `Some(protocol)` if the client asked to switch protocols (e.g. WebSocket).
fn upgrade_protocol(headers: &HeaderMap) -> Option<HeaderValue> {
    let wants_upgrade = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    if wants_upgrade {
        headers.get(UPGRADE).cloned()
    } else {
        None
    }
}

const HOP_BY_HOP: [HeaderName; 7] = [
    CONNECTION,
    PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION,
    TE,
    TRAILER,
    TRANSFER_ENCODING,
    UPGRADE,
];

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .filter(|n| *n != HOST)
        .collect();
    for name in listed {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
}

/// Removes the gateway's session cookie so upstream apps never see it.
fn strip_cookie(headers: &mut HeaderMap, name: &[u8]) {
    if !headers.contains_key(COOKIE) {
        return;
    }
    let mut kept: Vec<u8> = Vec::new();
    for value in headers.get_all(COOKIE) {
        for pair in value.as_bytes().split(|&b| b == b';') {
            let pair = pair.trim_ascii();
            let pair_name = pair
                .split(|&b| b == b'=')
                .next()
                .unwrap_or(pair)
                .trim_ascii();
            if pair.is_empty() || pair_name == name {
                continue;
            }
            if !kept.is_empty() {
                kept.extend_from_slice(b"; ");
            }
            kept.extend_from_slice(pair);
        }
    }
    headers.remove(COOKIE);
    if let Ok(v) = HeaderValue::from_bytes(&kept)
        && !kept.is_empty()
    {
        headers.insert(COOKIE, v);
    }
}

/// Does the header let a client claim another address, scheme, host, path or
/// identity? Upstreams often believe these because "the proxy sets them".
fn is_forwarding_header(name: &HeaderName) -> bool {
    let name = name.as_str();
    name.starts_with("x-forwarded-")
        || matches!(
            name,
            "forwarded"
                | "x-real-ip"
                | "x-client-ip"
                | "client-ip"
                | "true-client-ip"
                | "x-cluster-client-ip"
                | "cf-connecting-ip"
                | "fastly-client-ip"
                | "x-proxyuser-ip"
                | "x-original-forwarded-for"
                | "x-original-host"
                | "x-original-url"
                | "x-original-uri"
                | "x-rewrite-url"
                | "x-host"
        )
}

/// Drops every forwarding header that came in, whoever sent it. voop then
/// sets the ones it can vouch for, so an upstream sees the same set whether
/// the request came over HTTP/3, from Traefik or from anything else.
fn strip_forwarding(headers: &mut HeaderMap) {
    let names: Vec<HeaderName> = headers
        .keys()
        .filter(|n| is_forwarding_header(n))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}

/// What voop tells the upstream about the client.
struct Forwarding {
    /// Client first, then the proxies voop trusts, then the connection's peer.
    chain: Vec<IpAddr>,
    proto: &'static str,
    host: Option<HeaderValue>,
}

impl Forwarding {
    fn apply(&self, headers: &mut HeaderMap) {
        let chain = self
            .chain
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        if let Ok(v) = HeaderValue::from_str(&chain) {
            headers.insert("x-forwarded-for", v);
        }
        if let Some(client) = self.chain.first()
            && let Ok(v) = HeaderValue::from_str(&client.to_string())
        {
            headers.insert("x-real-ip", v);
        }
        headers.insert("x-forwarded-proto", HeaderValue::from_static(self.proto));
        let default_port = if self.proto == "https" { "443" } else { "80" };
        let port = self
            .host
            .as_ref()
            .and_then(|h| h.to_str().ok())
            .and_then(explicit_port)
            .unwrap_or(default_port);
        if let Ok(v) = HeaderValue::from_str(port) {
            headers.insert("x-forwarded-port", v);
        }
        if let Some(host) = &self.host {
            headers.insert("x-forwarded-host", host.clone());
        }
    }
}

/// `8443` in `host:8443` or `[::1]:8443`.
fn explicit_port(host: &str) -> Option<&str> {
    let port = match host.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?.1.strip_prefix(':')?,
        None => host.rsplit_once(':')?.1,
    };
    (!port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())).then_some(port)
}

/// How many layers of percent-encoding are looked through.
const MAX_DECODE_DEPTH: usize = 3;

/// Rejects request paths an upstream could resolve to somewhere other than the
/// route voop matched: `.` and `..` segments, also percent-encoded (`%2e`),
/// double-encoded (`%252e`), hidden behind an encoded slash or backslash
/// (`..%2f`) or a `;` parameter (`..;`), and raw backslashes, control
/// characters or broken escapes. Browsers never send these; encoded slashes
/// on their own (`a%2Fb`, used by some APIs) are fine.
fn path_is_safe(path: &str) -> bool {
    let raw = path.as_bytes();
    if raw.first() != Some(&b'/') || raw.contains(&b'\\') {
        return false;
    }
    let mut level = Cow::Borrowed(raw);
    for depth in 0..=MAX_DECODE_DEPTH {
        if has_dot_segment(&level) || level.iter().any(u8::is_ascii_control) {
            return false;
        }
        if depth == MAX_DECODE_DEPTH || !level.contains(&b'%') {
            break;
        }
        // The request's own escapes must be well formed; deeper down a `%`
        // may simply be a literal percent sign that was sent as `%25`.
        match percent_decode(&level, depth == 0) {
            Some(decoded) => level = Cow::Owned(decoded),
            None => return false,
        }
    }
    true
}

fn has_dot_segment(path: &[u8]) -> bool {
    path.split(|&b| b == b'/' || b == b'\\')
        .map(|segment| segment.split(|&b| b == b';').next().unwrap_or(segment))
        .any(|segment| segment == b"." || segment == b"..")
}

/// Decodes `%XX` escapes. Strict: a broken escape is an error; otherwise it
/// is kept as it is.
fn percent_decode(input: &[u8], strict: bool) -> Option<Vec<u8>> {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16)).map(|d| d as u8);
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' {
            match (hex(input.get(i + 1)), hex(input.get(i + 2))) {
                (Some(high), Some(low)) => {
                    out.push(high << 4 | low);
                    i += 3;
                    continue;
                }
                _ if strict => return None,
                _ => {}
            }
        }
        out.push(input[i]);
        i += 1;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn route(toml: &str) -> Config {
        Config::parse(toml).unwrap()
    }

    #[test]
    fn rewrites_paths() {
        let c = route(
            r#"
            [[route]]
            name = "a"
            prefix = "/a"
            strip_prefix = true
            upstream = "http://svc.ns:8080/base"
            [[route]]
            name = "b"
            prefix = "/b"
            upstream = "http://b"
        "#,
        );
        let a = &c.routes[0];
        let b = &c.routes[1];
        assert_eq!(
            upstream_uri(a, &Uri::from_static("/a/x/y?q=1")).unwrap(),
            "http://svc.ns:8080/base/x/y?q=1"
        );
        assert_eq!(
            upstream_uri(a, &Uri::from_static("/a/")).unwrap(),
            "http://svc.ns:8080/base/"
        );
        assert_eq!(
            upstream_uri(b, &Uri::from_static("/b/z")).unwrap(),
            "http://b/b/z"
        );
    }

    #[test]
    fn session_cookie_never_reaches_upstream() {
        let mut h = HeaderMap::new();
        h.append(
            COOKIE,
            HeaderValue::from_static("a=1; __Host-voop=secret; b=2"),
        );
        h.append(COOKIE, HeaderValue::from_static("__Host-voop=again"));
        strip_cookie(&mut h, b"__Host-voop");
        assert_eq!(h.get_all(COOKIE).iter().count(), 1);
        assert_eq!(h.get(COOKIE).unwrap(), "a=1; b=2");

        let mut only = HeaderMap::new();
        only.insert(COOKIE, HeaderValue::from_static("__Host-voop=secret"));
        strip_cookie(&mut only, b"__Host-voop");
        assert!(only.get(COOKIE).is_none());
    }

    #[test]
    fn traversal_is_refused() {
        for ok in [
            "/",
            "/app/x",
            "/app/x.y/..z/...",
            "/api/queues/%2F/q",
            "/group%2Fproject",
            "/file%2Etxt",
            "/100%25",
            "/a;b=c/d",
            "/caf%C3%A9",
        ] {
            assert!(path_is_safe(ok), "refused {ok}");
        }
        for bad in [
            "/app/../x",
            "/app/./x",
            "/app/..",
            "/app/%2e%2e/x",
            "/app/%2E%2e/x",
            "/app/.%2E/x",
            "/app/%2e/x",
            "/app/..%2fx",
            "/app/..%2Fx",
            "/app/%2e%2e%2fx",
            "/app/..%5cx",
            "/app/%2e%2e%5Cx",
            "/app/%252e%252e/x",
            "/app/%25252e%25252e/x",
            "/app/%252e%252e%252fx",
            "/app/..;/x",
            "/app/..;jsessionid=1/x",
            "/app/%2e%2e;/x",
            "/app\\..\\x",
            "/app/%zz",
            "/app/%2",
            "/app/%00",
            "/app/%0a",
            "*",
            "",
        ] {
            assert!(!path_is_safe(bad), "accepted {bad}");
        }
    }

    #[test]
    fn forwarding_headers_are_rebuilt() {
        let cfg = route(r#"trusted_proxies = ["10.244.0.0/16"]"#);
        let spoofed = |h: &mut HeaderMap| {
            for (name, value) in [
                ("x-forwarded-for", "6.6.6.6"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "evil.example"),
                ("x-forwarded-user", "admin"),
                ("x-forwarded-email", "admin@example.com"),
                ("x-forwarded-prefix", "/admin"),
                ("x-forwarded-client-cert", "Hash=1"),
                ("x-real-ip", "6.6.6.6"),
                ("forwarded", "for=6.6.6.6"),
                ("true-client-ip", "6.6.6.6"),
                ("x-original-url", "/admin"),
            ] {
                h.insert(name, HeaderValue::from_static(value));
            }
        };
        let send = |h: &HeaderMap, peer: Peer, host: &'static str| {
            let f = Forwarding {
                chain: auth::forwarding_chain(&cfg, h, &peer),
                proto: request_scheme(&cfg, h, &peer),
                host: Some(HeaderValue::from_static(host)),
            };
            let mut out = h.clone();
            strip_forwarding(&mut out);
            f.apply(&mut out);
            out
        };
        let only_ours = |h: &HeaderMap| {
            let mut names: Vec<&str> = h.keys().map(|n| n.as_str()).collect();
            names.sort_unstable();
            assert_eq!(
                names,
                [
                    "x-forwarded-for",
                    "x-forwarded-host",
                    "x-forwarded-port",
                    "x-forwarded-proto",
                    "x-real-ip"
                ]
            );
        };

        // A stranger talking to the TCP port directly: nothing it said survives.
        let mut h = HeaderMap::new();
        spoofed(&mut h);
        let stranger = Peer {
            addr: "203.0.113.7:5000".parse().unwrap(),
            via: Via::Tcp,
        };
        let out = send(&h, stranger, "gate.example.com");
        only_ours(&out);
        assert_eq!(out["x-forwarded-for"], "203.0.113.7");
        assert_eq!(out["x-real-ip"], "203.0.113.7");
        assert_eq!(out["x-forwarded-proto"], "http");
        assert_eq!(out["x-forwarded-port"], "80");
        assert_eq!(out["x-forwarded-host"], "gate.example.com");

        // HTTP/3 straight from the browser.
        let quic = Peer {
            addr: "198.51.100.1:443".parse().unwrap(),
            via: Via::H3,
        };
        let out = send(&h, quic, "gate.example.com");
        only_ours(&out);
        assert_eq!(out["x-forwarded-for"], "198.51.100.1");
        assert_eq!(out["x-forwarded-proto"], "https");
        assert_eq!(out["x-forwarded-port"], "443");

        // Traefik: its chain is kept from the client it saw onwards, and its
        // scheme is believed; other forwarding headers are still dropped.
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 85.253.132.32"),
        );
        let traefik = Peer {
            addr: "10.244.0.113:5000".parse().unwrap(),
            via: Via::Tcp,
        };
        let out = send(&h, traefik, "gate.example.com:8443");
        only_ours(&out);
        assert_eq!(out["x-forwarded-for"], "85.253.132.32, 10.244.0.113");
        assert_eq!(out["x-real-ip"], "85.253.132.32");
        assert_eq!(out["x-forwarded-proto"], "https");
        assert_eq!(out["x-forwarded-port"], "8443");
        assert_eq!(out["x-forwarded-host"], "gate.example.com:8443");
    }

    #[test]
    fn ports() {
        assert_eq!(explicit_port("a.example:8443"), Some("8443"));
        assert_eq!(explicit_port("a.example"), None);
        assert_eq!(explicit_port("[::1]:80"), Some("80"));
        assert_eq!(explicit_port("[::1]"), None);
        assert_eq!(explicit_port("a.example:"), None);
    }

    #[test]
    fn hop_by_hop_headers_are_dropped() {
        let mut h = HeaderMap::new();
        h.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, x-secret, host"),
        );
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert(HOST, HeaderValue::from_static("gate"));
        h.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        strip_hop_by_hop(&mut h);
        assert!(h.get("x-secret").is_none() && h.get(TRANSFER_ENCODING).is_none());
        assert!(h.get(HOST).is_some());
    }
}
