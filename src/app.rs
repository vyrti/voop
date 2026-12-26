//! The gateway's own endpoints under `/_voop/`; everything else goes to the proxy.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    Extension, Form, Router,
    body::Body,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode, Uri,
        header::{
            CACHE_CONTROL, CONTENT_TYPE, HOST, LOCATION, ORIGIN, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
        },
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use serde::Deserialize;
use tracing::{info, warn};

use crate::{
    auth::{self, Auth, Check},
    config::{Config, ConfigStore, canonical_ip},
    pages, proxy,
};

pub struct App {
    pub config: Arc<ConfigStore>,
    pub auth: Auth,
    pub client: Client<HttpConnector, Body>,
}

pub type Shared = Arc<App>;

/// How the request reached voop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// HTTP/1.1 over TCP, normally from Traefik.
    Tcp,
    /// HTTP/3 over QUIC, straight from the browser.
    H3,
}

/// Transport peer of the connection, inserted by the server loops.
#[derive(Clone, Copy, Debug)]
pub struct Peer {
    pub addr: SocketAddr,
    pub via: Via,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Valid session cookie.
    Session,
    /// No session, but the client address is on `ip_allowlist`.
    Allowlisted,
    Denied,
}

impl App {
    pub fn access(&self, cfg: &Config, headers: &HeaderMap, peer: &Peer) -> Access {
        if self.auth.is_signed_in(cfg, headers) {
            return Access::Session;
        }
        if cfg.is_allowlisted(auth::client_ip(cfg, headers, peer)) {
            Access::Allowlisted
        } else {
            Access::Denied
        }
    }
}

/// Upper bound for voop's own endpoints, including reading the sign-in form
/// and waiting for the password check, so a slow client cannot hold one open.
/// Proxied requests are bounded by `upstream_timeout` and the body idle timeout.
const OWN_PAGE_DEADLINE: Duration = Duration::from_secs(20);

pub fn router(app: Shared) -> Router {
    Router::new()
        .route("/_voop/", get(portal))
        .route("/_voop/login", get(login_form).post(login_submit))
        .route("/_voop/logout", post(logout))
        .route("/_voop/style.css", get(stylesheet))
        .route("/_voop/healthz", get(healthz))
        .route_layer(middleware::from_fn(own_page_deadline))
        // Outermost, so error responses (form rejections, the deadline's 408)
        // get the same security headers as rendered pages.
        .route_layer(middleware::from_fn_with_state(
            app.clone(),
            own_page_headers,
        ))
        .fallback(proxy::handle)
        // Applies to extractors only (the sign-in form); proxied bodies stream through.
        .layer(DefaultBodyLimit::max(8 * 1024))
        .with_state(app)
}

#[derive(Deserialize)]
struct NextQuery {
    next: Option<String>,
}

#[derive(Deserialize)]
struct LoginForm {
    password: String,
    #[serde(default)]
    next: String,
}

async fn portal(
    State(app): State<Shared>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
) -> Response {
    let cfg = app.config.get();
    match app.access(&cfg, &headers, &peer) {
        Access::Denied => redirect("/_voop/login?next=/_voop/", None),
        access => pages::portal(&cfg, access == Access::Session),
    }
}

async fn login_form(
    State(app): State<Shared>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    Query(q): Query<NextQuery>,
) -> Response {
    let cfg = app.config.get();
    let next = safe_next(q.next.as_deref());
    if app.access(&cfg, &headers, &peer) != Access::Denied {
        return redirect(&next, None);
    }
    pages::login(&cfg, &next, None, StatusCode::OK)
}

async fn login_submit(
    State(app): State<Shared>,
    Extension(peer): Extension<Peer>,
    uri: Uri,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let cfg = app.config.get();
    if !same_origin(&cfg, &headers, &uri, &peer) {
        return cross_site(&cfg);
    }
    let next = safe_next(Some(&form.next));
    let ip = auth::client_ip(&cfg, &headers, &peer);
    // Counted now, before the check: see `Limiter`.
    if let Err(wait) = app.auth.limiter.attempt(ip) {
        warn!(ip = %show_ip(ip), "sign-in refused: too many attempts");
        return pages::too_many_attempts(&cfg, wait);
    }

    let wrong = || {
        pages::login(
            &cfg,
            &next,
            Some("That password is not correct."),
            StatusCode::UNAUTHORIZED,
        )
    };
    if form.password.is_empty() || form.password.len() > auth::MAX_PASSWORD_LEN {
        return wrong();
    }
    match app.auth.check_password(form.password).await {
        Check::Valid => {
            app.auth.limiter.success(ip);
            info!(ip = %show_ip(ip), "sign-in succeeded");
            let cookie = auth::session_cookie(&cfg, &app.auth.issue(cfg.session_ttl));
            redirect(&next, Some(cookie))
        }
        Check::Invalid => {
            warn!(ip = %show_ip(ip), "sign-in failed: wrong password");
            wrong()
        }
        Check::Busy => {
            app.auth.limiter.refund(ip);
            pages::message(
                &cfg,
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is busy",
                "Too many passwords are being checked right now. Wait a few seconds and send the form again.",
                false,
            )
        }
    }
}

async fn logout(
    State(app): State<Shared>,
    Extension(peer): Extension<Peer>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let cfg = app.config.get();
    if !same_origin(&cfg, &headers, &uri, &peer) {
        return cross_site(&cfg);
    }
    redirect("/_voop/login", Some(auth::expired_cookie(&cfg)))
}

async fn stylesheet() -> Response {
    (
        [
            (CONTENT_TYPE, "text/css; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        pages::STYLESHEET,
    )
        .into_response()
}

async fn healthz() -> Response {
    ([(CACHE_CONTROL, "no-store")], "ok\n").into_response()
}

async fn own_page_deadline(req: Request, next: Next) -> Response {
    match tokio::time::timeout(OWN_PAGE_DEADLINE, next.run(req)).await {
        Ok(res) => res,
        Err(_) => (
            StatusCode::REQUEST_TIMEOUT,
            [(CACHE_CONTROL, "no-store")],
            "request took too long\n",
        )
            .into_response(),
    }
}

async fn own_page_headers(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    pages::security_headers(&app.config.get(), res.headers_mut());
    res
}

fn show_ip(ip: Option<IpAddr>) -> String {
    ip.map_or_else(|| "unknown".into(), |ip| ip.to_string())
}

fn cross_site(cfg: &Config) -> Response {
    pages::message(
        cfg,
        StatusCode::FORBIDDEN,
        "Form sent from another site",
        "This form only works from the gateway's own pages. Open the sign-in page directly and try again.",
        false,
    )
}

/// 303 to a local path; `location` must already be validated.
pub fn redirect(location: &str, cookie: Option<String>) -> Response {
    let mut res = StatusCode::SEE_OTHER.into_response();
    let h = res.headers_mut();
    if let Ok(v) = HeaderValue::from_str(location) {
        h.insert(LOCATION, v);
    }
    if let Some(v) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        h.insert(SET_COOKIE, v);
    }
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// Only same-site relative paths are allowed as post-login targets
/// (no `//host`, no backslashes, no control characters).
pub fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n)
            if n.starts_with('/')
                && !n.starts_with("//")
                && n.len() <= 2048
                && n.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
                && !n.starts_with("/_voop/log") =>
        {
            n.to_string()
        }
        _ => "/".to_string(),
    }
}

/// The scheme the client used to reach the gateway. HTTP/3 is always HTTPS;
/// behind a trusted proxy its `X-Forwarded-Proto` is believed; a direct TCP
/// client spoke plain HTTP.
pub fn request_scheme(cfg: &Config, headers: &HeaderMap, peer: &Peer) -> &'static str {
    let proxy_said_https = || {
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
    };
    match peer.via {
        Via::H3 => "https",
        Via::Tcp if cfg.is_trusted_proxy(canonical_ip(peer.addr.ip())) && proxy_said_https() => {
            "https"
        }
        Via::Tcp => "http",
    }
}

/// CSRF check for our POST forms, failing closed. The browser-supplied Origin
/// must be exactly the scheme and authority the form was sent to (Host
/// header, or `:authority` in HTTP/3). Without Origin, only a browser's
/// `Sec-Fetch-Site: same-origin` is accepted; clients that send neither are refused.
fn same_origin(cfg: &Config, headers: &HeaderMap, uri: &Uri, peer: &Peer) -> bool {
    let Some(origin) = headers.get(ORIGIN) else {
        return headers
            .get("sec-fetch-site")
            .is_some_and(|v| v.as_bytes() == b"same-origin");
    };
    let scheme = request_scheme(cfg, headers, peer);
    // A Secure cookie cannot be set over plain HTTP, so signing in there is pointless.
    if cfg.cookie.secure && scheme != "https" {
        return false;
    }
    let target = headers
        .get(HOST)
        .map(|h| h.as_bytes())
        .or_else(|| uri.authority().map(|a| a.as_str().as_bytes()));
    let origin_authority = origin
        .as_bytes()
        .strip_prefix(scheme.as_bytes())
        .and_then(|rest| rest.strip_prefix(b"://"));
    match (origin_authority, target) {
        (Some(a), Some(t)) => a.eq_ignore_ascii_case(t),
        _ => false,
    }
}

/// Host the client asked for, lower-cased, without port or trailing dot.
/// `Some("")` when the request names no host, `None` when the Host header
/// or `:authority` is malformed: anything but `host`, `host:port`, `[v6]`
/// or `[v6]:port`.
pub fn request_host(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    let raw = match headers.get(HOST) {
        Some(h) => h.to_str().ok()?,
        None => uri.authority().map_or("", |a| a.as_str()),
    };
    if raw.is_empty() {
        return Some(String::new());
    }
    let (host, port) = match raw.strip_prefix('[') {
        Some(rest) => {
            let (v6, after) = rest.split_once(']')?;
            v6.parse::<Ipv6Addr>().ok()?;
            let port = if after.is_empty() {
                None
            } else {
                Some(after.strip_prefix(':')?)
            };
            (v6, port)
        }
        None => {
            let (host, port) = match raw.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (raw, None),
            };
            let name_chars = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_');
            if host.is_empty() || !host.bytes().all(name_chars) {
                return None;
            }
            (host, port)
        }
    };
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return None;
    }
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// Percent-encodes a path+query so it survives as a query parameter value.
pub fn encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_is_local_only() {
        assert_eq!(safe_next(Some("/grafana/d/x?a=1")), "/grafana/d/x?a=1");
        for bad in [
            "//evil.com",
            "/\\evil.com",
            "https://evil.com",
            "/a b",
            "/_voop/login?next=/x",
            "/_voop/logout",
            "",
        ] {
            assert_eq!(safe_next(Some(bad)), "/", "{bad}");
        }
    }

    #[test]
    fn origin_must_match_scheme_and_host() {
        let proxies = r#"trusted_proxies = ["10.244.0.0/16"]"#;
        let cfg = Config::parse(proxies).unwrap();
        let local = Config::parse(&format!("cookie_secure = false\n{proxies}")).unwrap();
        let traefik = Peer {
            addr: "10.244.0.1:1000".parse().unwrap(),
            via: Via::Tcp,
        };
        let direct = Peer {
            addr: "127.0.0.1:1000".parse().unwrap(),
            via: Via::Tcp,
        };
        let quic = Peer {
            addr: "198.51.100.1:1000".parse().unwrap(),
            via: Via::H3,
        };
        let path = Uri::from_static("/_voop/login");
        let check = |cfg: &Config, origin: &'static str, xfp: Option<&'static str>, peer: &Peer| {
            let mut h = HeaderMap::new();
            h.insert(HOST, HeaderValue::from_static("gate.example.com"));
            h.insert(ORIGIN, HeaderValue::from_static(origin));
            if let Some(p) = xfp {
                h.insert("x-forwarded-proto", HeaderValue::from_static(p));
            }
            same_origin(cfg, &h, &path, peer)
        };
        // Behind Traefik over HTTPS: exactly https://host.
        assert!(check(
            &cfg,
            "https://gate.example.com",
            Some("https"),
            &traefik
        ));
        assert!(check(
            &cfg,
            "https://Gate.Example.com",
            Some("https"),
            &traefik
        ));
        assert!(!check(
            &cfg,
            "http://gate.example.com",
            Some("https"),
            &traefik
        ));
        assert!(!check(
            &cfg,
            "https://evil.example.com",
            Some("https"),
            &traefik
        ));
        assert!(!check(
            &cfg,
            "https://gate.example.com.evil",
            Some("https"),
            &traefik
        ));
        assert!(!check(&cfg, "null", Some("https"), &traefik));
        // A plain-HTTP request: never with a Secure cookie, and never from an https:// page.
        assert!(!check(&cfg, "http://gate.example.com", None, &traefik));
        assert!(!check(&cfg, "https://gate.example.com", None, &traefik));
        assert!(check(&local, "http://gate.example.com", None, &traefik));
        assert!(!check(&local, "https://gate.example.com", None, &traefik));
        assert!(check(&local, "http://gate.example.com", None, &direct));
        assert!(!check(&local, "https://gate.example.com", None, &direct));
        // A direct client cannot claim HTTPS with X-Forwarded-Proto.
        assert!(!check(
            &local,
            "https://gate.example.com",
            Some("https"),
            &direct
        ));
        // HTTP/3 is HTTPS, and its :authority lives in the URI.
        let mut h = HeaderMap::new();
        h.insert(ORIGIN, HeaderValue::from_static("https://gate.example.com"));
        assert!(same_origin(
            &local,
            &h,
            &Uri::from_static("https://gate.example.com/_voop/login"),
            &quic
        ));
        assert!(!same_origin(
            &cfg,
            &h,
            &Uri::from_static("https://other.example.com/_voop/login"),
            &quic
        ));
        h.insert(ORIGIN, HeaderValue::from_static("http://gate.example.com"));
        assert!(!same_origin(
            &local,
            &h,
            &Uri::from_static("https://gate.example.com/_voop/login"),
            &quic
        ));
        // No Origin: only a positive Sec-Fetch-Site passes.
        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_static("gate.example.com"));
        assert!(!same_origin(&cfg, &h, &path, &traefik));
        for refused in ["cross-site", "same-site", "none"] {
            h.insert("sec-fetch-site", HeaderValue::from_static(refused));
            assert!(!same_origin(&cfg, &h, &path, &traefik), "{refused}");
        }
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(same_origin(&cfg, &h, &path, &traefik));
    }

    #[test]
    fn host_parsing() {
        let host = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(HOST, HeaderValue::from_static(v));
            request_host(&h, &Uri::from_static("/"))
        };
        for (raw, want) in [
            ("Gate.Example.com:8443", "gate.example.com"),
            ("gate.example.com.", "gate.example.com"),
            ("gate.example.com:80", "gate.example.com"),
            ("10.0.0.1:8080", "10.0.0.1"),
            ("[::1]:8080", "::1"),
            ("[::1]", "::1"),
            ("[::FFFF:10.0.0.1]", "::ffff:10.0.0.1"),
        ] {
            assert_eq!(host(raw).as_deref(), Some(want), "{raw}");
        }
        for bad in [
            "[::1]junk",
            "[::1]:",
            "[::1]:x",
            "[::1]:80x",
            "[::1]:80:90",
            "[::1]junk:80",
            "[::1",
            "[not-v6]",
            "host:",
            "host:x",
            "host:99999",
            "host:80:90",
            ":80",
            "a b",
            "a/b",
            "a@b",
        ] {
            assert_eq!(host(bad), None, "{bad}");
        }
        assert_eq!(
            request_host(&HeaderMap::new(), &Uri::from_static("/")).as_deref(),
            Some("")
        );
        assert_eq!(
            request_host(
                &HeaderMap::new(),
                &Uri::from_static("https://Gate.Example.com:443/x")
            )
            .as_deref(),
            Some("gate.example.com")
        );
    }
}
