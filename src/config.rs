//! Gateway configuration, read from a TOML file that is normally mounted from
//! a ConfigMap. The file is polled and swapped in atomically when it changes,
//! so route edits apply without restarting pods.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use axum::http::{HeaderValue, Uri};
use serde::Deserialize;
use tracing::{error, info, warn};

const RELOAD_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_title")]
    title: String,
    #[serde(default = "default_session_ttl")]
    session_ttl: u64,
    cookie_domain: Option<String>,
    #[serde(default = "default_true")]
    cookie_secure: bool,
    #[serde(default)]
    same_site: SameSite,
    #[serde(default)]
    ip_allowlist: Vec<String>,
    #[serde(default)]
    trusted_proxies: Vec<String>,
    #[serde(default = "default_upstream_timeout")]
    upstream_timeout: u64,
    #[serde(default, rename = "route")]
    routes: Vec<RawRoute>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoute {
    name: String,
    title: Option<String>,
    description: Option<String>,
    host: Option<String>,
    #[serde(default = "default_prefix")]
    prefix: String,
    upstream: String,
    #[serde(default)]
    strip_prefix: bool,
    #[serde(default = "default_true")]
    preserve_host: bool,
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum SameSite {
    #[default]
    Lax,
    Strict,
}

fn default_title() -> String {
    "voop".into()
}
fn default_session_ttl() -> u64 {
    12 * 3600
}
fn default_true() -> bool {
    true
}
fn default_upstream_timeout() -> u64 {
    60
}
fn default_prefix() -> String {
    "/".into()
}

pub struct Config {
    pub title: String,
    pub session_ttl: u64,
    pub cookie: CookieSettings,
    /// Clients in these networks skip the password.
    pub ip_allowlist: Vec<IpNet>,
    /// TCP peers whose `X-Forwarded-For` is believed (the ingress proxy).
    pub trusted_proxies: Vec<IpNet>,
    pub upstream_timeout: Duration,
    pub routes: Vec<Route>,
}

pub struct CookieSettings {
    pub name: &'static str,
    pub domain: Option<String>,
    pub secure: bool,
    pub same_site: &'static str,
}

pub struct Route {
    pub name: String,
    pub title: String,
    pub description: Option<String>,
    pub host: Option<String>,
    /// Normalised: starts with `/`, no trailing slash unless it is `/`.
    pub prefix: String,
    pub strip_prefix: bool,
    pub preserve_host: bool,
    /// `http://authority` of the upstream.
    pub origin: String,
    pub authority: HeaderValue,
    /// Path the upstream is mounted under, without a trailing slash (often empty).
    pub base_path: String,
}

impl Route {
    pub fn matches_path(&self, path: &str) -> bool {
        self.prefix == "/"
            || path
                .strip_prefix(self.prefix.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }

    /// Link used on the portal page.
    pub fn href(&self) -> String {
        let path = if self.prefix == "/" {
            "/".to_string()
        } else {
            format!("{}/", self.prefix)
        };
        match &self.host {
            Some(host) => format!("//{host}{path}"),
            None => path,
        }
    }

    /// Human-readable location shown next to the link.
    pub fn location(&self) -> String {
        match &self.host {
            Some(host) if self.prefix == "/" => host.clone(),
            Some(host) => format!("{host}{}", self.prefix),
            None => self.prefix.clone(),
        }
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| e.to_string())?;

        let title = raw.title.trim().to_string();
        if title.is_empty() || title.chars().count() > 80 {
            return Err("title must be 1-80 characters".into());
        }
        if !(60..=30 * 86400).contains(&raw.session_ttl) {
            return Err("session_ttl must be between 60 seconds and 30 days".into());
        }
        if !(1..=3600).contains(&raw.upstream_timeout) {
            return Err("upstream_timeout must be between 1 and 3600 seconds".into());
        }

        let cookie_domain = match raw.cookie_domain {
            Some(d) => {
                let d = d.trim().trim_start_matches('.').to_ascii_lowercase();
                if !valid_hostname(&d) {
                    return Err(format!("cookie_domain {d:?} is not a valid host name"));
                }
                Some(d)
            }
            None => None,
        };
        // Cookie name prefixes make browsers enforce the attributes:
        // __Host- requires Secure, Path=/ and no Domain; __Secure- requires Secure.
        let name = match (raw.cookie_secure, cookie_domain.is_some()) {
            (true, false) => "__Host-voop",
            (true, true) => "__Secure-voop",
            (false, _) => "voop",
        };
        let cookie = CookieSettings {
            name,
            domain: cookie_domain,
            secure: raw.cookie_secure,
            same_site: match raw.same_site {
                SameSite::Lax => "Lax",
                SameSite::Strict => "Strict",
            },
        };

        let ip_allowlist = parse_networks(&raw.ip_allowlist, "ip_allowlist")?;
        let trusted_proxies = parse_networks(&raw.trusted_proxies, "trusted_proxies")?;

        let mut names = HashSet::new();
        let mut places = HashSet::new();
        let mut routes = Vec::with_capacity(raw.routes.len());
        for r in raw.routes {
            let route = build_route(r, cookie.domain.as_deref())
                .map_err(|(name, e)| format!("route {name:?}: {e}"))?;
            if !names.insert(route.name.clone()) {
                return Err(format!("route name {:?} is used twice", route.name));
            }
            if !places.insert((route.host.clone(), route.prefix.clone())) {
                return Err(format!(
                    "route {:?}: another route already serves {}",
                    route.name,
                    route.location()
                ));
            }
            routes.push(route);
        }

        Ok(Self {
            title,
            session_ttl: raw.session_ttl,
            cookie,
            ip_allowlist,
            trusted_proxies,
            upstream_timeout: Duration::from_secs(raw.upstream_timeout),
            routes,
        })
    }

    /// The TCP peer (or `X-Forwarded-For` hop) is an ingress proxy we believe.
    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|n| n.contains(ip))
    }

    /// The client may skip the password. An unknown client never may.
    pub fn is_allowlisted(&self, ip: Option<IpAddr>) -> bool {
        ip.is_some_and(|ip| self.ip_allowlist.iter().any(|n| n.contains(ip)))
    }

    /// Picks the route for a request: routes bound to the request host win over
    /// host-less ones, then the longest matching prefix wins.
    pub fn route_for(&self, host: &str, path: &str) -> Option<&Route> {
        self.routes
            .iter()
            .filter(|r| r.host.as_deref().is_none_or(|h| h == host) && r.matches_path(path))
            .max_by_key(|r| (r.host.is_some(), r.prefix.len()))
    }
}

fn build_route(r: RawRoute, cookie_domain: Option<&str>) -> Result<Route, (String, String)> {
    let name = r.name.clone();
    let fail = |e: String| (name.clone(), e);

    if r.name.is_empty()
        || r.name.len() > 63
        || !r
            .name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(fail(
            "name must be 1-63 characters of a-z, 0-9 and -".into(),
        ));
    }

    let host = match r.host {
        Some(h) => {
            let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
            if !valid_hostname(&h) {
                return Err(fail(format!(
                    "host {h:?} is not a valid host name (no port, no scheme)"
                )));
            }
            if let Some(domain) = cookie_domain
                && h != domain
                && !h.ends_with(&format!(".{domain}"))
            {
                return Err(fail(format!(
                    "host {h:?} is outside cookie_domain {domain:?}, browsers would refuse the session cookie"
                )));
            }
            Some(h)
        }
        None => None,
    };

    let prefix = normalize_prefix(&r.prefix).map_err(fail)?;

    let uri: Uri = r
        .upstream
        .trim()
        .parse()
        .map_err(|e| fail(format!("upstream is not a valid URL: {e}")))?;
    if uri.scheme_str() != Some("http") {
        return Err(fail(
            "upstream must start with http:// (in-cluster plain HTTP)".into(),
        ));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| fail("upstream has no host".into()))?;
    if authority.as_str().contains('@') {
        return Err(fail("upstream must not contain credentials".into()));
    }
    if uri.query().is_some() {
        return Err(fail("upstream must not contain a query string".into()));
    }

    let title = r.title.map(|t| t.trim().to_string()).unwrap_or_default();
    Ok(Route {
        title: if title.is_empty() {
            r.name.clone()
        } else {
            title
        },
        description: r
            .description
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty()),
        name: r.name,
        host,
        prefix,
        strip_prefix: r.strip_prefix,
        preserve_host: r.preserve_host,
        origin: format!("http://{}", authority.as_str()),
        authority: HeaderValue::from_str(authority.as_str())
            .map_err(|_| fail("upstream host is not a valid header value".into()))?,
        base_path: uri.path().trim_end_matches('/').to_string(),
    })
}

fn normalize_prefix(p: &str) -> Result<String, String> {
    if !p.starts_with('/') {
        return Err(format!("prefix {p:?} must start with /"));
    }
    if p.bytes()
        .any(|b| !b.is_ascii_graphic() || matches!(b, b'?' | b'#' | b'\\' | b'%'))
    {
        return Err(format!(
            "prefix {p:?} may only contain plain path characters"
        ));
    }
    let p = match p.trim_end_matches('/') {
        "" => "/",
        trimmed => trimmed,
    };
    if p != "/"
        && p[1..]
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(format!("prefix {p:?} has empty, . or .. segments"));
    }
    if p == "/_voop" || p.starts_with("/_voop/") {
        return Err("prefix /_voop is reserved for the gateway itself".into());
    }
    Ok(p.to_string())
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Narrowest prefix accepted in `ip_allowlist` and `trusted_proxies`. Wider
/// networks are almost certainly a mistake: allowlisted ones would switch the
/// password off for a large part of the internet, trusted ones would let it
/// make up client addresses.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 16;

fn parse_networks(entries: &[String], field: &str) -> Result<Vec<IpNet>, String> {
    entries
        .iter()
        .map(|e| {
            let net = IpNet::parse(e).map_err(|err| format!("{field}: {err}"))?;
            // The unspecified address stands for "client unknown" in places;
            // no listed network may contain it.
            if net.contains(Ipv4Addr::UNSPECIFIED.into())
                || net.contains(Ipv6Addr::UNSPECIFIED.into())
            {
                return Err(format!(
                    "{field}: {net} contains the unspecified address (0.0.0.0 or ::)"
                ));
            }
            let min = if net.addr.is_ipv4() {
                MIN_PREFIX_V4
            } else {
                MIN_PREFIX_V6
            };
            if net.prefix < min {
                return Err(format!(
                    "{field}: {net} is too broad, the shortest prefix accepted is /{min}"
                ));
            }
            Ok(net)
        })
        .collect()
}

/// An IPv4 or IPv6 network (`10.0.0.0/8`, `2001:db8::/32`) or a single address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| format!("{s:?} is not an IP address or CIDR network"))?;
        let addr = canonical_ip(addr);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("{s:?} has an invalid prefix length"))?,
            None => max,
        };
        let net = Self { addr, prefix };
        if net.network() != addr {
            return Err(format!(
                "{s:?} has host bits set; did you mean {}/{prefix}?",
                net.network()
            ));
        }
        Ok(net)
    }

    fn network(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(a) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        match (self.addr, ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                Self {
                    addr: ip,
                    prefix: self.prefix,
                }
                .network()
                    == self.addr
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// `::ffff:1.2.3.4` and `1.2.3.4` are the same client.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Holds the live configuration; readers take a cheap `Arc` snapshot per request.
pub struct ConfigStore {
    current: RwLock<Arc<Config>>,
}

impl ConfigStore {
    pub fn get(&self) -> Arc<Config> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, cfg: Config) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(cfg);
    }
}

/// Loads the configuration once and keeps watching the file for changes.
/// An invalid new version is logged and ignored; the old one stays live.
pub fn load_and_watch(path: PathBuf) -> Result<Arc<ConfigStore>, String> {
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let cfg = Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    info!(routes = cfg.routes.len(), path = %path.display(), "configuration loaded");
    let store = Arc::new(ConfigStore {
        current: RwLock::new(Arc::new(cfg)),
    });

    let watched = store.clone();
    tokio::spawn(async move {
        let mut last = text;
        let mut tick = tokio::time::interval(RELOAD_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            let text = match tokio::fs::read_to_string(&path).await {
                Ok(t) => t,
                Err(e) => {
                    warn!(error = %e, "cannot re-read configuration");
                    continue;
                }
            };
            if text == last {
                continue;
            }
            match Config::parse(&text) {
                Ok(cfg) => {
                    info!(routes = cfg.routes.len(), "configuration reloaded");
                    watched.set(cfg);
                }
                Err(e) => {
                    error!(error = %e, "new configuration rejected, keeping the previous one")
                }
            }
            last = text;
        }
    });
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        let n = IpNet::parse("10.244.0.0/16").unwrap();
        assert!(n.contains("10.244.3.4".parse().unwrap()));
        assert!(n.contains("::ffff:10.244.3.4".parse().unwrap()));
        assert!(!n.contains("10.245.0.1".parse().unwrap()));
        assert!(!n.contains("::1".parse().unwrap()));
        let one = IpNet::parse("85.253.132.32").unwrap();
        assert!(one.contains("85.253.132.32".parse().unwrap()));
        assert!(!one.contains("85.253.132.33".parse().unwrap()));
        let v6 = IpNet::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert_eq!(v6.to_string(), "2001:db8::/32");
    }

    fn cfg(routes: &str) -> Result<Config, String> {
        Config::parse(routes)
    }

    #[test]
    fn longest_prefix_and_host_priority() {
        let c = cfg(r#"
            [[route]]
            name = "root"
            upstream = "http://root"
            [[route]]
            name = "app"
            prefix = "/app/"
            upstream = "http://app:8080/base/"
            [[route]]
            name = "graf"
            host = "Grafana.Example.com"
            upstream = "http://grafana"
        "#)
        .unwrap();
        assert_eq!(c.route_for("x", "/app").unwrap().name, "app");
        assert_eq!(c.route_for("x", "/app/y").unwrap().name, "app");
        assert_eq!(c.route_for("x", "/apple").unwrap().name, "root");
        assert_eq!(
            c.route_for("grafana.example.com", "/app").unwrap().name,
            "graf"
        );
        let app = &c.routes[1];
        assert_eq!(app.prefix, "/app");
        assert_eq!(app.base_path, "/base");
        assert_eq!(app.origin, "http://app:8080");
        assert_eq!(c.cookie.name, "__Host-voop");
    }

    #[test]
    fn rejects_unsafe_values() {
        for bad in [
            r#"[[route]]
               name = "a"
               prefix = "/_voop"
               upstream = "http://a""#,
            r#"[[route]]
               name = "a"
               prefix = "/x/../y"
               upstream = "http://a""#,
            r#"[[route]]
               name = "a"
               upstream = "https://a""#,
            r#"[[route]]
               name = "a"
               upstream = "http://user:pw@a""#,
            r#"[[route]]
               name = "A b"
               upstream = "http://a""#,
            r#"cookie_domain = "example.com"
               [[route]]
               name = "a"
               host = "evil.org"
               upstream = "http://a""#,
            r#"[[route]]
               name = "a"
               upstream = "http://a"
               [[route]]
               name = "b"
               upstream = "http://b""#,
            r#"unknown_key = 1"#,
            r#"ip_allowlist = ["0.0.0.0/0"]"#,
            r#"ip_allowlist = ["::/0"]"#,
            r#"ip_allowlist = ["::"]"#,
            r#"ip_allowlist = ["::/128"]"#,
            r#"ip_allowlist = ["::/96"]"#,
            r#"ip_allowlist = ["0.0.0.0"]"#,
            r#"ip_allowlist = ["128.0.0.0/1"]"#,
            r#"ip_allowlist = ["10.1.2.3/8"]"#,
            r#"ip_allowlist = ["10.0.0.0/33"]"#,
            r#"trusted_proxies = ["traefik"]"#,
            r#"trusted_proxies = ["0.0.0.0/0"]"#,
            r#"trusted_proxies = ["::/0"]"#,
            r#"trusted_proxies = ["128.0.0.0/1"]"#,
            r#"trusted_proxies = ["64.0.0.0/7"]"#,
            r#"trusted_proxies = ["2000::/3"]"#,
            r#"trusted_proxies = ["::/1"]"#,
        ] {
            assert!(cfg(bad).is_err(), "accepted: {bad}");
        }
        for good in [
            r#"ip_allowlist = ["10.0.0.0/8", "85.253.132.32", "2001:db8::/32", "::1"]"#,
            r#"trusted_proxies = ["10.244.0.0/16", "fd00:10:244::/56", "2a06:98c0::/29"]"#,
        ] {
            assert!(cfg(good).is_ok(), "refused: {good}");
        }
    }
}
