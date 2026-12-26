//! Password check and stateless sessions.
//!
//! A session is a cookie holding `v1.<expiry>.<HMAC-SHA256>`; nothing is kept on
//! the server, so any replica can validate it. The HMAC key is derived from the
//! session key *and* the password hash, so changing either one signs everybody out.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use argon2::{Argon2, Params, PasswordHash, PasswordVerifier};
use axum::http::{HeaderMap, header::COOKIE};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::sync::Semaphore;
use tracing::warn;

use crate::{
    app::{Peer, Via},
    config::{Config, canonical_ip},
};

type HmacSha256 = Hmac<Sha256>;

/// Argon2 is deliberately expensive; cap parallel checks so a flood of login
/// attempts cannot eat all CPU and memory.
const PARALLEL_PASSWORD_CHECKS: usize = 2;
const PASSWORD_CHECK_QUEUE_WAIT: Duration = Duration::from_secs(5);
pub const MAX_PASSWORD_LEN: usize = 1024;

/// Argon2id settings the OWASP Password Storage Cheat Sheet treats as
/// equivalent: `(memory KiB, iterations)`. A hash must meet at least one.
const ARGON2_MINIMUMS: [(u32, u32); 5] = [
    (47_104, 1),
    (19_456, 2),
    (12_288, 3),
    (9_216, 4),
    (7_168, 5),
];
/// Upper bounds, so one sign-in attempt cannot take seconds or exhaust memory:
/// two checks run at once in a pod limited to 192 MiB.
const ARGON2_MAX_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_MAX_ITERATIONS: u32 = 10;
const ARGON2_MAX_LANES: u32 = 8;
const ARGON2_MIN_SALT: usize = 16;
const ARGON2_MIN_OUTPUT: usize = 32;
const ARGON2_MAX_OUTPUT: usize = 64;

pub struct Auth {
    phc: Arc<str>,
    key: [u8; 32],
    permits: Arc<Semaphore>,
    pub limiter: Limiter,
}

pub enum Check {
    Valid,
    Invalid,
    Busy,
}

impl Auth {
    pub fn new(password_hash: &str, session_key: &str) -> Result<Self, String> {
        let phc = password_hash.trim();
        let parsed = PasswordHash::new(phc)
            .map_err(|e| format!("VOOP_PASSWORD_HASH is not a valid hash string: {e}"))?;
        if parsed.algorithm.as_str() != "argon2id" {
            return Err(
                "VOOP_PASSWORD_HASH must be an argon2id hash (create it with `voop hash`)".into(),
            );
        }
        check_hash_strength(&parsed)
            .map_err(|e| format!("VOOP_PASSWORD_HASH: {e} (create it with `voop hash`)"))?;

        let secret = decode_base64(session_key.trim())
            .ok_or("VOOP_SESSION_KEY must be base64 (create it with `voop keygen`)")?;
        if secret.len() < 32 {
            return Err("VOOP_SESSION_KEY must decode to at least 32 bytes".into());
        }

        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&secret).expect("HMAC takes any key length");
        mac.update(b"voop session key v1\0");
        mac.update(phc.as_bytes());
        let mut key = [0u8; 32];
        key.copy_from_slice(&mac.finalize().into_bytes());

        Ok(Self {
            phc: phc.into(),
            key,
            permits: Arc::new(Semaphore::new(PARALLEL_PASSWORD_CHECKS)),
            limiter: Limiter::default(),
        })
    }

    fn mac(&self) -> HmacSha256 {
        <HmacSha256 as KeyInit>::new_from_slice(&self.key).expect("HMAC takes any key length")
    }

    pub fn issue(&self, ttl: u64) -> String {
        let payload = format!("v1.{}", unix_now() + ttl);
        let mut mac = self.mac();
        mac.update(payload.as_bytes());
        let tag = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{payload}.{tag}")
    }

    pub fn token_valid(&self, token: &[u8], ttl: u64) -> bool {
        if token.len() > 128 {
            return false;
        }
        let Some(dot) = token.iter().rposition(|&b| b == b'.') else {
            return false;
        };
        let (payload, tag) = (&token[..dot], &token[dot + 1..]);
        let Ok(tag) = URL_SAFE_NO_PAD.decode(tag) else {
            return false;
        };
        let mut mac = self.mac();
        mac.update(payload);
        // Constant-time comparison.
        if mac.verify_slice(&tag).is_err() {
            return false;
        }
        let Some(expiry) = payload
            .strip_prefix(b"v1.")
            .and_then(|e| std::str::from_utf8(e).ok())
            .and_then(|e| e.parse::<u64>().ok())
        else {
            return false;
        };
        let now = unix_now();
        // The upper bound rejects tokens issued under a longer, older session_ttl.
        expiry > now && expiry <= now.saturating_add(ttl)
    }

    pub fn is_signed_in(&self, cfg: &Config, headers: &HeaderMap) -> bool {
        cookies(headers)
            .filter(|(name, _)| *name == cfg.cookie.name.as_bytes())
            .any(|(_, value)| self.token_valid(value, cfg.session_ttl))
    }

    pub async fn check_password(&self, password: String) -> Check {
        let Ok(Ok(permit)) = tokio::time::timeout(
            PASSWORD_CHECK_QUEUE_WAIT,
            self.permits.clone().acquire_owned(),
        )
        .await
        else {
            return Check::Busy;
        };
        let phc = self.phc.clone();
        // The permit moves into the blocking task: if this future is dropped
        // (client gone, deadline hit) the check still counts until it ends.
        let verified = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Argon2::default()
                .verify_password(password.as_bytes(), &*phc)
                .is_ok()
        })
        .await;
        match verified {
            Ok(true) => Check::Valid,
            Ok(false) => Check::Invalid,
            Err(_) => Check::Busy,
        }
    }
}

/// Refuses argon2id hashes that are too weak to resist offline guessing, or so
/// expensive that checking a password would itself be a denial of service.
fn check_hash_strength(hash: &PasswordHash) -> Result<(), String> {
    if hash.version.is_some_and(|v| v != 0x13) {
        return Err("only argon2 version 19 (0x13) is accepted".into());
    }
    let params = Params::try_from(hash).map_err(|e| format!("bad argon2 parameters: {e}"))?;
    let (m, t, p) = (params.m_cost(), params.t_cost(), params.p_cost());
    if !ARGON2_MINIMUMS
        .iter()
        .any(|&(min_m, min_t)| m >= min_m && t >= min_t)
    {
        return Err(format!(
            "m={m},t={t} is weaker than the OWASP minimum (for example m=19456,t=2)"
        ));
    }
    if m > ARGON2_MAX_MEMORY_KIB || t > ARGON2_MAX_ITERATIONS || p > ARGON2_MAX_LANES {
        return Err(format!(
            "m={m},t={t},p={p} is too expensive (at most m={ARGON2_MAX_MEMORY_KIB},t={ARGON2_MAX_ITERATIONS},p={ARGON2_MAX_LANES})"
        ));
    }
    let salt = hash.salt.as_ref().map_or(0, |s| s.len());
    if salt < ARGON2_MIN_SALT {
        return Err(format!(
            "salt is {salt} bytes, at least {ARGON2_MIN_SALT} are needed"
        ));
    }
    let output = hash.hash.as_ref().map_or(0, |h| h.len());
    if !(ARGON2_MIN_OUTPUT..=ARGON2_MAX_OUTPUT).contains(&output) {
        return Err(format!(
            "hash output is {output} bytes, it must be {ARGON2_MIN_OUTPUT}-{ARGON2_MAX_OUTPUT}"
        ));
    }
    Ok(())
}

pub fn session_cookie(cfg: &Config, token: &str) -> String {
    cookie_header(cfg, token, cfg.session_ttl)
}

pub fn expired_cookie(cfg: &Config) -> String {
    cookie_header(cfg, "", 0)
}

fn cookie_header(cfg: &Config, value: &str, max_age: u64) -> String {
    let c = &cfg.cookie;
    let mut s = format!(
        "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite={}",
        c.name, c.same_site
    );
    if c.secure {
        s.push_str("; Secure");
    }
    if let Some(domain) = &c.domain {
        s.push_str("; Domain=");
        s.push_str(domain);
    }
    s
}

/// Iterates `(name, value)` pairs of all Cookie headers, byte-wise so that a
/// non-ASCII cookie set by some other app cannot hide ours.
pub fn cookies(headers: &HeaderMap) -> impl Iterator<Item = (&[u8], &[u8])> {
    headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b';'))
        .filter_map(|pair| {
            let pair = pair.trim_ascii();
            if pair.is_empty() {
                return None;
            }
            Some(match pair.iter().position(|&b| b == b'=') {
                Some(i) => (pair[..i].trim_ascii(), pair[i + 1..].trim_ascii()),
                None => (pair, &b""[..]),
            })
        })
}

/// The real client address, used for the IP allowlist and rate limiting.
///
/// * HTTP/3: the QUIC peer. The handshake proves the client receives packets
///   at that address and connection migration is disabled, so it cannot be
///   spoofed. Forwarding headers sent by the client are ignored.
/// * HTTP/1.1 over TCP from a `trusted_proxies` peer (Traefik): the right-most
///   `X-Forwarded-For` hop that is not itself a trusted proxy.
/// * Any other TCP peer: the peer itself.
///
/// `None` when a trusted proxy sent no usable `X-Forwarded-For`: such a client
/// matches no allowlist entry. A trusted proxy is never taken for the client.
pub fn client_ip(cfg: &Config, headers: &HeaderMap, peer: &Peer) -> Option<IpAddr> {
    let peer_ip = canonical_ip(peer.addr.ip());
    if peer.via == Via::H3 || !cfg.is_trusted_proxy(peer_ip) {
        return Some(peer_ip);
    }
    let hops = forwarded_for(headers)?;
    hops.into_iter().rev().find(|ip| !cfg.is_trusted_proxy(*ip))
}

/// The `X-Forwarded-For` chain voop vouches for, client first and the
/// connection's peer last. Hops to the left of the client are dropped: they
/// were written by the client and could be anything.
pub fn forwarding_chain(cfg: &Config, headers: &HeaderMap, peer: &Peer) -> Vec<IpAddr> {
    let peer_ip = canonical_ip(peer.addr.ip());
    if peer.via == Via::H3 || !cfg.is_trusted_proxy(peer_ip) {
        return vec![peer_ip];
    }
    let Some(mut hops) = forwarded_for(headers) else {
        return vec![peer_ip];
    };
    match hops.iter().rposition(|ip| !cfg.is_trusted_proxy(*ip)) {
        Some(client) => {
            hops.drain(..client);
            hops.push(peer_ip);
            hops
        }
        None => vec![peer_ip],
    }
}

/// All `X-Forwarded-For` hops in order; `None` if any of them is not an address.
fn forwarded_for(headers: &HeaderMap) -> Option<Vec<IpAddr>> {
    let mut hops = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        for hop in value.to_str().ok()?.split(',') {
            hops.push(canonical_ip(hop.trim().parse().ok()?));
        }
    }
    (!hops.is_empty()).then_some(hops)
}

/// Rate-limit key shared by every client whose address is unknown.
const UNKNOWN_CLIENT: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

fn decode_base64(s: &str) -> Option<Vec<u8>> {
    [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD]
        .into_iter()
        .find_map(|engine| engine.decode(s).ok())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Per-client sign-in attempt counter. In memory and per replica: it only
/// slows guessing down and needs no shared state.
///
/// An attempt is counted when it starts, in the same step as the check, so
/// concurrent requests cannot run more than `MAX_ATTEMPTS` password checks
/// per window. The count stays unless the password turns out right or the
/// check never ran; an attempt abandoned mid-check still counts.
///
/// The table is bounded. When it is full of live entries, clients it does not
/// track yet are refused until entries expire, so filling it cannot buy
/// anyone unlimited attempts; tracked clients keep their own counts.
pub struct Limiter {
    inner: Mutex<Buckets>,
    capacity: usize,
}

struct Buckets {
    map: HashMap<IpAddr, Bucket>,
    last_purge: Option<Instant>,
}

struct Bucket {
    attempts: u32,
    since: Instant,
}

const MAX_ATTEMPTS: u32 = 10;
const WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_TRACKED: usize = 100_000;
/// What a client the full table cannot track is told to wait.
const SATURATED_WAIT: Duration = Duration::from_secs(60);
/// Purging scans the whole table, so do it at most this often.
const PURGE_INTERVAL: Duration = Duration::from_secs(1);

impl Default for Limiter {
    fn default() -> Self {
        Self::with_capacity(MAX_TRACKED)
    }
}

impl Buckets {
    /// True if `key` is tracked or there is room to track it.
    fn has_room_for(&mut self, key: &IpAddr, capacity: usize) -> bool {
        if self.map.len() < capacity || self.map.contains_key(key) {
            return true;
        }
        if self
            .last_purge
            .is_none_or(|t| t.elapsed() >= PURGE_INTERVAL)
        {
            self.map.retain(|_, b| b.since.elapsed() < WINDOW);
            self.last_purge = Some(Instant::now());
        }
        self.map.len() < capacity
    }
}

impl Limiter {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Buckets {
                map: HashMap::new(),
                last_purge: None,
            }),
            capacity,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Buckets> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a sign-in attempt. `Err` holds how long the client must wait.
    pub fn attempt(&self, ip: Option<IpAddr>) -> Result<(), Duration> {
        let key = limit_key(ip);
        let mut buckets = self.lock();
        if !buckets.has_room_for(&key, self.capacity) {
            warn!(
                tracked = buckets.map.len(),
                "sign-in rate limiter is full, refusing new clients"
            );
            return Err(SATURATED_WAIT);
        }
        let bucket = buckets.map.entry(key).or_insert(Bucket {
            attempts: 0,
            since: Instant::now(),
        });
        let elapsed = bucket.since.elapsed();
        if elapsed >= WINDOW {
            *bucket = Bucket {
                attempts: 0,
                since: Instant::now(),
            };
        } else if bucket.attempts >= MAX_ATTEMPTS {
            return Err(WINDOW - elapsed);
        }
        bucket.attempts += 1;
        Ok(())
    }

    /// Gives back an attempt whose password was never checked.
    pub fn refund(&self, ip: Option<IpAddr>) {
        if let Some(bucket) = self.lock().map.get_mut(&limit_key(ip)) {
            bucket.attempts = bucket.attempts.saturating_sub(1);
        }
    }

    /// The right password: the client starts afresh.
    pub fn success(&self, ip: Option<IpAddr>) {
        self.lock().map.remove(&limit_key(ip));
    }
}

/// IPv6 clients usually own a whole /64, so count them per /64.
fn limit_key(ip: Option<IpAddr>) -> IpAddr {
    let Some(ip) = ip else {
        return UNKNOWN_CLIENT;
    };
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn auth() -> Auth {
        let hash = argon2::PasswordHasher::hash_password(
            &Argon2::default(),
            b"correct horse battery staple",
        )
        .unwrap()
        .to_string();
        Auth::new(&hash, &STANDARD.encode([7u8; 32])).unwrap()
    }

    #[test]
    fn tokens_round_trip_and_reject_tampering() {
        let a = auth();
        let t = a.issue(3600);
        assert!(a.token_valid(t.as_bytes(), 3600));
        // Shorter configured TTL than the token claims: rejected.
        assert!(!a.token_valid(t.as_bytes(), 60));
        let mut forged = t.clone().into_bytes();
        forged[5] = if forged[5] == b'9' { b'8' } else { b'9' };
        assert!(!a.token_valid(&forged, 3600));
        assert!(!a.token_valid(b"v1.99999999999.AAAA", u64::MAX));
        assert!(!a.token_valid(b"", 3600));
    }

    #[tokio::test]
    async fn password_check() {
        let a = auth();
        assert!(matches!(
            a.check_password("correct horse battery staple".into())
                .await,
            Check::Valid
        ));
        assert!(matches!(
            a.check_password("wrong".into()).await,
            Check::Invalid
        ));
    }

    #[test]
    fn limiter_counts_attempts() {
        let l = Limiter::default();
        let ip: Option<IpAddr> = Some("2001:db8::1".parse().unwrap());
        let same_net: Option<IpAddr> = Some("2001:db8::ffff".parse().unwrap());
        for _ in 0..MAX_ATTEMPTS {
            assert!(l.attempt(ip).is_ok());
        }
        assert!(l.attempt(ip).is_err());
        assert!(l.attempt(same_net).is_err());
        // A check that never ran is given back, once.
        l.refund(ip);
        assert!(l.attempt(ip).is_ok());
        assert!(l.attempt(ip).is_err());
        l.success(ip);
        assert!(l.attempt(ip).is_ok());
        // Every unknown client shares one bucket.
        for _ in 0..MAX_ATTEMPTS {
            assert!(l.attempt(None).is_ok());
        }
        assert!(l.attempt(None).is_err());
        // The window ends.
        l.lock().map.values_mut().for_each(|b| b.since -= WINDOW);
        assert!(l.attempt(None).is_ok());
    }

    #[test]
    fn concurrent_burst_gets_max_attempts() {
        let l = Arc::new(Limiter::default());
        let start = Arc::new(std::sync::Barrier::new(64));
        let allowed: usize = (0..64)
            .map(|_| {
                let (l, start) = (l.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    l.attempt(Some(IpAddr::from([192, 0, 2, 1]))).is_ok()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| usize::from(t.join().unwrap()))
            .sum();
        assert_eq!(allowed, MAX_ATTEMPTS as usize);
    }

    #[test]
    fn full_limiter_fails_closed() {
        let l = Limiter::with_capacity(3);
        let ip = |n: u8| Some(IpAddr::from([192, 0, 2, n]));
        for _ in 0..MAX_ATTEMPTS {
            assert!(l.attempt(ip(1)).is_ok());
        }
        assert!(l.attempt(ip(2)).is_ok());
        assert!(l.attempt(ip(3)).is_ok());
        // Full of live entries: a new client is refused and not tracked ...
        assert_eq!(l.attempt(ip(4)), Err(SATURATED_WAIT));
        assert_eq!(l.lock().map.len(), 3);
        // ... a blocked client stays blocked ...
        assert!(l.attempt(ip(1)).is_err_and(|w| w > SATURATED_WAIT));
        // ... and a tracked one keeps counting.
        for _ in 1..MAX_ATTEMPTS {
            assert!(l.attempt(ip(2)).is_ok());
        }
        assert!(l.attempt(ip(2)).is_err_and(|w| w > SATURATED_WAIT));
        // Once entries expire there is room again.
        for b in l.lock().map.values_mut() {
            b.since -= WINDOW;
        }
        l.lock().last_purge = None;
        assert!(l.attempt(ip(4)).is_ok());
        assert!(l.attempt(ip(1)).is_ok());
    }

    #[test]
    fn client_ip_cannot_be_spoofed() {
        use crate::app::{Peer, Via};
        let cfg = Config::parse(r#"trusted_proxies = ["10.244.0.0/16"]"#).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            "6.6.6.6, 1.2.3.4, 10.244.0.9".parse().unwrap(),
        );
        let traefik = Peer {
            addr: "10.244.0.113:5000".parse().unwrap(),
            via: Via::Tcp,
        };
        let stranger = Peer {
            addr: "203.0.113.7:5000".parse().unwrap(),
            via: Via::Tcp,
        };
        let quic = Peer {
            addr: "198.51.100.1:443".parse().unwrap(),
            via: Via::H3,
        };
        // Behind the trusted proxy: right-most untrusted hop.
        assert_eq!(client_ip(&cfg, &h, &traefik), Some(ip("1.2.3.4")));
        assert_eq!(
            forwarding_chain(&cfg, &h, &traefik),
            [ip("1.2.3.4"), ip("10.244.0.9"), ip("10.244.0.113")]
        );
        // Untrusted TCP peer and HTTP/3: header ignored.
        assert_eq!(client_ip(&cfg, &h, &stranger), Some(ip("203.0.113.7")));
        assert_eq!(forwarding_chain(&cfg, &h, &stranger), [ip("203.0.113.7")]);
        assert_eq!(client_ip(&cfg, &h, &quic), Some(ip("198.51.100.1")));
        assert_eq!(forwarding_chain(&cfg, &h, &quic), [ip("198.51.100.1")]);

        // Proxy without a usable header: unknown, never the proxy itself.
        let unusable: [&[u8]; 6] = [
            b"garbage",
            b"",
            b" , ",
            b"1.2.3.4, nope",
            b"10.244.0.1, 10.244.0.2",
            b"\xff1.2.3.4",
        ];
        for value in unusable {
            h.insert("x-forwarded-for", HeaderValue::from_bytes(value).unwrap());
            assert_eq!(client_ip(&cfg, &h, &traefik), None, "{value:?}");
            assert_eq!(forwarding_chain(&cfg, &h, &traefik), [ip("10.244.0.113")]);
        }
        h.remove("x-forwarded-for");
        assert_eq!(client_ip(&cfg, &h, &traefik), None);

        // An unknown client matches no allowlist entry.
        let open = Config::parse(r#"ip_allowlist = ["2001:db8::/32", "10.0.0.0/8"]"#).unwrap();
        assert!(!open.is_allowlisted(None));
        assert!(open.is_allowlisted(Some(ip("10.1.2.3"))));
    }

    fn hash_with(m: u32, t: u32, p: u32) -> String {
        use argon2::{Algorithm, PasswordHasher, Version};
        let params = Params::new(m, t, p, None).unwrap();
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password(b"pw")
            .unwrap()
            .to_string()
    }

    #[test]
    fn rejects_weak_inputs() {
        let key = STANDARD.encode([7u8; 32]);
        assert!(Auth::new("plaintext", &key).is_err());
        let hash = argon2::PasswordHasher::hash_password(&Argon2::default(), b"x")
            .unwrap()
            .to_string();
        assert!(Auth::new(&hash, &STANDARD.encode([7u8; 16])).is_err());
        assert!(Auth::new(&hash, &key).is_ok());

        // Too weak.
        for (m, t) in [(8, 1), (19_456, 1), (7_168, 4), (47_103, 1)] {
            assert!(Auth::new(&hash_with(m, t, 1), &key).is_err(), "m={m} t={t}");
        }
        // Every OWASP setting passes.
        for (m, t) in ARGON2_MINIMUMS {
            assert!(Auth::new(&hash_with(m, t, 1), &key).is_ok(), "m={m} t={t}");
        }
        // Too expensive: only the parameter string needs to say so.
        let base = hash_with(19_456, 2, 1);
        for params in [
            "m=4194304,t=2,p=1",
            "m=19456,t=1000,p=1",
            "m=19456,t=2,p=64",
        ] {
            let h = base.replace("m=19456,t=2,p=1", params);
            assert!(Auth::new(&h, &key).is_err(), "{params}");
        }
        // Old version, short salt, short output.
        assert!(Auth::new(&base.replace("v=19", "v=16"), &key).is_err());
        let parts: Vec<&str> = base.split('$').collect();
        let short_salt = format!(
            "${}${}${}$AAAAAAAAAAAAAAAAAAAA${}",
            parts[1], parts[2], parts[3], parts[5]
        );
        assert!(Auth::new(&short_salt, &key).is_err());
        let short_out = format!(
            "${}${}${}${}$AAAAAAAAAAAAAAAAAAAAAA",
            parts[1], parts[2], parts[3], parts[4]
        );
        assert!(Auth::new(&short_out, &key).is_err());
    }
}
