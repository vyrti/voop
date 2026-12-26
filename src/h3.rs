//! HTTP/3 listener: browsers talk QUIC straight to voop (TLS terminates
//! here), requests go through the same axum router as HTTP/1.1, and upstreams
//! are still reached over HTTP/1.1.
//!
//! Security choices:
//! * TLS 1.3 only (QUIC requires it) with the full certificate chain.
//! * 0-RTT is off: early data can be replayed, and it would arrive before the
//!   client has proven its address, which the IP allowlist relies on.
//! * Connection migration is off: a client cannot move an established
//!   connection to a forged source address. NAT rebinding costs a reconnect.
//! * Certificates are re-read when the mounted Secret changes (cert-manager renewals).

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{Router, body::Body, http::Request};
use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use http_body::Frame;
use http_body_util::BodyExt;
use quinn::{Endpoint, Incoming, crypto::rustls::QuicServerConfig};
use rustls::{
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio::sync::watch;
use tower::ServiceExt;
use tracing::{debug, info, warn};

use crate::{
    app::{Peer, Via},
    limits::{BODY_IDLE_TIMEOUT, IdleTimeoutBody},
};

/// Same budget as the HTTP/1.1 listener for receiving request headers.
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FIELD_SECTION: u64 = 64 * 1024;
const MAX_STREAMS_PER_CONNECTION: u32 = 100;
const MAX_CONNECTIONS: usize = 4096;
/// Above this many connections, unvalidated clients first get a Retry
/// (stateless address check) before we spend a handshake on them.
const RETRY_ABOVE: usize = 256;
const CERT_RELOAD_INTERVAL: Duration = Duration::from_secs(60);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(20);

pub struct Settings {
    pub listen: SocketAddr,
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// Binds the UDP socket and starts watching the certificate files.
pub fn endpoint(settings: &Settings) -> Result<Endpoint, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let (certs, loaded) = CertStore::load(&settings.cert, &settings.key, provider.clone())?;
    let certs = Arc::new(certs);
    certs
        .clone()
        .watch(settings.cert.clone(), settings.key.clone(), loaded);

    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS setup: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(certs);
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0; // no 0-RTT
    let quic_tls = QuicServerConfig::try_from(tls).map_err(|e| format!("QUIC TLS setup: {e}"))?;

    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(MAX_STREAMS_PER_CONNECTION.into())
        .max_concurrent_uni_streams(16u32.into())
        .max_idle_timeout(Some(
            IDLE_TIMEOUT
                .try_into()
                .map_err(|e| format!("idle timeout: {e}"))?,
        ));

    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    server
        .transport_config(Arc::new(transport))
        .migration(false);

    Endpoint::server(server, settings.listen)
        .map_err(|e| format!("cannot listen on udp {}: {e}", settings.listen))
}

/// Accepts QUIC connections until `stop` fires, then lets open requests finish.
pub async fn serve(endpoint: Endpoint, router: Router, mut stop: watch::Receiver<bool>) {
    let (close_tx, close_rx) = watch::channel(false);
    let active = Arc::new(AtomicUsize::new(0));

    loop {
        let incoming = tokio::select! {
            incoming = endpoint.accept() => match incoming {
                Some(i) => i,
                None => break,
            },
            _ = stop.changed() => break,
        };
        let open = active.load(Ordering::Relaxed);
        if open >= MAX_CONNECTIONS {
            incoming.refuse();
            continue;
        }
        if open >= RETRY_ABOVE && !incoming.remote_address_validated() && incoming.may_retry() {
            let _ = incoming.retry();
            continue;
        }
        let guard = ActiveGuard::new(active.clone());
        tokio::spawn(connection(
            incoming,
            router.clone(),
            close_rx.clone(),
            guard,
        ));
    }

    info!("draining HTTP/3 connections");
    drop(close_rx);
    let _ = close_tx.send(true);
    if tokio::time::timeout(DRAIN_TIMEOUT, close_tx.closed())
        .await
        .is_err()
    {
        warn!("some HTTP/3 connections were still open after the drain timeout");
    }
    endpoint.close(0u32.into(), b"shutting down");
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
}

async fn connection(
    incoming: Incoming,
    router: Router,
    mut close: watch::Receiver<bool>,
    _guard: ActiveGuard,
) {
    // Resolves only after the full handshake, so the peer address is proven.
    let conn = match incoming.await {
        Ok(c) => c,
        Err(e) => {
            debug!(error = %e, "QUIC handshake failed");
            return;
        }
    };
    let peer = Peer {
        addr: conn.remote_address(),
        via: Via::H3,
    };
    let mut h3 = match h3::server::builder()
        .max_field_section_size(MAX_FIELD_SECTION)
        .build::<_, Bytes>(h3_quinn::Connection::new(conn))
        .await
    {
        Ok(h3) => h3,
        Err(e) => {
            debug!(peer = %peer.addr, error = %e, "HTTP/3 setup failed");
            return;
        }
    };

    let mut requests = tokio::task::JoinSet::new();
    let mut closing = false;
    loop {
        tokio::select! {
            accepted = h3.accept() => match accepted {
                Ok(Some(resolver)) => {
                    let router = router.clone();
                    requests.spawn(async move {
                        let resolved = tokio::time::timeout(HEADER_TIMEOUT, resolver.resolve_request()).await;
                        match resolved {
                            Ok(Ok((head, stream))) => request(router, peer, head, stream).await,
                            Ok(Err(e)) => debug!(peer = %peer.addr, error = %e, "bad HTTP/3 request"),
                            Err(_) => debug!(peer = %peer.addr, "HTTP/3 request headers timed out"),
                        }
                    });
                }
                Ok(None) => break,
                Err(e) => {
                    if !e.is_h3_no_error() {
                        debug!(peer = %peer.addr, error = %e, "HTTP/3 connection closed");
                    }
                    break;
                }
            },
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
            _ = close.changed(), if !closing => {
                // GOAWAY: no new requests, in-flight ones may finish.
                closing = true;
                let _ = h3.shutdown(0).await;
            }
        }
    }
    while requests.join_next().await.is_some() {}
}

type SendStream = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type RecvStream = RequestStream<h3_quinn::RecvStream, Bytes>;

async fn request(
    router: Router,
    peer: Peer,
    head: Request<()>,
    stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) {
    let (mut send, recv) = stream.split();
    let (parts, ()) = head.into_parts();
    let body = IdleTimeoutBody::new(H3Body { recv, done: false }, BODY_IDLE_TIMEOUT);
    let mut req = Request::from_parts(parts, Body::new(body));
    req.extensions_mut().insert(peer);

    let response = match router.oneshot(req).await {
        Ok(r) => r,
        Err(never) => match never {},
    };
    if let Err(e) = respond(&mut send, response).await {
        debug!(peer = %peer.addr, error = %e, "HTTP/3 response aborted");
        send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
    }
}

async fn respond(
    send: &mut SendStream,
    response: axum::response::Response,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (parts, body) = response.into_parts();
    send.send_response(axum::http::Response::from_parts(parts, ()))
        .await?;
    let mut body = std::pin::pin!(body);
    while let Some(frame) = body.frame().await {
        match frame?.into_data() {
            Ok(data) if !data.is_empty() => send.send_data(data).await?,
            Ok(_) => {}
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    send.send_trailers(trailers).await?;
                }
            }
        }
    }
    send.finish().await?;
    Ok(())
}

/// Request body read straight from the QUIC stream, keeping backpressure.
///
/// Request trailers are not passed on, the same as on HTTP/1.1, where voop
/// drops the `Trailer` header that hyper needs to send them. Upstreams speak
/// HTTP/1.1, browsers do not send request trailers, and trailer fields could
/// otherwise carry headers past voop's filtering to upstreams that merge them.
struct H3Body {
    recv: RecvStream,
    done: bool,
}

impl http_body::Body for H3Body {
    type Data = Bytes;
    type Error = h3::error::StreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        match self.recv.poll_recv_data(cx) {
            Poll::Ready(Ok(Some(mut chunk))) => {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Poll::Ready(Ok(None)) => {
                self.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Err(e)) => {
                self.done = true;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

struct ActiveGuard(Arc<AtomicUsize>);

impl ActiveGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serves the current certificate and swaps in renewed ones.
#[derive(Debug)]
struct CertStore {
    current: RwLock<Arc<CertifiedKey>>,
    provider: Arc<CryptoProvider>,
}

/// The certificate chain and key files as read together.
type PemPair = (Vec<u8>, Vec<u8>);

impl CertStore {
    fn load(
        cert: &Path,
        key: &Path,
        provider: Arc<CryptoProvider>,
    ) -> Result<(Self, PemPair), String> {
        let pems = read_pems(cert, key)?;
        let certified = certified_key(&pems, cert, key, &provider)?;
        let store = Self {
            current: RwLock::new(Arc::new(certified)),
            provider,
        };
        Ok((store, pems))
    }

    /// Reloads when either file changes. A pair that does not work (say, the
    /// certificate is new but the key not yet) is retried every tick until it does.
    fn watch(self: Arc<Self>, cert: PathBuf, key: PathBuf, loaded: PemPair) {
        tokio::spawn(async move {
            let mut last = loaded;
            let mut tick = tokio::time::interval(CERT_RELOAD_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            loop {
                tick.tick().await;
                let pems = match read_pems(&cert, &key) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(error = %e, "cannot re-read TLS files");
                        continue;
                    }
                };
                if pems == last {
                    continue;
                }
                match certified_key(&pems, &cert, &key, &self.provider) {
                    Ok(certified) => {
                        *self.current.write().unwrap_or_else(PoisonError::into_inner) =
                            Arc::new(certified);
                        last = pems;
                        info!("TLS certificate reloaded");
                    }
                    Err(e) => warn!(error = %e, "new TLS certificate and key not usable yet"),
                }
            }
        });
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.current
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }
}

fn read_pems(cert: &Path, key: &Path) -> Result<PemPair, String> {
    let cert_pem = std::fs::read(cert).map_err(|e| format!("{}: {e}", cert.display()))?;
    let key_pem = std::fs::read(key).map_err(|e| format!("{}: {e}", key.display()))?;
    Ok((cert_pem, key_pem))
}

/// Parses the whole chain (leaf + intermediates) and checks it matches the key.
fn certified_key(
    (cert_pem, key_pem): &PemPair,
    cert: &Path,
    key: &Path,
    provider: &CryptoProvider,
) -> Result<CertifiedKey, String> {
    let chain = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificate found", cert.display()));
    }
    let key =
        PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("{}: {e}", key.display()))?;
    CertifiedKey::from_der(chain, key, provider)
        .map_err(|e| format!("certificate and key do not match: {e}"))
}
