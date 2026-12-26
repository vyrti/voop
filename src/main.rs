//! voop: a small password gate and reverse proxy for in-cluster services.

mod app;
mod auth;
mod config;
mod h3;
mod limits;
mod pages;
mod proxy;

use std::{
    io::{BufRead, IsTerminal, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};

use argon2::{Argon2, PasswordHasher};
use axum::{
    Router,
    body::Body,
    http::{HeaderValue, header::ALT_SVC},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::{Request, body::Incoming};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};
use tower::ServiceExt;
use tracing::{debug, error, info, warn};

use crate::{
    app::{Peer, Via},
    limits::{BODY_IDLE_TIMEOUT, Counted, IdleTimeoutBody},
};

/// Time allowed for request headers, counted from the start of the connection
/// and again whenever a keep-alive connection waits for its next request, so
/// it is also the idle timeout of keep-alive connections.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(20);
/// Open TCP connections, WebSocket tunnels included. Beyond this, new
/// connections wait in the listen backlog for a free slot.
const MAX_TCP_CONNECTIONS: usize = 4096;

const USAGE: &str = "\
voop - password gate and reverse proxy for Kubernetes services

USAGE:
    voop [serve]    run the gateway
    voop hash       read a password from stdin, print its argon2id hash
    voop keygen     print a random base64 session key

ENVIRONMENT (serve):
    VOOP_PASSWORD_HASH  argon2id hash from `voop hash` (required)
    VOOP_SESSION_KEY    base64 key, >= 32 bytes, from `voop keygen` (required)
    VOOP_CONFIG         routes file [default: /etc/voop/config.toml]
    VOOP_LISTEN         listen address [default: 0.0.0.0:8080]
    VOOP_LOG            error | warn | info | debug | trace [default: info]

  HTTP/3 (enabled when VOOP_H3_LISTEN is set):
    VOOP_H3_LISTEN      UDP listen address, e.g. 0.0.0.0:8443
    VOOP_TLS_CERT       PEM certificate chain [default: /etc/voop/tls/tls.crt]
    VOOP_TLS_KEY        PEM private key [default: /etc/voop/tls/tls.key]
    VOOP_ALT_SVC        Alt-Svc advertised on HTTP/1.1 responses
                         [default: h3=\":443\"; ma=86400]
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => serve(),
        Some("hash") => hash(),
        Some("keygen") => keygen(),
        Some("-h" | "--help" | "help") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            println!("voop {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command {other:?}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn hash() -> ExitCode {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("Password (input is visible; prefer piping it in): ");
        let _ = std::io::stderr().flush();
    }
    let mut line = String::new();
    if let Err(e) = stdin.lock().read_line(&mut line) {
        eprintln!("cannot read stdin: {e}");
        return ExitCode::FAILURE;
    }
    let password = line.trim_end_matches(['\r', '\n']);
    if password.is_empty() || password.len() > auth::MAX_PASSWORD_LEN {
        eprintln!("password must be 1-{} bytes", auth::MAX_PASSWORD_LEN);
        return ExitCode::FAILURE;
    }
    if password.chars().count() < 16 {
        eprintln!(
            "warning: shorter than 16 characters; a long random password is strongly recommended"
        );
    }
    match Argon2::default().hash_password(password.as_bytes()) {
        Ok(h) => {
            println!("{h}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("hashing failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn keygen() -> ExitCode {
    let mut key = [0u8; 32];
    if let Err(e) = getrandom::fill(&mut key) {
        eprintln!("no randomness available: {e}");
        return ExitCode::FAILURE;
    }
    println!("{}", STANDARD.encode(key));
    ExitCode::SUCCESS
}

fn serve() -> ExitCode {
    let level = std::env::var("VOOP_LOG")
        .ok()
        .and_then(|l| l.parse::<tracing::Level>().ok())
        .unwrap_or(tracing::Level::INFO);
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_ansi(std::io::stdout().is_terminal())
        .init();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!(error = %e, "cannot start runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

async fn run() -> Result<(), String> {
    let auth = auth::Auth::new(
        &required_env("VOOP_PASSWORD_HASH")?,
        &required_env("VOOP_SESSION_KEY")?,
    )?;
    let config_path = PathBuf::from(
        std::env::var("VOOP_CONFIG").unwrap_or_else(|_| "/etc/voop/config.toml".into()),
    );
    let config = config::load_and_watch(config_path)?;
    let listen: SocketAddr = std::env::var("VOOP_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()
        .map_err(|e| format!("VOOP_LISTEN: {e}"))?;

    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(Duration::from_secs(5)));
    connector.set_nodelay(true);
    let client: Client<HttpConnector, Body> = Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_timer(TokioTimer::new())
        .build(connector);

    let router = app::router(Arc::new(app::App {
        config,
        auth,
        client,
    }));

    // One stop signal for both listeners.
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop_tx.send(true);
    });

    let mut alt_svc = None;
    let h3_task = match std::env::var("VOOP_H3_LISTEN") {
        Ok(listen) => {
            let settings = h3::Settings {
                listen: listen.parse().map_err(|e| format!("VOOP_H3_LISTEN: {e}"))?,
                cert: std::env::var("VOOP_TLS_CERT")
                    .unwrap_or_else(|_| "/etc/voop/tls/tls.crt".into())
                    .into(),
                key: std::env::var("VOOP_TLS_KEY")
                    .unwrap_or_else(|_| "/etc/voop/tls/tls.key".into())
                    .into(),
            };
            let endpoint = h3::endpoint(&settings)?;
            let advertised =
                std::env::var("VOOP_ALT_SVC").unwrap_or_else(|_| r#"h3=":443"; ma=86400"#.into());
            if !advertised.is_empty() {
                alt_svc = Some(
                    HeaderValue::from_str(&advertised).map_err(|e| format!("VOOP_ALT_SVC: {e}"))?,
                );
            }
            info!(listen = %settings.listen, alt_svc = %advertised, "HTTP/3 listening");
            Some(tokio::spawn(h3::serve(
                endpoint,
                router.clone(),
                stop_rx.clone(),
            )))
        }
        Err(_) => None,
    };

    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    info!(%listen, version = env!("CARGO_PKG_VERSION"), "voop listening");
    serve_tcp(listener, router, alt_svc, stop_rx).await;
    if let Some(task) = h3_task {
        let _ = task.await;
    }
    info!("stopped");
    Ok(())
}

async fn serve_tcp(
    listener: TcpListener,
    router: Router,
    alt_svc: Option<HeaderValue>,
    mut stop: watch::Receiver<bool>,
) {
    // Every connection task holds a receiver; once all are dropped, draining is done.
    let (close_tx, close_rx) = watch::channel(false);
    let slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    let mut last_full_warning: Option<Instant> = None;

    loop {
        // Take a slot before accepting. When all are in use, new connections
        // wait in the kernel's backlog until one frees up, rather than being
        // accepted and closed in a busy loop.
        let slot = match slots.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                if last_full_warning.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
                    warn!(
                        limit = MAX_TCP_CONNECTIONS,
                        "connection limit reached, new connections wait"
                    );
                    last_full_warning = Some(Instant::now());
                }
                tokio::select! {
                    slot = slots.clone().acquire_owned() => slot.expect("the semaphore is never closed"),
                    _ = stop.changed() => break,
                }
            }
        };
        let (stream, addr) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(conn) => conn,
                Err(e) => {
                    warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = stop.changed() => break,
        };
        let _ = stream.set_nodelay(true);
        let router = router.clone();
        let alt_svc = alt_svc.clone();
        let mut close = close_rx.clone();
        let peer = Peer {
            addr,
            via: Via::Tcp,
        };

        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let mut req =
                    req.map(|body| Body::new(IdleTimeoutBody::new(body, BODY_IDLE_TIMEOUT)));
                req.extensions_mut().insert(peer);
                let router = router.clone();
                let alt_svc = alt_svc.clone();
                async move {
                    let mut res = router.oneshot(req).await?;
                    // Tell browsers HTTP/3 is available for this origin.
                    if let Some(v) = alt_svc {
                        res.headers_mut().insert(ALT_SVC, v);
                    }
                    Ok::<_, std::convert::Infallible>(res)
                }
            });
            let mut http = hyper::server::conn::http1::Builder::new();
            http.timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .max_buf_size(64 * 1024);
            let conn = http
                // The slot travels with the socket, into a WebSocket tunnel if there is one.
                .serve_connection(TokioIo::new(Counted::new(stream, slot)), service)
                .with_upgrades();
            tokio::pin!(conn);
            tokio::select! {
                result = conn.as_mut() => {
                    if let Err(e) = result {
                        debug!(peer = %addr, error = %e, "connection closed with error");
                    }
                }
                _ = close.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }

    info!("shutting down, draining open connections");
    drop(listener);
    drop(close_rx);
    let _ = close_tx.send(true);
    if tokio::time::timeout(DRAIN_TIMEOUT, close_tx.closed())
        .await
        .is_err()
    {
        warn!("some connections were still open after the drain timeout");
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
