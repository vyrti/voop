//! Minimal HTTP/3 client for checking voop's QUIC listener.
//!
//!   cargo run --example h3probe -- https://voop.example.com/whoami/ \
//!       [--connect 203.0.113.1:443] [--ca roots.pem | --insecure] \
//!       [--header 'accept: text/html' | --header @headers.txt] [--data @- | --data @form.txt]
//!
//! `--data` sends a form POST (application/x-www-form-urlencoded). A value
//! starting with `@` is read from that file (`@-`: stdin); an `@file` given to
//! `--header` holds one header per line. Pass cookies and passwords that way:
//! command-line arguments are visible to other users in `ps`.
//!
//! `--insecure` skips certificate checks and is only accepted for loopback
//! addresses, for testing a local voop with a self-signed certificate.
//!
//! Prints the status, response headers and the start of the body.

use std::{io::Read, net::ToSocketAddrs, sync::Arc};

use axum::http::{Request, Uri};
use bytes::Buf;
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let mut args = std::env::args().skip(1);
    let url: Uri = args.next().ok_or("usage: h3probe URL [options]")?.parse()?;
    let (mut connect, mut ca, mut insecure, mut headers) = (None, None, false, Vec::new());
    let mut data: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--connect" => connect = args.next(),
            "--ca" => ca = args.next(),
            "--insecure" => insecure = true,
            "--header" => {
                let arg = args.next().ok_or("--header needs a value")?;
                let value = read_value(&arg)?;
                headers.extend(
                    value
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(String::from),
                );
            }
            "--data" => data = Some(read_value(&args.next().ok_or("--data needs a value")?)?),
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    let host = url.host().ok_or("URL needs a host")?.to_string();
    let port = url.port_u16().unwrap_or(443);
    let addr = connect
        .unwrap_or_else(|| format!("{host}:{port}"))
        .to_socket_addrs()?
        .next()
        .ok_or("cannot resolve address")?;
    if insecure && !addr.ip().is_loopback() {
        return Err(format!(
            "--insecure is only for loopback addresses, not {addr}; pass --ca with the right roots instead"
        )
        .into());
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut tls = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnything(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        let path = ca.ok_or("pass --ca roots.pem or --insecure")?;
        for cert in CertificateDer::pem_file_iter(&path)? {
            roots.add(cert?)?;
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let conn = endpoint.connect(addr, &host)?.await?;
    eprintln!("* QUIC connected to {addr} (SNI {host})");

    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let mut req = match &data {
        Some(body) => Request::post(url.clone())
            .header("content-type", "application/x-www-form-urlencoded")
            .header("content-length", body.len()),
        None => Request::get(url.clone()),
    };
    for h in &headers {
        let (name, value) = h.split_once(':').ok_or("headers look like 'name: value'")?;
        req = req.header(name.trim(), value.trim());
    }
    let mut stream = send.send_request(req.body(())?).await?;
    if let Some(body) = data {
        stream.send_data(bytes::Bytes::from(body)).await?;
    }
    stream.finish().await?;
    let res = stream.recv_response().await?;
    println!("{:?} {}", res.version(), res.status());
    for (name, value) in res.headers() {
        println!("{name}: {}", value.to_str().unwrap_or("<binary>"));
    }
    println!();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        while chunk.has_remaining() {
            let part = chunk.chunk();
            body.extend_from_slice(part);
            let n = part.len();
            chunk.advance(n);
        }
    }
    let shown = &body[..body.len().min(3000)];
    println!("{}", String::from_utf8_lossy(shown));

    drop(send);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), drive).await;
    endpoint.close(0u32.into(), b"done");
    Ok(())
}

/// `value`, or the contents of the file `@path` (`@-`: stdin) without the final newline.
fn read_value(arg: &str) -> Result<String, Error> {
    let text = match arg.strip_prefix('@') {
        Some("-") => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            s
        }
        Some(path) => std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?,
        None => return Ok(arg.to_string()),
    };
    Ok(text.trim_end_matches(['\r', '\n']).to_string())
}

/// `--insecure`: accept any certificate. Refused unless the address is loopback.
#[derive(Debug)]
struct AcceptAnything(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnything {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
