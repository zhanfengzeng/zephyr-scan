//! Inbound TLS — end-to-end over a real socket.
//!
//! The unit tests in `src/server/tls.rs` prove that a certificate loads and that
//! a bad one is refused. They cannot prove the thing that actually matters:
//! that a client speaking TLS gets an HTTP response, and that a client without
//! a valid certificate is turned away by an mTLS listener. That needs a real
//! listener, a real handshake and a real client, which is what this file does.
//!
//! # What these tests are guarding against
//!
//! The failure mode for transport security is silent. If the TLS accept loop is
//! subtly wrong — a handshake that is never awaited, a service that never
//! returns a body, an mTLS config that accepts anonymous clients — every
//! existing client keeps working and nothing appears in a log. So each test
//! here asserts on what a *client* observes, not on internal state:
//!
//! * a plaintext request to the TLS port does not get a plaintext response;
//! * a TLS request to the TLS port does get the expected response;
//! * an mTLS listener refuses a client with no certificate, and refuses one
//!   whose certificate was signed by a CA it does not trust;
//! * and it accepts one that presents the right certificate.
//!
//! # Certificate material
//!
//! `rcgen` (dev-dependency only) mints a throwaway CA, a server certificate and
//! client certificates in a temp directory per test. No certificate is
//! committed, and the shipped binary contains no generation code.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use zephyr_scan::cache::CacheManager;
use zephyr_scan::config::Settings;
use zephyr_scan::server::{http, tls, AppState};

// ---------------------------------------------------------------------------
// Certificate material
// ---------------------------------------------------------------------------

/// A throwaway PKI on disk: a CA, a server certificate, and optionally a client
/// certificate signed by the same CA.
struct TestPki {
    dir: tempfile::TempDir,
    server_cert: PathBuf,
    server_key: PathBuf,
    ca_cert: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
}

impl TestPki {
    fn mint() -> Self {
        let dir = tempfile::tempdir().expect("create temp dir");
        let p = dir.path();

        let mut ca_params = CertificateParams::new(vec!["ZephyrScan Test CA".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        // rcgen 0.14: signing goes through an explicit Issuer.
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        // The server certificate must be valid for the address the tests
        // connect to, or verification fails for a reason unrelated to what is
        // being tested.
        let server_params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
        let server_key = KeyPair::generate().unwrap();
        let server_cert = server_params.signed_by(&server_key, &ca_issuer).unwrap();

        let client_params = CertificateParams::new(vec!["scan-producer".to_string()]).unwrap();
        let client_key = KeyPair::generate().unwrap();
        let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

        let paths = TestPki {
            server_cert: p.join("server.crt"),
            server_key: p.join("server.key"),
            ca_cert: p.join("ca.crt"),
            client_cert: p.join("client.crt"),
            client_key: p.join("client.key"),
            dir,
        };
        std::fs::write(&paths.server_cert, server_cert.pem()).unwrap();
        std::fs::write(&paths.server_key, server_key.serialize_pem()).unwrap();
        std::fs::write(&paths.ca_cert, ca_cert.pem()).unwrap();
        std::fs::write(&paths.client_cert, client_cert.pem()).unwrap();
        std::fs::write(&paths.client_key, client_key.serialize_pem()).unwrap();
        paths
    }

    /// Mint a client certificate signed by a *different* CA.
    ///
    /// This is the case that matters most for mTLS: a valid, well-formed
    /// certificate that simply is not one this server trusts.
    fn untrusted_client(&self) -> (PathBuf, PathBuf) {
        let p = self.dir.path();
        let mut ca_params = CertificateParams::new(vec!["Some Other CA".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let rogue_ca_key = KeyPair::generate().unwrap();
        // The rogue CA cert itself is not written out: only the impostor client
        // cert matters to the test.
        let _rogue_ca_cert = ca_params.self_signed(&rogue_ca_key).unwrap();
        let rogue_issuer = rcgen::Issuer::new(ca_params, rogue_ca_key);

        let params = CertificateParams::new(vec!["impostor".to_string()]).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &rogue_issuer).unwrap();

        let cert_path = p.join("untrusted-client.crt");
        let key_path = p.join("untrusted-client.key");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    fn tls_config(&self, mutual: bool) -> tls::TlsConfig {
        tls::TlsConfig {
            enabled: true,
            cert_path: self.server_cert.clone(),
            key_path: self.server_key.clone(),
            client_ca_path: if mutual {
                Some(self.ca_cert.clone())
            } else {
                None
            },
            handshake_timeout_ms: 5_000,
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Test server
// ---------------------------------------------------------------------------

fn app_state() -> AppState {
    // Minimal settings: no rules, no AI, no ACL. The transport layer is what is
    // under test, so anything that could reject the request for another reason
    // is off.
    let mut settings = Settings::default();
    settings.scan.rules_enabled = false;
    settings.scan.ai_enabled = false;
    settings.scan.ioc_enabled = false;
    settings.scan.decode_enabled = false;
    settings.acl.enabled = false;
    AppState::new(settings, CacheManager::disabled())
}

/// Start the real router over a real TLS listener on an ephemeral port.
///
/// Returns the bound address and a shutdown handle. This drives the same
/// `serve_tls` the binary uses, rather than a simplified stand-in, so the test
/// covers the accept loop, the ACL branch and the per-connection task.
async fn spawn_tls_server(
    cfg: &tls::TlsConfig,
) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let (acceptor, _loaded) =
        tls::TlsAcceptor::from_config(cfg).expect("test certificate must load");

    let state = app_state();
    let app = http::router(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = tls::serve_tls(listener, acceptor, app, state, async move {
            let _ = rx.await;
        })
        .await;
    });

    (addr, tx)
}

// ---------------------------------------------------------------------------
// Test client
// ---------------------------------------------------------------------------

/// How the client should authenticate, if at all.
enum ClientAuth {
    /// Present no client certificate.
    None,
    /// Present a certificate signed by the server's own CA.
    Trusted { cert: PathBuf, key: PathBuf },
    /// Present a well-formed certificate signed by a CA the server does not
    /// trust.
    Untrusted { cert: PathBuf, key: PathBuf },
}

/// Build a rustls client config that trusts `ca_path`, and optionally presents
/// a client certificate.
fn client_config(ca_path: &Path, auth: &ClientAuth) -> Arc<rustls::ClientConfig> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut roots = rustls::RootCertStore::empty();
    let ca_bytes = std::fs::read(ca_path).expect("read CA");
    for cert in CertificateDer::pem_slice_iter(&ca_bytes) {
        roots.add(cert.expect("parse CA")).expect("add CA");
    }

    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("client protocol versions")
        .with_root_certificates(roots);

    let config = match auth {
        ClientAuth::None => builder.with_no_client_auth(),
        ClientAuth::Trusted { cert, key } | ClientAuth::Untrusted { cert, key } => {
            let cert_bytes = std::fs::read(cert).expect("read client cert");
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
                .collect::<Result<_, _>>()
                .expect("parse client cert");
            let key_bytes = std::fs::read(key).expect("read client key");
            let key = PrivateKeyDer::from_pem_slice(&key_bytes).expect("parse client key");
            builder
                .with_client_auth_cert(chain, key)
                .expect("client auth cert")
        }
    };
    Arc::new(config)
}

/// One HTTP/1.1 GET over TLS. Returns the raw response, or an error describing
/// where the exchange failed.
async fn tls_get(
    addr: std::net::SocketAddr,
    config: Arc<rustls::ClientConfig>,
    path: &str,
) -> std::io::Result<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let connector = tokio_rustls::TlsConnector::from(config);
    let tcp = tokio::net::TcpStream::connect(addr).await?;

    // The name must match the certificate, which carries both `localhost` and
    // the loopback address.
    let server_name = rustls_pki_types::ServerName::try_from("localhost")
        .expect("server name")
        .to_owned();

    let mut stream = connector.connect(server_name, tcp).await?;

    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut response = Vec::new();
    // Bounded so a hung server fails the test rather than hanging the suite.
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_to_end(&mut response),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timed out"))??;

    Ok(String::from_utf8_lossy(&response).to_string())
}

// ---------------------------------------------------------------------------
// Positive
// ---------------------------------------------------------------------------

/// Positive: a real client completes a TLS handshake and gets a real HTTP
/// response from the router. This is the whole point of the feature, and it is
/// the assertion no unit test can make.
#[tokio::test]
async fn a_tls_client_gets_an_http_response() {
    let pki = TestPki::mint();
    let (addr, _shutdown) = spawn_tls_server(&pki.tls_config(false)).await;

    let config = client_config(&pki.ca_cert, &ClientAuth::None);
    let response = tls_get(addr, config, "/health")
        .await
        .expect("a client that trusts the CA must complete the exchange");

    assert!(
        response.starts_with("HTTP/1.1 200"),
        "expected a 200 from /health over TLS, got: {response}"
    );
}

/// Positive: under mTLS, a client presenting a certificate signed by the
/// server's CA is accepted — so requiring a certificate did not simply break
/// every client.
#[tokio::test]
async fn a_client_with_a_trusted_certificate_is_accepted_under_mtls() {
    let pki = TestPki::mint();
    let (addr, _shutdown) = spawn_tls_server(&pki.tls_config(true)).await;

    let config = client_config(
        &pki.ca_cert,
        &ClientAuth::Trusted {
            cert: pki.client_cert.clone(),
            key: pki.client_key.clone(),
        },
    );
    let response = tls_get(addr, config, "/health")
        .await
        .expect("a trusted client certificate must be accepted");

    assert!(
        response.starts_with("HTTP/1.1 200"),
        "expected 200 with a valid client certificate, got: {response}"
    );
}

// ---------------------------------------------------------------------------
// Negative
// ---------------------------------------------------------------------------

/// Negative: a client that does not trust the server's certificate cannot
/// complete the exchange. This is what stops the TLS layer being decorative.
#[tokio::test]
async fn a_client_that_does_not_trust_the_ca_is_refused() {
    let pki = TestPki::mint();
    let (addr, _shutdown) = spawn_tls_server(&pki.tls_config(false)).await;

    // A client configured to trust a CA it has never issued from.
    let other = TestPki::mint();
    let config = client_config(&other.ca_cert, &ClientAuth::None);

    let result = tls_get(addr, config, "/health").await;
    assert!(
        result.is_err(),
        "a client that does not trust this CA must not get a response, got: {:?}",
        result.ok()
    );
}

/// Negative: under mTLS, a client presenting NO certificate is refused. This is
/// the assertion that distinguishes real mutual TLS from "verify the
/// certificate if the client happens to send one".
#[tokio::test]
async fn an_mtls_listener_refuses_a_client_with_no_certificate() {
    let pki = TestPki::mint();
    let (addr, _shutdown) = spawn_tls_server(&pki.tls_config(true)).await;

    let config = client_config(&pki.ca_cert, &ClientAuth::None);
    let result = tls_get(addr, config, "/health").await;

    assert!(
        result.is_err(),
        "mTLS must refuse a client presenting no certificate, got: {:?}",
        result.ok()
    );
}

/// Negative: under mTLS, a client presenting a perfectly valid certificate
/// signed by a CA this server does not trust is refused. Valid-but-wrong is the
/// case an implementation that only checks "is there a certificate" would let
/// through.
#[tokio::test]
async fn an_mtls_listener_refuses_a_certificate_from_an_untrusted_ca() {
    let pki = TestPki::mint();
    let (addr, _shutdown) = spawn_tls_server(&pki.tls_config(true)).await;

    let (cert, key) = pki.untrusted_client();
    let config = client_config(&pki.ca_cert, &ClientAuth::Untrusted { cert, key });
    let result = tls_get(addr, config, "/health").await;

    assert!(
        result.is_err(),
        "mTLS must refuse a certificate from an untrusted CA, got: {:?}",
        result.ok()
    );
}

/// Negative: a plaintext client against the TLS port does not get a plaintext
/// HTTP response. The listener must not silently downgrade — that would make
/// `tls.enabled = true` a lie.
#[tokio::test]
async fn a_plaintext_client_does_not_get_a_plaintext_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let pki = TestPki::mint();
    let (addr, _shutdown) = spawn_tls_server(&pki.tls_config(false)).await;

    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();

    let mut response = Vec::new();
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tcp.read_to_end(&mut response),
    )
    .await;

    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        !text.starts_with("HTTP/1.1 200"),
        "the TLS port must not answer plaintext HTTP with 200, got: {text}"
    );
    // Either the connection was closed/reset (an Err) or whatever came back is
    // not a successful HTTP response. Both are acceptable; a plaintext 200 is
    // not.
    let _ = read;
}

// ---------------------------------------------------------------------------
// Switch
// ---------------------------------------------------------------------------

/// Switch: the plaintext path is unchanged when TLS is off. The same router,
/// the same client, no TLS — so adding the TLS listener did not break the
/// default configuration that every fresh clone runs.
#[tokio::test]
async fn the_plaintext_listener_still_works_with_tls_disabled() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut settings = Settings::default();
    settings.scan.rules_enabled = false;
    settings.scan.ai_enabled = false;
    settings.scan.ioc_enabled = false;
    settings.scan.decode_enabled = false;
    assert!(!settings.tls.enabled, "TLS must be off by default");

    let state = AppState::new(settings, CacheManager::disabled());
    let app = http::router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();

    let mut response = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tcp.read_to_end(&mut response),
    )
    .await;

    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "plaintext /health must still work, got: {text}"
    );
}

// ---------------------------------------------------------------------------
// Boundary
// ---------------------------------------------------------------------------

/// Boundary: a client that opens a socket and never speaks TLS is dropped once
/// the handshake bound expires, rather than holding a connection slot forever.
/// This is the slow-loris variant the timeout exists for.
#[tokio::test]
async fn a_silent_client_is_dropped_when_the_handshake_times_out() {
    let pki = TestPki::mint();
    let mut cfg = pki.tls_config(false);
    // Short enough to keep the test quick, long enough not to be flaky.
    cfg.handshake_timeout_ms = 300;
    let (addr, _shutdown) = spawn_tls_server(&cfg).await;

    let failures_before = zephyr_scan::util::metrics::global().tls_handshake_failures();

    // Connect and send nothing at all.
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();

    // The server should close the connection. Reading must terminate rather
    // than hanging, which is what proves the bound is enforced.
    use tokio::io::AsyncReadExt;
    let mut tcp = tcp;
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read(&mut buf)).await;

    match read {
        Ok(Ok(0)) | Ok(Err(_)) => {} // closed or reset — correct
        Ok(Ok(n)) => panic!("unexpectedly read {n} bytes from a stalled handshake"),
        Err(_) => {
            panic!("the stalled connection was never closed; the handshake timeout is not enforced")
        }
    }

    // The failure must be observable, not just logged. This is what tells an
    // operator that clients are being turned away.
    let failures_after = zephyr_scan::util::metrics::global().tls_handshake_failures();
    assert!(
        failures_after > failures_before,
        "a timed-out handshake must increment \
         zephyrscan_tls_handshake_failures_total (before={failures_before}, after={failures_after})"
    );
}

/// Boundary: mutual TLS with TLS 1.3 required still serves a conforming client,
/// so narrowing the protocol version did not break the handshake outright.
#[tokio::test]
async fn mtls_with_tls13_required_still_serves_a_conforming_client() {
    let pki = TestPki::mint();
    let mut cfg = pki.tls_config(true);
    cfg.require_tls13 = true;
    let (addr, _shutdown) = spawn_tls_server(&cfg).await;

    let config = client_config(
        &pki.ca_cert,
        &ClientAuth::Trusted {
            cert: pki.client_cert.clone(),
            key: pki.client_key.clone(),
        },
    );
    let response = tls_get(addr, config, "/health")
        .await
        .expect("a TLS 1.3 client with a valid certificate must be served");
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "expected 200, got: {response}"
    );
}
