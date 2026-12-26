//! Inbound transport security — TLS and mutual TLS for the HTTP API.
//!
//! # Why this exists
//!
//! ZephyrScan is a security gateway. It is routinely deployed *inside* the
//! network it protects, with a management API that can reload the rule set,
//! change policy and read scan verdicts. Served over plaintext HTTP, all of
//! that — API keys included — crosses the wire in the clear, and anyone on the
//! path can rewrite a `Block` into an `Allow`.
//!
//! The API already supports IP allow/deny lists and API-key authentication
//! ([`crate::acl`]) and per-key roles ([`crate::rbac`]). Both authenticate the
//! *requester*; neither protects the *channel*. This module closes that gap.
//!
//! # What is implemented
//!
//! * **TLS** — the HTTP listener can terminate TLS itself, given a certificate
//!   chain and private key in PEM form.
//! * **Mutual TLS** — with a client CA configured, the listener demands a
//!   client certificate and refuses the handshake unless it chains to that CA.
//!   This is authentication at the transport layer, which is strictly stronger
//!   than a bearer token: the private key never leaves the client, so there is
//!   nothing on the wire to replay.
//!
//! # Design rules, all of them consequences of invariant 1 (fail-closed)
//!
//! 1. **Misconfiguration refuses to start, it never degrades.** If `tls.enabled`
//!    is true and the certificate cannot be read, the process exits with an
//!    error. The alternative — log a warning and serve plaintext — is exactly
//!    the failure the switch was set to prevent, and it would be invisible to
//!    every client that kept working.
//!
//! 2. **No silent fallback to HTTP.** There is no "try TLS, fall back to
//!    plaintext" path. A listener is either TLS or it is not, decided once at
//!    startup.
//!
//! 3. **A configured client CA is never optional.** If `client_ca_path` is set,
//!    client certificates are *required*. Silently accepting clients that present
//!    no certificate would make mTLS decorative.
//!
//! 4. **Certificate material never enters logs.** Paths and subject counts are
//!    logged; file contents and private keys never are (invariant 2).
//!
//! # What this module deliberately does not do
//!
//! * **No hot reload of certificates.** Rotating a certificate means a restart.
//!   Serving a *stale* certificate after an operator replaced the file is
//!   worse than refusing to, and half-implementing rotation (new connections
//!   get the new cert, existing ones keep the old) invites operators to believe
//!   a rotation completed when some connections still use the old key.
//! * **No TLS on the ICAP listener.** ICAP clients (Squid and friends) speak
//!   `icaps://` rarely enough that the value here does not yet justify
//!   duplicating the accept loop; a TLS-terminating sidecar is the documented
//!   answer. This is called out in the config example rather than left implied.
//! * **No OCSP / CRL revocation checking.** Certificate *validity* and chain
//!   verification are enforced; revocation is not. An operator who needs it
//!   should use short-lived client certificates. Stated in `conf/tls.toml.example`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};

/// Inbound TLS settings, read from the `[tls]` table.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct TlsConfig {
    /// Terminate TLS on the HTTP listener.
    ///
    /// **When true, failure to load the certificate is a startup error.** The
    /// process will not start in plaintext. That is deliberate: an operator who
    /// enabled this switch asked for an encrypted listener, and starting
    /// without one would silently hand them the opposite.
    pub enabled: bool,

    /// Path to the server certificate chain, PEM, leaf certificate first.
    ///
    /// The chain must be complete — leaf followed by any intermediates. Sending
    /// only the leaf works in browsers that chase AIA, and fails for most API
    /// clients, so an incomplete chain is caught at load time here where
    /// possible.
    pub cert_path: PathBuf,

    /// Path to the private key for `cert_path`, PEM (PKCS#8, PKCS#1 or SEC1).
    ///
    /// The key must match the certificate. A mismatch is a startup error rather
    /// than something discovered by the first client to connect.
    pub key_path: PathBuf,

    /// Path to the CA bundle used to verify **client** certificates (mTLS).
    ///
    /// Setting this turns on mutual TLS and makes a client certificate
    /// **mandatory**: the handshake fails for any client that does not present
    /// one chaining to this CA. Leave unset for one-way TLS.
    pub client_ca_path: Option<PathBuf>,

    /// Refuse TLS 1.2 and require TLS 1.3.
    ///
    /// Off by default so existing clients keep working; both versions are
    /// configured as secure by rustls, which does not implement the legacy
    /// cipher suites that make TLS 1.2 a problem elsewhere. Turn it on when
    /// every client is known to support 1.3.
    pub require_tls13: bool,

    /// How long a client has to complete the TLS handshake.
    ///
    /// Without a bound, a client that opens a socket and never sends a
    /// `ClientHello` holds a connection slot forever — the classic slow-loris
    /// variant against a TLS listener. 0 disables the bound, which is not
    /// recommended on any reachable network.
    pub handshake_timeout_ms: u64,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            // Off, so a fresh clone starts without certificate material.
            enabled: false,
            cert_path: PathBuf::from("conf/tls/server.crt"),
            key_path: PathBuf::from("conf/tls/server.key"),
            client_ca_path: None,
            require_tls13: false,
            handshake_timeout_ms: 10_000,
        }
    }
}

impl TlsConfig {
    /// True when the listener will require a client certificate.
    pub fn mutual(&self) -> bool {
        self.client_ca_path.is_some()
    }

    /// Handshake timeout as a [`Duration`]; `None` when unbounded.
    pub fn handshake_timeout(&self) -> Option<Duration> {
        if self.handshake_timeout_ms == 0 {
            None
        } else {
            Some(Duration::from_millis(self.handshake_timeout_ms))
        }
    }

    /// Check the settings that can be judged without touching the filesystem.
    ///
    /// Deliberately does **not** check that the certificate files exist.
    /// `Settings::load` is expected to succeed for a configuration describing a
    /// deployment that has not provisioned its certificates yet, and the shipped
    /// example configuration is verified by a test that rewrites every path to
    /// a sentinel value and loads it — a load-time existence check would make
    /// that test unrepresentable, and would also break every config-management
    /// flow that renders config and secrets separately.
    ///
    /// Existence, readability and parseability are enforced by
    /// [`load_server_config`], which runs at listener startup and is fatal.
    pub fn validate(&self) -> crate::Result<()> {
        if !self.enabled {
            return Ok(());
        }

        if self.cert_path.as_os_str().is_empty() {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "tls.enabled is true but tls.cert_path is empty"
            )));
        }
        if self.key_path.as_os_str().is_empty() {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "tls.enabled is true but tls.key_path is empty"
            )));
        }
        if self.cert_path == self.key_path {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "tls.cert_path and tls.key_path are the same file ({}); the certificate \
                 chain and the private key must be separate PEM files",
                self.cert_path.display()
            )));
        }
        if let Some(ca) = &self.client_ca_path {
            if ca.as_os_str().is_empty() {
                return Err(crate::Error::Other(anyhow::anyhow!(
                    "tls.client_ca_path is set but empty; remove the key to disable mTLS, \
                     or point it at a CA bundle"
                )));
            }
        }
        Ok(())
    }

    /// One-line summary for the startup log, with no certificate material in it.
    pub fn describe(&self) -> String {
        if !self.enabled {
            return "TLS disabled (plaintext HTTP)".to_string();
        }
        if self.mutual() {
            format!(
                "TLS enabled, mutual (client certificate required, CA {})",
                self.client_ca_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            )
        } else {
            "TLS enabled, one-way (no client certificate required)".to_string()
        }
    }
}

/// Why a TLS configuration could not be turned into a usable listener.
///
/// Each variant names the file it is about, because "failed to load TLS config"
/// is the kind of message that gets an operator to disable TLS rather than fix
/// a path.
///
/// The `#[source]` payloads are boxed: `rustls::Error` and `std::io::Error`
/// are both large enough that leaving them inline made every `Result<_,
/// TlsError>` on the path 128+ bytes wide, which clippy's `result_large_err`
/// rejects — correctly, since the success type is two pointers.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read TLS certificate chain {path}: {source}")]
    CertUnreadable {
        path: PathBuf,
        #[source]
        source: Box<std::io::Error>,
    },

    #[error("TLS certificate chain {path} contains no PEM CERTIFICATE block")]
    CertEmpty { path: PathBuf },

    #[error("TLS certificate chain {path} is not valid PEM: {source}")]
    CertMalformed {
        path: PathBuf,
        #[source]
        source: Box<rustls_pki_types::pem::Error>,
    },

    #[error("cannot read TLS private key {path}: {source}")]
    KeyUnreadable {
        path: PathBuf,
        #[source]
        source: Box<std::io::Error>,
    },

    #[error("TLS private key {path} contains no usable PEM PRIVATE KEY block (expected PKCS#8, PKCS#1 or SEC1)")]
    KeyMissing { path: PathBuf },

    #[error("TLS private key {path} is not valid PEM: {source}")]
    KeyMalformed {
        path: PathBuf,
        #[source]
        source: Box<rustls_pki_types::pem::Error>,
    },

    #[error("cannot read client CA bundle {path}: {source}")]
    ClientCaUnreadable {
        path: PathBuf,
        #[source]
        source: Box<std::io::Error>,
    },

    #[error("client CA bundle {path} contains no PEM CERTIFICATE block; mTLS would accept no client at all")]
    ClientCaEmpty { path: PathBuf },

    #[error("client CA bundle {path} is not valid PEM: {source}")]
    ClientCaMalformed {
        path: PathBuf,
        #[source]
        source: Box<rustls_pki_types::pem::Error>,
    },

    #[error(
        "certificate {cert} and private key {key} are not a usable pair: {source} \
         (the most common causes are a key that does not match the certificate, and a \
         certificate whose key type rustls does not support)"
    )]
    ConfigRejected {
        cert: PathBuf,
        key: PathBuf,
        #[source]
        source: Box<rustls::Error>,
    },

    #[error("cannot build the client-certificate verifier: {0}")]
    ClientVerifier(String),
}

/// How many certificates were loaded, for the startup log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedTls {
    /// Certificates in the server chain, leaf first.
    pub chain_len: usize,
    /// Trusted client CAs; 0 when mTLS is off.
    pub client_cas: usize,
    /// True when a client certificate will be required.
    pub mutual: bool,
}

/// Load and validate the TLS material, producing a rustls server config.
///
/// Every failure mode is an error, never a downgrade. This is the function the
/// process calls before binding the HTTP listener, so a deployment that asked
/// for TLS and cannot have it does not come up at all.
pub fn load_server_config(
    cfg: &TlsConfig,
) -> std::result::Result<(Arc<rustls::ServerConfig>, LoadedTls), TlsError> {
    let chain = load_cert_chain(&cfg.cert_path)?;
    let key = load_private_key(&cfg.key_path)?;
    let chain_len = chain.len();

    // One provider instance, shared by the server config and the client-cert
    // verifier. Passing it explicitly — rather than letting rustls pick a
    // process default — is what keeps the two halves of the handshake using the
    // same crypto, and is the form that is not deprecated.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&versions(cfg.require_tls13))
        .map_err(|source| TlsError::ConfigRejected {
            cert: cfg.cert_path.clone(),
            key: cfg.key_path.clone(),
            source: Box::new(source),
        })?;

    // mTLS: presence of a client CA makes client certificates MANDATORY.
    // `WebPkiClientVerifier::builder_with_provider` defaults to requiring a
    // certificate, which is what is wanted here — `.allow_unauthenticated()` is
    // deliberately never called, because "verify the client certificate if it
    // happens to send one" is not mutual TLS.
    let (builder, client_cas) = match &cfg.client_ca_path {
        None => (builder.with_no_client_auth(), 0usize),
        Some(ca_path) => {
            let roots = load_client_roots(ca_path)?;
            let count = roots.len();
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| TlsError::ClientVerifier(e.to_string()))?;
            (builder.with_client_cert_verifier(verifier), count)
        }
    };

    let mut server =
        builder
            .with_single_cert(chain, key)
            .map_err(|source| TlsError::ConfigRejected {
                cert: cfg.cert_path.clone(),
                key: cfg.key_path.clone(),
                source: Box::new(source),
            })?;

    // rustls already defaults to HTTP/1.1 and HTTP/2 ALPN-free for a custom
    // listener; stating HTTP/1.1 keeps a client from negotiating h2 against an
    // axum listener that is serving h1 here.
    server.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok((
        Arc::new(server),
        LoadedTls {
            chain_len,
            client_cas,
            mutual: cfg.mutual(),
        },
    ))
}

/// The TLS protocol versions to accept.
///
/// Both are secure as rustls implements them — it ships no CBC-mode suites and
/// no renegotiation, so the downgrade attacks that make TLS 1.2 a problem in
/// other stacks do not apply here. TLS 1.2 is therefore allowed by default for
/// compatibility, and `require_tls13` narrows the listener to 1.3 only.
fn versions(require_tls13: bool) -> Vec<&'static rustls::SupportedProtocolVersion> {
    if require_tls13 {
        vec![&rustls::version::TLS13]
    } else {
        vec![&rustls::version::TLS13, &rustls::version::TLS12]
    }
}

/// Read every `CERTIFICATE` block from a PEM file, leaf first.
fn load_cert_chain(path: &Path) -> std::result::Result<Vec<CertificateDer<'static>>, TlsError> {
    let bytes = std::fs::read(path).map_err(|source| TlsError::CertUnreadable {
        path: path.to_path_buf(),
        source: Box::new(source),
    })?;

    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|source| TlsError::CertMalformed {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;

    if chain.is_empty() {
        return Err(TlsError::CertEmpty {
            path: path.to_path_buf(),
        });
    }
    Ok(chain)
}

/// Read the first private key from a PEM file.
///
/// PKCS#8, PKCS#1 and SEC1 are all accepted, because all three appear in the
/// wild — `openssl req -newkey rsa` writes PKCS#8, `openssl genrsa` writes
/// PKCS#1, and EC tooling frequently writes SEC1. Accepting one and rejecting
/// the others produces a startup failure whose message ("no usable PRIVATE KEY
/// block") is actively misleading about a file that plainly contains one.
fn load_private_key(path: &Path) -> std::result::Result<PrivateKeyDer<'static>, TlsError> {
    let bytes = std::fs::read(path).map_err(|source| TlsError::KeyUnreadable {
        path: path.to_path_buf(),
        source: Box::new(source),
    })?;

    PrivateKeyDer::from_pem_slice(&bytes).map_err(|source| match source {
        rustls_pki_types::pem::Error::NoItemsFound => TlsError::KeyMissing {
            path: path.to_path_buf(),
        },
        other => TlsError::KeyMalformed {
            path: path.to_path_buf(),
            source: Box::new(other),
        },
    })
}

/// Read a PEM CA bundle into a root store for client-certificate verification.
fn load_client_roots(path: &Path) -> std::result::Result<RootCertStore, TlsError> {
    let bytes = std::fs::read(path).map_err(|source| TlsError::ClientCaUnreadable {
        path: path.to_path_buf(),
        source: Box::new(source),
    })?;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|source| TlsError::ClientCaMalformed {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;

    // An empty root store would make every handshake fail with an opaque
    // certificate error, so it is named explicitly instead.
    if certs.is_empty() {
        return Err(TlsError::ClientCaEmpty {
            path: path.to_path_buf(),
        });
    }

    let mut roots = RootCertStore::empty();
    for cert in certs {
        // A certificate that will not parse into a trust anchor is reported
        // rather than skipped: silently dropping one CA from a bundle means
        // every client chaining to it is rejected with no indication why.
        roots
            .add(cert)
            .map_err(|e| TlsError::ClientVerifier(format!("CA bundle entry rejected: {e}")))?;
    }
    Ok(roots)
}

/// Wraps accepted TCP connections in TLS.
///
/// Holds the loaded rustls configuration and the handshake bound, so the accept
/// loop in `main` reads the same whether TLS is on or off.
#[derive(Clone)]
pub struct TlsAcceptor {
    acceptor: tokio_rustls::TlsAcceptor,
    timeout: Option<Duration>,
    mutual: bool,
}

impl TlsAcceptor {
    /// Build an acceptor from an already-loaded server config.
    pub fn new(server: Arc<rustls::ServerConfig>, cfg: &TlsConfig) -> Self {
        Self {
            acceptor: tokio_rustls::TlsAcceptor::from(server),
            timeout: cfg.handshake_timeout(),
            mutual: cfg.mutual(),
        }
    }

    /// Load the certificate material and build an acceptor in one step.
    ///
    /// This is the entry point the process calls at startup. It is fallible, and
    /// callers must treat the error as fatal — see the module documentation.
    pub fn from_config(cfg: &TlsConfig) -> std::result::Result<(Self, LoadedTls), TlsError> {
        let (server, loaded) = load_server_config(cfg)?;
        Ok((Self::new(server, cfg), loaded))
    }

    /// True when this listener requires a client certificate.
    pub fn is_mutual(&self) -> bool {
        self.mutual
    }

    /// Complete the TLS handshake on an accepted connection.
    ///
    /// The handshake is bounded when a timeout is configured. An expired
    /// handshake is returned as an error rather than being retried: the peer
    /// either is not speaking TLS or is stalling deliberately, and both are
    /// reasons to close the socket.
    pub async fn accept(
        &self,
        stream: tokio::net::TcpStream,
    ) -> std::io::Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> {
        match self.timeout {
            None => self.acceptor.accept(stream).await,
            Some(limit) => match tokio::time::timeout(limit, self.acceptor.accept(stream)).await {
                Ok(result) => result,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "TLS handshake did not complete within {} ms",
                        limit.as_millis()
                    ),
                )),
            },
        }
    }
}

/// Serve an HTTP router over TLS, replacing `axum::serve` on the plaintext path.
///
/// # Why this is written out by hand
///
/// `axum::serve` takes anything implementing the `Accept` trait, but wrapping a
/// TCP accept loop in TLS has to handle three things that trait does not model:
/// an ACL decision taken on the *peer address* before any TLS work, a bounded
/// handshake that can fail per connection without killing the listener, and a
/// per-connection task whose failure must be logged rather than propagated. So
/// the loop below is explicit, and each of those three is a separate branch.
///
/// # Failure behaviour
///
/// * **Accept error** — logged, loop continues. A transient `EMFILE` must not
///   take the listener down.
/// * **ACL denial** — the socket is dropped before the handshake, so a denied
///   peer learns nothing about the certificate and cannot make the process do
///   asymmetric crypto work.
/// * **Handshake failure** — logged and the connection dropped. This is the
///   normal path for a browser that does not trust a private CA, and for an
///   mTLS client that presented no certificate; both must be visible to the
///   operator, because "the client certificate was rejected" is otherwise
///   indistinguishable from "the network is broken".
pub async fn serve_tls<F>(
    listener: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
    app: axum::Router,
    state: crate::server::AppState,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    use std::sync::atomic::{AtomicU64, Ordering};

    let mut shutdown = std::pin::pin!(shutdown);
    let in_flight = Arc::new(AtomicU64::new(0));

    // Per-connection service factory that stamps the socket peer address
    // into the request extensions (P0-2): the HTTP-layer ACL judges the
    // peer, and this loop is the only place that knows it. The handshake-
    // ACL above stays as the cheaper first line (it drops a denied peer
    // before paying for a key exchange).
    let mut make_service = app.into_make_service_with_connect_info::<std::net::SocketAddr>();

    loop {
        let accepted = tokio::select! {
            // Bias towards shutdown so a flood of new connections cannot starve
            // the drain.
            biased;
            _ = &mut shutdown => {
                tracing::info!("TLS listener stopped accepting connections");
                break;
            }
            accepted = listener.accept() => accepted,
        };

        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "TLS accept failed");
                continue;
            }
        };

        // ACL first, and on the peer address alone. Doing this before the
        // handshake means a denied peer cannot cost us a key exchange.
        // Snapshot per connection, so the ACL decision for this peer comes
        // from one configuration rather than two halves of two.
        let acl = state.settings().acl.clone();
        if acl.enabled {
            if let Some(ip) = crate::acl::extract_ip(&peer.to_string()) {
                if crate::acl::check_ip(ip, &acl) == crate::acl::AclDecision::Deny {
                    tracing::warn!(peer = %peer, "TLS connection rejected by ACL before handshake");
                    drop(stream);
                    continue;
                }
            }
        }

        let acceptor = acceptor.clone();
        let counter = Arc::clone(&in_flight);
        counter.fetch_add(1, Ordering::SeqCst);

        // Build the per-connection service BEFORE spawning: the make-service
        // stays owned by this accept loop (it is `&mut`-called once per
        // connection), only the produced service moves into the task.
        let svc = match tower::Service::call(&mut make_service, peer).await {
            Ok(svc) => svc,
            Err(err) => {
                tracing::warn!(peer = %peer, error = %err, "per-connection service failed");
                counter.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
        };

        tokio::spawn(async move {
            let _guard = InFlightCounter(&counter);
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(err) => {
                    // Debug for a failed handshake, warn for an expired one:
                    // an untrusted CA is routine noise, a stalled peer is not.
                    if err.kind() == std::io::ErrorKind::TimedOut {
                        tracing::warn!(peer = %peer, error = %err, "TLS handshake timed out");
                    } else {
                        tracing::warn!(
                            peer = %peer,
                            error = %err,
                            "TLS handshake failed; connection dropped"
                        );
                    }
                    crate::util::metrics::global().record_tls_handshake_failure();
                    return;
                }
            };

            // The peer certificate has already been verified by rustls if mTLS
            // is on, so reaching here means the client is authenticated at the
            // transport layer.
            let io = hyper_util::rt::TokioIo::new(tls_stream);
            let service = hyper_util::service::TowerToHyperService::new(svc);

            let builder =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
            if let Err(err) = builder.serve_connection(io, service).await {
                tracing::debug!(peer = %peer, error = %err, "TLS connection ended with an error");
            }
        });
    }

    // The listening socket is dropped here. Give in-flight connections the same
    // grace period the plaintext path uses, so a rolling upgrade over TLS is no
    // worse than one over HTTP.
    let grace = std::time::Duration::from_millis(state.settings().server.shutdown_grace_ms);
    let deadline = if grace.is_zero() {
        None
    } else {
        Some(std::time::Instant::now() + grace)
    };
    loop {
        let remaining = in_flight.load(Ordering::SeqCst);
        if remaining == 0 {
            tracing::info!("TLS listener drained; all in-flight connections completed");
            break;
        }
        if let Some(deadline) = deadline {
            if std::time::Instant::now() >= deadline {
                tracing::warn!(
                    abandoned = remaining,
                    grace_ms = state.settings().server.shutdown_grace_ms,
                    "TLS grace period expired; abandoning in-flight connections"
                );
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    Ok(())
}

/// Decrements the in-flight counter on drop, including on task cancellation.
struct InFlightCounter<'a>(&'a std::sync::atomic::AtomicU64);

impl Drop for InFlightCounter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Positive: TLS is off by default, so a fresh clone starts with no
    /// certificate material — which is what `AGENTS.md` documents and what CI
    /// runs.
    #[test]
    fn tls_is_disabled_by_default() {
        let cfg = TlsConfig::default();
        assert!(!cfg.enabled);
        assert!(!cfg.mutual());
        assert!(cfg.validate().is_ok());
        assert!(
            cfg.handshake_timeout().is_some(),
            "an unbounded handshake is the slow-loris case, so a bound is the default"
        );
        assert_eq!(cfg.describe(), "TLS disabled (plaintext HTTP)");
    }

    /// Switch: every check below is skipped when TLS is off, so a half-written
    /// `[tls]` section in a config file cannot stop a plaintext deployment from
    /// starting.
    #[test]
    fn disabled_tls_ignores_the_rest_of_the_section() {
        let cfg = TlsConfig {
            enabled: false,
            cert_path: PathBuf::new(),
            key_path: PathBuf::new(),
            client_ca_path: Some(PathBuf::new()),
            ..TlsConfig::default()
        };
        assert!(
            cfg.validate().is_ok(),
            "a disabled section must not be able to fail validation"
        );
    }

    /// Negative: enabling TLS without a certificate path is refused, rather
    /// than starting a plaintext listener.
    #[test]
    fn enabled_tls_without_a_certificate_is_rejected() {
        let cfg = TlsConfig {
            enabled: true,
            cert_path: PathBuf::new(),
            ..TlsConfig::default()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("cert_path"), "unhelpful message: {err}");
    }

    /// Negative: enabling TLS without a key path is refused.
    #[test]
    fn enabled_tls_without_a_key_is_rejected() {
        let cfg = TlsConfig {
            enabled: true,
            key_path: PathBuf::new(),
            ..TlsConfig::default()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("key_path"), "unhelpful message: {err}");
    }

    /// Negative: pointing cert and key at the same file is refused, because it
    /// is always a mistake and produces an unreadable PEM error much later.
    #[test]
    fn cert_and_key_must_be_different_files() {
        let cfg = TlsConfig {
            enabled: true,
            cert_path: PathBuf::from("conf/tls/both.pem"),
            key_path: PathBuf::from("conf/tls/both.pem"),
            ..TlsConfig::default()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("same file"), "unhelpful message: {err}");
    }

    /// Negative: `client_ca_path = ""` is an error rather than being read as
    /// "mTLS off", because an operator who wrote the key asked for mTLS.
    #[test]
    fn an_empty_client_ca_path_is_rejected_not_treated_as_off() {
        let cfg = TlsConfig {
            enabled: true,
            client_ca_path: Some(PathBuf::new()),
            ..TlsConfig::default()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("client_ca_path"), "unhelpful message: {err}");
        // And the same config without the key is fine, which is the documented
        // way to turn mTLS off.
        let cfg = TlsConfig {
            client_ca_path: None,
            ..cfg
        };
        assert!(cfg.validate().is_ok());
        assert!(!cfg.mutual());
    }

    /// Boundary: `handshake_timeout_ms = 0` means no bound, and is the only
    /// value that yields `None`.
    #[test]
    fn zero_handshake_timeout_means_unbounded() {
        let cfg = TlsConfig {
            handshake_timeout_ms: 0,
            ..TlsConfig::default()
        };
        assert!(cfg.handshake_timeout().is_none());

        let cfg = TlsConfig {
            handshake_timeout_ms: 1,
            ..TlsConfig::default()
        };
        assert_eq!(cfg.handshake_timeout(), Some(Duration::from_millis(1)));
    }

    /// Positive: the log summary states which mode is in force and names the CA
    /// path, and never contains certificate or key material (invariant 2).
    #[test]
    fn describe_names_the_mode_without_leaking_material() {
        let one_way = TlsConfig {
            enabled: true,
            ..TlsConfig::default()
        };
        assert_eq!(
            one_way.describe(),
            "TLS enabled, one-way (no client certificate required)"
        );

        let mutual = TlsConfig {
            enabled: true,
            client_ca_path: Some(PathBuf::from("conf/tls/clients.crt")),
            ..TlsConfig::default()
        };
        let described = mutual.describe();
        assert!(described.contains("mutual"), "got: {described}");
        assert!(
            described.contains("conf/tls/clients.crt"),
            "the operator needs to know which CA is being trusted, got: {described}"
        );
    }

    /// Negative: a certificate path that does not exist is reported as such,
    /// naming the path — not as a generic "TLS failed".
    #[test]
    fn a_missing_certificate_names_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = TlsConfig {
            enabled: true,
            cert_path: dir.path().join("absent.crt"),
            key_path: dir.path().join("absent.key"),
            ..TlsConfig::default()
        };
        // `validate` passes — existence is checked at listener startup, not at
        // config load, so a config rendered before its secrets arrive still
        // loads. See `TlsConfig::validate`.
        assert!(cfg.validate().is_ok());

        let err = load_server_config(&cfg).unwrap_err().to_string();
        assert!(err.contains("absent.crt"), "unhelpful message: {err}");
    }

    /// Boundary: an empty file is rejected as containing no certificate block,
    /// which is a different message from "cannot read".
    #[test]
    fn an_empty_certificate_file_is_rejected_distinctly() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("empty.crt");
        std::fs::write(&cert, b"").unwrap();

        let err = load_cert_chain(&cert).unwrap_err().to_string();
        assert!(err.contains("no PEM CERTIFICATE block"), "got: {err}");
    }

    /// Boundary: a file that is not PEM at all is rejected rather than being
    /// parsed into something empty.
    #[test]
    fn a_non_pem_certificate_file_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("garbage.crt");
        std::fs::write(&cert, b"this is not a certificate\n").unwrap();

        let err = load_cert_chain(&cert).unwrap_err().to_string();
        assert!(!err.is_empty());
    }

    /// Boundary: an empty CA bundle would make every handshake fail with an
    /// opaque error, so it is named explicitly at load time.
    #[test]
    fn an_empty_client_ca_bundle_is_named_explicitly() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("empty-ca.crt");
        std::fs::write(&ca, b"").unwrap();

        let err = load_client_roots(&ca).unwrap_err().to_string();
        assert!(err.contains("accept no client at all"), "got: {err}");
    }

    // -----------------------------------------------------------------------
    // Tests against real certificate material
    //
    // `rcgen` is a dev-dependency, used only to mint throwaway certificates in a
    // temp dir. Nothing in the shipped binary can generate a certificate.
    // -----------------------------------------------------------------------

    /// A throwaway CA plus a leaf certificate signed by it, written to `dir`.
    ///
    /// Returns `(leaf cert path, leaf key path, CA cert path)`.
    fn mint_pki(dir: &Path, name: &str) -> (PathBuf, PathBuf, PathBuf) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

        let mut ca_params = CertificateParams::new(vec!["ZephyrScan Test CA".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_cert_pem = ca_cert.pem();

        // rcgen 0.14: signing moved to an explicit Issuer (params + key).
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_params = CertificateParams::new(vec![name.to_string()]).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let cert_path = dir.join("leaf.crt");
        let key_path = dir.join("leaf.key");
        let ca_path = dir.join("ca.crt");
        std::fs::write(&cert_path, leaf_cert.pem()).unwrap();
        std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
        std::fs::write(&ca_path, ca_cert_pem).unwrap();

        (cert_path, key_path, ca_path)
    }

    /// Positive: a real certificate and key load into a usable rustls server
    /// config, and the reported chain length is the number of certificates in
    /// the file.
    #[test]
    fn a_valid_certificate_and_key_load_into_a_server_config() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, _ca) = mint_pki(dir.path(), "localhost");

        let cfg = TlsConfig {
            enabled: true,
            cert_path: cert,
            key_path: key,
            ..TlsConfig::default()
        };
        cfg.validate().expect("the config itself must be valid");

        let (_server, loaded) = load_server_config(&cfg).expect("a valid pair must load");
        assert_eq!(loaded.chain_len, 1, "one leaf certificate was written");
        assert_eq!(loaded.client_cas, 0, "mTLS was not configured");
        assert!(!loaded.mutual);
    }

    /// Positive: setting a client CA produces a config that REQUIRES a client
    /// certificate, and reports how many CAs it trusts.
    #[test]
    fn a_client_ca_turns_on_mutual_tls() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, ca) = mint_pki(dir.path(), "localhost");

        let cfg = TlsConfig {
            enabled: true,
            cert_path: cert,
            key_path: key,
            client_ca_path: Some(ca),
            ..TlsConfig::default()
        };
        let (_server, loaded) = load_server_config(&cfg).expect("mTLS config must load");
        assert!(loaded.mutual, "a client CA must mean mTLS is on");
        assert_eq!(loaded.client_cas, 1);
    }

    /// Negative: a key that does not match the certificate is refused at load
    /// time. Without this, the first client to connect gets an opaque handshake
    /// failure and the operator has nothing to go on.
    #[test]
    fn a_key_that_does_not_match_the_certificate_is_refused() {
        use rcgen::{CertificateParams, KeyPair};

        let dir = tempfile::tempdir().unwrap();
        let (cert, _key, _ca) = mint_pki(dir.path(), "localhost");

        // A second, unrelated key.
        let stray_key = KeyPair::generate().unwrap();
        let stray_path = dir.path().join("stray.key");
        std::fs::write(&stray_path, stray_key.serialize_pem()).unwrap();
        let _ = CertificateParams::new(vec!["unused".to_string()]);

        let cfg = TlsConfig {
            enabled: true,
            cert_path: cert,
            key_path: stray_path,
            ..TlsConfig::default()
        };
        let err = load_server_config(&cfg).unwrap_err().to_string();
        assert!(
            err.contains("not a usable pair"),
            "the message must say the pair is wrong, got: {err}"
        );
    }

    /// Negative: a file containing a certificate but no private key is reported
    /// as a missing key rather than as a parse failure.
    #[test]
    fn a_certificate_file_used_as_the_key_is_reported_as_a_missing_key() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, _key, _ca) = mint_pki(dir.path(), "localhost");

        let cfg = TlsConfig {
            enabled: true,
            cert_path: cert.clone(),
            key_path: cert, // the certificate, not a key
            ..TlsConfig::default()
        };
        let err = load_server_config(&cfg).unwrap_err().to_string();
        assert!(
            err.contains("PRIVATE KEY"),
            "the message must name what was missing, got: {err}"
        );
    }

    /// Switch: with TLS disabled, loading is never attempted — so a disabled
    /// listener cannot be broken by certificate material that is absent,
    /// unreadable or garbage. This is what keeps a plaintext deployment from
    /// being taken down by a stale `[tls]` section left in a config file.
    #[test]
    fn disabled_tls_never_touches_the_certificate_files() {
        let cfg = TlsConfig {
            enabled: false,
            cert_path: PathBuf::from("/nonexistent/garbage.crt"),
            key_path: PathBuf::from("/nonexistent/garbage.key"),
            client_ca_path: Some(PathBuf::from("/nonexistent/garbage-ca.crt")),
            ..TlsConfig::default()
        };
        assert!(
            cfg.validate().is_ok(),
            "disabled TLS must not validate paths"
        );
    }

    /// Boundary: TLS 1.3 only still produces a loadable config, so the switch
    /// is exercised rather than being a value nothing acts on.
    #[test]
    fn require_tls13_produces_a_loadable_config() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, _ca) = mint_pki(dir.path(), "localhost");

        for require_tls13 in [false, true] {
            let cfg = TlsConfig {
                enabled: true,
                cert_path: cert.clone(),
                key_path: key.clone(),
                require_tls13,
                ..TlsConfig::default()
            };
            assert!(
                load_server_config(&cfg).is_ok(),
                "require_tls13={require_tls13} must still load"
            );
        }
    }

    /// Boundary: a certificate file holding several certificates loads, and the
    /// reported chain length matches — the incomplete-chain mistake is invisible
    /// otherwise, because browsers paper over it and API clients do not.
    #[test]
    fn a_full_chain_reports_every_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, ca) = mint_pki(dir.path(), "localhost");

        // Leaf followed by its CA — what a correct chain file looks like.
        let leaf_pem = std::fs::read_to_string(&cert).unwrap();
        let ca_pem = std::fs::read_to_string(&ca).unwrap();
        let full = dir.path().join("fullchain.crt");
        std::fs::write(&full, format!("{leaf_pem}{ca_pem}")).unwrap();

        let cfg = TlsConfig {
            enabled: true,
            cert_path: full,
            key_path: key,
            ..TlsConfig::default()
        };
        let (_server, loaded) = load_server_config(&cfg).expect("a full chain must load");
        assert_eq!(loaded.chain_len, 2, "leaf plus intermediate");
    }
}
