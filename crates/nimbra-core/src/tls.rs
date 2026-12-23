//! TLS connections to mail servers (IMAP and SMTP), with rustls on aws-lc-rs, and the
//! settings the engine's HTTPS requests use too (`https_config`).
//!
//! Certificates are always checked, against the host name asked for. There is no setting
//! to turn that off. They are checked against Mozilla's root certificates, built in, and
//! when none of those signed one, against the authorities the operating system trusts (its
//! own verifier: Windows' certificate store, the Keychain, the CA bundle on Linux). Those
//! include the roots that antivirus (Norton, Kaspersky, ESET) or a work network installs to
//! look inside TLS, and that every browser on the computer already takes; anything else is
//! refused as before. Only a certificate no authority we know of signed goes to the system:
//! one for the wrong name, expired or revoked is refused by the first check already.
//!
//! Two cases leave the choice to the user, and say what it is
//! (`CertificateProblem`):
//! - A certificate that checks out but is for other names (a host name that is the user's
//!   own alias for a hosting company's server, whose certificate names the company's): the
//!   names are given, for the app to offer one. It is then reached under that name, and
//!   checked as any other.
//! - A server on this computer (`127.0.0.1`, `::1`, `localhost`: a bridge such as Proton
//!   Mail Bridge), whose certificate no authority signed: its SHA-256 fingerprint is given.
//!   The user can trust that one certificate (`Server::certificate`), and only it is taken
//!   from then on; any other is refused again. A fingerprint kept for any other host is
//!   never used: a connection that leaves the computer is checked as above, always.
//!
//! The key exchange is post-quantum where the server supports it: X25519MLKEM768 (X25519 and
//! ML-KEM together) is offered first, then X25519, P-256 and P-384, and the server picks one
//! it knows. A server that doesn't know ML-KEM uses X25519, as before. A few old firewalls
//! drop the larger first message the hybrid needs, so a handshake that fails for any reason
//! but the certificate is tried once more without ML-KEM; when that works, the host gets
//! handshakes without it for as long as the app runs.

use std::collections::HashSet;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct,
    RootCertStore, SignatureScheme, StreamOwned,
};

use crate::mail::Offline;

/// How long a connection may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a server may stay silent once it is connected.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the handshake may wait on the server: a first message dropped on the way shows
/// as silence, and the try without ML-KEM should not wait a minute for it.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub type TlsStream = StreamOwned<ClientConnection, TcpStream>;

/// The client settings, with ML-KEM offered or not.
fn config(post_quantum: bool) -> Arc<ClientConfig> {
    static CONFIGS: OnceLock<[Arc<ClientConfig>; 2]> = OnceLock::new();
    let [classic, hybrid] = CONFIGS.get_or_init(|| [make_config(false), make_config(true)]);
    if post_quantum { hybrid } else { classic }.clone()
}

fn make_config(post_quantum: bool) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(provider(post_quantum)))
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports the default TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(trust())
            .with_no_client_auth(),
    )
}

/// The TLS settings for HTTPS (`http::Https`), so a request to Google, Microsoft or a
/// JMAP server takes the same certificates as IMAP and SMTP do (`Trust`). Without ML-KEM:
/// ureq has no second try for a firewall that drops the larger hello.
pub fn https_config() -> Arc<ClientConfig> {
    config(false)
}

/// How every certificate is checked (see the module): Mozilla's roots, then the system's
/// verifier (`system`), only for a certificate the first found no authority for. The
/// handshake's own signatures are checked by the first.
#[derive(Debug)]
struct Trust {
    bundled: Arc<dyn ServerCertVerifier>,
    system: Option<Arc<dyn ServerCertVerifier>>,
}

fn trust() -> Arc<Trust> {
    static TRUST: OnceLock<Arc<Trust>> = OnceLock::new();
    TRUST
        .get_or_init(|| {
            let provider = Arc::new(provider(false));
            Arc::new(Trust {
                bundled: WebPkiServerVerifier::builder_with_provider(roots(), provider.clone())
                    .build()
                    .expect("Mozilla's roots are valid"),
                system: system_verifier(provider),
            })
        })
        .clone()
}

/// The system's verifier. None where the system has no verifier to give (no roots at all):
/// then only Mozilla's are taken, as before.
#[cfg(not(target_os = "android"))]
fn system_verifier(provider: Arc<CryptoProvider>) -> Option<Arc<dyn ServerCertVerifier>> {
    rustls_platform_verifier::Verifier::new(provider)
        .ok()
        .map(|verifier| Arc::new(verifier) as Arc<dyn ServerCertVerifier>)
}

/// None on Android, for now: its verifier asks the system over JNI, which the app would have
/// to set up first (`rustls_platform_verifier::android::init_hosted`), and it panics when it
/// was not. Until the app does, only Mozilla's roots are taken there.
#[cfg(target_os = "android")]
fn system_verifier(_provider: Arc<CryptoProvider>) -> Option<Arc<dyn ServerCertVerifier>> {
    None
}

impl ServerCertVerifier for Trust {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let checked = self.bundled.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        let unknown = matches!(
            checked,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        );
        if unknown
            && let Some(system) = &self.system
            && system
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .is_ok()
        {
            return Ok(ServerCertVerified::assertion());
        }
        // Refused by both: what the first said, which names the reason the same way on
        // every system.
        checked
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.bundled.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.bundled.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.bundled.supported_verify_schemes()
    }
}

/// The authorities certificates are checked against.
fn roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS.get_or_init(|| Arc::new(make_roots())).clone()
}

fn make_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Development builds only: one more root (a test server's own CA) from
    // NIMBRA_TEST_CA. A release build has no way to trust anything else.
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("NIMBRA_TEST_CA") {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject as _;
        if let Ok(certs) = CertificateDer::pem_file_iter(&path) {
            for cert in certs.flatten() {
                let _ = roots.add(cert);
            }
        }
    }
    roots
}

/// A certificate Nimbra did not take where the user can still decide (see the module).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateProblem {
    /// The certificate checks out, but for these other names, not `host`: DNS names as
    /// the certificate has them, lowercase, a wildcard (`*.example.com`) kept as it is.
    OtherName { host: String, names: Vec<String> },
    /// A server on this computer (`is_local`) whose certificate no authority signed, or not
    /// the one trusted for it: the SHA-256 fingerprint of the one it showed, in hex.
    Local { host: String, fingerprint: String },
}

impl std::fmt::Display for CertificateProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CertificateProblem::OtherName { host, names } => write!(
                f,
                "{host}’s certificate is for {}, so Nimbra did not connect.",
                names.join(", ")
            ),
            CertificateProblem::Local { host, fingerprint } => write!(
                f,
                "The certificate of the server on this computer ({host}) is not trusted \
                 (SHA-256 {fingerprint}), so Nimbra did not connect."
            ),
        }
    }
}

impl std::error::Error for CertificateProblem {}

/// A host on this computer: loopback addresses and `localhost`. Nothing sent to one leaves
/// the computer.
pub fn is_local(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// A certificate's SHA-256 fingerprint, as `CertificateProblem::Local` and
/// `Server::certificate` have it: lowercase hex.
fn fingerprint(certificate: &CertificateDer<'_>) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(certificate.as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The check for a server on this computer: the certificate an authority signed for its
/// name, as for any server, or the one the user trusted (`trusted`, a fingerprint). Any
/// other is refused, and its fingerprint kept (`seen`) to say which it was.
#[derive(Debug)]
struct LocalVerifier {
    usual: Arc<Trust>,
    trusted: Option<String>,
    seen: Mutex<Option<String>>,
}

impl ServerCertVerifier for LocalVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let shown = fingerprint(end_entity);
        if self.trusted.as_deref() == Some(shown.as_str()) {
            return Ok(ServerCertVerified::assertion());
        }
        let checked = self.usual.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if checked.is_err() {
            *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(shown);
        }
        checked
    }

    // The handshake's own signatures are checked as for any server: the certificate trusted
    // is only worth anything if the server holds its key.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.usual.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.usual.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.usual.supported_verify_schemes()
    }
}

/// The client settings for a server on this computer, with ML-KEM offered or not.
fn local_config(verifier: &Arc<LocalVerifier>, post_quantum: bool) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(provider(post_quantum)))
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports the default TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth(),
    )
}

/// aws-lc-rs, offering the key exchanges in order (the hybrid first when `post_quantum`) and
/// the 256-bit ciphers before AES-128. AES-128 stays last: TLS 1.3 servers need only that one.
fn provider(post_quantum: bool) -> CryptoProvider {
    use rustls::crypto::aws_lc_rs::{self, cipher_suite as suite, kx_group};
    let mut kx_groups = Vec::with_capacity(4);
    if post_quantum {
        kx_groups.push(kx_group::X25519MLKEM768);
    }
    kx_groups.extend([kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]);
    CryptoProvider {
        cipher_suites: vec![
            suite::TLS13_AES_256_GCM_SHA384,
            suite::TLS13_CHACHA20_POLY1305_SHA256,
            suite::TLS13_AES_128_GCM_SHA256,
            suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        kx_groups,
        ..aws_lc_rs::default_provider()
    }
}

/// The hosts whose handshake worked only without ML-KEM, for as long as the app runs.
fn classic_hosts() -> &'static Mutex<HashSet<String>> {
    static HOSTS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    HOSTS.get_or_init(Default::default)
}

/// A plain TCP connection, with timeouts. Not being able to reach the server at all is
/// `Offline`: no network, most likely (or a wrong host, which setting up an account checks).
pub fn tcp(host: &str, port: u16) -> Result<TcpStream> {
    if !crate::servers::is_host(host) {
        bail!("unexpected server name");
    }
    let addresses: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| anyhow!(Offline))
        .with_context(|| format!("looking up {host}"))?
        .collect();
    let mut last = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(IO_TIMEOUT))?;
                stream.set_write_timeout(Some(IO_TIMEOUT))?;
                stream.set_nodelay(true)?;
                enable_keepalive(&stream);
                return Ok(stream);
            }
            Err(error) => last = Some(error),
        }
    }
    Err(anyhow!(Offline)).context(format!(
        "connecting to {host}:{port}{}",
        last.map(|e| format!(" ({e})")).unwrap_or_default()
    ))
}

/// Turns on TCP keepalive so a half-open socket dropped by a router, VPN or sleep
/// fails in minutes instead of hanging until a long IDLE read timeout. Best-effort.
fn enable_keepalive(stream: &TcpStream) {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "arm"
            )
        )
    ))]
    {
        use std::ffi::{c_int, c_void};
        use std::os::fd::AsRawFd as _;

        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const SOL_SOCKET: c_int = 0xffff;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const SO_KEEPALIVE: c_int = 0x0008;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const TCP_KEEPIDLE: c_int = 0x10;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const TCP_KEEPINTVL: c_int = 0x101;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const TCP_KEEPCNT: c_int = 0x102;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        const SOL_SOCKET: c_int = 1;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const SO_KEEPALIVE: c_int = 9;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const TCP_KEEPIDLE: c_int = 4;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const TCP_KEEPINTVL: c_int = 5;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const TCP_KEEPCNT: c_int = 6;

        const IPPROTO_TCP: c_int = 6;

        unsafe extern "C" {
            fn setsockopt(
                socket: c_int,
                level: c_int,
                option_name: c_int,
                option_value: *const c_void,
                option_len: u32,
            ) -> c_int;
        }

        let fd = stream.as_raw_fd();
        let set = |level: c_int, opt: c_int, val: c_int| {
            // SAFETY: valid live socket fd and properly aligned c_int value of matching size.
            unsafe {
                setsockopt(
                    fd,
                    level,
                    opt,
                    (&raw const val).cast::<c_void>(),
                    std::mem::size_of::<c_int>() as u32,
                );
            }
        };
        set(SOL_SOCKET, SO_KEEPALIVE, 1);
        set(IPPROTO_TCP, TCP_KEEPIDLE, 60);
        set(IPPROTO_TCP, TCP_KEEPINTVL, 15);
        set(IPPROTO_TCP, TCP_KEEPCNT, 4);
    }

    #[cfg(target_os = "windows")]
    {
        use std::ffi::{c_char, c_int};
        use std::os::windows::io::AsRawSocket as _;

        const SOL_SOCKET: c_int = 0xffff;
        const SO_KEEPALIVE: c_int = 0x0008;

        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn setsockopt(
                s: usize,
                level: c_int,
                optname: c_int,
                optval: *const c_char,
                optlen: c_int,
            ) -> c_int;
        }

        // ws2ipdef.h: the idle time and probes, as on the other systems (Windows 10 1709
        // and later; older ones keep their default of two hours, best-effort as the rest).
        const IPPROTO_TCP: c_int = 6;
        const TCP_KEEPALIVE: c_int = 3;
        const TCP_KEEPCNT: c_int = 16;
        const TCP_KEEPINTVL: c_int = 17;

        let socket = stream.as_raw_socket() as usize;
        let set = |level: c_int, opt: c_int, val: c_int| {
            // SAFETY: live Windows socket handle and c_int option value.
            unsafe {
                setsockopt(
                    socket,
                    level,
                    opt,
                    (&raw const val).cast::<c_char>(),
                    std::mem::size_of::<c_int>() as c_int,
                );
            }
        };
        set(SOL_SOCKET, SO_KEEPALIVE, 1);
        set(IPPROTO_TCP, TCP_KEEPALIVE, 60);
        set(IPPROTO_TCP, TCP_KEEPINTVL, 15);
        set(IPPROTO_TCP, TCP_KEEPCNT, 4);
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "windows",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "arm"
            )
        )
    )))]
    let _ = stream;
}

/// Makes a connection secure: the TLS handshake, done now so that a certificate that does
/// not check out is said at once rather than on the first read. `open` gives a connection
/// ready for the handshake (a new one, or one where STARTTLS was just agreed). It is called
/// a second time when the handshake with ML-KEM fails, for the try without it.
pub fn secure(host: &str, open: impl FnMut() -> Result<TcpStream>) -> Result<TlsStream> {
    secure_trusting(host, None, open)
}

/// `secure`, for a server whose certificate the user trusted (`trusted`, its fingerprint:
/// `Server::certificate`). Used only when the server is on this computer (`is_local`).
pub fn secure_trusting(
    host: &str,
    trusted: Option<&str>,
    open: impl FnMut() -> Result<TcpStream>,
) -> Result<TlsStream> {
    let name = ServerName::try_from(host.to_string()).context("unexpected server name")?;
    let local = is_local(host).then(|| {
        Arc::new(LocalVerifier {
            usual: trust(),
            trusted: trusted.map(str::to_ascii_lowercase),
            seen: Mutex::new(None),
        })
    });
    with_fallback(&host.to_ascii_lowercase(), open, |tcp, post_quantum| {
        let config = match &local {
            Some(verifier) => local_config(verifier, post_quantum),
            None => config(post_quantum),
        };
        handshake(tcp, name.clone(), config)
    })
    .map_err(|failure| match failure {
        Failure::Open(error) => error,
        Failure::Handshake(error) => {
            let seen = local.as_ref().and_then(|verifier| {
                verifier
                    .seen
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
            });
            match seen {
                Some(fingerprint) if is_certificate(&error) => {
                    anyhow::Error::new(CertificateProblem::Local {
                        host: host.to_string(),
                        fingerprint,
                    })
                }
                _ => handshake_error(error, host),
            }
        }
    })
}

/// TLS from the first byte.
pub fn connect(host: &str, port: u16) -> Result<TlsStream> {
    secure(host, || tcp(host, port))
}

/// TLS from the first byte, to a server whose certificate the user may have trusted
/// (`secure_trusting`).
pub fn connect_trusting(host: &str, port: u16, trusted: Option<&str>) -> Result<TlsStream> {
    secure_trusting(host, trusted, || tcp(host, port))
}

enum Failure {
    /// The connection could not be opened (or STARTTLS agreed) for a try.
    Open(anyhow::Error),
    Handshake(io::Error),
}

/// The handshake with ML-KEM, then once more without it when that fails for any reason but
/// the certificate (which a second try would not change). A host that worked only without it
/// is remembered, and goes without it from then on.
fn with_fallback<S, T>(
    host: &str,
    mut open: impl FnMut() -> Result<S>,
    mut attempt: impl FnMut(S, bool) -> Result<T, io::Error>,
) -> Result<T, Failure> {
    let remembered = classic_hosts()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(host);
    let opened = open().map_err(Failure::Open)?;
    if remembered {
        return attempt(opened, false).map_err(Failure::Handshake);
    }
    match attempt(opened, true) {
        Ok(stream) => Ok(stream),
        Err(error) if is_certificate(&error) => Err(Failure::Handshake(error)),
        Err(_) => {
            let stream =
                attempt(open().map_err(Failure::Open)?, false).map_err(Failure::Handshake)?;
            classic_hosts()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(host.to_string());
            Ok(stream)
        }
    }
}

fn handshake(
    tcp: TcpStream,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
) -> io::Result<TlsStream> {
    let connection = ClientConnection::new(config, name)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let mut stream = StreamOwned::new(connection, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    stream.sock.set_read_timeout(Some(IO_TIMEOUT))?;
    Ok(stream)
}

fn rustls_error(error: &io::Error) -> Option<&rustls::Error> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
}

fn is_certificate(error: &io::Error) -> bool {
    matches!(
        rustls_error(error),
        Some(rustls::Error::InvalidCertificate(_))
    )
}

fn handshake_error(error: io::Error, host: &str) -> anyhow::Error {
    match rustls_error(&error) {
        Some(rustls::Error::InvalidCertificate(CertificateError::NotValidForNameContext {
            presented,
            ..
        })) if !presented_names(presented).is_empty() => {
            anyhow::Error::new(CertificateProblem::OtherName {
                host: host.to_string(),
                names: presented_names(presented),
            })
        }
        // No authority Nimbra or the system trusts signed it. Most often something on the
        // way looks inside TLS with a root of its own the system was not given.
        Some(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)) => anyhow!(
            "{host}’s certificate is signed by an authority this computer does not trust, so \
             Nimbra did not connect. Antivirus or a work network that checks mail can cause \
             this: trust its certificate in the system’s settings, or turn off its email \
             scanning."
        ),
        Some(rustls::Error::InvalidCertificate(why)) => anyhow!(
            "{host}’s certificate could not be verified ({why:?}), so Nimbra did not connect."
        ),
        // The server turned down every TLS version, cipher and key exchange offered (TLS
        // 1.2 and 1.3, ECDHE with AES-GCM or ChaCha20): it offers only older ones, such as
        // TLS 1.0, CBC ciphers or finite-field Diffie-Hellman (DHE), which rustls doesn't
        // have. Only the server's settings can change that.
        Some(
            rustls::Error::AlertReceived(
                AlertDescription::HandshakeFailure
                | AlertDescription::InsufficientSecurity
                | AlertDescription::ProtocolVersion,
            )
            | rustls::Error::PeerIncompatible(_),
        ) => anyhow!(
            "{host} offers only older encryption that Nimbra doesn’t use, so no secure \
             connection could be made. Ask your mail provider to update the server’s security \
             (TLS) settings."
        ),
        Some(other) => anyhow!("A secure connection to {host} could not be made ({other})."),
        None => anyhow!(Offline).context(format!("connecting securely to {host}: {error}")),
    }
}

/// The DNS names a certificate presented, lowercase, without IP addresses or anything that
/// is not a plain name (an optional `*.` in front). rustls gives each as it debug-prints
/// it (`DnsName("*.example.com")`, `IpAddress(…)`); a bare name is taken too.
fn presented_names(presented: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in presented {
        let name = name.trim();
        let name = name
            .strip_prefix("DnsName(\"")
            .and_then(|rest| rest.strip_suffix("\")"))
            .unwrap_or(name)
            .to_ascii_lowercase();
        let plain = name.strip_prefix("*.").unwrap_or(&name);
        if name.parse::<std::net::IpAddr>().is_err()
            && crate::servers::is_host(plain)
            && plain.contains('.')
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    names
}

/// Host names to reach a server by from the names its certificate is for
/// (`CertificateProblem::OtherName`), the likeliest first: each name as it is, and for a
/// wildcard (`*.example.com`) the name with `kind` in its place (`imap`, `smtp`), then
/// `host`'s own first label, then `mail`. The certificate is checked again for whichever
/// is used.
pub fn names_to_try(names: &[String], host: &str, kind: &str) -> Vec<String> {
    let first = host.split('.').next().unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    let mut add = |name: String| {
        if name != host && crate::servers::is_host(&name) && !out.contains(&name) {
            out.push(name);
        }
    };
    for name in names {
        match name.strip_prefix("*.") {
            Some(base) => {
                for label in [kind, first, "mail"] {
                    if !label.is_empty() {
                        add(format!("{label}.{base}"));
                    }
                }
            }
            None => add(name.clone()),
        }
    }
    out
}

/// Whether a server's `name` is of the same organisation as the server `asked` for or the
/// address `email`, by their registered domains (`mail::organisation`). No one else can
/// have a certificate for such a name; for any other, a certificate that checks out says
/// only that the server is whoever has that name, which anyone on the way can be.
pub fn same_organisation(name: &str, asked: &str, email: &str) -> bool {
    let domain = email.rsplit_once('@').map_or("", |(_, domain)| domain);
    crate::mail::organisation(name).is_some_and(|theirs| {
        [asked, domain]
            .iter()
            .any(|ours| crate::mail::organisation(ours).as_ref() == Some(&theirs))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::net::TcpListener;

    /// The key exchange groups whose keys a ClientHello carries (its key_share extension).
    fn key_share_groups(hello: &[u8]) -> Vec<u16> {
        let u16_at = |at: usize| u16::from_be_bytes([hello[at], hello[at + 1]]);
        // Record header (5), handshake header (4), version (2), random (32).
        let mut at = 5 + 4 + 2 + 32;
        at += 1 + hello[at] as usize; // session id
        at += 2 + u16_at(at) as usize; // cipher suites
        at += 1 + hello[at] as usize; // compression
        let end = at + 2 + u16_at(at) as usize;
        at += 2;
        while at < end {
            let (kind, len) = (u16_at(at), u16_at(at + 2) as usize);
            if kind == 0x0033 {
                let mut groups = Vec::new();
                let (mut share, last) = (at + 6, at + 4 + len);
                while share < last {
                    groups.push(u16_at(share));
                    share += 4 + u16_at(share + 2) as usize;
                }
                return groups;
            }
            at += 4 + len;
        }
        Vec::new()
    }

    const X25519MLKEM768: u16 = 0x11ec;
    const X25519: u16 = 0x001d;

    /// Reads one whole TLS record (the ClientHello) from a connection.
    fn client_hello(stream: &mut TcpStream) -> Vec<u8> {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).unwrap();
        let mut hello = header.to_vec();
        hello.resize(5 + u16::from_be_bytes([header[3], header[4]]) as usize, 0);
        stream.read_exact(&mut hello[5..]).unwrap();
        hello
    }

    #[test]
    fn a_firewall_that_drops_the_hybrid_hello_gets_a_second_try_without_ml_kem() {
        // Acts like a broken firewall: reads each ClientHello, then drops the connection.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            (0..2)
                .map(|_| {
                    let (mut stream, _) = listener.accept().unwrap();
                    key_share_groups(&client_hello(&mut stream))
                })
                .collect::<Vec<_>>()
        });

        let host = "firewall.test";
        let result = secure(host, || Ok(TcpStream::connect(address)?));
        let hellos = server.join().unwrap();

        assert!(result.is_err(), "the fake server never answers");
        // First the hybrid, with an X25519 key beside it for servers that don't know ML-KEM.
        assert_eq!(hellos[0], [X25519MLKEM768, X25519]);
        // Then X25519 alone.
        assert_eq!(hellos[1], [X25519]);
        // Nothing worked, so the host is not remembered as one without ML-KEM.
        assert!(!classic_hosts().lock().unwrap().contains(host));
    }

    fn certificate_error() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        )
    }

    #[test]
    fn a_handshake_that_works_with_ml_kem_is_tried_once() {
        let mut tries = Vec::new();
        let result = with_fallback(
            "works.test",
            || Ok(()),
            |(), pq| {
                tries.push(pq);
                Ok::<_, io::Error>(())
            },
        );
        assert!(result.is_ok());
        assert_eq!(tries, [true]);
    }

    #[test]
    fn a_host_that_works_only_without_ml_kem_is_remembered() {
        let host = "old-firewall.test";
        let (mut opened, mut tries) = (0, Vec::new());
        let result = with_fallback(
            host,
            || {
                opened += 1;
                Ok(())
            },
            |(), pq| {
                tries.push(pq);
                if pq {
                    Err(io::Error::from(io::ErrorKind::ConnectionReset))
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.is_ok());
        assert_eq!((opened, tries.as_slice()), (2, [true, false].as_slice()));

        // From then on it goes straight to the handshake without ML-KEM.
        let mut later = Vec::new();
        with_fallback(
            host,
            || Ok(()),
            |(), pq| {
                later.push(pq);
                Ok::<_, io::Error>(())
            },
        )
        .ok()
        .unwrap();
        assert_eq!(later, [false]);
    }

    #[test]
    fn a_certificate_that_does_not_check_out_is_not_tried_again() {
        let mut tries = Vec::new();
        let result = with_fallback(
            "bad-cert.test",
            || Ok(()),
            |(), pq| {
                tries.push(pq);
                Err::<(), _>(certificate_error())
            },
        );
        assert!(matches!(result, Err(Failure::Handshake(e)) if is_certificate(&e)));
        assert_eq!(tries, [true]);
    }

    /// A verifier that gives one answer, and counts how often it was asked.
    #[derive(Debug)]
    struct Answer {
        refuses: Option<CertificateError>,
        asked: std::sync::atomic::AtomicUsize,
    }

    impl Answer {
        fn new(refuses: Option<CertificateError>) -> Arc<Self> {
            Arc::new(Answer {
                refuses,
                asked: Default::default(),
            })
        }

        fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl ServerCertVerifier for Answer {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match &self.refuses {
                Some(why) => Err(rustls::Error::InvalidCertificate(why.clone())),
                None => Ok(ServerCertVerified::assertion()),
            }
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            unreachable!()
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            unreachable!()
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            Vec::new()
        }
    }

    /// What `Trust` makes of a certificate the built-in roots answer `bundled` to and the
    /// system `system`, and whether the system was asked.
    fn trusted(
        bundled: Option<CertificateError>,
        system: Option<CertificateError>,
    ) -> (Result<(), rustls::Error>, usize) {
        let system = Answer::new(system);
        let trust = Trust {
            bundled: Answer::new(bundled),
            system: Some(system.clone()),
        };
        let checked = trust
            .verify_server_cert(
                &CertificateDer::from(vec![0u8]),
                &[],
                &ServerName::try_from("imap.gmail.com").unwrap(),
                &[],
                UnixTime::now(),
            )
            .map(|_| ());
        (checked, system.asked())
    }

    #[test]
    fn a_certificate_mozillas_roots_take_is_never_shown_to_the_system() {
        assert_eq!(
            trusted(None, Some(CertificateError::UnknownIssuer)),
            (Ok(()), 0)
        );
    }

    #[test]
    fn an_issuer_only_the_system_trusts_is_taken() {
        // Antivirus or a work network looking inside TLS, with its root in the system.
        assert_eq!(
            trusted(Some(CertificateError::UnknownIssuer), None),
            (Ok(()), 1)
        );
    }

    #[test]
    fn an_issuer_neither_trusts_is_refused_as_unknown() {
        let (checked, asked) = trusted(
            Some(CertificateError::UnknownIssuer),
            Some(CertificateError::BadSignature),
        );
        assert_eq!(
            checked,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        );
        assert_eq!(asked, 1);
    }

    #[test]
    fn a_certificate_refused_for_any_other_reason_never_reaches_the_system() {
        for why in [
            CertificateError::Expired,
            CertificateError::Revoked,
            CertificateError::NotValidForName,
            CertificateError::BadSignature,
        ] {
            let (checked, asked) = trusted(Some(why.clone()), None);
            assert_eq!(checked, Err(rustls::Error::InvalidCertificate(why)));
            assert_eq!(asked, 0);
        }
    }

    #[test]
    fn without_a_system_verifier_only_mozillas_roots_count() {
        let trust = Trust {
            bundled: Answer::new(Some(CertificateError::UnknownIssuer)),
            system: None,
        };
        assert!(
            trust
                .verify_server_cert(
                    &CertificateDer::from(vec![0u8]),
                    &[],
                    &ServerName::try_from("imap.gmail.com").unwrap(),
                    &[],
                    UnixTime::now(),
                )
                .is_err()
        );
    }

    #[test]
    fn an_unknown_issuer_says_what_usually_causes_it() {
        let error = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer),
        );
        let text = handshake_error(error, "imap.gmail.com").to_string();
        assert!(text.starts_with("imap.gmail.com’s certificate is signed by an authority"));
        assert!(text.contains("Antivirus or a work network"));
    }

    #[test]
    fn a_server_with_only_older_encryption_is_told_apart() {
        let alert = |alert| {
            let error = io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(alert),
            );
            handshake_error(error, "mail.uni.example").to_string()
        };
        for refused in [
            AlertDescription::HandshakeFailure,
            AlertDescription::InsufficientSecurity,
            AlertDescription::ProtocolVersion,
        ] {
            let text = alert(refused);
            assert!(text.starts_with("mail.uni.example offers only older encryption"));
            assert!(text.contains("Ask your mail provider"));
        }
        let incompatible = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13,
            ),
        );
        assert!(
            handshake_error(incompatible, "mail.uni.example")
                .to_string()
                .contains("older encryption")
        );
        // Any other alert keeps the general message, with what the server said.
        assert_eq!(
            alert(AlertDescription::InternalError),
            "A secure connection to mail.uni.example could not be made (received fatal alert: \
             InternalError)."
        );
    }

    /// A server on 127.0.0.1 with a certificate of its own, as Proton Mail Bridge has (a
    /// self-signed CA used as the server's certificate): serves one handshake, then a byte.
    /// The certificate and key are for these tests only (`testdata/`).
    fn local_server() -> (u16, std::thread::JoinHandle<()>) {
        use rustls::pki_types::PrivateKeyDer;
        use rustls::pki_types::pem::PemObject as _;
        use std::io::Write as _;
        let cert =
            CertificateDer::from_pem_slice(include_bytes!("../testdata/local-server.crt")).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(include_bytes!("../testdata/local-server.key")).unwrap();
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(provider(true)))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let serving = std::thread::spawn(move || {
            // One connection per try: the client may try twice (without ML-KEM).
            for stream in listener.incoming().take(2) {
                let Ok(tcp) = stream else { return };
                let connection = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut tls = StreamOwned::new(connection, tcp);
                if tls.write_all(b"*").and_then(|()| tls.flush()).is_ok() {
                    return;
                }
            }
        });
        (port, serving)
    }

    const LOCAL_FINGERPRINT: &str =
        "af5dff95cf02e54f8d11ae3ceaf0302ef4de928f617fc59a9fae31a4376a4bca";

    #[test]
    fn a_server_on_this_computer_with_its_own_certificate_says_which() {
        let (port, serving) = local_server();
        let error = connect_trusting("127.0.0.1", port, None).err().unwrap();
        assert_eq!(
            error.downcast_ref::<CertificateProblem>(),
            Some(&CertificateProblem::Local {
                host: "127.0.0.1".into(),
                fingerprint: LOCAL_FINGERPRINT.into(),
            })
        );
        drop(serving);
    }

    #[test]
    fn its_certificate_once_trusted_is_taken() {
        let (port, serving) = local_server();
        let mut stream =
            connect_trusting("127.0.0.1", port, Some(&LOCAL_FINGERPRINT.to_uppercase())).unwrap();
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"*");
        serving.join().unwrap();
    }

    #[test]
    fn another_certificate_than_the_one_trusted_is_refused() {
        let (port, serving) = local_server();
        let error = connect_trusting("127.0.0.1", port, Some(&"0".repeat(64)))
            .err()
            .unwrap();
        assert!(matches!(
            error.downcast_ref::<CertificateProblem>(),
            Some(CertificateProblem::Local { fingerprint, .. }) if fingerprint == LOCAL_FINGERPRINT
        ));
        drop(serving);
    }

    #[test]
    fn a_trusted_certificate_counts_only_on_this_computer() {
        assert!(is_local("127.0.0.1"));
        assert!(is_local("127.0.0.2"));
        assert!(is_local("::1"));
        assert!(is_local("[::1]"));
        assert!(is_local("LocalHost"));
        assert!(!is_local("192.168.1.10"));
        assert!(!is_local("localhost.example.com"));
        assert!(!is_local("mail.example.com"));
    }

    #[test]
    fn a_certificate_for_other_names_says_which() {
        let error = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(CertificateError::NotValidForNameContext {
                expected: ServerName::try_from("mail.example.org").unwrap(),
                // As rustls gives them (DreamHost's, with an address and repeats added).
                presented: vec![
                    "DnsName(\"*.DreamHost.com\")".into(),
                    "DnsName(\"dreamhost.com\")".into(),
                    "IpAddress(10.0.0.1)".into(),
                    "10.0.0.1".into(),
                    "*.dreamhost.com".into(),
                    "DnsName(\"bad name\")".into(),
                ],
            }),
        );
        let error = handshake_error(error, "mail.example.org");
        assert_eq!(
            error.downcast_ref::<CertificateProblem>(),
            Some(&CertificateProblem::OtherName {
                host: "mail.example.org".into(),
                names: vec!["*.dreamhost.com".into(), "dreamhost.com".into()],
            })
        );
    }

    #[test]
    fn names_to_try_put_the_kind_of_server_first() {
        let names = vec!["*.dreamhost.com".to_string(), "dreamhost.com".to_string()];
        assert_eq!(
            names_to_try(&names, "mail.example.org", "imap"),
            ["imap.dreamhost.com", "mail.dreamhost.com", "dreamhost.com"]
        );
        assert_eq!(
            names_to_try(&names, "smtp.example.org", "smtp"),
            ["smtp.dreamhost.com", "mail.dreamhost.com", "dreamhost.com"]
        );
        // The host asked for is never offered back.
        assert_eq!(
            names_to_try(&["mail.example.org".into()], "mail.example.org", "imap"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_name_is_the_same_organisations_by_its_registered_domain() {
        let ours = |name| same_organisation(name, "imap.example.org", "jo@shop.example.co.uk");
        assert!(ours("mail.example.org"));
        assert!(ours("example.org"));
        // The address's own, too: its server was found under another name.
        assert!(ours("mail.example.co.uk"));
        for theirs in [
            "mail.attacker.net",
            "imap.example.org.attacker.net",
            "notexample.org",
            // Only the public suffix is shared.
            "mail.attacker.co.uk",
            "co.uk",
            "localhost",
        ] {
            assert!(!ours(theirs), "{theirs}");
        }
        assert!(!same_organisation("localhost", "localhost", ""));
    }

    /// Live: a hosting company's server reached under another name (as a user's own alias
    /// for it would be) says the names its certificate is for. Run with
    /// `cargo test -p nimbra-core live_other_name -- --ignored --nocapture`.
    #[test]
    #[ignore = "uses the network"]
    fn live_other_name() {
        let error = secure("mail.example.org", || tcp("imap.dreamhost.com", 993))
            .err()
            .unwrap();
        let Some(CertificateProblem::OtherName { names, .. }) = error.downcast_ref() else {
            panic!("{error:#}");
        };
        println!("{names:?}");
        assert!(names.contains(&"*.dreamhost.com".to_string()));
        let to_try = names_to_try(names, "mail.example.org", "imap");
        assert_eq!(
            to_try.first().map(String::as_str),
            Some("imap.dreamhost.com")
        );
        assert!(connect(&to_try[0], 993).is_ok());
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[test]
    fn keepalive_is_enabled_on_sockets() {
        use std::ffi::{c_int, c_void};
        use std::net::TcpListener;
        use std::os::fd::AsRawFd as _;

        unsafe extern "C" {
            fn getsockopt(
                socket: c_int,
                level: c_int,
                option_name: c_int,
                option_value: *mut c_void,
                option_len: *mut u32,
            ) -> c_int;
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        enable_keepalive(&stream);
        let mut enabled: c_int = 0;
        let mut len = std::mem::size_of::<c_int>() as u32;
        let rc = unsafe {
            getsockopt(
                stream.as_raw_fd(),
                0xffff,
                0x0008,
                (&raw mut enabled).cast::<c_void>(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_ne!(enabled, 0);
    }

    /// Live: which key exchange real mail servers agree to. Run with
    /// `cargo test -p nimbra-core live_key_exchange -- --ignored --nocapture`.
    #[test]
    #[ignore = "uses the network"]
    fn live_key_exchange() {
        for (host, port) in [
            ("imap.gmail.com", 993),
            ("smtp.gmail.com", 465),
            ("outlook.office365.com", 993),
            ("imap.mail.me.com", 993),
            ("imap.fastmail.com", 993),
            ("imap.mail.yahoo.com", 993),
            ("imap.zoho.com", 993),
        ] {
            match connect(host, port) {
                Ok(stream) => println!(
                    "{host}:{port} {:?} {:?} {:?}",
                    stream.conn.protocol_version(),
                    stream
                        .conn
                        .negotiated_key_exchange_group()
                        .map(|g| g.name()),
                    stream.conn.negotiated_cipher_suite().map(|s| s.suite()),
                ),
                Err(error) => panic!("{host}:{port} {error:#}"),
            }
        }
    }
}
