//! The HTTP connection shared by the Gmail calls, and the one the push calls use.
//!
//! A new agent for every request would make a new TCP and TLS connection each time. One
//! long-lived agent keeps connections to Google open and takes them up again (keep-alive),
//! so a request after the first one skips the handshakes.
//!
//! The agent holds no sign-in: each request carries its own `Authorization` header, so a
//! connection is safe to reuse for any account. TLS is the engine's own (`tls::https_config`:
//! Mozilla's roots, then the system's), and only HTTPS is allowed.
//!
//! `direct` is the same without following redirects, for requests that carry a token or a
//! secret in their body or headers (Microsoft Graph, the push server): a redirect could
//! take them to another host.
//!
//! A connection left idle for a while is likely closed by the other end (or, on iOS, taken
//! back while the app was suspended), and a request sent over it fails at once. ureq does
//! not always send again on a new connection, so a token
//! renewal (a POST) after a quiet spell failed as "offline". So the agents are rebuilt,
//! dropping every kept connection, once they have not been used for `IDLE_LIMIT`.
//!
//! Requests are made with this module's `Agent`, `Request` and `Response` over ureq 3: a
//! request can be cloned and sent again, and an error status comes back with its answer
//! (`Error::Status`), as callers read the server's reason from it.

use std::fmt;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, TcpConnector,
    Transport, TransportAdapter,
};

use crate::mail::Offline;

/// How long making a connection may take. A whole request's limit is set on the request
/// (`HTTP_TIMEOUT` in `gmail.rs`, longer for uploads).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The limit for a request that sets none.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);
/// Idle connections kept per host: the list fetches a few things side by side.
const IDLE_PER_HOST: usize = 8;
/// The most an answer read whole as text (`Response::into_string`) may be.
const MAX_TEXT: u64 = 10 * 1024 * 1024;

/// How long the kept connections may go unused before they are dropped: well under the
/// minutes servers wait before closing an idle connection.
const IDLE_LIMIT: Duration = Duration::from_secs(30);

fn shared() -> Agent {
    build(
        settings()
            .https_only(true)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(DEFAULT_TIMEOUT))
            .max_idle_connections(32)
            .max_idle_connections_per_host(IDLE_PER_HOST)
            .build(),
        None,
    )
}

fn no_redirects() -> Agent {
    build(
        settings()
            .https_only(true)
            .max_redirects(0)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(DEFAULT_TIMEOUT))
            .max_idle_connections_per_host(2)
            .build(),
        None,
    )
}

static AGENT: LazyLock<Pool> = LazyLock::new(|| Pool::new(shared));
static DIRECT: LazyLock<Pool> = LazyLock::new(|| Pool::new(no_redirects));

/// The shared agent. Cloning an `Agent` shares its connection pool.
pub(crate) fn agent() -> Agent {
    AGENT.get()
}

/// The shared agent that follows no redirect: a 3xx is the answer.
pub(crate) fn direct() -> Agent {
    DIRECT.get()
}

/// An agent for a long answer read as it comes (JMAP's event stream): HTTPS only, no
/// redirect followed, no limit on the whole request, only on each read (`read_limit`), so a
/// stream that goes quiet for longer than its pings promised fails. A new one each time:
/// the stream holds its connection for as long as it lasts.
pub(crate) fn streaming(read_limit: Duration) -> Agent {
    build(
        settings()
            .https_only(true)
            .max_redirects(0)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_per_read(Some(read_limit))
            .max_idle_connections(0)
            .build(),
        None,
    )
}

// ---------------------------------------------------------------- agents and requests

/// The settings every agent starts from, as ureq 2 had them: no proxy (none is taken from
/// the environment), at most 5 redirects with no `Authorization` carried along, and an
/// error status handed back with its answer (`Error::Status`), which ureq 3 would drop.
pub(crate) fn settings() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    Config::builder()
        .proxy(None)
        .max_redirects(5)
        .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
        .http_status_as_error(false)
}

/// A name lookup for an agent (`build`): "host:port" to the addresses to connect to. An
/// error of kind `PermissionDenied` refuses the host (`rich::public_addresses`).
pub(crate) type Lookup = fn(&str) -> std::io::Result<Vec<SocketAddr>>;

/// An agent with `config` (from `settings`), its HTTPS on the engine's own TLS settings
/// (`tls::https_config`), and names looked up by `lookup`, or the system's resolver.
#[cfg(not(test))]
pub(crate) fn build(config: Config, lookup: Option<Lookup>) -> Agent {
    with_tls(config, lookup)
}

fn with_tls(config: Config, lookup: Option<Lookup>) -> Agent {
    let connector = ().chain(TcpConnector::default()).chain(Https);
    Agent(match lookup {
        Some(lookup) => ureq::Agent::with_parts(config, connector, Looked(lookup)),
        None => ureq::Agent::with_parts(
            config,
            connector,
            ureq::unversioned::resolver::DefaultResolver::default(),
        ),
    })
}

/// An HTTP client: requests made from it share its connections.
#[derive(Clone, Debug)]
pub(crate) struct Agent(ureq::Agent);

impl Agent {
    pub(crate) fn get(&self, url: &str) -> Request {
        self.request("GET", url)
    }

    pub(crate) fn post(&self, url: &str) -> Request {
        self.request("POST", url)
    }

    pub(crate) fn put(&self, url: &str) -> Request {
        self.request("PUT", url)
    }

    pub(crate) fn delete(&self, url: &str) -> Request {
        self.request("DELETE", url)
    }

    pub(crate) fn request(&self, method: &str, url: &str) -> Request {
        Request {
            agent: self.clone(),
            method: method.to_string(),
            url: url.to_string(),
            query: Vec::new(),
            headers: Vec::new(),
            timeout: None,
        }
    }
}

/// A request being put together. It can be cloned and sent again (a retry with a renewed
/// token).
#[derive(Clone, Debug)]
pub(crate) struct Request {
    agent: Agent,
    method: String,
    url: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    timeout: Option<Duration>,
}

impl Request {
    /// The method, as given.
    pub(crate) fn method(&self) -> &str {
        &self.method
    }

    /// The URL, as given: without the query parameters added since.
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// Adds a query parameter, form-encoded.
    pub(crate) fn query(mut self, name: &str, value: &str) -> Self {
        self.query.push((name.to_string(), value.to_string()));
        self
    }

    /// Sets a header, replacing one of the same name.
    pub(crate) fn set(mut self, name: &str, value: &str) -> Self {
        self.headers
            .retain(|(kept, _)| !kept.eq_ignore_ascii_case(name));
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// The limit for the whole request, answer included, in place of the agent's.
    pub(crate) fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    fn has(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(kept, _)| kept.eq_ignore_ascii_case(name))
    }

    pub(crate) fn call(self) -> std::result::Result<Response, Error> {
        self.send(Vec::new())
    }

    pub(crate) fn send_bytes(self, body: &[u8]) -> std::result::Result<Response, Error> {
        self.send(body.to_vec())
    }

    pub(crate) fn send_json(
        self,
        body: impl serde::Serialize,
    ) -> std::result::Result<Response, Error> {
        let body = serde_json::to_vec(&body).map_err(|e| Error::Transport(ureq::Error::Json(e)))?;
        let request = if self.has("Content-Type") {
            self
        } else {
            self.set("Content-Type", "application/json")
        };
        request.send(body)
    }

    pub(crate) fn send_form(self, form: &[(&str, &str)]) -> std::result::Result<Response, Error> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let request = if self.has("Content-Type") {
            self
        } else {
            self.set("Content-Type", "application/x-www-form-urlencoded")
        };
        request.send(body.into_bytes())
    }

    /// The URL with the query parameters added.
    pub(crate) fn request_url(&self) -> std::result::Result<url::Url, Error> {
        let mut url = url::Url::parse(&self.url)
            .map_err(|e| Error::Transport(ureq::Error::BadUri(e.to_string())))?;
        if !self.query.is_empty() {
            url.query_pairs_mut().extend_pairs(&self.query);
        }
        Ok(url)
    }

    fn send(self, body: Vec<u8>) -> std::result::Result<Response, Error> {
        let url = if self.query.is_empty() {
            self.url.clone()
        } else {
            self.request_url()?.to_string()
        };
        let mut request = ureq::http::Request::builder()
            .method(self.method.as_str())
            .uri(url);
        for (name, value) in &self.headers {
            request = request.header(name, value);
        }
        let request = request
            .body(body)
            .map_err(|e| Error::Transport(ureq::Error::Http(e)))?;
        let agent = &self.agent.0;
        let request = match self.timeout {
            Some(timeout) => agent
                .configure_request(request)
                .timeout_global(Some(timeout))
                .build(),
            None => request,
        };
        let response = Response(agent.run(request).map_err(Error::Transport)?);
        match response.status() {
            400.. => Err(Error::Status(response.status(), response)),
            _ => Ok(response),
        }
    }
}

/// A server's answer, its body not read yet.
#[derive(Debug)]
pub(crate) struct Response(ureq::http::Response<ureq::Body>);

impl Response {
    pub(crate) fn status(&self) -> u16 {
        self.0.status().as_u16()
    }

    /// A header's value, when it is text.
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.0.headers().get(name)?.to_str().ok()
    }

    /// Every value of a header given more than once, those that are text.
    pub(crate) fn all(&self, name: &str) -> impl Iterator<Item = &str> {
        let values = self.0.headers().get_all(name).into_iter();
        values.filter_map(|value| value.to_str().ok())
    }

    /// The URL answered, after any redirects.
    pub(crate) fn get_url(&self) -> String {
        use ureq::ResponseExt as _;
        self.0.get_uri().to_string()
    }

    /// The body as text, at most `MAX_TEXT` bytes of UTF-8 (more is an error).
    pub(crate) fn into_string(mut self) -> std::io::Result<String> {
        self.0
            .body_mut()
            .with_config()
            .limit(MAX_TEXT)
            .read_to_string()
            .map_err(ureq::Error::into_io)
    }

    /// The body as JSON, however long.
    pub(crate) fn into_json<T: serde::de::DeserializeOwned>(self) -> std::io::Result<T> {
        serde_json::from_reader(self.into_reader()).map_err(std::io::Error::from)
    }

    /// The body as it comes, however long: callers cap what they read.
    pub(crate) fn into_reader(self) -> impl Read + Send + 'static {
        self.0.into_body().into_reader()
    }
}

/// Why a request failed: the server answered with an error status (400 and up), with its
/// answer, or the request did not get an answer.
#[derive(Debug)]
pub(crate) enum Error {
    Status(u16, Response),
    Transport(ureq::Error),
}

impl Error {
    /// Whether the request certainly never left this device: the name was not found, no
    /// connection or TLS session could be made, or the URL was refused.
    pub(crate) fn never_left(&self) -> bool {
        match self {
            Error::Status(..) => false,
            Error::Transport(error) => never_left(error),
        }
    }
}

/// `Error::never_left` for what ureq says.
pub(crate) fn never_left(error: &ureq::Error) -> bool {
    use std::io::ErrorKind as Io;
    use ureq::Error as E;
    match error {
        E::HostNotFound
        | E::ConnectionFailed
        | E::BadUri(_)
        | E::RequireHttpsOnly(_)
        | E::InvalidProxyUrl
        | E::ConnectProxyFailed(_)
        | E::TlsRequired
        | E::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => true,
        // Only ever an answer to opening a connection.
        E::Io(io) => matches!(
            io.kind(),
            Io::ConnectionRefused
                | Io::NetworkUnreachable
                | Io::HostUnreachable
                | Io::AddrNotAvailable
                | Io::PermissionDenied
        ),
        E::Other(other) => other.is::<Handshake>(),
        _ => false,
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Status(code, response) => {
                write!(f, "{}: status code {code}", response.get_url())
            }
            Error::Transport(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Status(..) => None,
            Error::Transport(error) => Some(error),
        }
    }
}

// ---------------------------------------------------------------- name lookup and TLS

/// A `Lookup` as ureq's resolver.
#[derive(Debug)]
struct Looked(Lookup);

impl Resolver for Looked {
    fn resolve(
        &self,
        uri: &Uri,
        _: &Config,
        _: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().ok_or(ureq::Error::HostNotFound)?;
        let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
            Some("http") => 80,
            _ => 443,
        });
        let mut found = self.empty();
        for address in (self.0)(&format!("{host}:{port}"))? {
            if found.try_push(address).is_err() {
                break;
            }
        }
        if found.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(found)
    }
}

/// Wraps the connection of an https request in TLS with the engine's settings
/// (`tls::https_config`): ureq's own TLS would make its settings afresh, without the
/// system's certificate check.
#[derive(Debug)]
struct Https;

impl<In: Transport> Connector<In> for Https {
    type Out = Either<In, HttpsTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> std::result::Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Ok(None);
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details.uri.host().ok_or(ureq::Error::HostNotFound)?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| ureq::Error::BadUri(format!("{host} is not a host name")))?;
        let mut connection = rustls::ClientConnection::new(crate::tls::https_config(), name)
            .map_err(|e| ureq::Error::Other(Box::new(e)))?;
        let mut socket = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        socket.set_timeout(left_of(details));
        while connection.is_handshaking() {
            connection
                .complete_io(&mut socket)
                .map_err(|e| match ureq::Error::from(e) {
                    timeout @ ureq::Error::Timeout(_) => timeout,
                    ureq::Error::Io(io) => ureq::Error::Other(Box::new(Handshake(io))),
                    other => other,
                })?;
        }
        Ok(Some(Either::B(HttpsTransport {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream: rustls::StreamOwned::new(connection, socket),
        })))
    }
}

/// What is left of the connection's time limit once the TCP connection is made.
fn left_of(details: &ConnectionDetails) -> NextTimeout {
    use ureq::unversioned::transport::time::{Duration as Left, Instant as At};
    let mut timeout = details.timeout;
    if let (Left::Exact(limit), At::Exact(then), At::Exact(now)) =
        (timeout.after, details.now, (details.current_time)())
    {
        timeout.after = Left::Exact(limit.saturating_sub(now.saturating_duration_since(then)));
    }
    timeout
}

/// A TLS handshake that failed: nothing of the request was sent.
#[derive(Debug)]
struct Handshake(std::io::Error);

impl fmt::Display for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TLS handshake failed: {}", self.0)
    }
}

impl std::error::Error for Handshake {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

struct HttpsTransport {
    buffers: LazyBuffers,
    stream: rustls::StreamOwned<rustls::ClientConnection, TransportAdapter>,
}

impl fmt::Debug for HttpsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsTransport").finish_non_exhaustive()
    }
}

impl Transport for HttpsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(
        &mut self,
        amount: usize,
        timeout: NextTimeout,
    ) -> std::result::Result<(), ureq::Error> {
        use std::io::Write as _;
        self.stream.get_mut().set_timeout(timeout);
        self.stream.write_all(&self.buffers.output()[..amount])?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> std::result::Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let read = self.stream.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(read);
        Ok(read > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

/// An agent, made again (with no connection kept) when it was last handed out more than
/// `IDLE_LIMIT` ago.
struct Pool {
    make: fn() -> Agent,
    current: Mutex<(Agent, Used)>,
}

impl Pool {
    fn new(make: fn() -> Agent) -> Self {
        Pool {
            make,
            current: Mutex::new((make(), Used::now())),
        }
    }

    fn get(&self) -> Agent {
        let now = Used::now();
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if current.1.idle_until(&now) > IDLE_LIMIT {
            current.0 = (self.make)();
        }
        current.1 = now;
        current.0.clone()
    }
}

/// When an agent was used, on two clocks: `Instant` stops while the computer sleeps (on
/// Apple's systems), the wall clock does not but can be set back.
struct Used {
    at: Instant,
    wall: SystemTime,
}

impl Used {
    fn now() -> Self {
        Used {
            at: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// How long nothing was used until `now`: the longer of the two clocks' answers.
    fn idle_until(&self, now: &Used) -> Duration {
        let steady = now.at.saturating_duration_since(self.at);
        let wall = now.wall.duration_since(self.wall).unwrap_or_default();
        steady.max(wall)
    }
}

/// How long a request may take: `most`, or less when `deadline` comes first. `Offline`
/// when the deadline has passed (or is too close for a request to finish).
pub(crate) fn within(deadline: Option<Instant>, most: Duration) -> Result<Duration> {
    let Some(deadline) = deadline else {
        return Ok(most);
    };
    let left = deadline.saturating_duration_since(Instant::now());
    if left < Duration::from_millis(250) {
        return Err(anyhow::Error::new(Offline).context("out of time"));
    }
    Ok(left.min(most))
}

// Tests answer named hosts from local servers (`fetching::serve`): an https request to a
// routed host goes over plain TCP to 127.0.0.1, and every other host is unreachable, so no
// test touches the internet. Only in this crate's own test build: nothing can turn it on
// in a library build.
#[cfg(test)]
pub(crate) fn build(config: Config, _: Option<Lookup>) -> Agent {
    /// Hands the plain connection on as if it were TLS.
    #[derive(Debug)]
    struct Plain;
    #[derive(Debug)]
    struct AsTls(Box<dyn Transport>);
    impl Transport for AsTls {
        fn buffers(&mut self) -> &mut dyn Buffers {
            self.0.buffers()
        }
        fn transmit_output(
            &mut self,
            amount: usize,
            timeout: NextTimeout,
        ) -> std::result::Result<(), ureq::Error> {
            self.0.transmit_output(amount, timeout)
        }
        fn await_input(&mut self, timeout: NextTimeout) -> std::result::Result<bool, ureq::Error> {
            self.0.await_input(timeout)
        }
        fn is_open(&mut self) -> bool {
            self.0.is_open()
        }
        fn is_tls(&self) -> bool {
            true
        }
    }
    impl<In: Transport> Connector<In> for Plain {
        type Out = AsTls;
        fn connect(
            &self,
            _: &ConnectionDetails,
            chained: Option<In>,
        ) -> std::result::Result<Option<AsTls>, ureq::Error> {
            Ok(chained.map(|transport| AsTls(transport.boxed())))
        }
    }
    fn routed(netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        let host = netloc.rsplit_once(':').map_or(netloc, |(host, _)| host);
        match crate::fetching::port_of(host) {
            Some(port) => Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no route in tests",
            )),
        }
    }
    let connector = ().chain(TcpConnector::default()).chain(Plain);
    Agent(ureq::Agent::with_parts(config, connector, Looked(routed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_goes_through_the_engines_tls_and_a_failed_handshake_never_left() {
        use std::io::Write as _;
        // Not a TLS server: it answers the hello with plain text.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
            }
        });
        fn local(netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
            let port = netloc.rsplit_once(':').unwrap().1.parse().unwrap();
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        }
        let agent = with_tls(
            settings()
                .https_only(true)
                .timeout_global(Some(Duration::from_secs(10)))
                .build(),
            Some(local),
        );
        let Err(error) = agent.get(&format!("https://example.com:{port}/")).call() else {
            panic!("a plain answer passed for TLS");
        };
        assert!(error.never_left(), "{error}");
        assert!(matches!(&error, Error::Transport(ureq::Error::Other(e)) if e.is::<Handshake>()));
        // And plain http is refused before anything is sent.
        let error = agent.get("http://example.com/").call().unwrap_err();
        assert!(error.never_left(), "{error}");
    }

    #[test]
    fn a_deadline_shortens_a_request_and_a_passed_one_is_offline() {
        assert_eq!(
            within(None, Duration::from_secs(20)).unwrap(),
            Duration::from_secs(20)
        );
        let soon = Instant::now() + Duration::from_secs(5);
        assert!(within(Some(soon), Duration::from_secs(20)).unwrap() <= Duration::from_secs(5));
        let far = Instant::now() + Duration::from_secs(500);
        assert_eq!(
            within(Some(far), Duration::from_secs(20)).unwrap(),
            Duration::from_secs(20)
        );
        let gone = within(Some(Instant::now()), Duration::from_secs(20)).unwrap_err();
        assert!(gone.is::<Offline>());
    }

    #[test]
    fn idle_time_counts_the_sleep_the_steady_clock_misses() {
        let then = Used::now();
        let soon = Used {
            at: then.at + Duration::from_secs(5),
            wall: then.wall + Duration::from_secs(5),
        };
        assert_eq!(then.idle_until(&soon), Duration::from_secs(5));
        // Asleep for an hour: the steady clock saw a second, the wall clock the hour.
        let woke = Used {
            at: then.at + Duration::from_secs(1),
            wall: then.wall + Duration::from_secs(3600),
        };
        assert!(then.idle_until(&woke) > IDLE_LIMIT);
        // The wall clock set back: the steady clock still counts.
        let set_back = Used {
            at: then.at + Duration::from_secs(60),
            wall: then.wall - Duration::from_secs(600),
        };
        assert_eq!(then.idle_until(&set_back), Duration::from_secs(60));
    }

    #[test]
    fn a_pool_is_made_again_after_a_quiet_spell_and_kept_while_busy() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static MADE: AtomicUsize = AtomicUsize::new(0);
        fn make() -> Agent {
            MADE.fetch_add(1, Ordering::SeqCst);
            build(settings().build(), None)
        }
        let pool = Pool::new(make);
        pool.get();
        pool.get();
        assert_eq!(MADE.load(Ordering::SeqCst), 1);
        pool.current.lock().unwrap().1.at -= IDLE_LIMIT + Duration::from_secs(1);
        pool.get();
        assert_eq!(MADE.load(Ordering::SeqCst), 2);
        pool.get();
        assert_eq!(MADE.load(Ordering::SeqCst), 2);
    }
}
