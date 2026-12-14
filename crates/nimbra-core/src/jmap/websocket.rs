//! RFC 8887 multiplexed reads and push; an upgrade refused by an intermediary
//! falls back to the existing SSE transport. No credentials enter a URL or error.
//!
//! An idle socket costs nothing: its thread sleeps in the OS poller (epoll, kqueue,
//! IOCP) until the socket is readable, a read is queued, the client stops or its session
//! moves, or a ping is due. Without a poller the socket is not opened (SSE instead).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use polling::{Event, Events, Poller};
use tungstenite::client::IntoClientRequest as _;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Error, Message};

use super::events::{Ended, Watch, changed_states};

mod requests;
pub(crate) use requests::Requests;

const MAX_MESSAGE: usize = 256 * 1024;
const PING: Duration = if cfg!(test) {
    Duration::from_millis(100)
} else {
    Duration::from_secs(30)
};
const QUIET: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(90)
};
/// Read timeout only while upgrading, so a stop is seen within it; never used when idle.
const OPENING_POLL: Duration = Duration::from_millis(20);
const OPENING: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKET: usize = 0;

#[cfg(test)]
thread_local! {
    /// How often this thread's socket loop woke, for the idle-cost test.
    static WAKES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

trait Stream: Read + Write {
    fn tcp(&self) -> &TcpStream;
}

impl Stream for TcpStream {
    fn tcp(&self) -> &TcpStream {
        self
    }
}

impl Stream for crate::tls::TlsStream {
    fn tcp(&self) -> &TcpStream {
        &self.sock
    }
}

/// Bound the complete upgrade, including a peer that drips header bytes slowly.
struct Connection<'a> {
    stream: Box<dyn Stream>,
    watch: &'a Watch,
    opening_until: Option<Instant>,
    poller: Arc<Poller>,
    registered: bool,
}

impl Connection<'_> {
    fn check(&self) -> std::io::Result<()> {
        if self.watch.stopped()
            || self
                .opening_until
                .is_some_and(|until| Instant::now() >= until)
        {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }

    fn register(&mut self) -> std::io::Result<()> {
        // SAFETY: `Drop` deletes the socket from the poller while the stream still owns it.
        unsafe {
            self.poller
                .add(self.stream.tcp(), Event::readable(SOCKET))?
        };
        self.registered = true;
        Ok(())
    }

    /// Reads return `WouldBlock` instead of waiting; writes stay blocking (bounded by
    /// the write timeout), so a frame is never left half written.
    fn draining(&self, on: bool) -> std::io::Result<()> {
        self.stream.tcp().set_nonblocking(on)
    }

    /// Sleeps until the socket is readable, `notify` is called, or `timeout` passes.
    fn wait(&self, events: &mut Events, timeout: Duration) -> std::io::Result<()> {
        #[cfg(test)]
        WAKES.with(|wakes| wakes.set(wakes.get() + 1));
        // Oneshot interest: arm again before every wait.
        self.poller
            .modify(self.stream.tcp(), Event::readable(SOCKET))?;
        events.clear();
        match self.poller.wait(events, Some(timeout)) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => Ok(()),
            result => result.map(drop),
        }
    }
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        if self.registered {
            let _ = self.poller.delete(self.stream.tcp());
        }
    }
}

impl Read for Connection<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        loop {
            self.check()?;
            match self.stream.read(bytes) {
                Err(error)
                    if self.opening_until.is_some()
                        && matches!(
                            error.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
}

impl Write for Connection<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.check()?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.check()?;
        self.stream.flush()
    }
}

fn connect(url: &url::Url) -> Option<Box<dyn Stream>> {
    let host = url.host_str()?;
    // Test routes never leave the local machine and are unavailable in library builds.
    #[cfg(test)]
    let stream: Box<dyn Stream> = {
        let port = *crate::fetching::routes().get(host)?;
        Box::new(std::net::TcpStream::connect(("127.0.0.1", port)).ok()?)
    };
    #[cfg(not(test))]
    let stream: Box<dyn Stream> =
        Box::new(crate::tls::connect(host, url.port_or_known_default()?).ok()?);
    let tcp = stream.tcp();
    tcp.set_nodelay(true).ok()?;
    tcp.set_read_timeout(Some(OPENING_POLL)).ok()?;
    tcp.set_write_timeout(Some(WRITE_TIMEOUT)).ok()?;
    Some(stream)
}

/// One socket until it ends. `generation` is the watch's endpoint the URL came from: a
/// newer one (the session moved) ends this socket with [`Ended::Moved`].
pub(super) fn listen(
    watch: &Watch,
    url: &str,
    authorization: &str,
    account: &str,
    known: &mut HashMap<String, String>,
    reconnect: bool,
    generation: u64,
) -> Ended {
    let ended = listen_connection(
        watch,
        url,
        authorization,
        account,
        known,
        reconnect,
        generation,
    );
    // Stop can arrive inside a read, write or flush, including the subscription's
    // flush after the peer already received it. Cancellation takes precedence over
    // the resulting transport error so the owner never treats shutdown as a drop.
    if watch.stopped() {
        Ended::Stopped
    } else {
        ended
    }
}

fn listen_connection(
    watch: &Watch,
    url: &str,
    authorization: &str,
    account: &str,
    known: &mut HashMap<String, String>,
    reconnect: bool,
    generation: u64,
) -> Ended {
    let Ok(url) = url::Url::parse(url) else {
        return Ended::Blocked;
    };
    if url.scheme() != "wss" || !url.username().is_empty() || url.password().is_some() {
        return Ended::Blocked;
    }
    // No poller, no socket: SSE (or the next retry) instead of a thread that spins.
    let Ok(poller) = Poller::new().map(Arc::new) else {
        return Ended::Unavailable;
    };
    let Some(stream) = connect(&url) else {
        return Ended::Unavailable;
    };
    let stream = Connection {
        stream,
        watch,
        opening_until: Some(Instant::now() + OPENING),
        poller: poller.clone(),
        registered: false,
    };
    let Ok(mut request) = url.as_str().into_client_request() else {
        return Ended::Blocked;
    };
    let Ok(header) = authorization.parse() else {
        return Ended::Refused;
    };
    request.headers_mut().insert("Authorization", header);
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", "jmap".parse().unwrap());
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let (mut socket, response) =
        match tungstenite::client::client_with_config(request, stream, Some(config)) {
            Ok(opened) => opened,
            Err(tungstenite::HandshakeError::Failure(Error::Http(response)))
                if response.status() == 401 =>
            {
                return Ended::Refused;
            }
            Err(tungstenite::HandshakeError::Failure(Error::Io(_)))
            | Err(tungstenite::HandshakeError::Interrupted(_)) => return Ended::Unavailable,
            Err(_) => return Ended::Blocked,
        };
    socket.get_mut().opening_until = None;
    if response
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|v| v.to_str().ok())
        != Some("jmap")
    {
        return Ended::Blocked;
    }
    if socket.get_mut().register().is_err() {
        return Ended::Unavailable;
    }
    if socket
        .send(Message::text(
            serde_json::json!({"@type":"WebSocketPushEnable", "dataTypes": watch.data_types()})
                .to_string(),
        ))
        .is_err()
    {
        return Ended::Dropped;
    }
    let mut requests = watch.requests.activate(poller);
    let stream = watch.connected(crate::mail::PushTransport::WebSocket);
    // Without a server pushState replay token, query changes after reconnecting even
    // when the server has no new event to send. This also covers a failed first upgrade.
    if reconnect {
        watch.collaboration_reconnect();
        watch.announce();
    }
    let mut events = Events::new();
    let mut heard = Instant::now();
    let mut pinged = Instant::now();
    loop {
        if watch.stopped() {
            drop(requests);
            let _ = socket.close(None);
            return Ended::Stopped;
        }
        if watch.endpoint_generation() != generation {
            return Ended::Moved;
        }
        while let Some(body) = requests.next() {
            if socket.send(Message::text(body)).is_err() {
                return Ended::Dropped;
            }
        }
        if heard.elapsed() >= QUIET {
            return Ended::Dropped;
        }
        if pinged.elapsed() >= PING {
            if socket.send(Message::Ping(Vec::new().into())).is_err() {
                return Ended::Dropped;
            }
            pinged = Instant::now();
        }
        // Everything already readable, including frames TLS or tungstenite buffered
        // that the poller cannot see, is handled before sleeping.
        if socket.get_ref().draining(true).is_err() {
            return Ended::Dropped;
        }
        let drained = loop {
            match socket.read() {
                Ok(Message::Text(data)) => {
                    heard = Instant::now();
                    if requests::Active::unauthorized(data.as_str()) {
                        break Some(Ended::Dropped);
                    }
                    if requests.response(data.as_str()) {
                        continue;
                    }
                    watch.collaboration_changed(data.as_str(), account, known, false);
                    // A WebSocket has no synthetic initial baseline: its first event may
                    // be the first delivery after the app finished syncing.
                    if let Some(change) = changed_states(data.as_str(), account, known, false) {
                        stream.changed(change);
                    }
                }
                Ok(Message::Ping(_) | Message::Pong(_)) => heard = Instant::now(),
                Ok(_) => break Some(Ended::Dropped),
                Err(Error::Io(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break None;
                }
                Err(Error::Capacity(_)) => {
                    // Most likely a reply `budget` misjudged: never risk it again.
                    watch.requests.oversized();
                    break Some(Ended::Dropped);
                }
                Err(_) => break Some(Ended::Dropped),
            }
        };
        if let Some(ended) = drained {
            return ended;
        }
        // Tungstenite queues the protocol pong when it reads a ping; send it now.
        if socket.get_ref().draining(false).is_err() || socket.flush().is_err() {
            return Ended::Dropped;
        }
        let due = (pinged + PING).min(heard + QUIET);
        let timeout = due.saturating_duration_since(Instant::now());
        if socket.get_ref().wait(&mut events, timeout).is_err() {
            return Ended::Dropped;
        }
    }
}

#[cfg(test)]
mod tests;
