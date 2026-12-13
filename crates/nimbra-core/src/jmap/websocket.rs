//! RFC 8887 push only. API calls keep using HTTP; an upgrade refused by an intermediary
//! falls back to the existing SSE transport. No credentials enter a URL or error.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use tungstenite::client::IntoClientRequest as _;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Error, Message};

use super::events::{Ended, Watch, changed_states};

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
const POLL: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(1)
};
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// Bound the complete upgrade, including a peer that drips header bytes slowly.
struct Connection<'a> {
    stream: Box<dyn Stream>,
    watch: &'a Watch,
    opening_until: Option<Instant>,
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
    {
        let port = *crate::fetching::routes().get(host)?;
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
        stream.set_read_timeout(Some(POLL)).ok()?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT)).ok()?;
        Some(Box::new(stream))
    }
    #[cfg(not(test))]
    {
        let stream = crate::tls::connect(host, url.port_or_known_default()?).ok()?;
        stream.sock.set_read_timeout(Some(POLL)).ok()?;
        stream.sock.set_write_timeout(Some(WRITE_TIMEOUT)).ok()?;
        Some(Box::new(stream))
    }
}

pub(super) fn listen(
    watch: &Watch,
    url: &str,
    authorization: &str,
    account: &str,
    known: &mut HashMap<String, String>,
    reconnect: bool,
) -> Ended {
    let ended = listen_connection(watch, url, authorization, account, known, reconnect);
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
) -> Ended {
    let Ok(url) = url::Url::parse(url) else {
        return Ended::Blocked;
    };
    if url.scheme() != "wss" || !url.username().is_empty() || url.password().is_some() {
        return Ended::Blocked;
    }
    let Some(stream) = connect(&url) else {
        return Ended::Unavailable;
    };
    let stream = Connection {
        stream,
        watch,
        opening_until: Some(Instant::now() + Duration::from_secs(30)),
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
    if socket
        .send(Message::text(
            r#"{"@type":"WebSocketPushEnable","dataTypes":["Email","Mailbox"]}"#,
        ))
        .is_err()
    {
        return Ended::Dropped;
    }
    let stream = watch.connected(crate::mail::PushStatus::WebSocket { received: false });
    // Without a server pushState replay token, query changes after reconnecting even
    // when the server has no new event to send. This also covers a failed first upgrade.
    if reconnect {
        watch.announce();
    }
    let mut heard = Instant::now();
    let mut pinged = Instant::now();
    loop {
        if watch.stopped() {
            let _ = socket.close(None);
            return Ended::Stopped;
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
        match socket.read() {
            Ok(Message::Text(data)) => {
                heard = Instant::now();
                // A WebSocket has no synthetic initial baseline: its first event may
                // be the first delivery after the app finished syncing.
                if changed_states(data.as_str(), account, known, false) == Some(true) {
                    stream.changed();
                }
            }
            Ok(Message::Ping(_) | Message::Pong(_)) => {
                heard = Instant::now();
                // Tungstenite queues the protocol pong when it receives a ping.
                if socket.flush().is_err() {
                    return Ended::Dropped;
                }
            }
            Ok(Message::Close(_)) => return Ended::Dropped,
            Ok(_) => return Ended::Dropped,
            Err(Error::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return Ended::Dropped,
        }
    }
}

#[cfg(test)]
mod tests;
