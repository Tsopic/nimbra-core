//! A small DNS client that asks the system's resolvers for a domain's MX records (its mail
//! servers), so a custom domain can be matched to the provider that hosts its mail.
//!
//! Security notes:
//! - Only the domain is sent, and only to the resolvers the system itself uses (from
//!   `/etc/resolv.conf`), as any app looking up a name would.
//! - Each query has a random id, and a reply is only read when its id and question match
//!   the query; anything else from the resolver's address is ignored until the time runs
//!   out. The socket is connected, so packets from other addresses are dropped.
//! - Replies are untrusted input: every read is bounds-checked, compression pointers must
//!   point backwards (so they cannot loop), names are capped at 255 bytes and labels at 63,
//!   and labels may only hold printable ASCII other than `.`. A bad reply is an error, never
//!   a panic. Host names still go through `servers::is_host` before they are used.
//! - Plain DNS is neither encrypted nor signed here, so an attacker on the network can
//!   forge an answer. An MX answer only chooses which provider to suggest; the connection
//!   that follows is still checked with TLS against the host name. An SRV answer
//!   (`_jmap._tcp`) names a server, and the attacker's own has a valid certificate for its
//!   own name, so TLS does not help there: `jmap::discover` asks the domain's own places
//!   before an SRV target of another organisation, and marks such a target
//!   (`Discovered::foreign`) for the app to show and the user to agree to before a password
//!   or token goes there.
//! - Where the app cannot read the system's resolvers (iOS has no `/etc/resolv.conf` in its
//!   sandbox), it answers MX queries itself through the system (`set_resolver`): the same
//!   question goes to the same resolvers, never to a third party. Its answers are checked
//!   the same way (host names, at most a few, most preferred first).
//! - Windows has no `/etc/resolv.conf` either: there the system's own resolver answers
//!   (`system`, through `DnsQuery_W`) unless the app sets one, and its answers are checked
//!   as an app's are.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};

/// How long to wait for one resolver.
const PER_RESOLVER: Duration = Duration::from_secs(3);
/// How long a whole lookup may take, across resolvers.
const TOTAL: Duration = Duration::from_secs(6);
/// The longest a name may be on the wire, length bytes included (RFC 1035).
const MAX_NAME: usize = 255;
/// The longest a label may be (RFC 1035).
const MAX_LABEL: usize = 63;
/// Resolvers tried, as the system's own resolver does (`MAXNS`).
const MAX_RESOLVERS: usize = 3;

const TYPE_CNAME: u16 = 5;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
const RCODE_NXDOMAIN: u16 = 3;

/// Answers MX queries for the engine through the system's own resolver (on iOS,
/// `DNSServiceQueryRecord`): the hosts with their preference, or none when the domain has
/// none. Blocking, for at most a few seconds.
pub trait Resolver: Send + Sync {
    fn mx(&self, domain: &str) -> Result<Vec<(u16, String)>>;
    /// The TXT records of `domain`, each one's strings joined. Not every app answers
    /// these: then nothing that needs them (brand logos) is shown.
    fn txt(&self, _domain: &str) -> Result<Vec<String>> {
        bail!("TXT lookups are not available here")
    }
    /// The SRV records of `name` (`_jmap._tcp.example.com`): priority, weight, port and
    /// target. Not every app answers these: then what needs them falls back (JMAP
    /// discovery asks the domain's usual addresses).
    fn srv(&self, _name: &str) -> Result<Vec<(u16, u16, u16, String)>> {
        bail!("SRV lookups are not available here")
    }
}

static RESOLVER: std::sync::OnceLock<Box<dyn Resolver>> = std::sync::OnceLock::new();

#[cfg(target_os = "windows")]
mod system;

/// The resolver that answers in place of `/etc/resolv.conf`: the app's (`set_resolver`),
/// if it set one.
#[cfg(not(target_os = "windows"))]
fn resolver() -> Option<&'static dyn Resolver> {
    RESOLVER.get().map(|resolver| resolver.as_ref())
}

/// The resolver that answers in place of `/etc/resolv.conf`, which Windows does not have:
/// the app's (`set_resolver`), else the system's own (`system`).
#[cfg(target_os = "windows")]
fn resolver() -> Option<&'static dyn Resolver> {
    Some(
        RESOLVER
            .get()
            .map_or(&system::System, |resolver| resolver.as_ref()),
    )
}

/// From now on, MX queries go to `resolver` instead of the resolvers in `/etc/resolv.conf`.
/// Once per process; a second one is refused.
pub fn set_resolver(resolver: Box<dyn Resolver>) -> Result<()> {
    RESOLVER
        .set(resolver)
        .map_err(|_| anyhow!("a DNS resolver is already set"))
}

/// The most MX hosts taken from an app's answer.
const MOST_HOSTS: usize = 16;

/// An app resolver's answer as `mx` gives it: valid host names only, lowercase and
/// without the root dot, most preferred first, each once.
fn from_app(mut found: Vec<(u16, String)>) -> Vec<String> {
    found.sort_by_key(|(preference, _)| *preference);
    let mut hosts: Vec<String> = Vec::new();
    for (_, host) in found {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if crate::servers::is_host(&host) && !hosts.contains(&host) && hosts.len() < MOST_HOSTS {
            hosts.push(host);
        }
    }
    hosts
}

/// The mail servers of `domain`, lowercase, most preferred first. Empty when the domain
/// has none. Blocks for up to six seconds.
pub fn mx(domain: &str) -> Result<Vec<String>> {
    if let Some(resolver) = resolver() {
        return Ok(from_app(resolver.mx(domain.trim_end_matches('.'))?));
    }
    Ok(mx_hosts(lookup(domain, TYPE_MX)?))
}

/// The MX hosts among `answers`, most preferred first, each once.
fn mx_hosts(answers: Vec<Answer>) -> Vec<String> {
    let mut found: Vec<(u16, String)> = answers
        .into_iter()
        .filter_map(|answer| match answer {
            Answer::Mx(preference, host) => Some((preference, host)),
            _ => None,
        })
        .collect();
    found.sort_by_key(|(preference, _)| *preference);
    let mut hosts: Vec<String> = Vec::new();
    for (_, host) in found {
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// The TXT records of `domain` (names may have `_` labels, as `_dmarc.example.com`), each
/// one's strings joined, asked the way picture requests go (`private_net::route`). Empty
/// when it has none. Blocks for up to six seconds (fifteen through 1.1.1.1).
pub fn txt(domain: &str) -> Result<Vec<String>> {
    #[cfg(test)]
    if let Some(answer) = answers::txt(domain) {
        return answer;
    }
    let route = crate::private_net::route();
    if route.secure_dns {
        return crate::private_net::doh_txt(domain.trim_end_matches('.'));
    }
    if let Some(resolver) = resolver() {
        return resolver.txt(domain.trim_end_matches('.'));
    }
    Ok(lookup(domain, TYPE_TXT)?
        .into_iter()
        .filter_map(|answer| match answer {
            Answer::Txt(text) => Some(text),
            _ => None,
        })
        .collect())
}

/// Where a service is, from an SRV record: a host name and a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub host: String,
    pub port: u16,
}

/// The servers of a service (`_jmap._tcp.example.com`, RFC 2782), as its SRV records give
/// them: valid host names only, lowercase and without the root dot, lowest priority first
/// and the heaviest first within one, each once. Empty when there are none, or when the
/// domain says the service is not offered (a target of `.`). Blocks for up to six seconds.
pub fn srv(name: &str) -> Result<Vec<Service>> {
    let name = name.trim_end_matches('.');
    let found = match resolver() {
        Some(resolver) => resolver.srv(name)?,
        None => lookup(name, TYPE_SRV)?
            .into_iter()
            .filter_map(|answer| match answer {
                Answer::Srv(priority, weight, port, target) => {
                    Some((priority, weight, port, target))
                }
                _ => None,
            })
            .collect(),
    };
    Ok(services(found))
}

/// SRV records as `srv` gives them (see there).
fn services(mut found: Vec<(u16, u16, u16, String)>) -> Vec<Service> {
    found.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut services: Vec<Service> = Vec::new();
    for (_, _, port, target) in found {
        let host = target.trim().trim_end_matches('.').to_ascii_lowercase();
        // "." alone: the service is decidedly not offered here (RFC 2782).
        if host.is_empty() {
            return Vec::new();
        }
        let service = Service { host, port };
        if port != 0
            && crate::servers::is_host(&service.host)
            && !services.contains(&service)
            && services.len() < MOST_HOSTS
        {
            services.push(service);
        }
    }
    services
}

/// TXT answers for this crate's tests, set per thread: once any is set, every other name
/// on that thread has no records, so no test asks a real resolver.
#[cfg(test)]
pub(crate) mod answers {
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        static TXT: RefCell<Option<HashMap<String, Option<Vec<String>>>>> = const { RefCell::new(None) };
    }

    /// `name` has these TXT records; `None`: its lookup fails (a resolver that is down).
    pub(crate) fn set_txt(name: &str, records: Option<&[&str]>) {
        TXT.with(|txt| {
            txt.borrow_mut().get_or_insert_default().insert(
                name.to_string(),
                records.map(|r| r.iter().map(|r| r.to_string()).collect()),
            )
        });
    }

    pub(super) fn txt(name: &str) -> Option<anyhow::Result<Vec<String>>> {
        TXT.with(|txt| {
            let txt = txt.borrow();
            let answers = txt.as_ref()?;
            Some(match answers.get(name) {
                Some(Some(records)) => Ok(records.clone()),
                Some(None) => Err(anyhow::anyhow!("the resolver did not answer")),
                None => Ok(Vec::new()),
            })
        })
    }
}

/// What a reply answers.
#[derive(Debug, PartialEq)]
enum Answer {
    Mx(u16, String),
    Txt(String),
    /// Priority, weight, port and target.
    Srv(u16, u16, u16, String),
}

/// Asks the system's resolvers, in turn, for `domain`'s records of `kind`.
fn lookup(domain: &str, kind: u16) -> Result<Vec<Answer>> {
    let conf = std::fs::read_to_string("/etc/resolv.conf").context("reading /etc/resolv.conf")?;
    let resolvers = resolvers(&conf);
    if resolvers.is_empty() {
        bail!("no DNS resolver is set up");
    }
    let deadline = Instant::now() + TOTAL;
    let mut last = anyhow!("no DNS resolver answered");
    for resolver in resolvers {
        match ask(resolver, domain, kind, deadline) {
            Ok(answers) => return Ok(answers),
            Err(error) => last = error,
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Err(last)
}

/// One query to one resolver, waiting until the reply or the time limit.
fn ask(resolver: SocketAddr, domain: &str, kind: u16, deadline: Instant) -> Result<Vec<Answer>> {
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| anyhow!("no secure random source: {e}"))?;
    let id = u16::from_be_bytes(id);
    let packet = query(id, domain, kind)?;
    let local: IpAddr = match resolver {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((local, 0))?;
    socket.connect(resolver)?;
    socket.send(&packet)?;
    let until = deadline.min(Instant::now() + PER_RESOLVER);
    let mut buffer = [0u8; 4096];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left < Duration::from_millis(1) {
            bail!("the DNS resolver did not answer in time");
        }
        socket.set_read_timeout(Some(left))?;
        let size = socket.recv(&mut buffer)?;
        let reply = &buffer[..size];
        // A stray or forged packet: keep waiting for the real one.
        if reply.len() < 2 || u16::from_be_bytes([reply[0], reply[1]]) != id {
            continue;
        }
        return parse(reply, id, domain, kind);
    }
}

/// The resolvers named in `resolv.conf`, on port 53. Addresses with a zone (`fe80::1%en0`)
/// are left out.
fn resolvers(conf: &str) -> Vec<SocketAddr> {
    let mut found: Vec<SocketAddr> = Vec::new();
    for line in conf.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(Ok(ip)) = words.next().map(str::parse::<IpAddr>) else {
            continue;
        };
        let address = SocketAddr::new(ip, 53);
        if !found.contains(&address) {
            found.push(address);
        }
    }
    found.truncate(MAX_RESOLVERS);
    found
}

/// A name that can be asked about: a host name, or one with `_` labels (`_dmarc.x.com`).
fn askable(domain: &str) -> bool {
    domain.len() <= MAX_NAME
        && domain.parse::<IpAddr>().is_err()
        && domain.split('.').count() >= 2
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// The query packet: header with recursion desired, then one question for `domain`'s
/// records of `kind`.
fn query(id: u16, domain: &str, kind: u16) -> Result<Vec<u8>> {
    let domain = domain.trim_end_matches('.');
    ensure!(askable(domain), "not a domain name");
    let mut packet = Vec::with_capacity(18 + domain.len());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    packet.extend_from_slice(&1u16.to_be_bytes()); // one question
    packet.extend_from_slice(&[0; 6]); // no answer, authority or additional records
    for label in domain.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(packet)
}

/// The records in a reply to `query(id, domain, kind)`. Records for other names are
/// ignored, except along a CNAME chain from `domain`.
fn parse(reply: &[u8], id: u16, domain: &str, kind: u16) -> Result<Vec<Answer>> {
    let mut reader = Reader { data: reply, at: 0 };
    ensure!(reader.u16()? == id, "the DNS reply is for another query");
    let flags = reader.u16()?;
    ensure!(flags & 0x8000 != 0, "the DNS packet is not a reply");
    ensure!(
        flags & 0x7800 == 0,
        "the DNS reply has an unexpected opcode"
    );
    let truncated = flags & 0x0200 != 0;
    let questions = reader.u16()?;
    let answers = reader.u16()?;
    reader.skip(4)?;
    ensure!(questions == 1, "the DNS reply does not repeat the question");
    let asked = domain.trim_end_matches('.').to_ascii_lowercase();
    ensure!(
        reader.name()? == asked && reader.u16()? == kind && reader.u16()? == CLASS_IN,
        "the DNS reply is for another question"
    );
    match flags & 0x000f {
        0 => {}
        RCODE_NXDOMAIN => return Ok(Vec::new()),
        code => bail!("the DNS resolver failed (code {code})"),
    }
    let mut names = vec![asked];
    let mut found: Vec<Answer> = Vec::new();
    for _ in 0..answers {
        match record(&mut reader, kind, &mut names, &mut found) {
            Ok(()) => {}
            // A cut-off reply: keep what came through whole.
            Err(_) if truncated => break,
            Err(error) => return Err(error),
        }
    }
    Ok(found)
}

/// Reads one answer record, keeping those of `wanted` for any name in `names` and
/// following CNAMEs.
fn record(
    reader: &mut Reader,
    wanted: u16,
    names: &mut Vec<String>,
    found: &mut Vec<Answer>,
) -> Result<()> {
    let owner = reader.name()?;
    let kind = reader.u16()?;
    let class = reader.u16()?;
    reader.skip(4)?; // TTL
    let length = reader.u16()? as usize;
    let end = reader
        .at
        .checked_add(length)
        .filter(|end| *end <= reader.data.len())
        .ok_or_else(|| anyhow!("a DNS record runs past the reply"))?;
    let ours = class == CLASS_IN && names.contains(&owner);
    if ours && kind == TYPE_MX && wanted == TYPE_MX {
        let preference = reader.u16()?;
        let host = reader.name()?;
        ensure!(reader.at == end, "a DNS MX record has the wrong length");
        found.push(Answer::Mx(preference, host));
    } else if ours && kind == TYPE_TXT && wanted == TYPE_TXT {
        // One or more strings, each after its length, read as one.
        let mut text = Vec::new();
        while reader.at < end {
            let size = reader.data[reader.at] as usize;
            let from = reader.at + 1;
            ensure!(from + size <= end, "a DNS TXT string runs past its record");
            text.extend_from_slice(&reader.data[from..from + size]);
            reader.at = from + size;
        }
        found.push(Answer::Txt(String::from_utf8_lossy(&text).into_owned()));
    } else if ours && kind == TYPE_SRV && wanted == TYPE_SRV {
        let priority = reader.u16()?;
        let weight = reader.u16()?;
        let port = reader.u16()?;
        let target = reader.name()?;
        ensure!(reader.at == end, "a DNS SRV record has the wrong length");
        found.push(Answer::Srv(priority, weight, port, target));
    } else if ours && kind == TYPE_CNAME {
        let target = reader.name()?;
        ensure!(reader.at == end, "a DNS CNAME record has the wrong length");
        if !names.contains(&target) {
            names.push(target);
        }
    }
    reader.at = end;
    Ok(())
}

/// A cursor over a reply that never reads past its end.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Result<u8> {
        let byte = *self
            .data
            .get(self.at)
            .ok_or_else(|| anyhow!("the DNS reply is cut short"))?;
        self.at += 1;
        Ok(byte)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }

    fn skip(&mut self, count: usize) -> Result<()> {
        ensure!(
            self.data.len().saturating_sub(self.at) >= count,
            "the DNS reply is cut short"
        );
        self.at += count;
        Ok(())
    }

    /// A name, lowercase and without the final dot (`""` for the root), following
    /// compression pointers. The cursor ends after the name's first pointer or its end.
    fn name(&mut self) -> Result<String> {
        let mut name = String::new();
        let mut wire = 0;
        let mut at = self.at;
        let mut resume = None;
        loop {
            let length = *self
                .data
                .get(at)
                .ok_or_else(|| anyhow!("a DNS name runs past the reply"))?;
            match length & 0xc0 {
                0xc0 => {
                    let low = *self
                        .data
                        .get(at + 1)
                        .ok_or_else(|| anyhow!("a DNS name runs past the reply"))?;
                    let target = usize::from(u16::from_be_bytes([length & 0x3f, low]));
                    // Only backwards, so pointers cannot go round in a loop.
                    ensure!(target < at, "a DNS name points forwards");
                    resume.get_or_insert(at + 2);
                    at = target;
                }
                0x00 => {
                    let length = usize::from(length);
                    wire += length + 1;
                    ensure!(wire <= MAX_NAME, "a DNS name is too long");
                    if length == 0 {
                        break;
                    }
                    ensure!(length <= MAX_LABEL, "a DNS label is too long");
                    let label = self
                        .data
                        .get(at + 1..at + 1 + length)
                        .ok_or_else(|| anyhow!("a DNS name runs past the reply"))?;
                    ensure!(
                        label.iter().all(|b| b.is_ascii_graphic() && *b != b'.'),
                        "a DNS name has an unexpected character"
                    );
                    if !name.is_empty() {
                        name.push('.');
                    }
                    name.extend(label.iter().map(|b| b.to_ascii_lowercase() as char));
                    at += 1 + length;
                }
                _ => bail!("a DNS name has an unknown label type"),
            }
        }
        self.at = resume.unwrap_or(at + 1);
        Ok(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `parse` for MX, as `mx` gives it: hosts, most preferred first.
    fn parse_mx(reply: &[u8], id: u16, domain: &str) -> Result<Vec<String>> {
        parse(reply, id, domain, TYPE_MX).map(mx_hosts)
    }

    #[test]
    fn txt_records_are_read_with_their_strings_joined() {
        let mut packet = query(0x0b1, "default._bimi.github.com", TYPE_TXT).unwrap();
        packet[2] = 0x81; // reply, recursion desired
        packet[3] = 0x80;
        packet[7] = 1; // one answer
        packet.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 1, 0]);
        let strings = b"\x0ev=BIMI1; l=htt\x19ps://github.com/logo.svg;";
        packet.extend_from_slice(&(strings.len() as u16).to_be_bytes());
        packet.extend_from_slice(strings);
        assert_eq!(
            parse(&packet, 0x0b1, "default._bimi.github.com", TYPE_TXT).unwrap(),
            [Answer::Txt(
                "v=BIMI1; l=https://github.com/logo.svg;".into()
            )]
        );
        // An MX reply read for TXT gives nothing.
        assert!(parse(&reply(), 0xbeef, "example.com", TYPE_TXT).is_err());
    }

    #[test]
    fn names_with_underscore_labels_can_be_asked() {
        for good in ["_dmarc.example.com", "default._bimi.mail.example.com"] {
            assert!(query(1, good, TYPE_TXT).is_ok(), "{good:?}");
        }
        for bad in ["_", "a.-b.com", "a b._x.com", "1.2.3.4", "a..b"] {
            assert!(query(1, bad, TYPE_TXT).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_apps_answer_is_checked_and_ordered() {
        let hosts = from_app(vec![
            (20, "ALT1.aspmx.l.google.com.".into()),
            (10, "aspmx.l.google.com".into()),
            (30, "bad host!".into()),
            (5, "aspmx.l.google.com".into()),
        ]);
        assert_eq!(hosts, ["aspmx.l.google.com", "alt1.aspmx.l.google.com"]);
    }

    /// A reply to `query(0xbeef, "example.com", TYPE_MX)` with two MX records, the second listed
    /// first by preference, both using compression as real resolvers do.
    fn reply() -> Vec<u8> {
        let mut packet = query(0xbeef, "example.com", TYPE_MX).unwrap();
        packet[2] = 0x81; // QR, RD
        packet[3] = 0x80; // RA, no error
        packet[7] = 2; // two answers
        // Answer 1: example.com MX 20 alt.mx.example.net
        packet.extend_from_slice(&[0xc0, 12, 0, 15, 0, 1, 0, 0, 0x0e, 0x10]);
        let rdata: &[u8] = b"\x00\x14\x03alt\x02mx\x07example\x03net\x00";
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        let alt_mx = packet.len() + 6; // where "mx.example.net" starts
        packet.extend_from_slice(rdata);
        // Answer 2: example.com MX 10 main.<mx.example.net>
        packet.extend_from_slice(&[0xc0, 12, 0, 15, 0, 1, 0, 0, 0x0e, 0x10]);
        let mut rdata = b"\x00\x0a\x04MAIN".to_vec();
        rdata.extend_from_slice(&[0xc0 | (alt_mx >> 8) as u8, alt_mx as u8]);
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        packet.extend_from_slice(&rdata);
        packet
    }

    #[test]
    fn srv_records_are_read_and_ordered() {
        let name = "_jmap._tcp.example.com";
        let mut packet = query(0x5a5, name, TYPE_SRV).unwrap();
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = 2;
        // 10 5 8443 backup.example.com, then 0 1 443 mail.example.com.
        for (priority, port, host) in [
            (10u16, 8443u16, &b"\x06backup\x07example\x03com\x00"[..]),
            (0, 443, &b"\x04Mail\x07example\x03com\x00"[..]),
        ] {
            packet.extend_from_slice(&[0xc0, 12, 0, 33, 0, 1, 0, 0, 1, 0]);
            let mut rdata = priority.to_be_bytes().to_vec();
            rdata.extend_from_slice(&[0, 1]);
            rdata.extend_from_slice(&port.to_be_bytes());
            rdata.extend_from_slice(host);
            packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            packet.extend_from_slice(&rdata);
        }
        let found: Vec<_> = parse(&packet, 0x5a5, name, TYPE_SRV)
            .unwrap()
            .into_iter()
            .filter_map(|a| match a {
                Answer::Srv(p, w, port, host) => Some((p, w, port, host)),
                _ => None,
            })
            .collect();
        assert_eq!(
            services(found),
            [
                Service {
                    host: "mail.example.com".into(),
                    port: 443
                },
                Service {
                    host: "backup.example.com".into(),
                    port: 8443
                }
            ]
        );
        // "." means not offered; bad hosts and port 0 are left out.
        assert!(services(vec![(0, 0, 443, ".".into())]).is_empty());
        assert!(
            services(vec![
                (0, 0, 443, "bad host".into()),
                (0, 0, 0, "ok.example.com".into())
            ])
            .is_empty()
        );
    }

    #[test]
    fn the_query_packet_is_built_by_the_book() {
        let packet = query(0x1234, "Mail.Example.com.", TYPE_MX).unwrap();
        let mut expected = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        expected.extend_from_slice(b"\x04Mail\x07Example\x03com\x00");
        expected.extend_from_slice(&[0, 15, 0, 1]);
        assert_eq!(packet, expected);
        for bad in ["", "a b.com", "127.0.0.1", "a..b", &"x".repeat(64)] {
            assert!(query(1, bad, TYPE_MX).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_compressed_reply_is_read_and_sorted_by_preference() {
        assert_eq!(
            parse_mx(&reply(), 0xbeef, "Example.com").unwrap(),
            ["main.mx.example.net", "alt.mx.example.net"]
        );
    }

    #[test]
    fn mx_records_follow_a_cname_and_ignore_other_names() {
        let mut packet = query(7, "a.org", TYPE_MX).unwrap();
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = 3;
        // a.org CNAME b.org
        packet.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 1, 0, 7]);
        packet.extend_from_slice(b"\x01b\x03org\x00");
        // evil.org MX 0 evil.org (not ours)
        packet.extend_from_slice(b"\x04evil\x03org\x00");
        packet.extend_from_slice(&[0, 15, 0, 1, 0, 0, 0, 1, 0, 4, 0, 0, 0xc0, 42]);
        // b.org MX 5 mx.b.org
        packet.extend_from_slice(&[0xc0, 35, 0, 15, 0, 1, 0, 0, 0, 1, 0, 7, 0, 5, 2, b'm', b'x']);
        packet.extend_from_slice(&[0xc0, 35]);
        assert_eq!(parse_mx(&packet, 7, "a.org").unwrap(), ["mx.b.org"]);
    }

    #[test]
    fn no_such_domain_and_null_mx_give_no_hosts() {
        let mut packet = query(9, "none.example", TYPE_MX).unwrap();
        packet[2] = 0x81;
        packet[3] = 0x83; // NXDOMAIN
        assert_eq!(
            parse_mx(&packet, 9, "none.example").unwrap(),
            Vec::<String>::new()
        );
        // RFC 7505: "MX 0 ." means the domain takes no mail.
        let mut packet = query(9, "none.example", TYPE_MX).unwrap();
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = 1;
        packet.extend_from_slice(&[0xc0, 12, 0, 15, 0, 1, 0, 0, 0, 1, 0, 3, 0, 0, 0]);
        assert_eq!(
            parse_mx(&packet, 9, "none.example").unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn bad_replies_are_errors() {
        let good = reply();
        // Wrong id, another question, a query rather than a reply, a server failure.
        assert!(parse_mx(&good, 0xbeee, "example.com").is_err());
        assert!(parse_mx(&good, 0xbeef, "example.org").is_err());
        let mut not_reply = good.clone();
        not_reply[2] &= 0x7f;
        assert!(parse_mx(&not_reply, 0xbeef, "example.com").is_err());
        let mut failed = good.clone();
        failed[3] = 0x82;
        assert!(parse_mx(&failed, 0xbeef, "example.com").is_err());
        // Every cut-off length is an error; with the truncated flag set, whole answers
        // before the cut are kept and nothing panics.
        for size in 0..good.len() {
            assert!(
                parse_mx(&good[..size], 0xbeef, "example.com").is_err(),
                "{size}"
            );
            let mut cut = good[..size].to_vec();
            if cut.len() > 2 {
                cut[2] |= 0x02;
            }
            let _ = parse_mx(&cut, 0xbeef, "example.com");
        }
        let first_answer = query(0xbeef, "example.com", TYPE_MX).unwrap().len() + 34;
        let mut cut = good[..first_answer + 3].to_vec();
        cut[2] |= 0x02;
        assert_eq!(
            parse_mx(&cut, 0xbeef, "example.com").unwrap(),
            ["alt.mx.example.net"]
        );
    }

    #[test]
    fn hostile_names_are_errors_not_panics() {
        let base = || {
            let mut packet = query(1, "x.com", TYPE_MX).unwrap();
            packet[2] = 0x81;
            packet[3] = 0x80;
            packet[7] = 1;
            packet.extend_from_slice(&[0xc0, 12, 0, 15, 0, 1, 0, 0, 0, 1]);
            packet
        };
        let answer = |rdata: &[u8]| {
            let mut packet = base();
            packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            packet.extend_from_slice(rdata);
            packet
        };
        // A pointer to itself, a pointer forwards, a pointer out of the packet.
        let here = base().len() + 2 + 2;
        let selfish = answer(&[0, 1, 0xc0 | (here >> 8) as u8, here as u8]);
        assert!(parse_mx(&selfish, 1, "x.com").is_err());
        assert!(parse_mx(&answer(&[0, 1, 0xc0, 0xff]), 1, "x.com").is_err());
        assert!(parse_mx(&answer(&[0, 1, 0xff, 0xff]), 1, "x.com").is_err());
        // Reserved label types.
        assert!(parse_mx(&answer(&[0, 1, 0x40, 0]), 1, "x.com").is_err());
        assert!(parse_mx(&answer(&[0, 1, 0x80, 0]), 1, "x.com").is_err());
        // A name longer than 255 bytes.
        let mut long = vec![0, 1];
        for _ in 0..5 {
            long.push(60);
            long.extend_from_slice(&[b'a'; 60]);
        }
        long.push(0);
        assert!(parse_mx(&answer(&long), 1, "x.com").is_err());
        // A dot or a control character inside a label.
        assert!(parse_mx(&answer(b"\x00\x01\x03a.b\x00"), 1, "x.com").is_err());
        assert!(parse_mx(&answer(b"\x00\x01\x03a\nb\x00"), 1, "x.com").is_err());
        // An rdata length that runs past the end, or does not fit the name.
        let mut over = base();
        over.extend_from_slice(&[0x10, 0x00, 0, 1, 0]);
        assert!(parse_mx(&over, 1, "x.com").is_err());
        assert!(parse_mx(&answer(b"\x00\x01\x01a\x00\x00"), 1, "x.com").is_err());
        // A question that points into the header.
        let mut looped = query(1, "x.com", TYPE_MX).unwrap();
        looped[2] = 0x81;
        looped[12] = 0xc0;
        looped[13] = 12;
        assert!(parse_mx(&looped, 1, "x.com").is_err());
    }

    #[test]
    fn resolvers_come_from_resolv_conf() {
        let conf = "# macOS\nsearch example.com\nnameserver 192.168.1.1\nnameserver  fd00::53 \n\
                    nameserver fe80::1%en0\nnameserver nonsense\nnameserver 192.168.1.1\n\
                    nameserver 1.1.1.1\nnameserver 8.8.8.8\n";
        let found: Vec<String> = resolvers(conf).iter().map(ToString::to_string).collect();
        assert_eq!(found, ["192.168.1.1:53", "[fd00::53]:53", "1.1.1.1:53"]);
        assert!(resolvers("search example.com\n").is_empty());
    }

    /// Run by hand: `cargo test -- --ignored live_mx`.
    #[test]
    #[ignore = "needs the network"]
    fn live_mx_lookup() {
        let hosts = mx("zoho.com").unwrap();
        println!("zoho.com MX: {hosts:?}");
        assert!(!hosts.is_empty());
        assert!(hosts.iter().all(|host| host.contains("zoho")), "{hosts:?}");
    }
}
