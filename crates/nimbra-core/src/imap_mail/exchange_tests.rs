//! Microsoft 365 shared mailboxes against Exchange Online as it answers, end to end: a TLS
//! IMAP server on 127.0.0.1 (the certificate of `testdata/`, trusted by its fingerprint as a
//! server on this computer is) that greets, lists, selects and fetches in Exchange's words.
//! Each mailbox signs in as Microsoft documents for shared mailboxes ("SASL XOAUTH2
//! authentication for shared mailboxes in Office 365"): XOAUTH2 with the shared mailbox's
//! address as `user=` and the signed-in user's own token; Exchange answers a user without
//! Full Access, or a mailbox with IMAP off, with `NO AUTHENTICATE failed.` and no more.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use rustls::StreamOwned;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::*;
use crate::mail::{Role as R, SHARED};
use crate::settings::AccountRef;

/// The test certificate's fingerprint (`tls::tests::LOCAL_FINGERPRINT`).
pub(super) const FINGERPRINT: &str =
    "af5dff95cf02e54f8d11ae3ceaf0302ef4de928f617fc59a9fae31a4376a4bca";

/// The account's own address, and its user's access token.
const ME: &str = "me@contoso.com";
const TOKEN: &str = "EwBIA8l6BAAUbDba3x2OMJElkF7gJ4z";
/// A shared mailbox the user has Full Access to, and one they have not.
const SUPPORT: &str = "support@contoso.com";
const BILLING: &str = "billing@contoso.com";

/// outlook.office365.com's greeting: the bracket is the front end's name, base64 of UTF-16.
const GREETING: &str = "* OK The Microsoft Exchange IMAP4 service is ready. \
    [UABIADAAUABSADAANwBDAEEAMAAwADAAMQAuAG4AYQBtAHAAcgBkADAANwAuAHAAcgBvAGQALgBvAHUAdABsAG8AbwBrAC4AYwBvAG0A]\r\n";

/// What outlook.office365.com says it can do, before and after signing in alike.
const CAPABILITY: &str = "* CAPABILITY IMAP4 IMAP4rev1 AUTH=PLAIN AUTH=XOAUTH2 SASL-IR \
    UIDPLUS ID UNSELECT CHILDREN IDLE NAMESPACE LITERAL+\r\n";

/// Exchange Online's folders for a mailbox, in its order and with its attributes: the
/// special-use ones on Archive, Deleted Items, Drafts, Junk Email and Sent Items alone, and
/// its folders that hold no mail (Calendar, Contacts, Journal, Notes, Tasks, Outbox, Sync
/// Issues, Conversation History) listed as any other, as is the user's own Projects.
const FOLDERS: &[(&str, &str)] = &[
    ("\\HasNoChildren \\Archive", "Archive"),
    ("\\HasChildren", "Calendar"),
    ("\\HasNoChildren", "Calendar/Birthdays"),
    ("\\HasNoChildren", "Calendar/United States holidays"),
    ("\\HasNoChildren", "Contacts"),
    ("\\HasNoChildren", "Conversation History"),
    ("\\HasNoChildren \\Trash", "Deleted Items"),
    ("\\HasNoChildren \\Drafts", "Drafts"),
    ("\\Marked \\HasNoChildren", "INBOX"),
    ("\\HasNoChildren", "Journal"),
    ("\\HasNoChildren \\Junk", "Junk Email"),
    ("\\HasNoChildren", "Notes"),
    ("\\HasNoChildren", "Outbox"),
    ("\\HasChildren", "Projects"),
    ("\\HasNoChildren", "Projects/2026"),
    ("\\HasNoChildren \\Sent", "Sent Items"),
    ("\\HasChildren", "Sync Issues"),
    ("\\HasNoChildren", "Sync Issues/Conflicts"),
    ("\\HasNoChildren", "Sync Issues/Local Failures"),
    ("\\HasNoChildren", "Sync Issues/Server Failures"),
    ("\\HasNoChildren", "Tasks"),
];

/// A mailbox first used in German: Exchange's folders in their German names (Entwürfe,
/// Gelöschte Elemente in modified UTF-7), with the user's own Projekte and Calendar.
const GERMAN_FOLDERS: &[(&str, &str)] = &[
    ("\\HasNoChildren \\Archive", "Archiv"),
    ("\\HasNoChildren", "Aufgaben"),
    ("\\HasNoChildren", "Calendar"),
    ("\\HasNoChildren \\Drafts", "Entw&APw-rfe"),
    ("\\HasNoChildren \\Trash", "Gel&APY-schte Elemente"),
    ("\\HasNoChildren \\Sent", "Gesendete Elemente"),
    ("\\Marked \\HasNoChildren", "INBOX"),
    ("\\HasNoChildren", "Journal"),
    ("\\HasNoChildren \\Junk", "Junk-E-Mail"),
    ("\\HasChildren", "Kalender"),
    ("\\HasNoChildren", "Kalender/Feiertage in Deutschland"),
    ("\\HasNoChildren", "Kontakte"),
    ("\\HasNoChildren", "Notizen"),
    ("\\HasNoChildren", "Postausgang"),
    ("\\HasNoChildren", "Projekte"),
    ("\\HasChildren", "Synchronisierungsprobleme"),
    ("\\HasNoChildren", "Synchronisierungsprobleme/Konflikte"),
    ("\\HasNoChildren", "Unterhaltungsverlauf"),
];

/// A shared mailbox in German (`GERMAN_FOLDERS`).
const KUNDENDIENST: &str = "kundendienst@contoso.com";

/// The folders `user`'s mailbox lists: German for `KUNDENDIENST`, else English.
fn folders_of(user: Option<&str>) -> &'static [(&'static str, &'static str)] {
    if user == Some(KUNDENDIENST) {
        GERMAN_FOLDERS
    } else {
        FOLDERS
    }
}

/// Exchange's folders that hold no mail, which a Microsoft account never lists.
const NOT_MAIL: &[&str] = &[
    "Calendar",
    "Calendar/Birthdays",
    "Calendar/United States holidays",
    "Contacts",
    "Conversation History",
    "Journal",
    "Notes",
    "Outbox",
    "Sync Issues",
    "Sync Issues/Conflicts",
    "Sync Issues/Local Failures",
    "Sync Issues/Server Failures",
    "Tasks",
];

/// A message in a mailbox's INBOX.
#[derive(Clone)]
pub(super) struct Mail {
    pub(super) uid: u32,
    pub(super) seen: bool,
    pub(super) internal_date: &'static str,
    pub(super) raw: String,
    /// Its keywords, as the server spells them (none on Exchange: `keyword_tests`).
    pub(super) keywords: Vec<String>,
    /// When it last changed (CONDSTORE's MODSEQ, `keyword_tests`).
    pub(super) mod_seq: u64,
}

impl Mail {
    pub(super) fn new(
        uid: u32,
        seen: bool,
        from: &str,
        to: &str,
        subject: &str,
        body: &str,
    ) -> Mail {
        Mail {
            uid,
            seen,
            keywords: Vec::new(),
            mod_seq: 1,
            internal_date: "14-Dec-2026 09:30:00 +0000",
            raw: format!(
                "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\n\
                 Date: Mon, 14 Dec 2026 09:{uid:02}:00 +0000\r\n\
                 Message-ID: <{uid}.{to}@fabrikam.com>\r\nMIME-Version: 1.0\r\n\
                 Content-Type: text/plain; charset=\"us-ascii\"\r\n\r\n{body}\r\n"
            ),
        }
    }

    fn header(&self) -> &str {
        let end = self.raw.find("\r\n\r\n").unwrap() + 4;
        &self.raw[..end]
    }

    fn text(&self) -> &str {
        &self.raw[self.header().len()..]
    }

    /// The header lines named (`HEADER.FIELDS (A B)`), and the blank line after them.
    fn fields(&self, names: &[String]) -> String {
        let mut out: String = self
            .header()
            .split("\r\n")
            .filter(|line| {
                line.split_once(':')
                    .is_some_and(|(name, _)| names.iter().any(|n| n.eq_ignore_ascii_case(name)))
            })
            .map(|line| format!("{line}\r\n"))
            .collect();
        out.push_str("\r\n");
        out
    }
}

/// One connection, as the server saw it: who signed in on it, and what it was asked.
#[derive(Clone, Debug, Default)]
struct Seen {
    user: Option<String>,
    commands: Vec<String>,
}

/// A scripted Exchange Online. Each mailbox it holds signs in with `TOKEN`, by its
/// address; any other address is refused as Exchange refuses it.
struct Exchange {
    port: u16,
    mailboxes: HashMap<String, Vec<Mail>>,
    seen: Mutex<Vec<Seen>>,
    stop: AtomicBool,
}

impl Exchange {
    /// Serves until dropped (`Running`).
    fn start(mailboxes: Vec<(&str, Vec<Mail>)>) -> Running {
        let cert =
            CertificateDer::from_pem_slice(include_bytes!("../../testdata/local-server.crt"))
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("../../testdata/local-server.key"))
            .unwrap();
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let exchange = Arc::new(Exchange {
            port: listener.local_addr().unwrap().port(),
            mailboxes: mailboxes
                .into_iter()
                .map(|(address, mail)| (address.to_string(), mail))
                .collect(),
            seen: Mutex::default(),
            stop: AtomicBool::new(false),
        });
        let serving = exchange.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                if serving.stop.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(tcp) = tcp else { return };
                let (exchange, config) = (serving.clone(), config.clone());
                std::thread::spawn(move || exchange.serve(tcp, config));
            }
        });
        Running(exchange)
    }

    /// The servers of an account on it: Microsoft's, but here.
    fn servers(&self, username: &str) -> Servers {
        Servers {
            username: username.to_string(),
            imap: crate::servers::Server::new("127.0.0.1", self.port, Security::Tls)
                .trusting(FINGERPRINT),
            smtp: crate::servers::Server::new("127.0.0.1", 1, Security::StartTls),
        }
    }

    /// Every connection made so far, in order.
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// The connections `user` signed in on (or was refused on).
    fn of(&self, user: &str) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|seen| seen.user.as_deref() == Some(user))
            .collect()
    }

    fn note(&self, at: usize, command: String) {
        self.seen.lock().unwrap()[at].commands.push(command);
    }

    fn serve(&self, tcp: TcpStream, config: Arc<rustls::ServerConfig>) {
        let at = {
            let mut seen = self.seen.lock().unwrap();
            seen.push(Seen::default());
            seen.len() - 1
        };
        let mut tls = StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), tcp);
        if tls
            .write_all(GREETING.as_bytes())
            .and_then(|()| tls.flush())
            .is_err()
        {
            // A handshake the client gave up on (it may try again without ML-KEM).
            self.seen.lock().unwrap()[at]
                .commands
                .push("(no TLS)".into());
            return;
        }
        let mut stream = BufReader::new(tls);
        let mut session = Session {
            user: None,
            selected: None,
        };
        while let Some(line) = read_line(&mut stream) {
            let (tag, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            let (tag, rest) = (tag.to_string(), rest.to_string());
            let reply = self.answer(at, &mut session, &tag, &rest, &mut stream);
            let out = stream.get_mut();
            if out
                .write_all(reply.as_bytes())
                .and_then(|()| out.flush())
                .is_err()
            {
                return;
            }
            if rest.eq_ignore_ascii_case("LOGOUT") {
                return;
            }
        }
    }

    /// The reply to one command, as Exchange gives it.
    fn answer<S: Read + Write>(
        &self,
        at: usize,
        session: &mut Session,
        tag: &str,
        rest: &str,
        stream: &mut BufReader<S>,
    ) -> String {
        let (verb, args) = rest.split_once(' ').unwrap_or((rest, ""));
        let verb = verb.to_ascii_uppercase();
        if verb != "AUTHENTICATE" {
            self.note(at, rest.to_string());
        }
        let signed_in = session.user.is_some();
        match verb.as_str() {
            "CAPABILITY" => format!("{CAPABILITY}{tag} OK CAPABILITY completed.\r\n"),
            "NOOP" => format!("{tag} OK NOOP completed.\r\n"),
            "LOGOUT" => format!(
                "* BYE Microsoft Exchange Server IMAP4 server signing off.\r\n\
                 {tag} OK LOGOUT completed.\r\n"
            ),
            "ID" => format!(
                "* ID (\"name\" \"Microsoft.Exchange.Imap4.Imap4Server\" \"version\" \"15.20\")\r\n\
                 {tag} OK ID completed.\r\n"
            ),
            "AUTHENTICATE" => self.authenticate(at, session, tag, args, stream),
            _ if !signed_in => format!("{tag} BAD User is not authenticated.\r\n"),
            "NAMESPACE" => {
                format!("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n{tag} OK NAMESPACE completed.\r\n")
            }
            "LIST" => {
                let (_, pattern) = mailbox_arg(args);
                let (pattern, _) = mailbox_arg(pattern);
                if pattern.is_empty() {
                    return format!(
                        "* LIST (\\Noselect) \"/\" \"\"\r\n{tag} OK LIST completed.\r\n"
                    );
                }
                let mut out = String::new();
                for (attributes, name) in folders_of(session.user.as_deref()) {
                    out.push_str(&format!(
                        "* LIST ({attributes}) \"/\" {}\r\n",
                        astring(name)
                    ));
                }
                out + &format!("{tag} OK LIST completed.\r\n")
            }
            "SELECT" | "EXAMINE" => {
                let (folder, _) = mailbox_arg(args);
                let Some(mail) = self.folder(session, &folder) else {
                    return format!("{tag} NO {verb} failed.\r\n");
                };
                let flags = "\\Seen \\Answered \\Flagged \\Deleted \\Draft $MDNSent";
                let mut out = format!(
                    "* {} EXISTS\r\n* 0 RECENT\r\n* FLAGS ({flags})\r\n",
                    mail.len()
                );
                out.push_str(&format!(
                    "* OK [PERMANENTFLAGS ({flags})] Permanent flags\r\n"
                ));
                if let Some(first) = mail.iter().position(|m| !m.seen) {
                    out.push_str(&format!(
                        "* OK [UNSEEN {}] Is the first unseen message\r\n",
                        first + 1
                    ));
                }
                out.push_str(&format!(
                    "* OK [UIDVALIDITY {}] UIDVALIDITY value\r\n\
                     * OK [UIDNEXT {}] The next unique identifier value\r\n",
                    validity(&folder),
                    uid_next(&mail)
                ));
                let mode = if verb == "SELECT" {
                    "READ-WRITE"
                } else {
                    "READ-ONLY"
                };
                session.selected = Some(folder);
                out + &format!("{tag} OK [{mode}] {verb} completed.\r\n")
            }
            "STATUS" => {
                let (folder, items) = mailbox_arg(args);
                let Some(mail) = self.folder(session, &folder) else {
                    return format!("{tag} NO STATUS failed.\r\n");
                };
                let values: Vec<String> = items
                    .trim()
                    .trim_matches(|c| c == '(' || c == ')')
                    .split_whitespace()
                    .map(|item| {
                        let value = match item.to_ascii_uppercase().as_str() {
                            "MESSAGES" => mail.len() as u32,
                            "RECENT" => 0,
                            "UIDNEXT" => uid_next(&mail),
                            "UIDVALIDITY" => validity(&folder),
                            "UNSEEN" => mail.iter().filter(|m| !m.seen).count() as u32,
                            _ => 0,
                        };
                        format!("{} {value}", item.to_ascii_uppercase())
                    })
                    .collect();
                format!(
                    "* STATUS {} ({})\r\n{tag} OK STATUS completed.\r\n",
                    astring(&folder),
                    values.join(" ")
                )
            }
            "UNSELECT" | "CLOSE" => {
                session.selected = None;
                format!("{tag} OK {verb} completed.\r\n")
            }
            "UID" | "FETCH" | "SEARCH" => {
                // With UID, sets and answers are UIDs; without, sequence numbers.
                let by_uid = verb == "UID";
                let (what, args) = if by_uid {
                    args.split_once(' ').unwrap_or((args, ""))
                } else {
                    (verb.as_str(), args)
                };
                let Some(folder) = session.selected.clone() else {
                    return format!("{tag} BAD Command received in Invalid state.\r\n");
                };
                let mail = self.folder(session, &folder).unwrap_or_default();
                let number = |seq: usize, m: &Mail| if by_uid { m.uid } else { seq as u32 };
                let largest = if by_uid {
                    uid_next(&mail) - 1
                } else {
                    mail.len() as u32
                };
                match what.to_ascii_uppercase().as_str() {
                    "SEARCH" => {
                        let found: String = search(&mail, args)
                            .into_iter()
                            .map(|(seq, m)| format!(" {}", number(seq, m)))
                            .collect();
                        format!("* SEARCH{found}\r\n{tag} OK SEARCH completed.\r\n")
                    }
                    "FETCH" => {
                        let (set, items) = args.split_once(' ').unwrap_or((args, ""));
                        let mut out = String::new();
                        for (at, m) in mail.iter().enumerate() {
                            if in_set(number(at + 1, m), set, largest) {
                                out.push_str(&fetched(at + 1, m, items, by_uid));
                            }
                        }
                        out + &format!("{tag} OK FETCH completed.\r\n")
                    }
                    _ => format!("{tag} BAD Command Error. 12\r\n"),
                }
            }
            _ => format!("{tag} BAD Command Error. 12\r\n"),
        }
    }

    /// AUTHENTICATE XOAUTH2: the go-ahead, then the client's line. Noted decoded, so a test
    /// reads what was sent.
    fn authenticate<S: Read + Write>(
        &self,
        at: usize,
        session: &mut Session,
        tag: &str,
        args: &str,
        stream: &mut BufReader<S>,
    ) -> String {
        let (mechanism, initial) = args.split_once(' ').unwrap_or((args, ""));
        if !mechanism.eq_ignore_ascii_case("XOAUTH2") {
            self.note(at, format!("AUTHENTICATE {mechanism}"));
            return format!("{tag} NO AUTHENTICATE failed.\r\n");
        }
        let line = if initial.is_empty() {
            let out = stream.get_mut();
            if out.write_all(b"+ \r\n").and_then(|()| out.flush()).is_err() {
                return String::new();
            }
            self.note(at, "AUTHENTICATE XOAUTH2".into());
            read_line(stream).unwrap_or_default()
        } else {
            self.note(at, "AUTHENTICATE XOAUTH2 (initial response)".into());
            initial.to_string()
        };
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(line.trim())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default();
        self.note(at, decoded.clone());
        let user = decoded
            .strip_prefix("user=")
            .and_then(|rest| rest.split_once('\x01'))
            .map(|(user, _)| user.to_ascii_lowercase());
        self.seen.lock().unwrap()[at].user.clone_from(&user);
        let accepted = user.as_ref().is_some_and(|user| {
            self.mailboxes.contains_key(user)
                && decoded == format!("user={user}\x01auth=Bearer {TOKEN}\x01\x01")
        });
        if accepted {
            session.user = user;
            format!("{tag} OK AUTHENTICATE completed.\r\n")
        } else {
            format!("{tag} NO AUTHENTICATE failed.\r\n")
        }
    }

    /// A folder of the signed-in mailbox: its INBOX's mail, or none in the others.
    fn folder(&self, session: &Session, folder: &str) -> Option<Vec<Mail>> {
        let user = session.user.as_ref()?;
        if folder.eq_ignore_ascii_case("INBOX") {
            return self.mailboxes.get(user).cloned();
        }
        folders_of(Some(user))
            .iter()
            .any(|(_, name)| *name == folder)
            .then(Vec::new)
    }
}

/// The server, stopped when dropped.
struct Running(Arc<Exchange>);

impl std::ops::Deref for Running {
    type Target = Exchange;
    fn deref(&self) -> &Exchange {
        &self.0
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.0.port));
    }
}

struct Session {
    user: Option<String>,
    selected: Option<String>,
}

/// A line the client sent, without its CRLF; a literal in it (`{n}`, `{n+}`) read whole.
pub(super) fn read_line<S: Read + Write>(stream: &mut BufReader<S>) -> Option<String> {
    let mut line = Vec::new();
    loop {
        let mut part = Vec::new();
        if stream.read_until(b'\n', &mut part).ok()? == 0 {
            return None;
        }
        while part.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            part.pop();
        }
        let text = String::from_utf8_lossy(&part).to_string();
        line.extend_from_slice(&part);
        let Some(open) = text.rfind('{').filter(|_| text.ends_with('}')) else {
            break;
        };
        let count = &text[open + 1..text.len() - 1];
        let (count, plus) = match count.strip_suffix('+') {
            Some(count) => (count, true),
            None => (count, false),
        };
        let Ok(count) = count.parse::<usize>() else {
            break;
        };
        if !plus {
            let out = stream.get_mut();
            out.write_all(b"+ Ready for additional command text.\r\n")
                .ok()?;
            out.flush().ok()?;
        }
        let mut literal = vec![0; count];
        stream.read_exact(&mut literal).ok()?;
        line.extend_from_slice(b"\r\n");
        line.extend_from_slice(&literal);
    }
    Some(String::from_utf8_lossy(&line).to_string())
}

/// A mailbox name at the start of `args`, quoted or not, and what follows it.
pub(super) fn mailbox_arg(args: &str) -> (String, &str) {
    let args = args.trim_start();
    if let Some(rest) = args.strip_prefix('"') {
        let mut name = String::new();
        let mut chars = rest.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => {
                    if let Some((_, next)) = chars.next() {
                        name.push(next);
                    }
                }
                '"' => return (name, &rest[i + 1..]),
                c => name.push(c),
            }
        }
        return (name, "");
    }
    match args.split_once(' ') {
        Some((name, rest)) => (name.to_string(), rest),
        None => (args.to_string(), ""),
    }
}

/// A name as Exchange writes it in a reply: quoted when it has a space.
pub(super) fn astring(name: &str) -> String {
    if name.contains(' ') {
        format!("\"{name}\"")
    } else {
        name.to_string()
    }
}

fn validity(folder: &str) -> u32 {
    if folder.eq_ignore_ascii_case("INBOX") {
        14
    } else {
        100 + FOLDERS.iter().position(|(_, n)| *n == folder).unwrap_or(0) as u32
    }
}

pub(super) fn uid_next(mail: &[Mail]) -> u32 {
    mail.iter().map(|m| m.uid).max().unwrap_or(0) + 1
}

/// Whether `uid` is in the UID set `set` (`3,7`, `1:*`, `9:*`), `*` being the largest UID
/// there is (`largest`), as RFC 3501 has it.
pub(super) fn in_set(uid: u32, set: &str, largest: u32) -> bool {
    let value = |text: &str| {
        if text == "*" {
            largest
        } else {
            text.parse().unwrap_or(0)
        }
    };
    set.split(',').any(|part| match part.split_once(':') {
        Some((a, b)) => {
            let (a, b) = (value(a), value(b));
            (a.min(b)..=a.max(b)).contains(&uid)
        }
        None => value(part) == uid,
    })
}

/// SEARCH: `UID <set>`, `UNSEEN`, `SEEN`; anything else is everything. Each found with
/// its sequence number.
pub(super) fn search<'a>(mail: &'a [Mail], criteria: &str) -> Vec<(usize, &'a Mail)> {
    let words: Vec<&str> = criteria.split_whitespace().collect();
    let largest = uid_next(mail) - 1;
    mail.iter()
        .enumerate()
        .map(|(at, m)| (at + 1, m))
        .filter(|(_, m)| match words.as_slice() {
            ["UID", set, ..] => in_set(m.uid, set, largest),
            ["UNSEEN", ..] => !m.seen,
            ["KEYWORD", keyword, ..] => m.keywords.iter().any(|k| k.eq_ignore_ascii_case(keyword)),
            ["SEEN", ..] => m.seen,
            _ => true,
        })
        .collect()
}

/// The items of a FETCH, each whole: `BODY.PEEK[HEADER.FIELDS (A B)]` is one.
pub(super) fn fetch_items(items: &str) -> Vec<String> {
    let items = items.trim();
    let items = items
        .strip_prefix('(')
        .and_then(|i| i.strip_suffix(')'))
        .unwrap_or(items);
    let (mut out, mut item, mut depth) = (Vec::new(), String::new(), 0);
    for c in items.chars() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            ' ' if depth == 0 => {
                out.push(std::mem::take(&mut item));
                continue;
            }
            _ => {}
        }
        item.push(c);
    }
    out.push(item);
    out.retain(|i| !i.is_empty());
    out
}

/// A message's FETCH reply, as Exchange writes it.
/// A UID FETCH always says the UID, asked or not.
pub(super) fn fetched(seq: usize, m: &Mail, items: &str, by_uid: bool) -> String {
    let mut parts = Vec::new();
    let mut items = fetch_items(items);
    if by_uid && !items.iter().any(|i| i.eq_ignore_ascii_case("UID")) {
        items.insert(0, "UID".into());
    }
    for item in items {
        let upper = item.to_ascii_uppercase();
        match upper.as_str() {
            "UID" => parts.push(format!("UID {}", m.uid)),
            "FLAGS" => {
                let seen = m.seen.then(|| "\\Seen".to_string());
                let flags: Vec<String> = seen.into_iter().chain(m.keywords.clone()).collect();
                parts.push(format!("FLAGS ({})", flags.join(" ")));
            }
            "MODSEQ" => parts.push(format!("MODSEQ ({})", m.mod_seq)),
            "INTERNALDATE" => parts.push(format!("INTERNALDATE \"{}\"", m.internal_date)),
            "RFC822.SIZE" => parts.push(format!("RFC822.SIZE {}", m.raw.len())),
            "BODYSTRUCTURE" => parts.push(format!(
                "BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" {} {} NIL NIL NIL NIL)",
                m.text().len(),
                m.text().matches("\r\n").count()
            )),
            _ if upper.starts_with("BODY") => {
                let open = upper.find('[').unwrap();
                let close = upper.rfind(']').unwrap();
                let section = &item[open + 1..close];
                let partial = &upper[close + 1..];
                let mut content = match section.to_ascii_uppercase().as_str() {
                    "" => m.raw.clone(),
                    "HEADER" => m.header().to_string(),
                    "TEXT" => m.text().to_string(),
                    s if s.starts_with("HEADER.FIELDS (") => {
                        let names: Vec<String> = section["HEADER.FIELDS (".len()..]
                            .trim_end_matches(')')
                            .split_whitespace()
                            .map(String::from)
                            .collect();
                        m.fields(&names)
                    }
                    _ => String::new(),
                };
                let mut origin = String::new();
                if let Some(range) = partial.strip_prefix('<').and_then(|p| p.strip_suffix('>')) {
                    let (start, length) = range.split_once('.').unwrap_or((range, "0"));
                    let start: usize = start.parse().unwrap();
                    let length: usize = length.parse().unwrap();
                    content = content.get(start..).unwrap_or("").to_string();
                    content.truncate(length);
                    origin = format!("<{start}>");
                }
                parts.push(format!(
                    "BODY[{section}]{origin} {{{}}}\r\n{content}",
                    content.len()
                ));
            }
            _ => {}
        }
    }
    format!("* {seq} FETCH ({})\r\n", parts.join(" "))
}

/// The account's own Inbox: one message.
fn own_mail() -> Vec<Mail> {
    vec![Mail::new(
        41,
        false,
        "Ana Silva <ana@fabrikam.com>",
        ME,
        "Lunch on Friday?",
        "Shall we?",
    )]
}

/// The shared mailbox's Inbox: an order question (unread) and an invoice (read).
fn support_mail() -> Vec<Mail> {
    vec![
        Mail::new(
            3,
            false,
            "Jo Park <jo@fabrikam.com>",
            SUPPORT,
            "Order 1042 has not arrived",
            "Where is it?",
        ),
        Mail::new(
            7,
            true,
            "Billing <ap@fabrikam.com>",
            SUPPORT,
            "Invoice INV-2207",
            "Attached.",
        ),
    ]
}

/// A Microsoft account on `exchange`, with `shared` added as its shared mailboxes.
fn microsoft_account(exchange: &Exchange, shared: &[&str]) -> AccountRef {
    let mut account = AccountRef {
        space: None,
        shared_mailboxes: Vec::new(),
        mailboxes: Default::default(),
        nickname: String::new(),
        color: None,
        id: "a1b2c3d4e5f6".into(),
        email: ME.into(),
        name: String::new(),
        servers: Some(exchange.servers(ME)),
        oauth: Some(crate::microsoft::PROVIDER.into()),
        aliases: Vec::new(),
        jmap: None,
        own: Default::default(),
    };
    for address in shared {
        account.add_shared_mailbox(address).unwrap();
    }
    account
}

fn signed_in() -> (Arc<crate::microsoft::Tokens>, Credential) {
    let tokens = Arc::new(crate::microsoft::Tokens::holding(TOKEN));
    (tokens.clone(), Credential::Microsoft(tokens))
}

/// The commands of a connection, AUTHENTICATE's line as it was decoded.
fn commands(seen: &Seen) -> Vec<&str> {
    seen.commands.iter().map(String::as_str).collect()
}

/// accounts::check_shared_mailbox -> imap_mail::check_shared_mailbox -> Client::open, over
/// TLS: the sign-in Microsoft documents, and nothing of the mail read.
#[test]
fn exchange_lets_a_shared_mailbox_in_with_the_users_own_token_as_its_address() {
    let exchange = Exchange::start(vec![(ME, own_mail()), (SUPPORT, support_mail())]);
    let account = microsoft_account(&exchange, &[]);
    let (tokens, credential) = signed_in();
    crate::accounts::check_shared_mailbox(&account, credential, " support@contoso.com ").unwrap();

    let seen = exchange.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].user.as_deref(), Some(SUPPORT));
    // The greeting has no capabilities, so they are asked; XOAUTH2 goes as the command
    // alone and its line after the go-ahead, though Exchange offers SASL-IR.
    assert_eq!(
        commands(&seen[0]),
        [
            "CAPABILITY",
            "AUTHENTICATE XOAUTH2",
            "user=support@contoso.com\x01auth=Bearer EwBIA8l6BAAUbDba3x2OMJElkF7gJ4z\x01\x01",
            "CAPABILITY",
            "LOGOUT",
        ]
    );
    assert!(tokens.holds(TOKEN));
}

/// accounts::check_shared_mailbox and Client::open, refused by Exchange: `Unavailable`,
/// never `SignedOut`, with the user's token kept for the account's own mail.
#[test]
fn exchange_refusing_a_shared_mailbox_leaves_the_account_signed_in() {
    let exchange = Exchange::start(vec![(ME, own_mail()), (SUPPORT, support_mail())]);
    let account = microsoft_account(&exchange, &[]);
    let (tokens, credential) = signed_in();
    let error =
        crate::accounts::check_shared_mailbox(&account, credential.clone(), BILLING).unwrap_err();
    assert_eq!(
        error.downcast_ref::<crate::delegated::Unavailable>(),
        Some(&crate::delegated::Unavailable {
            address: BILLING.into()
        }),
        "{error:#}"
    );
    assert_eq!(
        error.to_string(),
        "Microsoft didn't let you open billing@contoso.com. Check that you have Full Access to it and that IMAP is on for it (your admin can check both). A new permission can take up to an hour to work."
    );
    assert!(!error.chain().any(|e| e.is::<SignedOut>()), "{error:#}");
    assert!(!format!("{error:#}").contains(TOKEN));
    // Asked once, with the token the account has: it is not renewed and tried again,
    // and it is not dropped.
    let refused = exchange.of(BILLING);
    assert_eq!(refused.len(), 1, "{:?}", exchange.seen());
    assert_eq!(
        commands(&refused[0])[..3],
        [
            "CAPABILITY",
            "AUTHENTICATE XOAUTH2",
            "user=billing@contoso.com\x01auth=Bearer EwBIA8l6BAAUbDba3x2OMJElkF7gJ4z\x01\x01",
        ]
    );
    assert!(tokens.holds(TOKEN));
    // The account's own mail signs in with it still.
    check_login(&exchange.servers(ME), credential.clone()).unwrap();
    assert_eq!(exchange.of(ME).len(), 1);

    // Read as a shared mailbox, it is unavailable too, and then not asked again until its
    // wait is over.
    let billing = Client::shared_mailbox(
        "d4e5f6".into(),
        BILLING.into(),
        &exchange.servers(ME),
        credential,
    );
    let error = billing.labels().err().unwrap();
    assert!(error.is::<crate::delegated::Unavailable>(), "{error:#}");
    assert!(!error.chain().any(|e| e.is::<SignedOut>()));
    let error = billing.labels().err().unwrap();
    assert!(error.is::<crate::delegated::Unavailable>(), "{error:#}");
    assert_eq!(exchange.of(BILLING).len(), 2, "{:?}", exchange.seen());
    assert!(tokens.holds(TOKEN));
}

/// Client::folders, own and shared, on Exchange's listing: the shared mailbox's folders
/// are all its own place's, each role once, and Exchange's folders that hold no mail
/// (Calendar, Contacts, Sync Issues and what is in them…) are left out of both, the user's
/// own folders kept.
#[test]
fn exchange_lists_a_shared_mailbox_as_the_accounts_own_with_each_role_inside_it() {
    let exchange = Exchange::start(vec![(ME, own_mail()), (SUPPORT, support_mail())]);
    let (_, credential) = signed_in();
    let own = Client::new(
        "a1".into(),
        ME.into(),
        exchange.servers(ME),
        credential.clone(),
    );
    let shared = Client::shared_mailbox(
        "a1b2c3".into(),
        SUPPORT.into(),
        &exchange.servers(ME),
        credential,
    );
    let own_folders = own.with(true, |c| own.folders(c)).unwrap();
    let shared_folders = shared.with(true, |c| shared.folders(c)).unwrap();

    let own_roles: Vec<(&str, Role)> = own_folders
        .iter()
        .map(|f| (f.name.as_str(), f.role))
        .collect();
    assert_eq!(
        own_roles,
        [
            ("Archive", Role::Archive),
            ("Deleted Items", Role::Trash),
            ("Drafts", Role::Drafts),
            ("INBOX", Role::Inbox),
            ("Junk Email", Role::Junk),
            ("Projects", Role::Label),
            ("Projects/2026", Role::Label),
            ("Sent Items", Role::Sent),
        ]
    );
    let shared_roles: Vec<(&str, Option<R>)> = shared_folders
        .iter()
        .map(|f| {
            assert_eq!(f.role, Role::Shared, "{}", f.name);
            let place = f.shared.as_ref().unwrap();
            assert_eq!(
                (place.group.as_str(), place.name.as_str()),
                ("a1b2c3", SUPPORT)
            );
            (f.name.as_str(), place.role)
        })
        .collect();
    let with_role: Vec<(&str, R)> = shared_roles
        .iter()
        .filter_map(|(name, role)| role.map(|role| (*name, role)))
        .collect();
    assert_eq!(
        with_role,
        [
            ("Archive", R::Archive),
            ("Deleted Items", R::Trash),
            ("Drafts", R::Drafts),
            ("INBOX", R::Inbox),
            ("Junk Email", R::Spam),
            ("Sent Items", R::Sent),
        ]
    );
    // Each folder the account's own listing has as a plain folder is one in the shared
    // mailbox too: the user's own, and none of Exchange's folders that hold no mail.
    let own_plain: Vec<&str> = own_folders
        .iter()
        .filter(|f| f.role == Role::Label)
        .map(|f| f.name.as_str())
        .collect();
    let shared_plain: Vec<&str> = shared_roles
        .iter()
        .filter(|(_, role)| role.is_none())
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(own_plain, shared_plain);
    assert_eq!(own_plain, ["Projects", "Projects/2026"]);
    let shared_names: Vec<&str> = shared_roles.iter().map(|(name, _)| *name).collect();
    for name in NOT_MAIL {
        assert!(own_folders.iter().all(|f| f.name != *name), "{name}");
        assert!(!shared_names.contains(name), "{name}");
    }
}

/// Each mailbox leaves out Exchange's folders that hold no mail in its own language: a
/// shared mailbox in German under an English account loses its Kalender, Kontakte… and
/// keeps a folder of its user's named Calendar; the account's own loses its Calendar.
#[test]
fn exchange_a_shared_mailbox_in_another_language_leaves_out_its_own_languages_folders() {
    let exchange = Exchange::start(vec![(ME, own_mail()), (KUNDENDIENST, Vec::new())]);
    let (_, credential) = signed_in();
    let own = Client::new(
        "a1".into(),
        ME.into(),
        exchange.servers(ME),
        credential.clone(),
    );
    let shared = Client::shared_mailbox(
        "d4e5".into(),
        KUNDENDIENST.into(),
        &exchange.servers(ME),
        credential,
    );
    let own_names: Vec<String> = own
        .with(true, |c| own.folders(c))
        .unwrap()
        .into_iter()
        .map(|f| f.name)
        .collect();
    let shared_folders = shared.with(true, |c| shared.folders(c)).unwrap();
    let shared_names: Vec<&str> = shared_folders.iter().map(|f| f.name.as_str()).collect();

    assert_eq!(
        own_names,
        [
            "Archive",
            "Deleted Items",
            "Drafts",
            "INBOX",
            "Junk Email",
            "Projects",
            "Projects/2026",
            "Sent Items",
        ]
    );
    assert_eq!(
        shared_names,
        [
            "Archiv",
            "Calendar",
            "Entw&APw-rfe",
            "Gel&APY-schte Elemente",
            "Gesendete Elemente",
            "INBOX",
            "Junk-E-Mail",
            "Projekte",
        ]
    );
    let roles: Vec<(&str, Option<R>)> = shared_folders
        .iter()
        .map(|f| (f.name.as_str(), f.shared.as_ref().unwrap().role))
        .collect();
    assert!(roles.contains(&("Calendar", None)));
    assert!(roles.contains(&("Gel&APY-schte Elemente", Some(R::Trash))));
}

/// A folder of Exchange's that holds no mail, indexed before such folders were left out,
/// is as a folder deleted on the server: All Mail, search and counts go by the folders
/// listed, so what its index kept shows nowhere.
#[test]
fn exchange_folders_that_hold_no_mail_kept_in_the_index_show_nowhere() {
    let exchange = Exchange::start(vec![(ME, own_mail())]);
    let (_, credential) = signed_in();
    let own = Client::new("a1".into(), ME.into(), exchange.servers(ME), credential);
    let mut calendar = Indexed::default();
    calendar.messages.insert(
        7,
        super::tests::entry("<trip@fabrikam.com>", "t-trip", 1_765_000_000_000, false),
    );
    own.state
        .lock()
        .unwrap()
        .folders
        .insert("Calendar".into(), calendar);

    for view in [View::AllMail, View::Search, View::Starred] {
        let folders = own.with(true, |c| own.view_folders(c, view, None)).unwrap();
        for name in NOT_MAIL {
            assert!(folders.iter().all(|f| f.name != *name), "{view:?}: {name}");
        }
        assert!(
            folders.iter().any(|f| f.name == "Projects/2026"),
            "{view:?}"
        );
    }
    let (rows, _) = own.threads_page(View::AllMail, None, 50, None).unwrap();
    let subjects: Vec<&str> = rows.iter().map(|r| r.subject.as_str()).collect();
    assert_eq!(subjects, ["Lunch on Friday?"]);
    assert!(own.counts(&[label_id("Calendar")]).is_empty());
    let folders = own.with(true, |c| own.folders(c)).unwrap();
    assert!(own.copies_in(&folders, "t-trip").is_empty());
}

/// accounts::imap_connection -> delegated::Delegated -> both imap_mail::Clients, on one
/// Exchange: the shared mailbox's labels and rows come out under its id, carrying SHARED,
/// out of the account's own Inbox; it signs in once, on one connection, and never IDLEs.
#[test]
fn exchange_shared_mailbox_rows_are_its_own_and_out_of_the_accounts_inbox() {
    let exchange = Exchange::start(vec![(ME, own_mail()), (SUPPORT, support_mail())]);
    let account = microsoft_account(&exchange, &[SUPPORT]);
    let team = account.shared_mailboxes[0].id.clone();
    let (tokens, credential) = signed_in();
    let connection = crate::accounts::imap_connection(&account, Some(credential)).unwrap();

    let labels = connection.labels().unwrap();
    let inbox_label = format!("{team};{}", label_id("INBOX"));
    let shared: Vec<&Label> = labels.iter().filter(|l| l.shared.is_some()).collect();
    assert!(
        shared.iter().all(|l| l.id.starts_with(&format!("{team};"))),
        "{:?}",
        shared.iter().map(|l| &l.id).collect::<Vec<_>>()
    );
    assert!(
        shared
            .iter()
            .all(|l| l.shared.as_ref().unwrap().name == SUPPORT),
        "{:?}",
        shared.iter().map(|l| &l.id).collect::<Vec<_>>()
    );
    let at = labels.iter().position(|l| l.id == inbox_label).unwrap();
    assert_eq!(labels[at].shared.as_ref().unwrap().role, Some(R::Inbox));
    // Exchange's folders that hold no mail are labels of neither; the user's own folders
    // are labels of each.
    for name in NOT_MAIL {
        let own = labels.iter().any(|l| l.shared.is_none() && l.name == *name);
        let theirs = shared.iter().any(|l| l.name == *name);
        assert_eq!((own, theirs), (false, false), "{name}");
    }
    for name in ["Projects", "Projects/2026"] {
        let own = labels.iter().any(|l| l.shared.is_none() && l.name == *name);
        let theirs = shared.iter().any(|l| l.name == *name);
        assert_eq!((own, theirs), (true, true), "{name}");
    }

    // The account's Inbox is its own mail alone.
    let (inbox, _) = connection
        .threads_page(View::Inbox, None, 50, None)
        .unwrap();
    let subjects: Vec<&str> = inbox.iter().map(|r| r.subject.as_str()).collect();
    assert_eq!(subjects, ["Lunch on Friday?"]);
    assert!(inbox.iter().all(|r| !r.labels.iter().any(|l| l == SHARED)));

    // The shared mailbox's Inbox, under its own label.
    let (rows, _) = connection
        .threads_page(View::Label(at), Some(&inbox_label), 50, None)
        .unwrap();
    let mut got: Vec<(&str, bool)> = rows
        .iter()
        .map(|r| (r.subject.as_str(), r.unread))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            ("Invoice INV-2207", false),
            ("Order 1042 has not arrived", true)
        ]
    );
    for row in &rows {
        assert!(row.id.starts_with(&format!("{team};")), "{}", row.id);
        assert!(row.labels.iter().any(|l| l == SHARED), "{:?}", row.labels);
        assert!(row.labels.contains(&inbox_label), "{:?}", row.labels);
        assert!(!row.labels.iter().any(|l| l == "INBOX"), "{:?}", row.labels);
        assert!(!View::Inbox.takes(row, None));
    }

    // Signed in as Microsoft documents, once, on one connection that never IDLEd.
    let theirs = exchange.of(SUPPORT);
    assert_eq!(theirs.len(), 1, "{:?}", exchange.seen());
    assert_eq!(
        commands(&theirs[0]),
        [
            "CAPABILITY",
            "AUTHENTICATE XOAUTH2",
            "user=support@contoso.com\x01auth=Bearer EwBIA8l6BAAUbDba3x2OMJElkF7gJ4z\x01\x01",
            "CAPABILITY",
            "LIST \"\" *",
            "NAMESPACE",
            "SELECT \"INBOX\"",
            "FETCH 1:* UID",
            "UID FETCH 3,7 (UID FLAGS INTERNALDATE BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.2048> BODYSTRUCTURE)",
        ]
    );
    assert!(
        exchange
            .seen()
            .iter()
            .all(|s| s.user.as_deref() == Some(ME) || s.user.as_deref() == Some(SUPPORT)),
        "{:?}",
        exchange.seen()
    );
    assert!(tokens.holds(TOKEN));
}

/// Client::keeps_tags on Exchange Online, whose inbox's PERMANENTFLAGS have no `\*`: a
/// client may not make keywords there, so the account keeps no tags, lists none, makes
/// none, and refuses a tag's id in a change. Its `$MDNSent` is no tag either.
#[test]
fn exchange_keeps_no_tags_as_its_permanent_flags_have_no_star() {
    let exchange = Exchange::start(vec![(ME, own_mail())]);
    let (_, credential) = signed_in();
    let own = Client::new("a1".into(), ME.into(), exchange.servers(ME), credential);
    assert!(!own.keeps_tags(), "not known before the inbox was opened");
    let (rows, _) = own.threads_page(View::Inbox, None, 50, None).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(own.state.lock().unwrap().keywords_ok, Some(false));
    assert!(!own.keeps_tags());
    assert!(own.labels().unwrap().iter().all(|l| !l.is_tag()));
    assert!(own.create_tag("Later").is_err());
    let tag = tag_id(&keyword_key(&tag_keyword("Later").unwrap()));
    assert!(own.add_label(&rows[0].id, &tag).is_err());
    assert!(
        exchange
            .of(ME)
            .iter()
            .flat_map(|s| &s.commands)
            .all(|c| !c.contains("STORE")),
        "{:?}",
        exchange.seen()
    );
}
