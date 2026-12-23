//! Tags as IMAP keywords (`Label::is_tag`): the encoding of a tag's name, its id, and,
//! end to end, a client against a scripted server that keeps keywords as Dovecot does (a
//! TLS IMAP server on 127.0.0.1, with the certificate of `testdata/`): `\*` in the inbox's
//! PERMANENTFLAGS, each folder's keywords in its FLAGS, KEYWORD in SEARCH, keywords set and
//! taken off with UID STORE, and with CONDSTORE where a test asks for it.

use std::collections::BTreeMap;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rustls::StreamOwned;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::exchange_tests::{
    FINGERPRINT, Mail, astring, fetched, in_set, mailbox_arg, read_line, search, uid_next,
};
use super::*;

// ---------------------------------------------------------------- the encoding

/// As Thunderbird writes a tag's key (`nsMsgTagService::AddTag`): printable ASCII but
/// `=()[]{}%*"\<>;&` kept, every other byte `=xx`, all in lower case.
#[test]
fn a_tags_name_is_written_as_thunderbird_writes_its_key() {
    for (name, keyword) in [
        ("Work", "work"),
        ("Important", "important"),
        ("Work stuff", "work=20stuff"),
        ("é", "=c3=a9"),
        ("Größe", "gr=c3=b6=c3=9fe"),
        ("snake_case", "snake_case"),
        ("a=b", "a=3db"),
        ("Q3 2026.final-v2!", "q3=202026.final-v2!"),
        ("me@home:#1~$x", "me@home:#1~$x"),
        ("🎉 Party", "=f0=9f=8e=89=20party"),
        ("(x)[y]{z}", "=28x=29=5by=5d=7bz=7d"),
        ("\"q\"%*\\", "=22q=22=25=2a=5c"),
        ("<a>;&", "=3ca=3e=3b=26"),
    ] {
        let written = tag_keyword(name).unwrap();
        assert_eq!(written, keyword, "{name}");
        assert!(is_tag_keyword(&written), "{name}");
        assert_eq!(keyword_key(&written), written, "already its key: {name}");
        assert_eq!(tag_name(&written), name.to_lowercase(), "{name}");
    }
    // Trimmed, as any name.
    assert_eq!(tag_keyword("  Work ").unwrap(), "work");
    // Hex read in either case.
    assert_eq!(tag_name("gr=C3=B6=C3=9Fe"), "größe");
}

/// Past 50 characters written, Thunderbird's hashed key: `&x-moz-` and 32 hex digits of
/// the name's SHA-256, whatever its length.
#[test]
fn a_long_name_is_hashed_as_thunderbird_hashes_it() {
    let fifty = "a".repeat(MADE_KEYWORD_MOST);
    assert_eq!(tag_keyword(&fifty).unwrap(), fifty);
    for name in [
        "a".repeat(MADE_KEYWORD_MOST + 1),
        "日本語のタグ".to_string(),
        "x".repeat(TAG_NAME_MOST),
    ] {
        let written = tag_keyword(&name).unwrap();
        let hex = written.strip_prefix("&x-moz-").unwrap();
        assert_eq!(hex.len(), 32, "{name}");
        assert!(
            hex.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert!(is_tag_keyword(&written), "{name}");
        assert_eq!(tag_keyword(&name).unwrap(), written, "the same each time");
        // Not read back: the name given is kept (`State::tag_names`).
        assert_eq!(tag_name(&written), written);
    }
    // Five such letters still fit (45 bytes written).
    assert_eq!(tag_keyword("日本語のタ").unwrap().len(), 45);
    // The sha256 of "日本語のタグ", its first 16 bytes.
    assert_eq!(
        tag_keyword("日本語のタグ").unwrap(),
        format!(
            "&x-moz-{}",
            Sha256::digest("日本語のタグ".as_bytes())[..16]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    );
}

#[test]
fn a_name_that_cannot_be_a_tag_is_refused() {
    for name in [
        "",
        "   ",
        "$label1",
        "\\Seen",
        "Work/Clients",
        "a\r\nb",
        "tab\there",
        &"x".repeat(TAG_NAME_MOST + 1),
    ] {
        assert!(tag_keyword(name).is_err(), "{name:?}");
    }
    assert_eq!(
        tag_keyword(&"x".repeat(TAG_NAME_MOST + 1))
            .unwrap_err()
            .to_string(),
        "That name is too long for a tag."
    );
    // What mail programs keep for themselves, with its own reason.
    for name in [
        "Junk",
        "old",
        "Forwarded",
        "NonJunk",
        "NotJunk",
        "Redirected",
        "MDNSent",
    ] {
        assert_eq!(
            tag_keyword(name).unwrap_err().to_string(),
            "Mail programs keep that name for their own use: give the tag another.",
            "{name}"
        );
    }
}

#[test]
fn another_clients_keyword_is_its_own_name() {
    assert_eq!(tag_name("todo"), "todo");
    assert_eq!(tag_name("To_do"), "To_do");
    assert_eq!(tag_name("a=b"), "a=b");
    assert_eq!(tag_name("x=4"), "x=4");
    assert_eq!(tag_name("=FF=FE"), "=FF=FE", "not UTF-8");
    assert_eq!(tag_name("=0a"), "=0a", "a control character");
    assert_eq!(tag_name("=20"), "=20", "nothing but a space");
}

#[test]
fn keywords_that_are_not_tags_are_passed_over() {
    for keyword in [
        "$Junk",
        "$label1",
        "$Forwarded",
        "$MDNSent",
        "Junk",
        "NonJunk",
        "notjunk",
        "FORWARDED",
        "Redirected",
        "MDNSent",
        "Old",
        "\\Seen",
        "",
        "a(b",
        "a]b",
        "a\"b",
        "a b",
        "a%b",
        "a*b",
        "a{b",
        "ä",
    ] {
        assert!(!is_tag_keyword(keyword), "{keyword:?}");
    }
    assert!(!is_tag_keyword(&"a".repeat(KEYWORD_MOST + 1)));
    for keyword in [
        "Work",
        "todo",
        "To_do",
        "gr=c3=b6=c3=9fe",
        "&x-moz-0123456789abcdef0123456789abcdef",
        "a.b-c",
        "junkmail",
    ] {
        assert!(is_tag_keyword(keyword), "{keyword}");
    }
}

#[test]
fn a_messages_tags_are_its_keywords_by_key() {
    use ::imap::types::Flag;
    let flags = [
        Flag::Seen,
        Flag::Flagged,
        Flag::Custom("Work".into()),
        Flag::Custom("work".into()),
        Flag::Custom("$Junk".into()),
        Flag::Custom("NonJunk".into()),
        Flag::Custom("To_do".into()),
    ];
    assert_eq!(keywords_of(&flags), ["to_do", "work"]);
    let many: Vec<Flag> = (0..100)
        .map(|n| Flag::Custom(format!("t{n:03}").into()))
        .collect();
    assert_eq!(keywords_of(&many).len(), KEYWORDS_A_MESSAGE);
}

#[test]
fn a_tags_id_is_parsed_strictly() {
    let key = keyword_key("Gr=C3=B6=C3=9Fe");
    assert_eq!(key, "gr=c3=b6=c3=9fe");
    let id = tag_id(&key);
    assert!(id.starts_with('k'));
    assert_eq!(tag_of_label(&id).unwrap(), key);
    // Not a folder's id, and never one.
    assert!(folder_of_label(&id).is_err());
    assert!(tag_of_label(&label_id("Work")).is_err());
    for hostile in [
        "",
        "k",
        "INBOX",
        "kzz",
        "k7",
        // Upper case: the same keyword has one id.
        &tag_id("Work"),
        &format!("K{}", &tag_id("work")[1..]),
        &id.to_uppercase(),
        // A keyword no tag is: a system flag, `$`, a space, a line break, a bracket.
        &tag_id("\\seen"),
        &tag_id("$junk"),
        &tag_id("nonjunk"),
        &tag_id("a b"),
        &tag_id("a\r\nb"),
        &tag_id("a)b"),
        &tag_id(&"a".repeat(KEYWORD_MOST + 1)),
    ] {
        assert!(tag_of_label(hostile).is_err(), "{hostile:?}");
    }
}

#[test]
fn a_rows_tags_are_among_its_labels_from_its_own_folders_alone() {
    let inbox = Folder::own("INBOX", Role::Inbox);
    let mut tagged = super::tests::entry("<a@x>", "t1", 10, true);
    tagged.keywords = vec!["work".into()];
    let mut other = super::tests::entry("<b@x>", "t1", 20, false);
    other.keywords = vec!["to_do".into(), "work".into()];
    let row = summary("t1", &[(&inbox, &tagged), (&inbox, &other)], false);
    assert_eq!(
        row.labels,
        ["INBOX", &tag_id("work"), &tag_id("to_do"), "UNREAD"]
    );
    assert_eq!(row.message_labels[0], ["INBOX", &tag_id("work")]);
    assert!(View::Label(0).takes(&row, Some(&tag_id("work"))));
    // A shared mailbox's copy carries no tag.
    let shared = Folder {
        shared: Some(Shared {
            group: "g".into(),
            name: "team@example.com".into(),
            role: None,
        }),
        ..Folder::own("Team", Role::Shared)
    };
    let row = summary("t1", &[(&shared, &tagged)], false);
    assert!(!row.labels.contains(&tag_id("work")), "{:?}", row.labels);
}

#[test]
fn tags_list_after_folders() {
    let mut labels = vec![
        Label::tag(tag_id("alpha"), "alpha"),
        Label::new(label_id("Zed"), "Zed"),
        Label::tag(tag_id("beta"), "Beta"),
        Label::new(label_id("Archive 2020"), "Archive 2020"),
    ];
    crate::listing::sort_labels(&mut labels);
    let names: Vec<&str> = labels.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, ["Archive 2020", "Zed", "alpha", "Beta"]);
}

#[test]
fn a_label_kept_before_kinds_is_a_folder_and_a_tag_says_so() {
    let old: Label = serde_json::from_str(r#"{"id":"f576f726b","name":"Work"}"#).unwrap();
    assert!(!old.is_tag());
    assert!(!serde_json::to_string(&old).unwrap().contains("kind"));
    let tag = Label::tag("k776f726b", "work");
    let json = serde_json::to_string(&tag).unwrap();
    assert!(json.contains(r#""kind":"tag""#), "{json}");
    let back: Label = serde_json::from_str(&json).unwrap();
    assert!(back.is_tag());
}

#[test]
fn an_index_kept_before_keywords_still_loads_and_reads_them_once() {
    let json = r#"{"uid_validity":7,"uid_next":3,"oldest":1,"complete":true,"messages":{}}"#;
    let known: Indexed = serde_json::from_str(json).unwrap();
    assert!(!known.keywords_read);
    let entry = super::tests::entry("<a@x>", "t1", 1, true);
    let json = serde_json::to_string(&entry).unwrap();
    assert!(!json.contains("keywords"), "nothing kept for none: {json}");
}

// ---------------------------------------------------------------- the server

/// What the scripted server lets a test change.
#[derive(Clone)]
struct Setup {
    /// `\*` in PERMANENTFLAGS: a client may make keywords.
    may_create: bool,
    /// CONDSTORE: HIGHESTMODSEQ on SELECT, and FETCH's CHANGEDSINCE.
    condstore: bool,
    /// The most keywords a folder keeps (Dovecot's maildir: 26): a STORE of one more is
    /// refused with NO.
    keywords_most: Option<usize>,
}

impl Default for Setup {
    fn default() -> Self {
        Setup {
            may_create: true,
            condstore: false,
            keywords_most: None,
        }
    }
}

/// The folders it has, as Dovecot lists them with SPECIAL-USE.
const DOVE_FOLDERS: &[(&str, &str)] = &[
    ("\\HasNoChildren \\Archive", "Archive"),
    ("\\HasNoChildren \\Drafts", "Drafts"),
    ("\\HasNoChildren", "INBOX"),
    ("\\HasNoChildren \\Junk", "Junk"),
    ("\\HasNoChildren \\Sent", "Sent"),
    ("\\HasNoChildren \\Trash", "Trash"),
    ("\\HasNoChildren", "Work"),
];

/// A scripted IMAP server that keeps keywords. Any user signs in with LOGIN.
struct Dove {
    port: u16,
    setup: Setup,
    folders: Mutex<BTreeMap<String, Vec<Mail>>>,
    /// The last MODSEQ given.
    mod_seq: Mutex<u64>,
    /// Every command, in order, from every connection.
    commands: Mutex<Vec<String>>,
    stop: AtomicBool,
}

/// The server, stopped when dropped.
struct DoveRunning(Arc<Dove>);

impl std::ops::Deref for DoveRunning {
    type Target = Dove;
    fn deref(&self) -> &Dove {
        &self.0
    }
}

impl Drop for DoveRunning {
    fn drop(&mut self) {
        self.0.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.0.port));
    }
}

impl Dove {
    fn start(setup: Setup, mail: Vec<(&str, Vec<Mail>)>) -> DoveRunning {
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
        let mut folders: BTreeMap<String, Vec<Mail>> = DOVE_FOLDERS
            .iter()
            .map(|(_, name)| (name.to_string(), Vec::new()))
            .collect();
        for (folder, mail) in mail {
            folders.insert(folder.to_string(), mail);
        }
        let dove = Arc::new(Dove {
            port: listener.local_addr().unwrap().port(),
            setup,
            folders: Mutex::new(folders),
            mod_seq: Mutex::new(10),
            commands: Mutex::default(),
            stop: AtomicBool::new(false),
        });
        let serving = dove.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                if serving.stop.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(tcp) = tcp else { return };
                let (dove, config) = (serving.clone(), config.clone());
                std::thread::spawn(move || dove.serve(tcp, config));
            }
        });
        DoveRunning(dove)
    }

    fn client(&self) -> Client {
        let servers = Servers {
            username: "ana@example.com".into(),
            imap: crate::servers::Server::new("127.0.0.1", self.port, Security::Tls)
                .trusting(FINGERPRINT),
            smtp: crate::servers::Server::new("127.0.0.1", 1, Security::StartTls),
        };
        Client::new(
            "a1".into(),
            "ana@example.com".into(),
            servers,
            Credential::Password("pass".into()),
        )
    }

    /// The commands sent since the last call.
    fn take_commands(&self) -> Vec<String> {
        std::mem::take(&mut *self.commands.lock().unwrap())
    }

    /// A message's keywords now.
    fn keywords(&self, folder: &str, uid: u32) -> Vec<String> {
        self.folders.lock().unwrap()[folder]
            .iter()
            .find(|m| m.uid == uid)
            .map(|m| m.keywords.clone())
            .unwrap_or_default()
    }

    /// Another client sets (or takes off) a keyword: its MODSEQ moves on.
    fn set_keyword(&self, folder: &str, uid: u32, keyword: &str, on: bool) {
        let mut folders = self.folders.lock().unwrap();
        let mut mod_seq = self.mod_seq.lock().unwrap();
        let mail = folders.get_mut(folder).unwrap();
        let m = mail.iter_mut().find(|m| m.uid == uid).unwrap();
        m.keywords.retain(|k| !k.eq_ignore_ascii_case(keyword));
        if on {
            m.keywords.push(keyword.to_string());
        }
        *mod_seq += 1;
        m.mod_seq = *mod_seq;
    }

    fn serve(&self, tcp: TcpStream, config: Arc<rustls::ServerConfig>) {
        let mut tls = StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), tcp);
        if tls
            .write_all(b"* OK Dovecot ready.\r\n")
            .and_then(|()| tls.flush())
            .is_err()
        {
            return;
        }
        let mut stream = BufReader::new(tls);
        let mut selected: Option<String> = None;
        while let Some(line) = read_line(&mut stream) {
            let (tag, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            let (tag, rest) = (tag.to_string(), rest.to_string());
            let reply = self.answer(&mut selected, &tag, &rest);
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

    fn capabilities(&self) -> String {
        let condstore = if self.setup.condstore {
            " CONDSTORE ENABLE"
        } else {
            ""
        };
        format!("* CAPABILITY IMAP4rev1 LITERAL+ UIDPLUS{condstore}\r\n")
    }

    fn answer(&self, selected: &mut Option<String>, tag: &str, rest: &str) -> String {
        let (verb, args) = rest.split_once(' ').unwrap_or((rest, ""));
        let verb = verb.to_ascii_uppercase();
        if verb != "LOGIN" {
            self.commands.lock().unwrap().push(rest.to_string());
        }
        match verb.as_str() {
            "CAPABILITY" => format!("{}{tag} OK done.\r\n", self.capabilities()),
            "LOGIN" => format!("{tag} OK Logged in.\r\n"),
            "NOOP" | "ENABLE" | "ID" => format!("{tag} OK done.\r\n"),
            "LOGOUT" => format!("* BYE Logging out\r\n{tag} OK done.\r\n"),
            "LIST" => {
                let (_, pattern) = mailbox_arg(args);
                let (pattern, _) = mailbox_arg(pattern);
                if pattern.is_empty() {
                    return format!("* LIST (\\Noselect) \"/\" \"\"\r\n{tag} OK done.\r\n");
                }
                let mut out = String::new();
                for (attributes, name) in DOVE_FOLDERS {
                    out.push_str(&format!(
                        "* LIST ({attributes}) \"/\" {}\r\n",
                        astring(name)
                    ));
                }
                out + &format!("{tag} OK done.\r\n")
            }
            "SELECT" | "EXAMINE" => {
                let (folder, _) = mailbox_arg(args);
                let folders = self.folders.lock().unwrap();
                let Some(mail) = folders.get(&folder) else {
                    return format!("{tag} NO Mailbox doesn't exist.\r\n");
                };
                let mut keywords: Vec<&str> = Vec::new();
                for keyword in mail.iter().flat_map(|m| &m.keywords) {
                    if !keywords.iter().any(|k| k.eq_ignore_ascii_case(keyword)) {
                        keywords.push(keyword);
                    }
                }
                let system = "\\Answered \\Flagged \\Deleted \\Seen \\Draft";
                let flags = [system].into_iter().chain(keywords).collect::<Vec<_>>();
                let star = if self.setup.may_create { " \\*" } else { "" };
                let mut out = format!(
                    "* FLAGS ({})\r\n* OK [PERMANENTFLAGS ({}{star})] Flags permitted.\r\n\
                     * {} EXISTS\r\n* 0 RECENT\r\n\
                     * OK [UIDVALIDITY {}] UIDs valid\r\n* OK [UIDNEXT {}] Predicted next UID\r\n",
                    flags.join(" "),
                    flags.join(" "),
                    mail.len(),
                    500 + DOVE_FOLDERS.iter().position(|(_, n)| *n == folder).unwrap() as u32,
                    uid_next(mail),
                );
                if self.setup.condstore {
                    let highest = mail.iter().map(|m| m.mod_seq).max().unwrap_or(1);
                    out.push_str(&format!("* OK [HIGHESTMODSEQ {highest}] Highest\r\n"));
                }
                *selected = Some(folder);
                out + &format!("{tag} OK [READ-WRITE] Select completed.\r\n")
            }
            "STATUS" => {
                let (folder, _) = mailbox_arg(args);
                let folders = self.folders.lock().unwrap();
                let Some(mail) = folders.get(&folder) else {
                    return format!("{tag} NO Mailbox doesn't exist.\r\n");
                };
                format!(
                    "* STATUS {} (MESSAGES {} UNSEEN {} UIDNEXT {})\r\n{tag} OK done.\r\n",
                    astring(&folder),
                    mail.len(),
                    mail.iter().filter(|m| !m.seen).count(),
                    uid_next(mail)
                )
            }
            "UNSELECT" | "CLOSE" => {
                *selected = None;
                format!("{tag} OK done.\r\n")
            }
            "EXPUNGE" => match selected.clone() {
                Some(folder) => self.expunge(&folder, tag),
                None => format!("{tag} BAD No mailbox selected.\r\n"),
            },
            // By sequence number: the UIDs of the newest (`newest_uids`).
            "FETCH" => {
                let Some(folder) = selected.clone() else {
                    return format!("{tag} BAD No mailbox selected.\r\n");
                };
                let folders = self.folders.lock().unwrap();
                let mail = &folders[&folder];
                let (set, items) = args.split_once(' ').unwrap_or((args, ""));
                let mut out = String::new();
                for (at, m) in mail.iter().enumerate() {
                    if in_set(at as u32 + 1, set, mail.len() as u32) {
                        out.push_str(&fetched(at + 1, m, items, false));
                    }
                }
                out + &format!("{tag} OK Fetch completed.\r\n")
            }
            "UID" => {
                let Some(folder) = selected.clone() else {
                    return format!("{tag} BAD No mailbox selected.\r\n");
                };
                let (what, args) = args.split_once(' ').unwrap_or((args, ""));
                match what.to_ascii_uppercase().as_str() {
                    "SEARCH" => {
                        let folders = self.folders.lock().unwrap();
                        let criteria = args.strip_prefix("CHARSET UTF-8 ").unwrap_or(args);
                        let found: String = search(&folders[&folder], criteria)
                            .into_iter()
                            .map(|(_, m)| format!(" {}", m.uid))
                            .collect();
                        format!("* SEARCH{found}\r\n{tag} OK Search completed.\r\n")
                    }
                    "FETCH" => self.fetch(&folder, tag, args),
                    "STORE" => self.store(&folder, tag, args),
                    "COPY" => self.copy(&folder, tag, args),
                    "EXPUNGE" => self.expunge(&folder, tag),
                    _ => format!("{tag} BAD Unknown command.\r\n"),
                }
            }
            _ => {
                eprintln!("dove: unknown command {rest}");
                format!("{tag} BAD Unknown command.\r\n")
            }
        }
    }

    /// UID FETCH, with `(CHANGEDSINCE n)` after the items where CONDSTORE is on.
    fn fetch(&self, folder: &str, tag: &str, args: &str) -> String {
        let folders = self.folders.lock().unwrap();
        let mail = &folders[folder];
        let (set, items) = args.split_once(' ').unwrap_or((args, ""));
        let (items, since) = match items.split_once(" (CHANGEDSINCE ") {
            Some((items, since)) => {
                let since: u64 = since.trim_end_matches([')', ' ']).parse().unwrap();
                (
                    format!("{} MODSEQ)", items.trim_end_matches(')')),
                    Some(since),
                )
            }
            None => (items.to_string(), None),
        };
        let largest = uid_next(mail) - 1;
        let mut out = String::new();
        for (at, m) in mail.iter().enumerate() {
            if in_set(m.uid, set, largest) && since.is_none_or(|since| m.mod_seq > since) {
                out.push_str(&fetched(at + 1, m, &items, true));
            }
        }
        out + &format!("{tag} OK Fetch completed.\r\n")
    }

    /// UID COPY `set` `folder`: each copy with a UID of its own there.
    fn copy(&self, folder: &str, tag: &str, args: &str) -> String {
        let (set, to) = args.split_once(' ').unwrap_or((args, ""));
        let (to, _) = mailbox_arg(to);
        let mut folders = self.folders.lock().unwrap();
        let largest = uid_next(&folders[folder]) - 1;
        let copies: Vec<Mail> = folders[folder]
            .iter()
            .filter(|m| in_set(m.uid, set, largest))
            .cloned()
            .collect();
        let Some(target) = folders.get_mut(&to) else {
            return format!("{tag} NO [TRYCREATE] Mailbox doesn't exist.\r\n");
        };
        for mut copy in copies {
            copy.uid = uid_next(target);
            target.push(copy);
        }
        format!("{tag} OK Copy completed.\r\n")
    }

    /// EXPUNGE: the messages marked \Deleted (kept among their keywords here) go.
    fn expunge(&self, folder: &str, tag: &str) -> String {
        let mut folders = self.folders.lock().unwrap();
        let mail = folders.get_mut(folder).unwrap();
        let mut out = String::new();
        while let Some(at) = mail
            .iter()
            .position(|m| m.keywords.iter().any(|k| k == "\\Deleted"))
        {
            mail.remove(at);
            out.push_str(&format!("* {} EXPUNGE\r\n", at + 1));
        }
        out + &format!("{tag} OK Expunge completed.\r\n")
    }

    /// UID STORE `set` `+FLAGS.SILENT (...)` or `-FLAGS.SILENT (...)`: keywords and \Seen.
    fn store(&self, folder: &str, tag: &str, args: &str) -> String {
        let mut parts = args.splitn(3, ' ');
        let (set, what, list) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        let on = what.starts_with('+');
        let flags: Vec<&str> = list.trim_matches(['(', ')']).split_whitespace().collect();
        let mut folders = self.folders.lock().unwrap();
        let mut mod_seq = self.mod_seq.lock().unwrap();
        let mail = folders.get_mut(folder).unwrap();
        if on && let Some(most) = self.setup.keywords_most {
            let mut known: Vec<String> = mail
                .iter()
                .flat_map(|m| &m.keywords)
                .map(|k| k.to_ascii_lowercase())
                .collect();
            known.extend(
                flags
                    .iter()
                    .filter(|f| !f.starts_with('\\'))
                    .map(|f| f.to_ascii_lowercase()),
            );
            known.sort();
            known.dedup();
            if known.len() > most {
                return format!("{tag} NO Too many keywords in mailbox ({most} max).\r\n");
            }
        }
        let largest = uid_next(mail) - 1;
        for m in mail.iter_mut().filter(|m| in_set(m.uid, set, largest)) {
            for flag in &flags {
                if flag.eq_ignore_ascii_case("\\Seen") {
                    m.seen = on;
                    continue;
                }
                m.keywords.retain(|k| !k.eq_ignore_ascii_case(flag));
                if on {
                    m.keywords.push(flag.to_string());
                }
            }
            *mod_seq += 1;
            m.mod_seq = *mod_seq;
        }
        format!("{tag} OK Store completed.\r\n")
    }
}

/// A message `uid` with these keywords; `n` tells its Message-ID and subject apart.
fn mail(uid: u32, subject: &str, keywords: &[&str]) -> Mail {
    let mut m = Mail::new(
        uid,
        true,
        "Bea <bea@example.org>",
        "ana@example.com",
        subject,
        "Hello.",
    );
    m.keywords = keywords.iter().map(|k| k.to_string()).collect();
    m
}

/// The account's mail: three messages in the inbox, one archived, one in Work and one
/// in Trash, some with tags, one with keywords that are no tags.
fn mailbox() -> Vec<(&'static str, Vec<Mail>)> {
    vec![
        (
            "INBOX",
            vec![
                mail(1, "Plans", &["Work"]),
                mail(2, "Party", &["to=20do", "$Junk", "NonJunk"]),
                mail(3, "News", &[]),
            ],
        ),
        ("Archive", vec![mail(4, "Old plans", &["work"])]),
        ("Work", vec![mail(5, "Budget", &["gr=c3=b6=c3=9fe"])]),
        ("Trash", vec![mail(6, "Binned", &["Work"])]),
    ]
}

/// The inbox's rows, by subject.
fn inbox(client: &Client) -> BTreeMap<String, Summary> {
    let (rows, _) = client.threads_page(View::Inbox, None, 50, None).unwrap();
    rows.into_iter().map(|r| (r.subject.clone(), r)).collect()
}

fn tag_of(name: &str) -> String {
    tag_id(&keyword_key(&tag_keyword(name).unwrap()))
}

// ---------------------------------------------------------------- end to end

/// Client::keeps_tags and labels: the inbox's PERMANENTFLAGS have `\*`, so the account keeps
/// tags; its folders list first, then its tags from the folders' FLAGS and its messages
/// (never `$Junk` or `NonJunk`), and a row carries its message's tags.
#[test]
fn keywords_are_tags_listed_after_folders_and_on_rows() {
    let dove = Dove::start(Setup::default(), mailbox());
    let client = dove.client();
    assert!(
        !client.keeps_tags(),
        "not known before the inbox was opened"
    );
    let rows = inbox(&client);
    assert!(client.keeps_tags());

    assert!(rows["Plans"].labels.contains(&tag_of("Work")));
    assert!(rows["Party"].labels.contains(&tag_of("To do")));
    assert!(
        rows["Party"]
            .labels
            .iter()
            .all(|l| !l.starts_with('k') || *l == tag_of("To do")),
        "{:?}",
        rows["Party"].labels
    );
    assert!(!rows["News"].labels.iter().any(|l| l.starts_with('k')));

    let labels = client.labels().unwrap();
    let listed: Vec<(&str, bool)> = labels
        .iter()
        .map(|l| (l.name.as_str(), l.is_tag()))
        .collect();
    // Another client's names as their keywords say: Thunderbird's in lower case.
    assert_eq!(listed, [("Work", false), ("to do", true), ("Work", true)]);
    let work = labels
        .iter()
        .find(|l| l.is_tag() && l.name == "Work")
        .unwrap();
    assert_eq!(work.id, tag_of("work"));

    // Others' tags are found as their folders are looked at.
    client.threads_page(View::Done, None, 50, None).unwrap();
    let (_, _) = client
        .threads_page(View::Label(0), Some(&label_id("Work")), 50, None)
        .unwrap();
    let names: Vec<String> = client
        .labels()
        .unwrap()
        .into_iter()
        .filter(|l| l.is_tag())
        .map(|l| l.name)
        .collect();
    assert_eq!(names, ["größe", "to do", "Work"]);
}

/// Client::relabel with tags: a STORE of the keyword on every copy, nothing copied or
/// moved, and the last tag off leaves the message where it is (not in Archive).
#[test]
fn tagging_stores_a_keyword_and_moves_nothing() {
    let dove = Dove::start(Setup::default(), mailbox());
    let client = dove.client();
    let rows = inbox(&client);
    let later = client.create_tag("Later on").unwrap();
    assert!(later.is_tag());
    assert_eq!(
        later.name, "Later on",
        "as it was typed, not as its keyword reads"
    );
    assert_eq!(later.id, tag_of("Later on"));
    // The same tag in another case is that tag, with its name; one the account has from
    // another client keeps the name it has.
    assert_eq!(client.create_tag("later ON").unwrap().name, "Later on");
    let work = client.create_tag("WORK").unwrap();
    assert_eq!((work.id, work.name), (tag_of("Work"), "Work".to_string()));
    // Listed before any message has it, and nothing was sent for it.
    assert!(client.labels().unwrap().iter().any(|l| l.id == later.id));
    dove.take_commands();

    let news = &rows["News"].id;
    client
        .relabel(news, &[&later.id, &tag_of("Work")], &[])
        .unwrap();
    let sent = dove.take_commands();
    assert!(
        sent.iter()
            .any(|c| c == "UID STORE 3 +FLAGS.SILENT (later=20on Work)"),
        "{sent:?}"
    );
    assert!(
        !sent
            .iter()
            .any(|c| c.contains("COPY") || c.contains("MOVE")),
        "{sent:?}"
    );
    assert_eq!(dove.keywords("INBOX", 3), ["later=20on", "Work"]);
    let row = &inbox(&client)["News"];
    assert!(row.labels.contains(&later.id), "{:?}", row.labels);
    assert!(row.labels.contains(&tag_of("Work")), "{:?}", row.labels);

    // Every tag off, the inbox off too: that is Done, as before; tags alone move nothing.
    client
        .relabel(news, &[], &[&later.id, &tag_of("Work")])
        .unwrap();
    let sent = dove.take_commands();
    assert!(
        sent.iter()
            .any(|c| c == "UID STORE 3 -FLAGS.SILENT (later=20on Work)"),
        "{sent:?}"
    );
    assert!(
        !sent
            .iter()
            .any(|c| c.contains("COPY") || c.contains("MOVE") || c.contains("Deleted")),
        "{sent:?}"
    );
    assert!(dove.keywords("INBOX", 3).is_empty());
    assert!(inbox(&client).contains_key("News"));

    // A tag with a folder: the folder's change goes as it always did, the tag beside it.
    client
        .relabel(news, &[&later.id, &label_id("Work")], &["INBOX"])
        .unwrap();
    let sent = dove.take_commands();
    assert!(
        sent.iter()
            .any(|c| c.contains("+FLAGS.SILENT (later=20on)")),
        "{sent:?}"
    );
    assert!(sent.iter().any(|c| c.contains("\"Work\"")), "{sent:?}");
}

/// Client::threads_page for a tag: the first page searches every folder Starred looks in
/// for the keyword (never Trash, Junk or Drafts), and lists each message with it wherever
/// it is; the counts come from the index.
#[test]
fn a_tags_mailbox_searches_each_folder_and_lists_its_messages_where_they_are() {
    let dove = Dove::start(Setup::default(), mailbox());
    let client = dove.client();
    inbox(&client);
    dove.take_commands();
    let work = tag_of("Work");
    let (rows, _) = client
        .threads_page(View::Label(0), Some(&work), 50, None)
        .unwrap();
    let mut subjects: Vec<&str> = rows.iter().map(|r| r.subject.as_str()).collect();
    subjects.sort_unstable();
    assert_eq!(subjects, ["Old plans", "Plans"]);
    assert!(rows.iter().all(|r| View::Label(0).takes(r, Some(&work))));
    let sent = dove.take_commands();
    let searched: Vec<&String> = sent.iter().filter(|c| c.contains("KEYWORD Work")).collect();
    // Sent is empty, so opened and not searched.
    assert_eq!(searched.len(), 3, "INBOX, Archive, Work: {sent:?}");
    for folder in ["INBOX", "Archive", "Sent", "Work"] {
        assert!(
            sent.iter().any(|c| c == &format!("SELECT \"{folder}\"")),
            "{sent:?}"
        );
    }
    for folder in ["Trash", "Junk", "Drafts"] {
        assert!(
            !sent.iter().any(|c| c == &format!("SELECT \"{folder}\"")),
            "{sent:?}"
        );
    }
    let counts = client.counts(std::slice::from_ref(&work));
    assert_eq!(counts[&work], (0, 2));

    // Taken off elsewhere: the next first page finds it gone.
    dove.set_keyword("Archive", 4, "work", false);
    let (rows, _) = client
        .threads_page(View::Label(0), Some(&work), 50, None)
        .unwrap();
    let subjects: Vec<&str> = rows.iter().map(|r| r.subject.as_str()).collect();
    assert_eq!(subjects, ["Plans"]);
}

/// Client::search: `label:` and `in:` with a tag's name search for its keyword in every
/// folder a search looks in, not in a folder by that name; a folder's name still wins.
#[test]
fn a_search_for_a_tag_asks_for_its_keyword() {
    let dove = Dove::start(Setup::default(), mailbox());
    let client = dove.client();
    inbox(&client);
    client.labels().unwrap();
    dove.take_commands();
    let (rows, _) = client
        .threads_page(View::Search, Some("label:\"to do\""), 50, None)
        .unwrap();
    let subjects: Vec<&str> = rows.iter().map(|r| r.subject.as_str()).collect();
    assert_eq!(subjects, ["Party"]);
    let sent = dove.take_commands();
    assert!(
        sent.iter().any(|c| c.ends_with("KEYWORD to=20do")),
        "{sent:?}"
    );
    // "Work" is a folder too: the folder is searched, as before.
    client
        .threads_page(View::Search, Some("in:work"), 50, None)
        .unwrap();
    let sent = dove.take_commands();
    assert!(!sent.iter().any(|c| c.contains("KEYWORD")), "{sent:?}");
}

/// Client::rename_label and delete_label with a tag's id: per folder a search for the
/// keyword and STOREs, the folders left alone, the old tag never listed again.
#[test]
fn a_tag_renamed_or_deleted_changes_every_message_with_it() {
    let dove = Dove::start(Setup::default(), mailbox());
    let client = dove.client();
    inbox(&client);
    client.threads_page(View::Done, None, 50, None).unwrap();
    dove.take_commands();

    client.rename_label(&tag_of("Work"), "Job").unwrap();
    let sent = dove.take_commands();
    assert!(
        sent.iter().any(|c| c == "UID STORE 1 +FLAGS.SILENT (job)"),
        "{sent:?}"
    );
    assert!(
        sent.iter().any(|c| c == "UID STORE 1 -FLAGS.SILENT (Work)"),
        "{sent:?}"
    );
    assert!(!sent.iter().any(|c| c.starts_with("RENAME")), "{sent:?}");
    // Every folder of the account's own, Trash too.
    assert_eq!(dove.keywords("Trash", 6), ["job"]);
    assert_eq!(dove.keywords("Archive", 4), ["job"]);
    let tags: Vec<String> = client
        .labels()
        .unwrap()
        .into_iter()
        .filter(|l| l.is_tag())
        .map(|l| l.name)
        .collect();
    assert!(tags.contains(&"Job".to_string()), "{tags:?}");
    assert!(!tags.contains(&"Work".to_string()), "{tags:?}");
    assert!(inbox(&client)["Plans"].labels.contains(&tag_of("Job")));

    // Only its case: named so here, nothing sent.
    client.rename_label(&tag_of("Job"), "JOB").unwrap();
    assert!(dove.take_commands().iter().all(|c| !c.contains("STORE")));
    assert!(
        client
            .labels()
            .unwrap()
            .iter()
            .any(|l| l.is_tag() && l.name == "JOB")
    );

    client.delete_label(&tag_of("Job")).unwrap();
    assert!(dove.keywords("INBOX", 1).is_empty());
    assert!(dove.keywords("Trash", 6).is_empty());
    assert!(
        client
            .labels()
            .unwrap()
            .iter()
            .all(|l| l.id != tag_of("Job"))
    );
    assert!(
        !inbox(&client)["Plans"]
            .labels
            .iter()
            .any(|l| l.starts_with('k'))
    );
    // The folder by that name is still there.
    assert!(client.labels().unwrap().iter().any(|l| l.name == "Work"));
}

/// With CONDSTORE: a keyword another client sets comes with the next look's CHANGEDSINCE,
/// and an index kept before keywords were read reads every flag once.
#[test]
fn a_keyword_set_elsewhere_comes_with_changedsince() {
    let dove = Dove::start(
        Setup {
            condstore: true,
            ..Setup::default()
        },
        mailbox(),
    );
    let client = dove.client();
    let rows = inbox(&client);
    assert!(!rows["News"].labels.contains(&tag_of("Work")));
    dove.take_commands();
    dove.set_keyword("INBOX", 3, "Work", true);
    let rows = inbox(&client);
    assert!(
        rows["News"].labels.contains(&tag_of("Work")),
        "{:?}",
        rows["News"].labels
    );
    let sent = dove.take_commands();
    assert!(
        sent.iter().any(|c| c.contains("(CHANGEDSINCE ")),
        "{sent:?}"
    );

    // Kept by a version that read no keywords: nothing moved, yet its flags are read once.
    {
        let mut state = client.state.lock().unwrap();
        let known = state.folders.get_mut("INBOX").unwrap();
        known.keywords_read = false;
        for entry in known.messages.values_mut() {
            entry.keywords.clear();
        }
    }
    let rows = inbox(&client);
    assert!(
        rows["Plans"].labels.contains(&tag_of("Work")),
        "{:?}",
        rows["Plans"].labels
    );
    let sent = dove.take_commands();
    assert!(
        sent.iter().any(|c| c == "UID FETCH 1:* (UID FLAGS)"),
        "{sent:?}"
    );
    assert!(client.state.lock().unwrap().folders["INBOX"].keywords_read);
    // Once only.
    inbox(&client);
    assert!(
        !dove
            .take_commands()
            .iter()
            .any(|c| c == "UID FETCH 1:* (UID FLAGS)")
    );
}

/// A server that keeps no more keywords in a folder (Dovecot's maildir: 26) refuses the
/// STORE: its words are the error, and nothing is tried again.
#[test]
fn a_keyword_the_server_refuses_says_what_it_said() {
    let dove = Dove::start(
        Setup {
            keywords_most: Some(2),
            ..Setup::default()
        },
        mailbox(),
    );
    let client = dove.client();
    let rows = inbox(&client);
    dove.take_commands();
    let error = client
        .add_label(&rows["News"].id, &tag_of("Third"))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The mail server did not take the tag. It said: \"Too many keywords in mailbox (2 max).\""
    );
    let stores = dove
        .take_commands()
        .into_iter()
        .filter(|c| c.contains("STORE"))
        .count();
    assert_eq!(stores, 1);
    assert!(dove.keywords("INBOX", 3).is_empty());
}

/// Without `\*` in the inbox's PERMANENTFLAGS, keywords are read (another client's tags
/// show on rows) but the account keeps no tags: none listed, none made.
#[test]
fn a_server_without_star_keeps_no_tags() {
    let dove = Dove::start(
        Setup {
            may_create: false,
            ..Setup::default()
        },
        mailbox(),
    );
    let client = dove.client();
    inbox(&client);
    assert!(!client.keeps_tags());
    assert!(client.labels().unwrap().iter().all(|l| !l.is_tag()));
    assert!(client.create_tag("Later").is_err());
    // Another client's keywords are read, yet no row carries a tag the account does not
    // list, and none is renamed or deleted.
    let rows = inbox(&client);
    assert!(
        rows.values()
            .flat_map(|r| r.labels.iter().chain(r.message_labels.iter().flatten()))
            .all(|l| tag_of_label(l).is_err())
    );
    assert!(client.delete_label(&tag_of("Work")).is_err());
    assert!(client.rename_label(&tag_of("Work"), "Job").is_err());
    assert_eq!(dove.keywords("INBOX", 1), ["Work"]);
}

/// Against a real Dovecot, when asked for (`cargo test -- --ignored live`), as
/// docs/testing.md sets it up: IMAP on localhost:10993 (or `NIMBRA_TEST_IMAP_PORT`), any user
/// with password "pass", its CA in NIMBRA_TEST_CA. Dovecot keeps maildir keywords and says
/// `\*` in PERMANENTFLAGS.
mod live {
    use super::*;
    use crate::servers::Server;

    fn client(user: &str) -> Client {
        let port = std::env::var("NIMBRA_TEST_IMAP_PORT")
            .ok()
            .and_then(|port| port.parse().ok())
            .unwrap_or(10993);
        let servers = Servers {
            username: user.to_string(),
            imap: Server::new("localhost", port, Security::Tls),
            smtp: Server::new("localhost", 10587, Security::StartTls),
        };
        Client::new(
            "acct".into(),
            user.to_string(),
            servers,
            Credential::Password("pass".into()),
        )
    }

    /// A user of its own for each test, so they run again without cleaning up.
    fn user(line: u32) -> String {
        format!("tag{}x{line}@example.org", std::process::id())
    }

    /// Puts a message in `folder` as another mail program would, with these keywords.
    fn put(client: &Client, folder: &str, id: &str, subject: &str, keywords: &[&str]) {
        let raw = format!(
            "From: Ana <ana@example.com>\r\nTo: me@example.org\r\nSubject: {subject}\r\n\
             Date: Mon, 23 Nov 2026 10:00:00 +0000\r\nMessage-ID: {id}\r\n\
             MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nHi.\r\n"
        );
        client
            .with(false, |c| {
                let flags: Vec<::imap::types::Flag> = keywords
                    .iter()
                    .map(|k| ::imap::types::Flag::Custom(k.to_string().into()))
                    .chain([::imap::types::Flag::Seen])
                    .collect();
                c.session
                    .append(folder, raw.as_bytes())
                    .flags(flags)
                    .finish()?;
                Ok(())
            })
            .unwrap();
    }

    /// The keywords the server has on each message of `folder`, as another client reads
    /// them, by UID.
    fn keywords_in(client: &Client, folder: &str) -> Vec<Vec<String>> {
        client
            .with(false, |c| {
                Client::select(c, folder)?;
                let fetched = c.session.uid_fetch("1:*", "(UID FLAGS)")?;
                Ok(fetched
                    .iter()
                    .map(|f| {
                        f.flags()
                            .iter()
                            .filter_map(|flag| match flag {
                                ::imap::types::Flag::Custom(k) => Some(k.to_string()),
                                _ => None,
                            })
                            .collect()
                    })
                    .collect())
            })
            .unwrap()
    }

    fn count_in(client: &Client, folder: &str) -> u32 {
        client
            .with(false, |c| Ok(Client::select(c, folder)?.exists))
            .unwrap()
    }

    /// Another client's tag shows on the row and among the labels; the account keeps tags.
    #[test]
    #[ignore]
    fn live_a_tag_set_by_another_client_shows() {
        let c = client(&user(line!()));
        put(
            &c,
            "INBOX",
            "<a@x>",
            "Plans",
            // As Thunderbird keeps its tag "Client A".
            &["client=20a", "$Forwarded", "NonJunk"],
        );
        let (rows, _) = c.threads_page(View::Inbox, None, 20, None).unwrap();
        assert!(c.keeps_tags());
        let id = tag_of("Client A");
        assert!(rows[0].labels.contains(&id), "{:?}", rows[0].labels);
        let tags: Vec<String> = c
            .labels()
            .unwrap()
            .into_iter()
            .filter(|l| l.is_tag())
            .map(|l| l.name)
            .collect();
        assert_eq!(tags, ["client a"]);
    }

    /// Tagged and untagged here: the keyword on the server, the tag's mailbox, and the
    /// message in its folder all along, with nothing in Archive.
    #[test]
    #[ignore]
    fn live_tag_and_untag_and_the_message_keeps_its_folder() {
        let c = client(&user(line!()));
        put(&c, "INBOX", "<a@x>", "Plans", &[]);
        put(&c, "INBOX", "<b@x>", "Other", &[]);
        let (rows, _) = c.threads_page(View::Inbox, None, 20, None).unwrap();
        let plans = rows
            .iter()
            .find(|r| r.subject == "Plans")
            .unwrap()
            .id
            .clone();
        let tag = c.create_tag("Größe Sache").unwrap();
        c.add_label(&plans, &tag.id).unwrap();
        let on_server: Vec<Vec<String>> = keywords_in(&c, "INBOX");
        assert!(
            on_server.iter().any(|k| k == &["gr=c3=b6=c3=9fe=20sache"]),
            "{on_server:?}"
        );
        let (tagged, _) = c
            .threads_page(View::Label(0), Some(&tag.id), 20, None)
            .unwrap();
        let subjects: Vec<&str> = tagged.iter().map(|r| r.subject.as_str()).collect();
        assert_eq!(subjects, ["Plans"]);
        assert_eq!(c.counts(std::slice::from_ref(&tag.id))[&tag.id], (0, 1));
        let listed = c.labels().unwrap();
        assert!(
            listed
                .iter()
                .any(|l| l.id == tag.id && l.name == "Größe Sache")
        );

        c.remove_label(&plans, &tag.id).unwrap();
        assert!(keywords_in(&c, "INBOX").iter().all(Vec::is_empty));
        let (tagged, _) = c
            .threads_page(View::Label(0), Some(&tag.id), 20, None)
            .unwrap();
        assert!(tagged.is_empty());
        assert_eq!(count_in(&c, "INBOX"), 2);
        assert_eq!(count_in(&c, "Archive"), 0);
        let (rows, _) = c.threads_page(View::Inbox, None, 20, None).unwrap();
        assert_eq!(rows.len(), 2);
    }

    /// Renamed, then deleted: every message's keyword changes, in each folder.
    #[test]
    #[ignore]
    fn live_a_tag_renamed_then_deleted() {
        let c = client(&user(line!()));
        put(&c, "INBOX", "<a@x>", "Plans", &["Work"]);
        put(&c, "Archive", "<b@x>", "Old", &["Work"]);
        c.threads_page(View::Inbox, None, 20, None).unwrap();
        c.rename_label(&tag_of("Work"), "Job hunt").unwrap();
        assert_eq!(keywords_in(&c, "INBOX"), [["job=20hunt"]]);
        assert_eq!(keywords_in(&c, "Archive"), [["job=20hunt"]]);
        let tags: Vec<String> = c
            .labels()
            .unwrap()
            .into_iter()
            .filter(|l| l.is_tag())
            .map(|l| l.name)
            .collect();
        assert_eq!(tags, ["Job hunt"], "Work is not listed again from FLAGS");
        let (rows, _) = c
            .threads_page(View::Label(0), Some(&tag_of("Job hunt")), 20, None)
            .unwrap();
        assert_eq!(rows.len(), 2);

        c.delete_label(&tag_of("Job hunt")).unwrap();
        assert!(keywords_in(&c, "INBOX").iter().all(Vec::is_empty));
        assert!(keywords_in(&c, "Archive").iter().all(Vec::is_empty));
        assert!(c.labels().unwrap().iter().all(|l| !l.is_tag()));
        assert_eq!(count_in(&c, "INBOX"), 1);
        assert_eq!(count_in(&c, "Archive"), 1);
    }

    /// Dovecot's maildir writes 26 keywords a folder in its file names (a to z), yet
    /// Dovecot 2.3 takes more and keeps them in its index: a 27th is stored, not refused.
    /// (A server that does refuse one has its words as the error:
    /// `a_keyword_the_server_refuses_says_what_it_said`.)
    #[test]
    #[ignore]
    fn live_dovecot_keeps_more_than_maildirs_twenty_six_keywords() {
        let c = client(&user(line!()));
        put(&c, "INBOX", "<a@x>", "Plans", &[]);
        let (rows, _) = c.threads_page(View::Inbox, None, 20, None).unwrap();
        let ids: Vec<String> = (0..27).map(|n| tag_of(&format!("t{n}"))).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        c.relabel(&rows[0].id, &ids, &[]).unwrap();
        assert_eq!(keywords_in(&c, "INBOX")[0].len(), 27);
        let (rows, _) = c.threads_page(View::Inbox, None, 20, None).unwrap();
        let tags = rows[0].labels.iter().filter(|l| l.starts_with('k')).count();
        assert_eq!(tags, 27, "{:?}", rows[0].labels);
    }
}
