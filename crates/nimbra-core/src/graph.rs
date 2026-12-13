//! Microsoft Graph, for two things: the signed-in user's own photo, shown on the account
//! (`my_photo`), and push for new mail (the iOS app only). The mail itself is read over
//! IMAP (`imap_mail.rs`).
//!
//! The photo is asked with a token for `User.Read` from the account's own sign-in
//! (`microsoft::Tokens::graph_token`), through the hardened GET (`fetching::get_signed_in`):
//! https, Graph's host only, a size cap, and the token sent to Graph alone.
//!
//! Push uses a token for `Mail.Read` (`microsoft::Tokens::mail_token`, `MailAccess`), which
//! only a sign-in made by a client that asks for push has: a subscription to new mail in the
//! inbox (`subscribe`, `renew`, `unsubscribe`), whose notifications go to the push server,
//! and one new message's preview for the notification (`message_preview`, `inbox_id`).
//! These go to Graph's host alone over https, follow no redirect (`http::direct`), and
//! never log or put in an error the token, an address or an id.

use std::io::Read as _;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use serde::Deserialize;

use crate::fetching::{SignedIn, get_signed_in};
use crate::mail::{Offline, Photo, RateLimited, sanitize};

const API: &str = "https://graph.microsoft.com/v1.0";
/// The largest photo downloaded.
const MAX_PHOTO: usize = 512 * 1024;
/// The largest answer read from a push call (a subscription, a message's preview).
const MAX_ANSWER: u64 = 256 * 1024;
/// How long one push call may take, at most.
const TIMEOUT: Duration = Duration::from_secs(15);
/// What a mail subscription watches: new messages in the inbox.
const INBOX_MESSAGES: &str = "me/mailFolders('inbox')/messages";
/// What an all-folders subscription watches: new unread messages anywhere in the mailbox
/// (what the user sent or drafted is stored read, so it is left out).
const UNREAD_MESSAGES: &str = "me/messages?$filter=isRead eq false";
/// The same without the filter, for a mailbox where Graph refuses it.
const ALL_MESSAGES: &str = "me/messages";
/// How long a subscription is asked for: Graph allows a message subscription up to 10,080
/// minutes (under a week). The granted time is read back. A tenant that allows less
/// (Graph's older limit, 4,230 minutes) refuses it, and is asked for `SHORTER`.
const LONGEST: Duration = Duration::from_secs(10_070 * 60);
const SHORTER: Duration = Duration::from_secs(4_220 * 60);

/// Where a Graph token comes from: the account's Microsoft sign-in.
pub trait Bearer {
    /// A token, `None` when the sign-in does not allow reading the profile.
    fn token(&self) -> Result<Option<String>>;
    /// Graph refused `token`: the next one asked for is new.
    fn refused(&self, token: &str);
}

impl Bearer for crate::microsoft::Tokens {
    fn token(&self) -> Result<Option<String>> {
        match self.graph_token() {
            Ok(token) => Ok(Some(token)),
            Err(error) if error.is::<crate::microsoft::NeedsConsent>() => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn refused(&self, token: &str) {
        self.forget_access(token);
    }
}

/// The signed-in user's own photo (`/me/photo/$value`), for the account: `NoPhoto` when
/// there is none or it is not a picture the apps show (`avatars::showable`), `NotAllowed`
/// when the sign-in may not read it (signing in again asks for it). A refused token is
/// renewed once. Errors when Graph could not be asked now. Blocking (network).
pub fn my_photo(access: &dyn Bearer) -> Result<Photo> {
    let url = format!("{API}/me/photo/$value");
    for _ in 0..2 {
        let Some(token) = access.token()? else {
            return Ok(Photo::NotAllowed);
        };
        let answer = get_signed_in(&url, "image/*", &token, MAX_PHOTO)
            .map_err(|_| anyhow::anyhow!(Offline).context("asking Microsoft for the photo"))?;
        match answer {
            SignedIn::Body(bytes) if crate::avatars::showable(&bytes).is_some() => {
                return Ok(Photo::Image(bytes));
            }
            SignedIn::Body(_) | SignedIn::Missing => return Ok(Photo::NoPhoto),
            SignedIn::Refused => access.refused(&token),
        }
    }
    Ok(Photo::NotAllowed)
}

/// The account's sign-in, as a `Bearer` for reading mail (`Tokens::mail_token`): `None`
/// when the sign-in does not allow it (made before the app asked for push).
pub struct MailAccess<'a>(pub &'a crate::microsoft::Tokens);

impl Bearer for MailAccess<'_> {
    fn token(&self) -> Result<Option<String>> {
        match self.0.mail_token() {
            Ok(token) => Ok(Some(token)),
            Err(error) if error.is::<crate::microsoft::NeedsConsent>() => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn refused(&self, token: &str) {
        self.0.forget_access(token);
    }
}

/// A subscription to new mail (in the inbox, or anywhere: `subscribe_all`): Graph's id for
/// it, and when it ends (Unix ms), as Graph granted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    pub id: String,
    pub expires_at_ms: i64,
}

/// What Graph answered a push call.
enum Answer {
    Body(String),
    /// 404: not there (the subscription or the message is gone).
    Gone,
    /// Refused for what was asked (400 and the like): the status and Graph's error code.
    Refused(u16, String),
}

/// One call to Graph with a token from `access` (renewed once when refused), within
/// `deadline`. `push::NeedsSignIn` when the sign-in does not allow it. Blocking (network).
fn call(
    access: &dyn Bearer,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    deadline: Option<Instant>,
) -> Result<Answer> {
    let url = format!("{API}/{path}");
    for _ in 0..2 {
        let Some(token) = access.token()? else {
            return Err(crate::push::NeedsSignIn.into());
        };
        let request = crate::http::direct()
            .request(method, &url)
            .timeout(crate::http::within(deadline, TIMEOUT)?)
            .set("Accept", "application/json")
            .set("Authorization", &format!("Bearer {token}"));
        let result = match body {
            Some(body) => request.send_json(body),
            None => request.call(),
        };
        match result {
            // A redirect, not followed: the token went nowhere else.
            Ok(response) if !(200..300).contains(&response.status()) => {
                bail!(
                    "Microsoft Graph answered in a way Nimbra does not know ({})",
                    response.status()
                );
            }
            Ok(response) => {
                let mut text = String::new();
                response
                    .into_reader()
                    .take(MAX_ANSWER)
                    .read_to_string(&mut text)
                    .map_err(|_| anyhow!(Offline).context("reading Microsoft Graph's answer"))?;
                return Ok(Answer::Body(text));
            }
            Err(ureq::Error::Status(401, _)) => access.refused(&token),
            // A 403 is Graph refusing this request (a mailbox it may not open, a policy),
            // not the sign-in: it is a refusal with Graph's code below. Only the token
            // endpoint says the sign-in lacks a permission (`NeedsSignIn` above).
            Err(ureq::Error::Status(404, _)) => return Ok(Answer::Gone),
            Err(ureq::Error::Status(429 | 503, _)) => return Err(RateLimited.into()),
            Err(ureq::Error::Status(status, response)) if status >= 500 => {
                drop(response);
                return Err(anyhow!(Offline).context(format!("Microsoft Graph failed ({status})")));
            }
            Err(ureq::Error::Status(status, response)) => {
                #[derive(Deserialize, Default)]
                struct Error {
                    #[serde(default)]
                    error: Code,
                }
                #[derive(Deserialize, Default)]
                struct Code {
                    #[serde(default)]
                    code: String,
                }
                let mut text = String::new();
                let _ = response
                    .into_reader()
                    .take(MAX_ANSWER)
                    .read_to_string(&mut text);
                let code = serde_json::from_str::<Error>(&text)
                    .unwrap_or_default()
                    .error
                    .code;
                return Ok(Answer::Refused(status, sanitize(&code)));
            }
            Err(_) => return Err(Offline.into()),
        }
    }
    // A fresh token refused too: Graph's answer, not a missing permission.
    Err(refused(401, ""))
}

fn refused(status: u16, code: &str) -> anyhow::Error {
    if code.is_empty() {
        anyhow!("Microsoft Graph refused the request ({status})")
    } else {
        anyhow!("Microsoft Graph refused the request ({status} {code})")
    }
}

/// A Graph id (a subscription's, a message's): what it may hold, so it is never more than a
/// path segment.
fn is_graph_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 512
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_=+/".contains(&b))
}

/// `id` as one path segment (a `/` in an old message id is escaped).
fn segment(id: &str) -> String {
    url::form_urlencoded::byte_serialize(id.as_bytes()).collect()
}

/// A Graph time (ISO 8601, UTC) as Unix ms.
fn unix_ms(time: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(time.trim())
        .ok()
        .map(|time| time.timestamp_millis())
}

fn graph_time(at: chrono::DateTime<chrono::Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Subscribed {
    id: String,
    expiration_date_time: String,
}

impl Subscribed {
    fn read(text: &str) -> Result<Subscription> {
        let subscribed: Subscribed = serde_json::from_str(text)
            .map_err(|_| anyhow!("Microsoft Graph's subscription was not readable"))?;
        if !is_graph_id(&subscribed.id) {
            bail!("Microsoft Graph answered with an unexpected subscription id");
        }
        let expires_at_ms = unix_ms(&subscribed.expiration_date_time)
            .ok_or_else(|| anyhow!("Microsoft Graph's subscription was not readable"))?;
        Ok(Subscription {
            id: subscribed.id,
            expires_at_ms,
        })
    }
}

/// Subscribes to new mail in the inbox (`created`): Graph tells `notification_url` (and
/// `lifecycle_url`, when it has to be renewed) with `client_state`, which the push server
/// checks. Asked for as long as Graph allows; the granted time is read back. Blocking
/// (network).
pub fn subscribe(
    access: &dyn Bearer,
    notification_url: &str,
    lifecycle_url: &str,
    client_state: &str,
    deadline: Option<Instant>,
) -> Result<Subscription> {
    let urls = (notification_url, lifecycle_url);
    subscribe_to(access, INBOX_MESSAGES, urls, client_state, deadline)?
        .map_err(|(status, code)| refused(status, &code))
}

/// As `subscribe`, to new unread mail anywhere in the mailbox (every folder, Junk and
/// Deleted Items too: the reader leaves those out). When Graph refuses the filter, to
/// every new message in the mailbox. Blocking (network).
pub fn subscribe_all(
    access: &dyn Bearer,
    notification_url: &str,
    lifecycle_url: &str,
    client_state: &str,
    deadline: Option<Instant>,
) -> Result<Subscription> {
    let urls = (notification_url, lifecycle_url);
    match subscribe_to(access, UNREAD_MESSAGES, urls, client_state, deadline)? {
        Ok(subscription) => Ok(subscription),
        Err((400, _)) => subscribe_to(access, ALL_MESSAGES, urls, client_state, deadline)?
            .map_err(|(status, code)| refused(status, &code)),
        Err((status, code)) => Err(refused(status, &code)),
    }
}

/// A subscription to `resource`, or what Graph refused it with (its status and error code).
fn subscribe_to(
    access: &dyn Bearer,
    resource: &str,
    (notification_url, lifecycle_url): (&str, &str),
    client_state: &str,
    deadline: Option<Instant>,
) -> Result<std::result::Result<Subscription, (u16, String)>> {
    for longest in [LONGEST, SHORTER] {
        let until = chrono::Utc::now() + longest;
        let body = serde_json::json!({
            "changeType": "created",
            "notificationUrl": notification_url,
            "lifecycleNotificationUrl": lifecycle_url,
            "resource": resource,
            "expirationDateTime": graph_time(until),
            "clientState": client_state,
        });
        match call(access, "POST", "subscriptions", Some(&body), deadline)? {
            Answer::Body(text) => return Subscribed::read(&text).map(Ok),
            Answer::Refused(400, _) if longest == LONGEST => continue,
            Answer::Refused(status, code) => return Ok(Err((status, code))),
            Answer::Gone => return Ok(Err((404, String::new()))),
        }
    }
    Ok(Err((400, String::new())))
}

/// Makes a subscription last as long as Graph allows from now (`PATCH`), and reads back
/// the granted time. `None` when it is gone (expired or removed): subscribe again.
/// Blocking (network).
pub fn renew(
    access: &dyn Bearer,
    id: &str,
    deadline: Option<Instant>,
) -> Result<Option<Subscription>> {
    if !is_graph_id(id) {
        bail!("unexpected subscription id");
    }
    let path = format!("subscriptions/{}", segment(id));
    for longest in [LONGEST, SHORTER] {
        let until = chrono::Utc::now() + longest;
        let body = serde_json::json!({ "expirationDateTime": graph_time(until) });
        match call(access, "PATCH", &path, Some(&body), deadline)? {
            Answer::Body(text) => return Subscribed::read(&text).map(Some),
            Answer::Gone => return Ok(None),
            Answer::Refused(400, _) if longest == LONGEST => continue,
            Answer::Refused(status, code) => return Err(refused(status, &code)),
        }
    }
    Err(refused(400, ""))
}

/// Ends a subscription (`DELETE`). One that is gone already is fine. Blocking (network).
pub fn unsubscribe(access: &dyn Bearer, id: &str, deadline: Option<Instant>) -> Result<()> {
    if !is_graph_id(id) {
        bail!("unexpected subscription id");
    }
    let path = format!("subscriptions/{}", segment(id));
    match call(access, "DELETE", &path, None, deadline)? {
        Answer::Body(_) | Answer::Gone => Ok(()),
        Answer::Refused(status, code) => Err(refused(status, &code)),
    }
}

/// What a notification shows of a new message, and what tells whether it should show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    pub from_name: String,
    pub from_address: String,
    pub subject: String,
    /// Graph's first words of the body (`bodyPreview`).
    pub snippet: String,
    pub is_read: bool,
    /// The folder it is in now (Graph's id).
    pub folder_id: String,
    pub received_ms: i64,
    /// Its Message-ID, In-Reply-To and References, as the IMAP path reads them, for the
    /// thread id (`thread_id`).
    pub message_id: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    /// Whether the sender is vouched for, from Microsoft's Authentication-Results, as the
    /// account's IMAP listing would say (`mail::authenticity`): for their picture.
    pub authenticity: crate::mail::Authenticity,
}

impl Preview {
    /// The thread it is in, as the account's IMAP listing names it
    /// (`imap_mail::thread_id_for`), so a notification opens the thread the app lists.
    pub fn thread_id(&self) -> String {
        crate::imap_mail::thread_id_for(
            &self.references,
            self.in_reply_to.as_deref(),
            &self.message_id,
        )
    }
}

/// One message's preview (`$select`: sender, subject, first words, read, folder, received,
/// and its Message-ID, In-Reply-To and References). `None` when it is gone. Blocking
/// (network).
pub fn message_preview(
    access: &dyn Bearer,
    id: &str,
    deadline: Option<Instant>,
) -> Result<Option<Preview>> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase", default)]
    struct Message {
        from: Option<Recipient>,
        subject: Option<String>,
        body_preview: Option<String>,
        is_read: bool,
        parent_folder_id: Option<String>,
        internet_message_id: Option<String>,
        received_date_time: Option<String>,
        internet_message_headers: Vec<Header>,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase", default)]
    struct Recipient {
        email_address: Address,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Address {
        name: String,
        address: String,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Header {
        name: String,
        value: String,
    }
    if !is_graph_id(id) {
        bail!("unexpected message id");
    }
    let path = format!(
        "me/messages/{}?$select=from,subject,bodyPreview,isRead,parentFolderId,\
         internetMessageId,receivedDateTime,internetMessageHeaders",
        segment(id)
    );
    let text = match call(access, "GET", &path, None, deadline)? {
        Answer::Body(text) => text,
        Answer::Gone => return Ok(None),
        Answer::Refused(status, code) => return Err(refused(status, &code)),
    };
    let message: Message = serde_json::from_str(&text)
        .map_err(|_| anyhow!("Microsoft Graph's message was not readable"))?;
    // The threading headers, read as the IMAP path reads them (`mime::headers`).
    let wanted = ["message-id", "in-reply-to", "references"];
    let mut block = String::new();
    for header in &message.internet_message_headers {
        if wanted.contains(&header.name.to_ascii_lowercase().as_str()) {
            let value: String = header
                .value
                .chars()
                .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
                .collect();
            block.push_str(&format!("{}: {value}\r\n", header.name));
        }
    }
    if !block.to_ascii_lowercase().contains("message-id:")
        && let Some(id) = &message.internet_message_id
    {
        let id: String = id.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        block.push_str(&format!("Message-ID: {id}\r\n"));
    }
    block.push_str("\r\n");
    let headers = crate::mime::headers(block.as_bytes());
    let from = message.from.unwrap_or_default().email_address;
    // Microsoft's own results, the first one, as the account's IMAP server gives them.
    let results = message
        .internet_message_headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("authentication-results"))
        .map_or("", |header| header.value.as_str());
    let authenticity = crate::mail::authenticity(
        results,
        from.address.trim(),
        &crate::mail::Receiver::Imap(crate::microsoft::IMAP_HOST.into()),
    );
    Ok(Some(Preview {
        from_name: crate::mail::clean_header(&from.name),
        from_address: from.address.trim().to_string(),
        subject: crate::mail::clean_header(&message.subject.unwrap_or_default()),
        snippet: message.body_preview.unwrap_or_default().trim().to_string(),
        is_read: message.is_read,
        folder_id: message.parent_folder_id.unwrap_or_default(),
        received_ms: message
            .received_date_time
            .as_deref()
            .and_then(unix_ms)
            .unwrap_or(0),
        message_id: headers
            .as_ref()
            .map(|h| h.message_id.clone())
            .unwrap_or_default(),
        in_reply_to: headers.as_ref().and_then(|h| h.in_reply_to.clone()),
        references: headers.map(|h| h.references).unwrap_or_default(),
        authenticity,
    }))
}

/// The inbox folder's id, to tell whether a message is still in it. Blocking (network).
pub fn inbox_id(access: &dyn Bearer, deadline: Option<Instant>) -> Result<String> {
    #[derive(Deserialize)]
    struct Folder {
        id: String,
    }
    match call(
        access,
        "GET",
        "me/mailFolders/inbox?$select=id",
        None,
        deadline,
    )? {
        Answer::Body(text) => {
            let folder: Folder = serde_json::from_str(&text)
                .map_err(|_| anyhow!("Microsoft Graph's inbox was not readable"))?;
            Ok(folder.id)
        }
        Answer::Gone => Err(refused(404, "")),
        Answer::Refused(status, code) => Err(refused(status, &code)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::fetching::serve::{Reply, Server};

    /// Hands out the given tokens in turn, then none.
    struct Tokens {
        left: Mutex<Vec<&'static str>>,
        refused: Mutex<Vec<String>>,
    }

    impl Tokens {
        fn new(tokens: &[&'static str]) -> Self {
            Tokens {
                left: Mutex::new(tokens.iter().rev().copied().collect()),
                refused: Mutex::default(),
            }
        }
    }

    impl Bearer for Tokens {
        fn token(&self) -> Result<Option<String>> {
            Ok(self.left.lock().unwrap().pop().map(str::to_string))
        }

        fn refused(&self, token: &str) {
            self.refused.lock().unwrap().push(token.to_string());
        }
    }

    fn png(side: u32) -> Vec<u8> {
        let mut pixmap = resvg::tiny_skia::Pixmap::new(side, side).unwrap();
        pixmap.fill(resvg::tiny_skia::Color::from_rgba8(30, 30, 200, 255));
        pixmap.encode_png().unwrap()
    }

    const PHOTO: &str = "/v1.0/me/photo/$value";

    #[test]
    fn the_users_own_photo_comes_from_graph_and_a_refusal_is_not_allowed() {
        let server = Server::start(&["graph.microsoft.com"]);
        server.reply(PHOTO, Reply::ok(png(96)));
        assert!(matches!(my_photo(&Tokens::new(&["a"])).unwrap(), Photo::Image(b) if b == png(96)));
        assert_eq!(server.signed_in(), [Some("Bearer a".into())]);
        server.reply(PHOTO, Reply::status(404));
        assert!(matches!(
            my_photo(&Tokens::new(&["a"])).unwrap(),
            Photo::NoPhoto
        ));
        server.reply(PHOTO, Reply::ok("<html>"));
        assert!(matches!(
            my_photo(&Tokens::new(&["a"])).unwrap(),
            Photo::NoPhoto
        ));
        // Too small to show, or over the cap: not a photo to keep.
        server.reply(PHOTO, Reply::ok(png(8)));
        assert!(matches!(
            my_photo(&Tokens::new(&["a"])).unwrap(),
            Photo::NoPhoto
        ));
        server.reply(PHOTO, Reply::ok(vec![0u8; MAX_PHOTO + 1]));
        assert!(matches!(
            my_photo(&Tokens::new(&["a"])).unwrap(),
            Photo::NoPhoto
        ));
        server.reply(PHOTO, Reply::status(503));
        assert!(my_photo(&Tokens::new(&["a"])).is_err());
        assert!(matches!(
            my_photo(&Tokens::new(&[])).unwrap(),
            Photo::NotAllowed
        ));
    }

    #[test]
    fn a_refused_token_is_renewed_once_then_not_allowed() {
        let server = Server::start(&["graph.microsoft.com"]);
        server.reply(PHOTO, Reply::status(401));
        let tokens = Tokens::new(&["old", "new", "unused"]);
        assert!(matches!(my_photo(&tokens).unwrap(), Photo::NotAllowed));
        assert_eq!(*tokens.refused.lock().unwrap(), ["old", "new"]);
        assert_eq!(server.requests(), 2);
    }

    #[test]
    fn a_subscription_graph_will_not_give_for_a_week_is_asked_for_three_days() {
        let server = Server::start(&["graph.microsoft.com"]);
        let granted = (chrono::Utc::now() + chrono::Duration::minutes(4_000))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        server.handle(move |asked| {
            let until = asked.json()["expirationDateTime"].as_str()?.to_string();
            let ahead = unix_ms(&until)? - chrono::Utc::now().timestamp_millis();
            Some(if ahead > 5 * 86_400_000 {
                Reply::json(
                    400,
                    &serde_json::json!({"error": {"code": "ExtensionError"}}),
                )
            } else {
                Reply::json(
                    201,
                    &serde_json::json!({"id": "s-1", "expirationDateTime": granted}),
                )
            })
        });
        let subscription = subscribe(
            &Tokens::new(&["a"; 4]),
            "https://n",
            "https://l",
            "state",
            None,
        )
        .unwrap();
        assert_eq!(subscription.id, "s-1");
        assert_eq!(server.requests(), 2);
        assert_eq!(server.log()[0].method, "POST");
        assert_eq!(server.log()[0].path, "/v1.0/subscriptions");
    }

    #[test]
    fn a_subscription_that_is_gone_is_none_to_renew_and_done_to_end() {
        let server = Server::start(&["graph.microsoft.com"]);
        server.reply("/v1.0/subscriptions/s-1", Reply::status(404));
        assert_eq!(renew(&Tokens::new(&["a"]), "s-1", None).unwrap(), None);
        assert!(unsubscribe(&Tokens::new(&["a"]), "s-1", None).is_ok());
        assert_eq!(server.log()[0].method, "PATCH");
        assert_eq!(server.log()[1].method, "DELETE");
        assert!(renew(&Tokens::new(&["a"]), "../me", None).is_err());
        // Refused twice: a refusal, never a missing permission (only the token endpoint
        // says that).
        server.reply("/v1.0/subscriptions/s-1", Reply::status(401));
        let tokens = Tokens::new(&["a", "b", "c"]);
        let error = unsubscribe(&tokens, "s-1", None).unwrap_err();
        assert!(!error.is::<crate::push::NeedsSignIn>());
        assert!(error.to_string().contains("401"), "{error}");
        assert_eq!(*tokens.refused.lock().unwrap(), ["a", "b"]);
        // No token at all: the same.
        assert!(
            renew(&Tokens::new(&[]), "s-1", None)
                .unwrap_err()
                .is::<crate::push::NeedsSignIn>()
        );
    }

    #[test]
    fn a_message_gone_has_no_preview_and_ids_are_one_path_segment() {
        let server = Server::start(&["graph.microsoft.com"]);
        assert_eq!(
            message_preview(&Tokens::new(&["a"]), "AAMk/x+y=", None).unwrap(),
            None
        );
        assert!(
            server.log()[0]
                .path
                .starts_with("/v1.0/me/messages/AAMk%2Fx%2By%3D?")
        );
        assert!(message_preview(&Tokens::new(&["a"]), "a b", None).is_err());
    }

    #[test]
    fn a_403_from_graph_is_a_refusal_with_its_code_not_a_sign_in() {
        let server = Server::start(&["graph.microsoft.com"]);
        server.reply(
            "/v1.0/subscriptions",
            Reply::json(
                403,
                &serde_json::json!({"error": {"code": "ExtensionError", "message": "secret"}}),
            ),
        );
        let error =
            subscribe(&Tokens::new(&["a"]), "https://n", "https://l", "s", None).unwrap_err();
        assert!(!error.is::<crate::push::NeedsSignIn>(), "{error}");
        assert_eq!(
            error.to_string(),
            "Microsoft Graph refused the request (403 ExtensionError)"
        );
        // Only Graph's code: never its message.
        assert!(!error.to_string().contains("secret"));
    }

    #[test]
    fn graph_follows_no_redirect() {
        let server = Server::start(&["graph.microsoft.com"]);
        let elsewhere = Server::start(&["evil.example.com"]);
        server.reply(
            "/v1.0/me/mailFolders/inbox?$select=id",
            Reply {
                status: 307,
                headers: vec![("Location".into(), "https://evil.example.com/steal".into())],
                body: Vec::new(),
            },
        );
        let error = inbox_id(&Tokens::new(&["a"]), None).unwrap_err();
        assert!(error.to_string().contains("307"), "{error}");
        assert_eq!(elsewhere.requests(), 0, "the token went nowhere else");
        assert_eq!(server.requests(), 1);
    }

    #[test]
    fn graph_failing_is_offline_and_too_busy_is_rate_limited() {
        let server = Server::start(&["graph.microsoft.com"]);
        let inbox = "/v1.0/me/mailFolders/inbox?$select=id";
        for status in [500, 502, 504] {
            server.reply(inbox, Reply::status(status));
            let error = inbox_id(&Tokens::new(&["a"]), None).unwrap_err();
            assert!(error.is::<Offline>(), "{status}");
        }
        for status in [429, 503] {
            server.reply(inbox, Reply::status(status));
            let error = inbox_id(&Tokens::new(&["a"]), None).unwrap_err();
            assert!(error.is::<RateLimited>(), "{status}");
        }
    }
}
