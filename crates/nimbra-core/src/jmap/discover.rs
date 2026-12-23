//! Signing in to a JMAP account: where an address's session is, and whether a token opens
//! it.
//!
//! - Fastmail's own domains, and a domain whose mail goes to Fastmail's servers (MX under
//!   messagingengine.com), use Fastmail's session, `https://api.fastmail.com/jmap/session`.
//! - A provider whose servers are known (`discover::known`: Yahoo, iCloud, Google,
//!   Microsoft) has no JMAP to find, and is not looked up: no DNS answer can say otherwise.
//! - Any other domain is asked, in this order: the servers its SRV record
//!   `_jmap._tcp.{domain}` names (RFC 8620 2.2) that are of the address's own organisation
//!   (under its domain, or of its registered domain: `tls::same_organisation`), then
//!   `https://{domain}/.well-known/jmap`, then `https://mail.{domain}/.well-known/jmap`,
//!   then the SRV servers of another organisation, last. Each is asked with no token or
//!   password: a server that answers there (with a session, even one without accounts, or
//!   asking to sign in with a password or token, `WWW-Authenticate: Basic` or `Bearer`) has
//!   JMAP. Its redirects are followed, at most three, each HTTPS, and the session URL found
//!   is where they ended.
//! - Fastmail signs in with an API token (Bearer); other servers with the account's password
//!   (Basic, `Server::login`), or an API token where they make one (Stalwart's API keys).
//! - The token or password goes to the session URL only, and to the URLs that session
//!   gives. Signing in, a `.well-known/jmap` URL is first followed to where its redirects
//!   end without it, and sent there; after that, a redirect is followed with it only within
//!   the same origin (scheme, host and port). The session URL kept is where they ended, so
//!   it is asked directly from then on.
//!
//! Security notes:
//! - A DNS answer can be forged by anyone on the way (RFC 8620 8.3, RFC 6186 6), and the
//!   server it names has a valid certificate for its own name. A session found at another
//!   organisation's server (an SRV target, or where a redirect ended) is marked
//!   (`Discovered::foreign`, `foreign_host`): the app shows its name and asks the user
//!   before it sends a password or token there. The address's own `.well-known/jmap` comes
//!   before such an SRV target, so a forged SRV answer cannot win over the domain's own
//!   server.
//! - Signing in never follows a redirect to another origin with the secret, and a
//!   `.well-known/jmap` that sends Nimbra on to another organisation than its own and the
//!   address's is refused before anything is sent (`check`): the app asked about the URL
//!   it gave, not about that one.
//! - The domain is checked to be a plain DNS name before it goes into a URL, and nothing of
//!   what a server says is shown but plain characters.

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};

use super::{
    CORE, Client, MAX_SESSION_BYTES, Refused, Server, TIMEOUT, clean_login, clean_password,
    clean_token, https_only,
};
use crate::dns::Service;
use crate::mail::{Provider as _, SignedOut};

/// Fastmail's session.
pub(crate) const FASTMAIL_SESSION: &str = "https://api.fastmail.com/jmap/session";
/// The host of Fastmail's session.
const FASTMAIL_API: &str = "api.fastmail.com";
/// Fastmail's own domains (the ones people sign up with).
const FASTMAIL_DOMAINS: &[&str] = &[
    "fastmail.com",
    "fastmail.fm",
    "fastmail.cn",
    "fastmail.co.uk",
    "fastmail.com.au",
    "fastmail.de",
    "fastmail.es",
    "fastmail.in",
    "fastmail.jp",
    "fastmail.net",
    "fastmail.nl",
    "fastmail.org",
    "fastmail.se",
    "fastmail.to",
    "fastmail.tw",
    "fastmail.uk",
    "fastmail.us",
    "messagingengine.com",
];
/// Where Fastmail's mail servers are (`in1-smtp.messagingengine.com`).
const FASTMAIL_MX: &str = "messagingengine.com";
/// The most redirects followed from `.well-known/jmap`, and after signing in.
const MAX_REDIRECTS: usize = 3;

/// Where an address's JMAP session is (`discover`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovered {
    /// The session URL to sign in to, HTTPS: where the redirects of the place that answered
    /// ended.
    pub session_url: String,
    /// It is Fastmail (its API tokens are made in Fastmail's settings).
    pub fastmail: bool,
    /// The session's host (with its port, when not 443) when it is of another organisation
    /// than the address (`foreign_host`): only a DNS answer or a redirect named it, and
    /// either can lead to someone posing as the provider. The app shows it and asks the
    /// user before sending a password or token there. `None` for Fastmail and for a server
    /// of the address's own organisation.
    pub foreign: Option<String>,
}

/// The address's domain, lowercase, when it is safe to put into a URL: a plain DNS name,
/// not an IP address.
fn url_domain(email: &str) -> Option<String> {
    let (_, domain) = email.trim().rsplit_once('@')?;
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let plain = crate::servers::is_host(&domain) && domain.parse::<std::net::IpAddr>().is_err();
    plain.then_some(domain)
}

fn under(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Whether `host` is run by whoever has `other` (a host or a domain) or the address
/// `email`, as far as names tell: it is under either, or of the same registered domain
/// (`tls::same_organisation`). No network.
fn same_hands(host: &str, other: &str, email: &str) -> bool {
    under(host, other)
        || url_domain(email).is_some_and(|domain| under(host, &domain))
        || crate::tls::same_organisation(host, other, email)
}

/// Whether the address is at one of Fastmail's own domains. No network.
pub fn is_fastmail_address(email: &str) -> bool {
    url_domain(email).is_some_and(|domain| FASTMAIL_DOMAINS.contains(&domain.as_str()))
}

/// The host of `session_url` (with its port, when not the default), when it is of another
/// organisation than the address `email`: not under the address's domain and not of its
/// registered domain (`tls::same_organisation`). Such a server can be the company that
/// hosts the mail, or anyone who answered for the domain on the network, so the app shows
/// it and asks the user before sending a password or token there. `None` for Fastmail's own
/// session and a server of the address's organisation. A URL with no host is given back
/// as it is (made plain), so it is never taken for one of the address's. For a session URL
/// kept or typed in; `discover` gives it as `Discovered::foreign`. No network.
pub fn foreign_host(session_url: &str, email: &str) -> Option<String> {
    let url = session_url.trim();
    let parsed = url::Url::parse(url).ok();
    let Some(host) = parsed
        .as_ref()
        .and_then(|url| url.host_str())
        .map(str::to_ascii_lowercase)
    else {
        return Some(crate::mail::sanitize(url));
    };
    let port = parsed.as_ref().and_then(url::Url::port);
    if host == FASTMAIL_API && port.is_none() {
        return None;
    }
    if url_domain(email).is_some_and(|domain| same_hands(&host, &domain, email)) {
        return None;
    }
    Some(match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Finds the JMAP session for an address: Fastmail's for its domains and for a domain
/// whose mail goes to Fastmail (its MX records), none for a provider whose servers are
/// known (`discover::known`), else the first of these where a server answers: the servers
/// the domain's `_jmap._tcp` SRV record names within its own organisation, its own
/// `.well-known/jmap`, `mail.{domain}`'s, and last the SRV servers of another organisation
/// (`Discovered::foreign` names them). `None` when the domain has no JMAP that can be found
/// (then IMAP is the way in). Blocking (network: the MX and SRV lookups, then an HTTPS
/// request to each place in turn, with no token, each with at most three redirects; none
/// for Fastmail's own domains and the known providers).
pub fn discover(email: &str) -> Result<Option<Discovered>> {
    discover_with(
        email,
        &|domain| crate::dns::mx(domain).unwrap_or_default(),
        &|name| crate::dns::srv(name).unwrap_or_default(),
    )
}

/// `discover`, with the MX and SRV lookups given (tests answer them themselves).
pub(crate) fn discover_with(
    email: &str,
    mx_of: &dyn Fn(&str) -> Vec<String>,
    srv_of: &dyn Fn(&str) -> Vec<Service>,
) -> Result<Option<Discovered>> {
    let email = email.trim();
    if !crate::mail::is_address(email) {
        bail!(
            "“{}” is not an email address.",
            crate::mail::sanitize_address(email)
        );
    }
    let Some(domain) = url_domain(email) else {
        bail!(
            "“{}” is not an email address.",
            crate::mail::sanitize_address(email)
        );
    };
    let fastmail = || {
        Some(Discovered {
            session_url: FASTMAIL_SESSION.to_string(),
            fastmail: true,
            foreign: None,
        })
    };
    if FASTMAIL_DOMAINS.contains(&domain.as_str()) {
        return Ok(fastmail());
    }
    if crate::discover::known(email).is_some() {
        return Ok(None);
    }
    let mx = mx_of(&domain);
    if mx
        .first()
        .is_some_and(|host| under(host.trim_end_matches('.'), FASTMAIL_MX))
    {
        return Ok(fastmail());
    }
    let (own, others): (Vec<Service>, Vec<Service>) = srv_of(&format!("_jmap._tcp.{domain}"))
        .into_iter()
        .partition(|service| same_hands(&service.host, &domain, email));
    let at = |Service { host, port }: Service| match port {
        443 => format!("https://{host}/.well-known/jmap"),
        port => format!("https://{host}:{port}/.well-known/jmap"),
    };
    let mut places: Vec<String> = Vec::new();
    let candidates = own
        .into_iter()
        .map(at)
        .chain([
            format!("https://{domain}/.well-known/jmap"),
            format!("https://mail.{domain}/.well-known/jmap"),
        ])
        .chain(others.into_iter().map(at));
    for place in candidates {
        if !places.contains(&place) {
            places.push(place);
        }
    }
    Ok(places
        .iter()
        .find_map(|place| answers_jmap(place))
        .map(|session_url| Discovered {
            foreign: foreign_host(&session_url, email),
            session_url,
            fastmail: false,
        }))
}

/// Where a JMAP server answers for `url` without a token, if one does: a session (with no
/// accounts, as Stalwart gives one asked without signing in), or a request to sign in with
/// a password or token (`asks_to_sign_in`). Redirects are followed, at most
/// `MAX_REDIRECTS`, each HTTPS only, and the URL given is where they ended.
fn answers_jmap(url: &str) -> Option<String> {
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let answer = crate::http::direct()
            .get(&url)
            .timeout(TIMEOUT)
            .set("Accept", "application/json")
            .call();
        match answer {
            Ok(response) if response.status() == 200 => {
                let jmap = super::read_capped(response, MAX_SESSION_BYTES)
                    .ok()
                    .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
                    .is_some_and(|session| {
                        session
                            .get("capabilities")
                            .and_then(|c| c.as_object())
                            .is_some_and(|c| c.contains_key(CORE))
                    });
                return jmap.then_some(url);
            }
            Ok(response) if (300..400).contains(&response.status()) => {
                url = redirected(&url, response.header("Location"))?;
            }
            Err(crate::http::Error::Status(401, response)) => {
                return asks_to_sign_in(&response).then_some(url);
            }
            _ => return None,
        }
    }
    None
}

/// Whether a 401 asks for what Nimbra signs in with, a password (Basic) or a token
/// (Bearer), in its `WWW-Authenticate` (RFC 9110 11.6.1): a website behind another sign-in
/// (Windows', say), or one that names none, has no use for either. Memory only.
fn asks_to_sign_in(response: &crate::http::Response) -> bool {
    response.all("WWW-Authenticate").any(|asked| {
        asked
            .split([',', ' ', '\t'])
            .any(|word| word.eq_ignore_ascii_case("basic") || word.eq_ignore_ascii_case("bearer"))
    })
}

/// Where a redirect goes, when it is an HTTPS URL.
fn redirected(from: &str, location: Option<&str>) -> Option<String> {
    let next = url::Url::parse(from).ok()?.join(location?).ok()?;
    https_only(next.as_str()).ok()?;
    Some(next.to_string())
}

fn is_well_known(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|url| url.path().trim_end_matches('/') == "/.well-known/jmap")
}

/// Where the session named by `url` is, asked with no token or password: `url` itself, or
/// for a `.well-known/jmap` URL where its redirects end (at most `MAX_REDIRECTS`, each
/// HTTPS). Blocking (network, for a `.well-known/jmap` URL).
fn resolve(url: &str) -> Result<String> {
    https_only(url)?;
    if !is_well_known(url) {
        return Ok(url.to_string());
    }
    let mut at = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let answer = crate::http::direct()
            .get(&at)
            .timeout(TIMEOUT)
            .set("Accept", "application/json")
            .call();
        match answer {
            Ok(response) if (300..400).contains(&response.status()) => {
                at = redirected(&at, response.header("Location")).ok_or_else(|| {
                    anyhow!("That server sent Nimbra somewhere that is not HTTPS.")
                })?;
            }
            Ok(_) | Err(crate::http::Error::Status(401 | 403, _)) => return Ok(at),
            Err(error) => return Err(super::failed(error, "")),
        }
    }
    bail!("That server redirected Nimbra too many times.")
}

/// Fetches the session at `url` with `authorization` (`Server::authorization`), following
/// a redirect only within the same origin (scheme, host and port), at most
/// `MAX_REDIRECTS`: a redirect anywhere else is an error, and nothing is sent there. Where
/// the session was, and the session. Blocking (network).
fn session_at(url: &str, authorization: &str) -> Result<(String, super::Session)> {
    let mut at = url::Url::parse(url).map_err(|_| anyhow!("That is not a web address."))?;
    for _ in 0..=MAX_REDIRECTS {
        https_only(at.as_str())?;
        let answer = crate::http::direct()
            .get(at.as_str())
            .timeout(TIMEOUT)
            .set("Authorization", authorization)
            .set("Accept", "application/json")
            .call();
        match answer {
            Ok(response) if (300..400).contains(&response.status()) => {
                let next = redirected(at.as_str(), response.header("Location"))
                    .and_then(|next| url::Url::parse(&next).ok())
                    .ok_or_else(|| {
                        anyhow!("That server sent Nimbra somewhere that is not HTTPS.")
                    })?;
                if next.origin() != at.origin() {
                    bail!(Refused(format!(
                        "That server sent Nimbra on to {} after signing in, so nothing was sent there.",
                        next.host_str().unwrap_or("another server")
                    )));
                }
                at = next;
            }
            Ok(response) => return Ok((at.to_string(), super::read_session(response)?)),
            Err(error) => return Err(super::failed(error, "")),
        }
    }
    bail!("That server redirected Nimbra too many times.")
}

/// Where to sign in for `session_url` (`resolve`), when it may be signed in to for
/// `email`: a `.well-known/jmap` that sends Nimbra on to another organisation than its own
/// host's and the address's is refused before any secret goes there, since the app asked
/// the user about the URL it gave, not about that one. Blocking (network).
fn sign_in_url(session_url: &str, email: &str) -> Result<String> {
    let url = resolve(session_url)?;
    let host = |url: &str| {
        url::Url::parse(url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
    };
    let (Some(asked), Some(end)) = (host(session_url), host(&url)) else {
        bail!("That is not a web address.");
    };
    if !same_hands(&end, &asked, email) {
        bail!(Refused(format!(
            "That address sends Nimbra on to {end}, which belongs to another organisation, so no password or token was sent. If your provider gave you that server, use {url} instead."
        )));
    }
    Ok(url)
}

/// Checks that `token` opens the JMAP account for `email` at `session_url`, as adding an
/// account (or a new token for one) does: the session must be there, have mail, allow
/// sending, and the account must send as `email`. Where the account is, to keep (the
/// session URL where redirects ended). A refused token is `Refused`, with what to do.
/// `session_url` is the one the app means to sign in to: its host is shown to the user
/// first when it is of another organisation (`foreign_host`). A `.well-known/jmap` URL is
/// followed without the token to where its redirects end, and one that ends at another
/// organisation than its own and the address's is `Refused` with nothing sent; after
/// signing in, only redirects within the same origin are followed.
/// Blocking (network: the session, through its redirects, then one `Identity/get`).
pub fn check_login(email: &str, session_url: &str, token: &str) -> Result<Server> {
    let token = clean_token(token)?;
    check(email, session_url, None, token, false)
}

/// `check_login` for an account that signs in with `login` (usually the address) and its
/// password (HTTP Basic), as most servers other than Fastmail take.
pub fn check_password_login(
    email: &str,
    session_url: &str,
    login: &str,
    password: &str,
) -> Result<Server> {
    let login = clean_login(login)?;
    let password = clean_password(password)?;
    check(email, session_url, Some(login), password, false)
}

/// `check_password_login` with the address as the login, for a field that takes the
/// password or an API token, as Stalwart's API keys are (Bearer only). The password is
/// tried first; refused, a secret shaped like a token (`looks_like_token`) is tried once
/// as one. The `Server` kept says which worked (`Server::login`).
pub fn check_password_or_token(email: &str, session_url: &str, secret: &str) -> Result<Server> {
    let password = clean_password(secret)?;
    check(
        email,
        session_url,
        Some(email.trim().to_string()),
        password,
        true,
    )
}

/// Whether a secret could be an API token: one word of printable ASCII, long enough that a
/// password rarely is (Stalwart's keys are over 40 characters, Fastmail's over 60).
fn looks_like_token(secret: &str) -> bool {
    secret.len() >= 32 && clean_token(secret).is_ok_and(|token| token == secret)
}

/// Checks a token (`login` `None`) or a password for `login` (`token_too`: then, refused,
/// the same secret as a token): see `check_login`.
fn check(
    email: &str,
    session_url: &str,
    mut login: Option<String>,
    secret: String,
    token_too: bool,
) -> Result<Server> {
    let email = email.trim();
    if !crate::mail::is_address(email) {
        bail!(
            "“{}” is not an email address.",
            crate::mail::sanitize_address(email)
        );
    }
    let probe = Server {
        login: login.clone(),
        ..Server::default()
    };
    let at = sign_in_url(session_url.trim(), email)?;
    let mut found = session_at(&at, &probe.authorization(&secret));
    if token_too
        && found.as_ref().is_err_and(|error| error.is::<SignedOut>())
        && looks_like_token(&secret)
    {
        let token = Server::default().authorization(&secret);
        if let Ok(as_token) = session_at(&at, &token) {
            login = None;
            found = Ok(as_token);
        }
    }
    let password = login.is_some();
    let (url, session) = found
        .map_err(|error| {
            if !error.is::<SignedOut>() {
                error
            } else if token_too {
                anyhow!(Refused(
                    "That password or API key was not accepted. Check it, or use an app password if the server asks for one."
                        .into()
                ))
            } else if password {
                anyhow!(Refused(
                    "That password was not accepted. Check the user name and password, or use an app password if the server asks for one."
                        .into()
                ))
            } else {
                anyhow!(Refused(
                    "That token was not accepted. Check that it was copied whole and that it can read and send mail."
                        .into()
                ))
            }
        })?;
    if !session.can_send {
        bail!(Refused(if password {
            "That account cannot send mail on this server.".into()
        } else {
            "That token cannot send mail. Make one that allows sending (on Fastmail: Email submission)."
                .into()
        }));
    }
    let server = Server {
        session_url: url,
        username: session.username.clone(),
        login,
    };
    let client = Arc::new(Client::new(
        String::new(),
        email.to_string(),
        server.clone(),
        secret,
    ));
    *client.session.lock().unwrap() = Some(Arc::new(session));
    let sends_as =
        client.identity_for(email).is_ok() || server.username.eq_ignore_ascii_case(email);
    if !sends_as {
        let whose = if crate::mail::is_address(&server.username) {
            server.username.clone()
        } else {
            "another account".to_string()
        };
        bail!(Refused(if password {
            format!("That sign-in is for {whose}, which cannot send as {email}.")
        } else {
            format!("That token is for {whose}, which cannot send as {email}.")
        }));
    }
    // A first look at the mail: it can be read.
    client.labels()?;
    Ok(server)
}
