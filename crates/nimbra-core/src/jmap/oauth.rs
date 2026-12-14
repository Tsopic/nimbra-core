//! Public-client OAuth for a JMAP server. Credentials stay in the account's Keychain
//! entry, including the client registration needed after restarting the app.
use anyhow::{Context as _, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::io::{BufRead as _, BufReader};
use std::net::{TcpListener, TcpStream};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::Server;

// Both typed-secret validators reject control characters. A regular password or API
// token cannot be mistaken for this envelope, even if it happens to contain JSON.
const MARKER: &str = "nimbra-jmap-oauth-v1\n";
#[cfg(test)]
mod tests;
const LIMIT: u64 = 64 * 1024;
pub(super) static REFRESH: Mutex<()> = Mutex::new(());

pub fn client_id() -> Option<String> {
    crate::gmail::oauth_setting("NIMBRA_JMAP_CLIENT_ID").filter(|id| !id.trim().is_empty())
}

#[derive(Clone, Serialize, Deserialize)]
struct Credential {
    session_url: String,
    client_id: String,
    token_endpoint: String,
    access_token: String,
    refresh_token: String,
    expires_at: u64,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn endpoint(raw: &str) -> Result<url::Url> {
    let url = url::Url::parse(raw).map_err(|_| anyhow!("The OAuth server address is invalid."))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("OAuth requires an HTTPS server address without credentials or a fragment.");
    }
    Ok(url)
}

fn trusted(session: &str, raw: &str) -> Result<url::Url> {
    let base = endpoint(session)?;
    let url = endpoint(raw)?;
    if base.origin() != url.origin() {
        bail!("The OAuth endpoint must belong to the JMAP server.");
    }
    Ok(url)
}

fn decode(secret: &str, server: &Server) -> Result<Option<Credential>> {
    let Some(json) = secret.strip_prefix(MARKER) else {
        return Ok(None);
    };
    if json.len() > LIMIT as usize {
        bail!("The saved OAuth sign-in is invalid.");
    }
    let credential: Credential =
        serde_json::from_str(json).map_err(|_| anyhow!("The saved OAuth sign-in is invalid."))?;
    if credential.session_url != server.session_url || credential.client_id.is_empty() {
        bail!("The saved OAuth sign-in belongs to another server.");
    }
    trusted(&server.session_url, &credential.token_endpoint)?;
    super::clean_token(&credential.access_token)?;
    if credential.refresh_token.is_empty() || credential.refresh_token.len() > 16384 {
        bail!("The saved OAuth sign-in is invalid.");
    }
    Ok(Some(credential))
}

fn encode(credential: &Credential) -> Result<String> {
    Ok(format!("{MARKER}{}", serde_json::to_string(credential)?))
}

/// Returns the complete HTTP Authorization header, renewing an expiring OAuth sign-in
/// and saving token rotation before using it. Regular passwords and API keys keep their
/// existing behavior. Blocking (network and Keychain); no in-memory credential cache.
pub fn authorization(account: &str, server: &Server, secret: &str) -> Result<String> {
    let Some(credential) = decode(secret, server)? else {
        return Ok(server.authorization(secret));
    };
    if account.is_empty() {
        return Ok(format!("Bearer {}", credential.access_token));
    }
    // Serialize renewals, including clients shared by delegated accounts. Always read
    // the current entry: replaced and forgotten sign-ins cannot be resurrected.
    let _guard = REFRESH
        .lock()
        .map_err(|_| anyhow!("The sign-in is busy."))?;
    let saved = super::stored_token(account)?.ok_or_else(|| {
        anyhow!(crate::mail::SignedOut {
            account: account.to_string(),
        })
    })?;
    let Some(mut current) = decode(&saved, server)? else {
        bail!(crate::mail::Offline);
    };
    if current.expires_at <= now().saturating_add(60) {
        let tokens = request_tokens(
            &current.token_endpoint,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &current.client_id),
                ("refresh_token", &current.refresh_token),
            ],
            account,
        )
        .map_err(|error| {
            // A different process may have rotated the refresh token. Keep the new
            // credential and retry later rather than reporting its account signed out.
            if error.is::<crate::mail::SignedOut>()
                && super::stored_token(account)
                    .is_ok_and(|latest| latest.as_deref() != Some(saved.as_str()))
            {
                anyhow!(crate::mail::Offline)
            } else {
                error
            }
        })?;
        current.apply(tokens)?;
        // There is no cross-process compare-and-set Keychain API. Do not overwrite an
        // entry another process replaced while the request was in flight.
        if super::stored_token(account)?.as_deref() != Some(saved.as_str()) {
            bail!(crate::mail::Offline);
        }
        super::store_token_unlocked(account, &encode(&current)?)?;
    }
    Ok(format!("Bearer {}", current.access_token))
}

#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    token_type: String,
    expires_in: u64,
    refresh_token: Option<String>,
}

impl Credential {
    fn apply(&mut self, tokens: Tokens) -> Result<()> {
        if !tokens.token_type.eq_ignore_ascii_case("bearer") || tokens.expires_in == 0 {
            bail!("The OAuth server returned an invalid token.");
        }
        self.access_token = super::clean_token(&tokens.access_token)?;
        if let Some(refresh) = tokens.refresh_token {
            if refresh.is_empty() || refresh.len() > 16384 {
                bail!("The OAuth server returned an invalid refresh token.");
            }
            self.refresh_token = refresh;
        }
        if self.refresh_token.is_empty() {
            bail!("The server did not grant offline access.");
        }
        self.expires_at = now().saturating_add(tokens.expires_in);
        Ok(())
    }
}

fn request_tokens(url: &str, form: &[(&str, &str)], account: &str) -> Result<Tokens> {
    endpoint(url)?;
    let response = crate::http::direct()
        .post(url)
        .timeout(super::TIMEOUT)
        .send_form(form);
    match response {
        Ok(response) if response.status() == 200 => {
            let bytes = super::read_capped(response, LIMIT)?;
            serde_json::from_slice(&bytes)
                .map_err(|_| anyhow!("The OAuth server returned an invalid token."))
        }
        Err(ureq::Error::Status(400, response)) => {
            let bytes = super::read_capped(response, LIMIT)?;
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
            if value["error"] == "invalid_grant" {
                return Err(crate::mail::SignedOut {
                    account: account.to_string(),
                }
                .into());
            }
            bail!("The OAuth server refused the sign-in request.")
        }
        Err(ureq::Error::Transport(_)) => Err(crate::mail::Offline.into()),
        _ => bail!("The OAuth server refused the sign-in request."),
    }
}

/// A pending browser sign-in. Dropping it closes the local listener. A cloned cancellation
/// flag lets the UI stop a background wait without waiting for its five minute deadline.
pub struct SignIn {
    listener: TcpListener,
    redirect: String,
    session: String,
    client_id: String,
    token_endpoint: String,
    state: String,
    verifier: String,
    cancelled: Arc<AtomicBool>,
}

fn random() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| anyhow!("Could not start secure sign-in."))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    code_challenge_methods_supported: Vec<String>,
    scopes_supported: Vec<String>,
}

impl SignIn {
    /// Discovers OAuth metadata on the session's HTTPS origin and starts a public-client
    /// authorization-code flow with S256 PKCE. The client must allow ephemeral IPv4
    /// loopback redirects and refresh tokens. Blocking (metadata network request).
    pub fn start(session: &str, client_id: &str, email: &str) -> Result<(Self, String)> {
        if client_id.trim().is_empty()
            || client_id.len() > 1024
            || client_id.chars().any(char::is_control)
        {
            bail!("An OAuth public client ID must be configured for this server.");
        }
        let mut discovery = endpoint(session)?;
        discovery.set_path("/.well-known/oauth-authorization-server");
        discovery.set_query(None);
        let response = crate::http::direct()
            .get(discovery.as_str())
            .timeout(super::TIMEOUT)
            .call()
            .map_err(|_| anyhow!("The server's OAuth configuration could not be read."))?;
        if response.status() != 200 {
            bail!("The server's OAuth configuration could not be read.");
        }
        let metadata: Metadata = serde_json::from_slice(&super::read_capped(response, LIMIT)?)
            .map_err(|_| anyhow!("The server's OAuth configuration is invalid."))?;
        trusted(session, &metadata.issuer)?;
        let mut url = trusted(session, &metadata.authorization_endpoint)?;
        trusted(session, &metadata.token_endpoint)?;
        if !metadata
            .code_challenge_methods_supported
            .iter()
            .any(|method| method == "S256")
        {
            bail!("The OAuth server does not support secure browser sign-in.");
        }
        let scopes = [
            "urn:ietf:params:oauth:scope:mail",
            "urn:ietf:params:oauth:scope:contacts",
            "urn:ietf:params:oauth:scope:calendars",
            "urn:stalwart:oauth:scope:settings",
            "offline_access",
        ]
        .into_iter()
        .filter(|scope| {
            metadata
                .scopes_supported
                .iter()
                .any(|supported| supported == scope)
        })
        .collect::<Vec<_>>();
        if !scopes.contains(&"urn:ietf:params:oauth:scope:mail")
            || !scopes.contains(&"offline_access")
        {
            bail!("The OAuth server does not offer mail and offline access.");
        }
        let scope = scopes.join(" ");
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).context("opening a local sign-in port")?;
        listener.set_nonblocking(true)?;
        let redirect = format!("http://127.0.0.1:{}/", listener.local_addr()?.port());
        let verifier = random()?;
        let state = random()?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        url.query_pairs_mut().extend_pairs([
            ("client_id", client_id),
            ("redirect_uri", redirect.as_str()),
            ("response_type", "code"),
            ("code_challenge_method", "S256"),
            ("code_challenge", challenge.as_str()),
            ("state", state.as_str()),
            ("scope", scope.as_str()),
            ("login_hint", email),
        ]);
        Ok((
            Self {
                listener,
                redirect,
                session: session.to_string(),
                client_id: client_id.to_string(),
                token_endpoint: metadata.token_endpoint,
                state,
                verifier,
                cancelled: Arc::new(AtomicBool::new(false)),
            },
            url.into(),
        ))
    }

    /// Cancellation handle for the UI. Setting it true ends `finish` promptly.
    pub fn cancellation(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }

    /// Waits for the browser, exchanges its code, verifies the account can send as
    /// `email`, and returns its server and serialized Keychain secret. Saves nothing.
    /// Blocking (loopback and network).
    pub fn finish(self, email: &str) -> Result<(Server, String)> {
        let deadline = Instant::now() + Duration::from_secs(300);
        let code = loop {
            if self.cancelled.load(Ordering::Acquire) {
                bail!("Sign-in was cancelled.");
            }
            if Instant::now() >= deadline {
                bail!("Sign-in timed out. Please try again.");
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Some(code) = self.callback(stream) {
                        break code?;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(_) => bail!("The browser sign-in could not be received."),
            }
        };
        if self.cancelled.load(Ordering::Acquire) {
            bail!("Sign-in was cancelled.");
        }
        let tokens = request_tokens(
            &self.token_endpoint,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &self.client_id),
                ("redirect_uri", &self.redirect),
                ("code", &code),
                ("code_verifier", &self.verifier),
            ],
            "",
        )?;
        let mut credential = Credential {
            session_url: self.session.clone(),
            client_id: self.client_id,
            token_endpoint: self.token_endpoint,
            access_token: String::new(),
            refresh_token: String::new(),
            expires_at: 0,
        };
        credential.apply(tokens)?;
        // Fetch directly: OAuth bearer credentials never follow session redirects.
        let session = super::fetch_session(
            &self.session,
            &format!("Bearer {}", credential.access_token),
            "",
        )?;
        if !session.can_send {
            bail!(super::Refused(
                "That account cannot send mail on this server.".into()
            ));
        }
        let server = Server {
            session_url: self.session.clone(),
            username: session.username.clone(),
            ..Server::default()
        };
        let client = Arc::new(super::Client::new(
            String::new(),
            email.to_string(),
            server.clone(),
            credential.access_token.clone(),
        ));
        *client.session.lock().unwrap() = Some(Arc::new(session));
        if !server.username.eq_ignore_ascii_case(email) && client.identity_for(email).is_err() {
            bail!(super::Refused(
                "That sign-in cannot send as the entered address.".into()
            ));
        }
        credential.session_url = server.session_url.clone();
        if self.cancelled.load(Ordering::Acquire) {
            bail!("Sign-in was cancelled.");
        }
        Ok((server, encode(&credential)?))
    }

    fn callback(&self, stream: TcpStream) -> Option<Result<String>> {
        stream.set_nonblocking(false).ok()?;
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .ok()?;
        stream
            .set_write_timeout(Some(Duration::from_millis(500)))
            .ok()?;
        let mut line = String::new();
        BufReader::new(std::io::Read::take(&stream, 8192))
            .read_line(&mut line)
            .ok()?;
        let mut parts = line.split_whitespace();
        if parts.next()? != "GET" {
            return None;
        }
        let target = parts.next()?;
        if !target.starts_with('/') || target.starts_with("//") {
            return None;
        }
        let url = url::Url::parse(&self.redirect).ok()?.join(target).ok()?;
        let params: Vec<_> = url.query_pairs().collect();
        if url.path() != "/"
            || params.iter().filter(|(k, _)| k == "state").count() != 1
            || params.iter().find(|(k, _)| k == "state")?.1 != self.state
            || params.iter().filter(|(k, _)| k == "code").count() > 1
        {
            crate::gmail::respond(&stream, "404 Not Found", "Not found.");
            return None;
        }
        let result = crate::oauth::code(&self.redirect, url.as_str(), &self.state, "OAuth server");
        crate::gmail::respond(&stream, "200 OK", "Return to Nimbra to finish signing in.");
        Some(result)
    }
}
