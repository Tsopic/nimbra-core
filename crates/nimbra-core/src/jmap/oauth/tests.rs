use super::*;
use crate::fetching::serve::{Reply, Server as Fake};
use serde_json::json;
use std::io::Write as _;

fn metadata(host: &str) -> serde_json::Value {
    json!({"issuer": format!("https://{host}"),
        "authorization_endpoint": format!("https://{host}/auth/authorize"),
        "token_endpoint": format!("https://{host}/auth/token"),
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["urn:ietf:params:oauth:scope:mail", "offline_access", "urn:stalwart:oauth:scope:security", "urn:stalwart:oauth:scope:full"]})
}

fn credential(host: &str) -> (Server, Credential) {
    let server = Server {
        session_url: format!("https://{host}/jmap/session"),
        ..Server::default()
    };
    let credential = Credential {
        session_url: server.session_url.clone(),
        client_id: "public-native".into(),
        token_endpoint: format!("https://{host}/auth/token"),
        access_token: "access-old".into(),
        refresh_token: "refresh-old".into(),
        expires_at: 0,
    };
    (server, credential)
}

#[test]
fn regular_passwords_and_tokens_are_unchanged_and_marker_is_unambiguous() {
    let mut server = Server::default();
    assert_eq!(authorization("", &server, "token").unwrap(), "Bearer token");
    server.login = Some("user".into());
    for password in [
        "password",
        "{\"access_token\":\"token\"}",
        "nimbra-jmap-oauth-v1",
    ] {
        assert_eq!(
            authorization("", &server, password).unwrap(),
            server.authorization(password)
        );
    }
    assert!(super::super::clean_password(&format!("{MARKER}{{}}")).is_err());
    assert!(super::super::clean_token(&format!("{MARKER}{{}}")).is_err());
    assert!(authorization("", &server, &format!("{MARKER}{{}}")).is_err());
}

#[test]
fn metadata_and_saved_endpoints_require_the_same_https_origin() {
    for raw in [
        "http://mail.example/auth",
        "https://evil.example/auth",
        "https://user@mail.example/auth",
        "https://mail.example/auth#fragment",
    ] {
        assert!(trusted("https://mail.example/jmap/session", raw).is_err());
    }
    let fake = Fake::start(&["oauth-metadata.example"]);
    let mut value = metadata("oauth-metadata.example");
    value["token_endpoint"] = json!("https://elsewhere.example/token");
    fake.reply(
        "/.well-known/oauth-authorization-server",
        Reply::json(200, &value),
    );
    assert!(
        SignIn::start(
            "https://oauth-metadata.example/jmap/session",
            "client",
            "you@example.com"
        )
        .is_err()
    );
    let (server, mut credential) = credential("oauth-metadata.example");
    credential.token_endpoint = "http://oauth-metadata.example/token".into();
    assert!(authorization("", &server, &encode(&credential).unwrap()).is_err());
}

fn pending(host: &str) -> (SignIn, String, Fake) {
    let fake = Fake::start(&[host]);
    fake.reply(
        "/.well-known/oauth-authorization-server",
        Reply::json(200, &metadata(host)),
    );
    let (pending, url) = SignIn::start(
        &format!("https://{host}/jmap/session"),
        "native-id",
        "you@example.com",
    )
    .unwrap();
    (pending, url, fake)
}

fn callback(pending: &SignIn, target: &str) -> Option<Result<String>> {
    let mut stream = TcpStream::connect(pending.listener.local_addr().unwrap()).unwrap();
    write!(stream, "GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let (incoming, _) = pending.listener.accept().unwrap();
    pending.callback(incoming)
}

#[test]
fn browser_url_has_s256_pkce_and_loopback_and_rejects_stray_callbacks() {
    let (pending, url, _) = pending("oauth-browser.example");
    let url = url::Url::parse(&url).unwrap();
    let params: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(
        params["code_challenge"],
        URL_SAFE_NO_PAD.encode(Sha256::digest(pending.verifier.as_bytes()))
    );
    assert_eq!(params["client_id"], "native-id");
    assert_eq!(
        params["scope"],
        "urn:ietf:params:oauth:scope:mail offline_access"
    );
    assert_eq!(params["state"], pending.state);
    let redirect = url::Url::parse(&params["redirect_uri"]).unwrap();
    assert_eq!(redirect.host_str(), Some("127.0.0.1"));
    assert!(redirect.port().is_some());
    assert!(callback(&pending, "/?state=wrong&code=stolen").is_none());
    assert!(
        callback(
            &pending,
            &format!(
                "/?state={}&state={}&code=stolen",
                pending.state, pending.state
            )
        )
        .is_none()
    );
    assert!(
        callback(
            &pending,
            &format!("/favicon.ico?state={}&code=stolen", pending.state)
        )
        .is_none()
    );
    assert_eq!(
        callback(
            &pending,
            &format!("/?state={}&code=accepted", pending.state)
        )
        .unwrap()
        .unwrap(),
        "accepted"
    );
    assert!(
        callback(
            &pending,
            &format!("/?state={}&error=access_denied", pending.state)
        )
        .unwrap()
        .unwrap_err()
        .to_string()
        .contains("cancelled")
    );
}

#[test]
fn cancellation_stops_loopback_wait_without_network_or_keychain() {
    let (pending, _, fake) = pending("oauth-cancel.example");
    pending.cancellation().store(true, Ordering::Release);
    assert!(
        pending
            .finish("you@example.com")
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
    assert_eq!(fake.requests(), 1);
}

#[test]
fn refresh_rotates_once_and_forgotten_or_replaced_secrets_are_honored() {
    crate::oauth::memory_keychain::install();
    let fake = Fake::start(&["oauth-refresh.example"]);
    fake.reply("/auth/token", Reply::json(200, &json!({"access_token":"access-new", "token_type":"Bearer", "expires_in":3600, "refresh_token":"refresh-new"})));
    let (server, credential) = credential("oauth-refresh.example");
    let account = crate::mail::new_account_id().unwrap();
    let secret = encode(&credential).unwrap();
    super::super::store_token(&account, &secret).unwrap();
    assert_eq!(
        authorization(&account, &server, &secret).unwrap(),
        "Bearer access-new"
    );
    assert_eq!(
        authorization(&account, &server, &secret).unwrap(),
        "Bearer access-new"
    );
    assert_eq!(fake.requests(), 1);
    let saved = super::super::stored_token(&account).unwrap().unwrap();
    let rotated = decode(&saved, &server).unwrap().unwrap();
    assert_eq!(rotated.refresh_token, "refresh-new");
    assert_eq!(
        fake.log()[0].form("refresh_token").as_deref(),
        Some("refresh-old")
    );
    super::super::store_token(&account, "replacement-api-key").unwrap();
    assert!(
        authorization(&account, &server, &secret)
            .unwrap_err()
            .is::<crate::mail::Offline>()
    );
    super::super::forget_token(&account);
    assert!(
        authorization(&account, &server, &secret)
            .unwrap_err()
            .is::<crate::mail::SignedOut>()
    );
    assert_eq!(fake.requests(), 1);
}

#[test]
#[cfg(feature = "jmap-shared")]
fn shared_refresh_failure_signs_out_the_requesting_mailbox() {
    use super::super::{Client, Delegation, forget_token, store_token};

    crate::oauth::memory_keychain::install();
    let fake = Fake::start(&["shared-expiry.example"]);
    fake.reply(
        "/auth/token",
        Reply::json(400, &json!({"error":"invalid_grant"})),
    );
    let (mut server, credential) = credential("shared-expiry.example");
    let owner = crate::mail::new_account_id().unwrap();
    let mailbox = crate::mail::new_account_id().unwrap();
    let secret = encode(&credential).unwrap();
    store_token(&owner, &secret).unwrap();
    server.shared = Some(Delegation {
        owner: owner.clone(),
        account_id: "team".into(),
    });
    let client = Client::new(mailbox.clone(), "team@example.com".into(), server, secret);
    let error = client.session().err().unwrap();
    forget_token(&owner);
    assert_eq!(fake.requests(), 1);
    assert_eq!(
        error
            .downcast_ref::<crate::mail::SignedOut>()
            .unwrap()
            .account,
        mailbox
    );
}

#[test]
fn token_redirects_and_invalid_grants_are_not_followed_or_echoed() {
    let fake = Fake::start(&["oauth-errors.example", "oauth-steal.example"]);
    fake.reply(
        "/token",
        Reply::redirect("https://oauth-steal.example/steal"),
    );
    let error = request_tokens(
        "https://oauth-errors.example/token",
        &[("refresh_token", "secret")],
        "account",
    )
    .err()
    .unwrap();
    assert!(!error.to_string().contains("secret"));
    assert_eq!(fake.requests(), 1);
    fake.reply(
        "/token",
        Reply::json(
            400,
            &json!({"error":"invalid_grant", "error_description":"secret"}),
        ),
    );
    let error = request_tokens("https://oauth-errors.example/token", &[], "account")
        .err()
        .unwrap();
    assert!(error.is::<crate::mail::SignedOut>());
    assert!(!error.to_string().contains("secret"));
}

#[test]
fn browser_exchange_checks_pkce_and_identity_before_returning_a_keychain_secret() {
    let (pending, _, fake) = pending("oauth-complete.example");
    let verifier = pending.verifier.clone();
    let redirect = pending.redirect.clone();
    fake.handle(move |request| {
        if request.path != "/auth/token" { return None; }
        assert_eq!(request.form("grant_type").as_deref(), Some("authorization_code"));
        assert_eq!(request.form("code_verifier").as_deref(), Some(verifier.as_str()));
        assert_eq!(request.form("redirect_uri").as_deref(), Some(redirect.as_str()));
        assert_eq!(request.form("code").as_deref(), Some("code-from-browser"));
        Some(Reply::json(200, &json!({"access_token":"access-result", "token_type":"Bearer", "expires_in":3600, "refresh_token":"refresh-result"})))
    });
    fake.reply("/jmap/session", Reply::json(200, &json!({
        "capabilities": { super::super::CORE: {}, super::super::MAIL: {}, super::super::SUBMISSION: {} },
        "accounts": {"account1": {"accountCapabilities": {super::super::MAIL: {}, super::super::SUBMISSION: {}}}},
        "primaryAccounts": {super::super::MAIL: "account1"}, "username":"you@example.com",
        "apiUrl":"https://oauth-complete.example/api", "downloadUrl":"https://oauth-complete.example/download",
        "uploadUrl":"https://oauth-complete.example/upload"
    })));
    let mut browser = TcpStream::connect(pending.listener.local_addr().unwrap()).unwrap();
    write!(
        browser,
        "GET /?state={}&code=code-from-browser HTTP/1.1\r\nHost: localhost\r\n\r\n",
        pending.state
    )
    .unwrap();
    let (server, secret) = pending.finish("you@example.com").unwrap();
    assert_eq!(server.username, "you@example.com");
    assert_eq!(
        authorization("", &server, &secret).unwrap(),
        "Bearer access-result"
    );
    let credential = decode(&secret, &server).unwrap().unwrap();
    assert_eq!(credential.refresh_token, "refresh-result");
    assert_eq!(
        fake.log().last().unwrap().header("Authorization"),
        Some("Bearer access-result")
    );
}

#[test]
fn replacement_during_refresh_is_not_overwritten() {
    crate::oauth::memory_keychain::install();
    let fake = Fake::start(&["oauth-race.example"]);
    let (server, credential) = credential("oauth-race.example");
    let account = crate::mail::new_account_id().unwrap();
    let secret = encode(&credential).unwrap();
    super::super::store_token(&account, &secret).unwrap();
    let key = account.clone();
    fake.handle(move |_| {
        // Simulates another process, which does not share the in-process mutex.
        super::super::store_token_unlocked(&key, "replacement").unwrap();
        Some(Reply::json(
            200,
            &json!({"access_token":"refreshed", "token_type":"Bearer", "expires_in":3600}),
        ))
    });
    assert!(
        authorization(&account, &server, &secret)
            .unwrap_err()
            .is::<crate::mail::Offline>()
    );
    assert_eq!(
        super::super::stored_token(&account).unwrap().as_deref(),
        Some("replacement")
    );
    super::super::forget_token(&account);
}
