//! Opt-in RFC 8620 §7 HTTPS push for a separately operated notification bridge.
//! No method contacts the bridge; only the authenticated JMAP server receives its URL.
use anyhow::{Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Batch, CORE, Client, checked};
use crate::store::Store;

/// Opaque per-account installation identifier, kept in the encrypted local store.
/// Do not copy the store to another installation while using push.
pub struct Installation(String);
impl Installation {
    pub fn load(store: &Store) -> Result<Self> {
        let mut bytes = [0; 24];
        getrandom::getrandom(&mut bytes).map_err(|_| anyhow!("Cannot create push identity."))?;
        let candidate = URL_SAFE_NO_PAD.encode(bytes);
        let id: String = store.update("jmap-push-installation", |id: &mut String| {
            if id.is_empty() {
                *id = candidate;
            }
        })?;
        checked(&id, "installation")?;
        Ok(Self(id))
    }
}

/// Bridge's RFC 8291 public key and authentication secret. Intentionally no Debug.
/// The bridge keeps its private key; Nimbra never generates or stores that key.
pub struct EncryptionKeys {
    p256dh: String,
    auth: String,
}
impl EncryptionKeys {
    pub fn new(p256dh: String, auth: String) -> Result<Self> {
        let key = URL_SAFE_NO_PAD
            .decode(&p256dh)
            .map_err(|_| anyhow!("Invalid bridge public key."))?;
        let auth_bytes = URL_SAFE_NO_PAD
            .decode(&auth)
            .map_err(|_| anyhow!("Invalid bridge authentication secret."))?;
        if key.len() != 65 || key[0] != 4 || auth_bytes.len() != 16 {
            bail!(
                "Bridge keys require an uncompressed P-256 public key and a 16-byte authentication secret."
            );
        }
        Ok(Self { p256dh, auth })
    }
}

/// Safe metadata only: neither endpoint, encryption secrets nor verification codes.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    pub id: String,
    pub device_client_id: String,
    pub expires: Option<String>,
    #[serde(default)]
    pub types: Option<Vec<String>>,
}

fn endpoint_ok(endpoint: &str) -> Result<()> {
    let url = url::Url::parse(endpoint).map_err(|_| anyhow!("Use an HTTPS bridge URL."))?;
    if endpoint.len() > 4096
        || url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || endpoint.chars().any(char::is_control)
    {
        bail!("Use an HTTPS bridge URL without user information or a fragment.");
    }
    Ok(())
}

fn create_args(
    installation: &Installation,
    endpoint: &str,
    keys: Option<&EncryptionKeys>,
    consent: bool,
) -> Result<Value> {
    if !consent {
        bail!("Explicit consent is required before registering a bridge.");
    }
    endpoint_ok(endpoint)?;
    let mut object = json!({"deviceClientId": installation.0, "url": endpoint,
        "types": ["Email", "Mailbox"], "expires": null});
    if let Some(keys) = keys {
        object["keys"] = json!({"p256dh": keys.p256dh, "auth": keys.auth});
    }
    Ok(json!({"create": {"bridge": object}}))
}

impl Client {
    // PushSubscription is user-scoped: no accountId and only the core capability.
    fn subscription_call(&self, method: &str, args: Value) -> Result<Value> {
        if self.server.delegation().is_some() {
            bail!("Use a primary JMAP account for push.");
        }
        let session = self.session()?;
        let mut batch = Batch::new();
        let id = batch.add(method, args);
        self.request(&session, &batch, &[CORE])
            .and_then(|answers| answers.of(&id, method).cloned())
            .map_err(|_| anyhow!("The push subscription request failed; refresh before retrying."))
    }

    /// Lists only subscriptions whose deviceClientId matches this local installation.
    /// URLs are write-only in RFC 8620 and are deliberately never exposed here.
    pub fn push_subscriptions(&self, installation: &Installation) -> Result<Vec<Subscription>> {
        let answer = self.subscription_call(
            "PushSubscription/get",
            json!({"ids": null, "properties": ["id", "deviceClientId", "expires", "types"]}),
        )?;
        owned(&answer, installation)
    }

    /// Explicit registration. The bridge receives a PushVerification from the server;
    /// the user must obtain its code separately and call verify_push_subscription.
    /// Do not automatically retry on ambiguous failures: refresh the list first.
    pub fn create_push_subscription(
        &self,
        installation: &Installation,
        endpoint: &str,
        keys: Option<&EncryptionKeys>,
        consent: bool,
    ) -> Result<String> {
        let args = create_args(installation, endpoint, keys, consent)?;
        let answer = self.subscription_call("PushSubscription/set", args)?;
        super::sieve::set_ok(&answer, "created", "notCreated", "bridge")
            .map_err(|_| anyhow!("The server did not confirm push registration."))?;
        let id = answer["created"]["bridge"]["id"]
            .as_str()
            .ok_or_else(|| anyhow!("The server omitted the subscription id."))?;
        checked(id, "subscription")?;
        self.wrote();
        Ok(id.to_owned())
    }

    /// Only this installation's subscription can be verified; code is never persisted.
    pub fn verify_push_subscription(
        &self,
        installation: &Installation,
        id: &str,
        code: &str,
    ) -> Result<()> {
        checked(id, "subscription")?;
        if code.is_empty() || code.len() > 4096 || code.chars().any(char::is_control) {
            bail!("Enter the bridge's verification code.");
        }
        self.require_owned_subscription(installation, id)?;
        let answer = self.subscription_call(
            "PushSubscription/set",
            json!({"update": {id: {"verificationCode": code}}}),
        )?;
        super::sieve::set_ok(&answer, "updated", "notUpdated", id)
            .map_err(|_| anyhow!("The server did not confirm push verification."))?;
        self.wrote();
        Ok(())
    }

    /// Refreshes ownership before revocation; never destroys another device's row.
    pub fn revoke_push_subscription(&self, installation: &Installation, id: &str) -> Result<()> {
        checked(id, "subscription")?;
        self.require_owned_subscription(installation, id)?;
        let answer = self.subscription_call("PushSubscription/set", json!({"destroy": [id]}))?;
        super::sieve::set_ok(&answer, "destroyed", "notDestroyed", id)
            .map_err(|_| anyhow!("The server did not confirm push revocation."))?;
        self.wrote();
        Ok(())
    }

    fn require_owned_subscription(&self, installation: &Installation, id: &str) -> Result<()> {
        if !self
            .push_subscriptions(installation)?
            .iter()
            .any(|row| row.id == id)
        {
            bail!("That subscription is not owned by this installation.");
        }
        Ok(())
    }
}

fn owned(answer: &Value, installation: &Installation) -> Result<Vec<Subscription>> {
    let list = answer["list"]
        .as_array()
        .ok_or_else(|| anyhow!("The server omitted its subscriptions."))?;
    list.iter()
        .filter(|v| v["deviceClientId"].as_str() == Some(&installation.0))
        .map(|v| {
            let row: Subscription = serde_json::from_value(v.clone())
                .map_err(|_| anyhow!("Invalid subscription metadata."))?;
            checked(&row.id, "subscription")?;
            if row
                .expires
                .as_ref()
                .is_some_and(|expires| expires.len() > 64 || expires.chars().any(char::is_control))
            {
                bail!("Invalid subscription expiry.");
            }
            Ok(row)
        })
        .collect()
}

#[cfg(test)]
#[path = "subscriptions/tests.rs"]
mod tests;
