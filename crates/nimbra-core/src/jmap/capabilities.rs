//! Only expose the selected account's usable features. Session URLs, credentials,
//! account identifiers and opaque state tokens stay inside the client.
use super::{Client, Session, address_book, calendar, settings, sieve};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub contacts: bool,
    pub calendars: bool,
    pub sieve: bool,
    pub sieve_extensions: Vec<String>,
    pub vacation: bool,
    pub quota: bool,
    pub sharing: bool,
    pub shared_mailboxes: bool,
    pub delayed_send_seconds: Option<u64>,
    pub websocket: bool,
    pub event_source: bool,
    pub concurrent_requests: usize,
}

impl From<&Session> for Capabilities {
    fn from(session: &Session) -> Self {
        let has = |kind: &str| session.extension_accounts.contains_key(kind);
        Self {
            contacts: has(address_book::CAPABILITY),
            calendars: has(calendar::CAPABILITY),
            sieve: has(sieve::CAPABILITY),
            sieve_extensions: if has(sieve::CAPABILITY) {
                session.sieve_extensions.clone()
            } else {
                Vec::new()
            },
            vacation: has(settings::VACATION_CAPABILITY),
            quota: has(settings::QUOTA_CAPABILITY),
            sharing: session.target("urn:ietf:params:jmap:mail:share").ok()
                == Some(session.account_id.as_str())
                && !session.read_only,
            shared_mailboxes: !session.shared_mailboxes.is_empty(),
            delayed_send_seconds: (session.can_send
                && !session.read_only
                && session.future_release
                && session.max_delayed_send > 0)
                .then_some(session.max_delayed_send),
            websocket: session.web_socket_url.is_some(),
            event_source: session.event_source_url.is_some(),
            concurrent_requests: session.limits.concurrent,
        }
    }
}

impl Client {
    /// May load the JMAP session. For rendering use Provider::jmap_capabilities.
    pub fn capabilities(&self) -> anyhow::Result<Capabilities> {
        Ok(self.session()?.as_ref().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jmap::{CORE, MAIL, SUBMISSION, parse_session};
    use serde_json::json;

    #[test]
    fn feature_negotiation_requires_both_scopes_and_checks_extensions() {
        let mut value = json!({
            "capabilities": {CORE:{}, MAIL:{}, SUBMISSION:{}, (sieve::CAPABILITY):{}, (calendar::CAPABILITY):{}},
            "accounts":{"a":{"accountCapabilities":{MAIL:{}, SUBMISSION:{
                "maxDelayedSend":3600,"submissionExtensions":{"futureRelease":[]}},
                (address_book::CAPABILITY):{}}}, "b":{"accountCapabilities":{
                    (sieve::CAPABILITY):{"sieveExtensions":["fileInto","REJECT"]}}}},
            "primaryAccounts":{MAIL:"a",(sieve::CAPABILITY):"b"},
            "apiUrl":"https://example.org/api", "uploadUrl":"https://example.org/upload",
            "downloadUrl":"https://example.org/download"
        });
        let caps = Capabilities::from(&parse_session(&value).unwrap());
        assert!(!caps.contacts && !caps.calendars && !caps.sharing);
        assert!(caps.sieve);
        assert_eq!(caps.sieve_extensions, ["fileinto", "reject"]);
        assert_eq!(caps.delayed_send_seconds, Some(3600));
        value["accounts"]["a"]["accountCapabilities"][SUBMISSION]["submissionExtensions"]["futureRelease"] =
            json!(["900"]);
        assert_eq!(
            Capabilities::from(&parse_session(&value).unwrap()).delayed_send_seconds,
            Some(900)
        );
        value["accounts"]["a"]["isReadOnly"] = true.into();
        assert_eq!(
            Capabilities::from(&parse_session(&value).unwrap()).delayed_send_seconds,
            None
        );
    }
}
