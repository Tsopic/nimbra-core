//! Mail sharing: <https://www.ietf.org/archive/id/draft-ietf-jmap-mail-sharing-00.txt>
//! and <https://www.rfc-editor.org/rfc/rfc9670>.
//! Stalwart implements per-principal and per-right patches in
//! <https://github.com/stalwartlabs/stalwart/blob/main/crates/jmap/src/api/acl.rs>.
//! Each mutation is a targeted patch guarded by the Mailbox/get state.
use super::super::{Batch, CORE, Client, MAIL, checked};
use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const MAIL_SHARE: &str = "urn:ietf:params:jmap:mail:share";
pub const RIGHTS: &[&str] = &[
    "mayReadItems",
    "mayAddItems",
    "mayRemoveItems",
    "maySetSeen",
    "maySetKeywords",
    "mayCreateChild",
    "mayRename",
    "mayDelete",
    "maySubmit",
    "mayShare",
    "maySetMetadata",
];
pub type ShareRights = BTreeMap<String, bool>;

#[derive(Clone, Debug)]
pub struct MailboxPermissions {
    pub id: String,
    pub name: String,
    pub my_rights: ShareRights,
    pub share_with: BTreeMap<String, ShareRights>,
    pub immutable: bool,
}
impl MailboxPermissions {
    pub fn writable(&self) -> bool {
        !self.immutable && self.my_rights.get("mayShare") == Some(&true)
    }
}
#[derive(Clone, Debug)]
pub struct MailboxSharing {
    pub account_id: String,
    pub state: String,
    pub read_only: bool,
    pub mailboxes: Vec<MailboxPermissions>,
}

fn parse(value: Value, account_id: String, read_only: bool) -> Result<MailboxSharing> {
    ensure!(
        value["accountId"].as_str() == Some(&account_id),
        "Wrong sharing account."
    );
    let state = value["state"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Missing mailbox state."))?
        .to_owned();
    let list = value["list"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Missing mailboxes."))?;
    let mut mailboxes = Vec::new();
    for item in list {
        let id = item["id"].as_str().unwrap_or_default();
        checked(id, "mailbox")?;
        let my_rights = serde_json::from_value(item["myRights"].clone())?;
        let share_with = if item["shareWith"].is_null() {
            BTreeMap::new()
        } else {
            serde_json::from_value(item["shareWith"].clone())?
        };
        // Unknown/invalid immutable flags fail closed. Current Stalwart omits it.
        let immutable = item
            .get("isImmutable")
            .is_some_and(|v| v.as_bool() != Some(false));
        mailboxes.push(MailboxPermissions {
            id: id.into(),
            name: crate::mail::clean_header(item["name"].as_str().unwrap_or(id)),
            my_rights,
            share_with,
            immutable,
        });
    }
    Ok(MailboxSharing {
        account_id,
        state,
        read_only,
        mailboxes,
    })
}

fn patch(
    snapshot: &MailboxSharing,
    mailbox: &str,
    principal: &str,
    rights: Option<&ShareRights>,
) -> Result<Value> {
    checked(mailbox, "mailbox")?;
    checked(principal, "principal")?;
    ensure!(!snapshot.state.is_empty(), "Missing mailbox state.");
    ensure!(!snapshot.read_only, "This account is read-only.");
    let entry = snapshot
        .mailboxes
        .iter()
        .find(|m| m.id == mailbox)
        .ok_or_else(|| anyhow::anyhow!("Mailbox unavailable."))?;
    ensure!(entry.writable(), "Mailbox sharing is read-only.");
    if let Some(rights) = rights {
        ensure!(
            !rights.is_empty() && rights.values().any(|r| *r),
            "Select at least one right."
        );
        for (right, granted) in rights {
            ensure!(RIGHTS.contains(&right.as_str()), "Unknown sharing right.");
            if *granted {
                ensure!(
                    entry.my_rights.get(right) == Some(&true),
                    "Cannot grant a right you do not have."
                );
            }
        }
    } else {
        ensure!(
            entry.share_with.contains_key(principal),
            "This principal has no share to revoke."
        );
    }
    let mut changes = serde_json::Map::new();
    if let Some(rights) = rights {
        if entry.share_with.contains_key(principal) {
            // Preserve server extensions and all rights not edited by this client.
            for (right, granted) in rights {
                changes.insert(format!("shareWith/{principal}/{right}"), json!(granted));
            }
        } else {
            changes.insert(format!("shareWith/{principal}"), json!(rights));
        }
    } else {
        changes.insert(format!("shareWith/{principal}"), Value::Null);
    }
    Ok(
        json!({"accountId":snapshot.account_id,"ifInState":snapshot.state,"update":{(mailbox):changes}}),
    )
}

impl Client {
    pub fn mailbox_sharing(&self) -> Result<MailboxSharing> {
        let session = self.session()?;
        ensure!(
            session.target(MAIL_SHARE)? == session.account_id,
            "Sharing is unavailable for this account."
        );
        let mut batch = Batch::new();
        let id = batch.add("Mailbox/get", json!({"accountId":session.account_id,"properties":["id","name","myRights","shareWith"]}));
        let answers = self.request(&session, &batch, &[CORE, MAIL, MAIL_SHARE])?;
        parse(
            answers.of(&id, "Mailbox/get")?.clone(),
            session.account_id.clone(),
            session.read_only,
        )
    }

    pub fn set_mailbox_share(
        &self,
        snapshot: &MailboxSharing,
        mailbox: &str,
        principal: &str,
        rights: Option<&ShareRights>,
    ) -> Result<()> {
        let session = self.session()?;
        ensure!(
            session.target(MAIL_SHARE)? == session.account_id
                && snapshot.account_id == session.account_id,
            "Sharing account changed."
        );
        ensure!(!session.read_only, "This account is read-only.");
        let args = patch(snapshot, mailbox, principal, rights)?;
        let mut batch = Batch::new();
        let id = batch.add("Mailbox/set", args);
        let answers = self.request(&session, &batch, &[CORE, MAIL, MAIL_SHARE])?;
        let result = answers.of(&id, "Mailbox/set")?;
        ensure!(
            result["accountId"].as_str() == Some(&snapshot.account_id),
            "Wrong sharing response account."
        );
        if result["updated"].get(mailbox).is_none() || result["notUpdated"].get(mailbox).is_some() {
            bail!("Sharing was not updated. Refresh permissions before trying again.");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn snapshot() -> MailboxSharing {
        parse(json!({"accountId":"a","state":"s1","list":[{"id":"m","name":"Inbox","myRights":{"mayShare":true,"mayReadItems":true},"shareWith":{"p":{"mayReadItems":true,"futureRight":true}}}]}), "a".into(), false).unwrap()
    }
    #[test]
    fn capability_must_be_advertised_on_the_server_and_selected_account() {
        use super::super::super::{CORE, MAIL, parse_session};
        let mut value = json!({
            "capabilities": {CORE: {}, MAIL: {}, MAIL_SHARE: {}},
            "primaryAccounts": {MAIL: "a"},
            "accounts": {"a": {"accountCapabilities": {MAIL: {}, MAIL_SHARE: {}}},
                         "b": {"isReadOnly": true, "accountCapabilities": {MAIL: {}, MAIL_SHARE: {}}}},
            "apiUrl": "https://jmap.example/api", "downloadUrl": "https://jmap.example/d/{blobId}",
            "uploadUrl": "https://jmap.example/upload", "state": "session", "username": "me"
        });
        let mut session = parse_session(&value).unwrap();
        assert_eq!(session.target(MAIL_SHARE).unwrap(), "a");
        session.select_shared("b").unwrap();
        assert_eq!(session.target(MAIL_SHARE).unwrap(), "b");
        assert!(session.read_only);
        value["accounts"]["a"]["accountCapabilities"]
            .as_object_mut()
            .unwrap()
            .remove(MAIL_SHARE);
        assert!(parse_session(&value).unwrap().target(MAIL_SHARE).is_err());
        value["capabilities"]
            .as_object_mut()
            .unwrap()
            .remove(MAIL_SHARE);
        let mut session = parse_session(&value).unwrap();
        session.select_shared("b").unwrap();
        assert!(session.target(MAIL_SHARE).is_err());
    }

    #[test]
    fn targeted_change_preserves_other_principals_and_extensions() {
        let v = patch(
            &snapshot(),
            "m",
            "p",
            Some(&BTreeMap::from([("mayReadItems".into(), true)])),
        )
        .unwrap();
        assert_eq!(v["ifInState"], "s1");
        assert_eq!(v["update"]["m"], json!({"shareWith/p/mayReadItems":true}));
    }
    #[test]
    fn grant_and_revoke_target_only_one_principal() {
        let rights = BTreeMap::from([("mayReadItems".into(), true)]);
        assert_eq!(
            patch(&snapshot(), "m", "new", Some(&rights)).unwrap()["update"]["m"],
            json!({"shareWith/new":{"mayReadItems":true}})
        );
        assert_eq!(
            patch(&snapshot(), "m", "p", None).unwrap()["update"]["m"],
            json!({"shareWith/p":null})
        );
        assert!(patch(&snapshot(), "m", "absent", None).is_err());
    }
    #[test]
    fn rejects_read_only_immutable_missing_authority_and_escalation() {
        let mut s = snapshot();
        s.read_only = true;
        assert!(patch(&s, "m", "p", None).is_err());
        s.read_only = false;
        s.mailboxes[0].immutable = true;
        assert!(patch(&s, "m", "p", None).is_err());
        s.mailboxes[0].immutable = false;
        assert!(
            patch(
                &s,
                "m",
                "p",
                Some(&BTreeMap::from([("mayDelete".into(), true)]))
            )
            .is_err()
        );
        s.mailboxes[0].my_rights.clear();
        assert!(patch(&s, "m", "p", None).is_err());
    }
    #[test]
    fn rejects_malformed_principals_state_and_wrong_accounts() {
        assert!(patch(&snapshot(), "m", "p/evil", None).is_err());
        let mut s = snapshot();
        s.state.clear();
        assert!(patch(&s, "m", "p", None).is_err());
        assert!(
            parse(
                json!({"accountId":"other","state":"s","list":[]}),
                "a".into(),
                false
            )
            .is_err()
        );
    }
}
