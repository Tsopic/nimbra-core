use super::{Batch, Client, MAIL, SUBMISSION, Server, Session, is_id};
use crate::settings::AccountRef;
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delegation {
    pub owner: String,
    pub account_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedMailbox {
    pub id: String,
    pub name: String,
    pub read_only: bool,
    pub can_send: bool,
    max_mailboxes: Option<u64>,
}

pub(super) fn mailboxes(value: &Value, primary: &str) -> Vec<SharedMailbox> {
    let mut shared: Vec<_> = value["accounts"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(id, account)| {
            let capabilities = &account["accountCapabilities"];
            let mail = capabilities.get(MAIL)?.as_object()?;
            if id == primary || !is_id(id) {
                return None;
            }
            let name = crate::mail::clean_header(account["name"].as_str().unwrap_or(id));
            let read_only = account["isReadOnly"].as_bool().unwrap_or(true);
            Some(SharedMailbox {
                id: id.clone(),
                name: if name.is_empty() { id.clone() } else { name },
                read_only,
                can_send: !read_only && capabilities[SUBMISSION].is_object(),
                max_mailboxes: mail.get("maxMailboxesPerEmail").and_then(Value::as_u64),
            })
        })
        .collect();
    shared.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
    shared
}

impl Server {
    pub fn owner<'a>(&'a self, local_id: &'a str) -> &'a str {
        self.shared
            .as_ref()
            .map_or(local_id, |shared| &shared.owner)
    }

    pub fn credential_owner<'a>(
        &'a self,
        local_id: &'a str,
        accounts: &[AccountRef],
    ) -> Result<&'a str> {
        let Some(shared) = &self.shared else {
            return Ok(local_id);
        };
        if shared.owner == local_id
            || !is_id(&shared.account_id)
            || !accounts.iter().any(|entry| {
                entry.id == shared.owner
                    && entry.jmap.as_ref().is_some_and(|parent| {
                        parent.shared.is_none()
                            && parent.session_url == self.session_url
                            && parent.username == self.username
                            && parent.login == self.login
                    })
            })
        {
            bail!("The sign-in for this shared mailbox is unavailable.");
        }
        Ok(&shared.owner)
    }
}

impl Client {
    pub fn shared_mailboxes(&self) -> Result<Vec<SharedMailbox>> {
        Ok(self.session()?.shared_mailboxes.clone())
    }
}

impl Session {
    pub(super) fn select_shared(&mut self, id: &str) -> Result<()> {
        let mailbox = self
            .shared_mailboxes
            .iter()
            .find(|mailbox| mailbox.id == id)
            .ok_or_else(|| anyhow!("This shared mailbox is no longer available."))?;
        self.account_id = mailbox.id.clone();
        self.max_mailboxes = mailbox.max_mailboxes;
        self.can_send &= mailbox.can_send;
        self.read_only = mailbox.read_only;
        self.extension_accounts.clear();
        self.shared_mailboxes.clear();
        Ok(())
    }

    pub(super) fn check_shared_calls(&self, batch: &Batch, using: &[&str]) -> Result<()> {
        if !self.can_send && using.contains(&SUBMISSION) {
            bail!("This shared mailbox does not allow sending.");
        }
        for call in &batch.calls {
            if call[1]["accountId"].as_str() != Some(&self.account_id) {
                bail!("This request does not belong to the shared mailbox.");
            }
            let operation = call[0]
                .as_str()
                .and_then(|name| name.split_once('/'))
                .map(|(_, op)| op);
            if self.read_only
                && !matches!(
                    operation,
                    Some("get" | "query" | "changes" | "queryChanges")
                )
            {
                bail!("This shared mailbox is read-only.");
            }
        }
        Ok(())
    }
}
