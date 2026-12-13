//! Drafts and sending (RFC 8621 4.8, 7). A message is built here as it is for SMTP
//! (`Outgoing::to_rfc822_from`), so From, Date and Message-ID are the app's and Bcc never
//! goes out; it is uploaded as a blob, then put in Drafts and submitted in one request:
//! `Email/import`, then `EmailSubmission/set` with the identity its From is, whose
//! envelope names every recipient (To, Cc and Bcc), and which files it in Sent and takes
//! its draft mark off once the server has it (`onSuccessUpdateEmail`).
//!
//! What a failure means is told apart as for the other providers (`outbox::failed`): until
//! the request with the submission is sent, nothing was sent (`before_sending`). When its
//! answer never came, Sent is looked in for the message's Message-ID: found there, it was
//! sent; otherwise it may have been (`MayHaveArrived`), and it is never sent again by
//! itself.

pub mod scheduled;
pub use scheduled::{RecipientDelivery, Refused, Settled, Submission};

use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use serde_json::{Map, Value, json};

use super::write::refusal;
use super::{Batch, Client, Email, back, checked, emails_in, gone};
use crate::mail::{
    MayHaveArrived, Outgoing, OutgoingFile, Person, Provider, SavedDraft, before_sending,
};
use crate::settings::{Alias, AliasSource};

/// What reading a draft to send needs.
const META: &[&str] = &[
    "id",
    "threadId",
    "blobId",
    "mailboxIds",
    "keywords",
    "receivedAt",
];

/// One of the addresses the account sends as (`Identity/get`, RFC 8621 6).
#[derive(Clone, Debug)]
pub(crate) struct Identity {
    pub(crate) id: String,
    pub(crate) name: String,
    /// An address, or `*@domain` for any address at a domain.
    pub(crate) email: String,
}

impl Identity {
    /// Whether mail from `address` may go as this identity.
    pub(super) fn sends_as(&self, address: &str) -> bool {
        let address = address.trim();
        if self.email.eq_ignore_ascii_case(address) {
            return true;
        }
        match (self.email.strip_prefix("*@"), address.rsplit_once('@')) {
            (Some(domain), Some((_, theirs))) => domain.eq_ignore_ascii_case(theirs),
            _ => false,
        }
    }
}

impl Client {
    /// The identities, fetched now. Blocking (network).
    fn fresh_identities(&self) -> Result<Vec<Identity>> {
        let identities = self.identities_for(&self.account_id()?)?;
        *self.identities.lock().unwrap() = Some(identities.clone());
        Ok(identities)
    }

    pub(super) fn identities_for(&self, account_id: &str) -> Result<Vec<Identity>> {
        let answer = self.call_one(
            "Identity/get",
            json!({ "accountId": account_id, "ids": null }),
        )?;
        if answer["accountId"].as_str() != Some(account_id) {
            bail!("The server returned identities for a different account.");
        }
        let identities: Vec<Identity> = answer
            .get("list")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|one| {
                Some(Identity {
                    id: one
                        .get("id")?
                        .as_str()
                        .filter(|id| super::is_id(id))?
                        .to_string(),
                    name: one
                        .get("name")
                        .and_then(Value::as_str)
                        .map(crate::mail::clean_header)
                        .unwrap_or_default(),
                    email: one.get("email")?.as_str()?.trim().to_string(),
                })
            })
            .collect();
        Ok(identities)
    }

    /// The identity mail from `address` goes as: that address's, else one for any address
    /// at its domain. Blocking (network, the first time).
    pub(super) fn identity_for(&self, address: &str) -> Result<Identity> {
        let kept = self.identities.lock().unwrap().clone();
        let pick = |all: &[Identity]| {
            all.iter()
                .find(|i| i.email.eq_ignore_ascii_case(address.trim()))
                .or_else(|| all.iter().find(|i| i.sends_as(address)))
                .cloned()
        };
        if let Some(found) = kept.as_deref().and_then(pick) {
            return Ok(found);
        }
        pick(&self.fresh_identities()?).ok_or_else(|| {
            anyhow!(
                "This account cannot send from {}. Add it as an identity at your provider first.",
                crate::mail::sanitize(address)
            )
        })
    }

    /// The other addresses the account may send from (`Provider::send_as`): its identities
    /// with a whole address, its own left out. Blocking (network: one `Identity/get`).
    pub(super) fn identity_aliases(&self) -> Result<Vec<Alias>> {
        Ok(self
            .fresh_identities()?
            .into_iter()
            .filter(|i| {
                !i.email.starts_with("*@")
                    && crate::mail::is_address(&i.email)
                    && !i.email.eq_ignore_ascii_case(&self.email)
            })
            .map(|i| Alias {
                address: i.email,
                name: i.name,
                source: AliasSource::Jmap,
                ..Alias::default()
            })
            .collect())
    }

    /// Who a message is from: the alias (or name) it was written from, else the account's
    /// address with its identity's name.
    fn sender(&self, outgoing: &Outgoing) -> Result<Person> {
        if let Some(from) = &outgoing.from {
            return Ok(from.clone());
        }
        let name = self
            .identity_for(&self.email)
            .map(|identity| identity.name)
            .unwrap_or_default();
        Ok(Person {
            name,
            address: self.email.clone(),
        })
    }

    /// The files a draft already had, downloaded to be attached again.
    fn kept_files(&self, outgoing: &Outgoing) -> Result<Vec<OutgoingFile>> {
        outgoing
            .kept
            .iter()
            .map(|att| {
                Ok(OutgoingFile {
                    name: att.name.clone(),
                    mime: att.mime.clone(),
                    bytes: Provider::download(self, &att.message_id, &att.attachment_id)?,
                })
            })
            .collect()
    }

    /// The account's Drafts and Sent mailboxes.
    fn drafts_and_sent(&self) -> Result<(String, Option<String>)> {
        let mailboxes = self.mailboxes()?;
        let drafts = mailboxes
            .role_id("drafts")
            .ok_or_else(|| anyhow!("This account has no Drafts mailbox."))?
            .to_string();
        Ok((drafts, mailboxes.role_id("sent").map(str::to_string)))
    }

    /// Saves a draft (`Provider::save_draft`): the message uploaded and put in Drafts, as a
    /// draft and read, and the draft it replaces (`id`) deleted in the same request, when
    /// it is still one. Blocking (network: the old draft, the upload, one request).
    pub(super) fn keep_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        // A draft the server may still send is not changed under it.
        let _held = match id {
            Some(id) => self.guard_draft(id)?,
            None => None,
        };
        let extra = self.kept_files(outgoing)?;
        let from = self.sender(outgoing)?;
        let message_id = crate::mail::new_message_id(&from.address)?;
        let raw = outgoing.to_rfc822_from(&from, &message_id, true, &extra)?;
        let (drafts, _) = self.drafts_and_sent()?;
        // Only a message that is still a draft is replaced: an id is never trusted to be one.
        let old = match id {
            Some(id) if super::is_id(id) => self
                .emails(&[id.to_string()], META)?
                .into_iter()
                .find(|email| self.is_draft(email).unwrap_or(false))
                .map(|email| email.id),
            _ => None,
        };
        let blob = self.upload_blob(&raw, "message/rfc822")?;
        let mut batch = Batch::new();
        let account = self.account_id()?;
        let imported = batch.add(
            "Email/import",
            json!({ "accountId": account, "emails": { "d": {
                "blobId": blob, "mailboxIds": { drafts: true },
                "keywords": { "$draft": true, "$seen": true } } } }),
        );
        if let Some(old) = &old {
            batch.add(
                "Email/set",
                json!({ "accountId": account, "destroy": [old] }),
            );
        }
        self.wrote();
        let answers = self.call(&batch)?;
        let answer = answers.of(&imported, "Email/import")?;
        if let Some((_, refused)) = refusal(answer, "notCreated") {
            return Err(refused.into());
        }
        let created = answer
            .pointer("/created/d")
            .ok_or_else(|| anyhow!("The draft was saved, but the server did not say where."))?;
        let email = Email {
            id: created
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| super::is_id(id))
                .ok_or_else(|| anyhow!("The draft was saved, but the server did not say where."))?
                .to_string(),
            thread_id: created
                .get("threadId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            ..Email::default()
        };
        // The old draft stays in the index until the feed names it gone, so its thread
        // (a thread of its own: every save has a Message-ID of its own) is said to change.
        self.learn(std::slice::from_ref(&email));
        self.save_index();
        Ok(SavedDraft {
            id: email.id,
            message_id,
            thread_id: email.thread_id,
        })
    }

    /// Sends a message (`Provider::send_message`). Blocking (network: the upload, then
    /// one request).
    pub(super) fn send_outgoing(&self, outgoing: &Outgoing) -> Result<()> {
        let (to, cc, bcc) = outgoing.recipients().map_err(before_sending)?;
        let extra = self.kept_files(outgoing).map_err(before_sending)?;
        let from = self.sender(outgoing).map_err(before_sending)?;
        let message_id = crate::mail::new_message_id(&from.address)?;
        let raw = outgoing
            .to_rfc822_from(&from, &message_id, false, &extra)
            .map_err(before_sending)?;
        let recipients: Vec<String> = to.into_iter().chain(cc).chain(bcc).collect();
        self.submit(&raw, &recipients, &from.address, &message_id)
    }

    /// Sends a draft as it is saved (`Provider::send_saved_draft`), without its Bcc header,
    /// from the address it was saved with, then deletes it. Blocking (network).
    pub(super) fn send_draft_as_saved(&self, id: &str) -> Result<()> {
        checked(id, "draft").map_err(before_sending)?;
        // Nor sent a second time from here.
        let _held = self.guard_draft(id)?;
        let email = self
            .emails(&[id.to_string()], META)
            .map_err(before_sending)?
            .pop()
            .ok_or_else(|| before_sending(gone("draft")))?;
        if !self.is_draft(&email).map_err(before_sending)? {
            return Err(before_sending(anyhow!("unexpected draft id")));
        }
        let raw = self.raw(&email.id).map_err(before_sending)?;
        let draft = crate::mime::draft(&raw, id, id, "")
            .ok_or_else(|| anyhow!("That draft could not be read."))
            .map_err(before_sending)?;
        let mut recipients = Vec::new();
        for list in [&draft.to, &draft.cc, &draft.bcc] {
            recipients.extend(crate::mail::addresses(list).map_err(before_sending)?);
        }
        if recipients.is_empty() {
            return Err(anyhow!("Add at least one recipient."));
        }
        let from = draft
            .from
            .map(|person| person.address)
            .filter(|address| crate::mail::is_address(address))
            .unwrap_or_else(|| self.email.clone());
        let message_id = crate::mime::headers(&raw)
            .map(|headers| headers.message_id)
            .filter(|id| crate::mail::is_message_id(id))
            .map_or_else(|| crate::mail::new_message_id(&from), Ok)
            .map_err(before_sending)?;
        let sent = crate::mail::without_bcc(&raw);
        self.submit(&sent, &recipients, &from, &message_id)?;
        if let Err(error) = self.destroy(&[email.id])
            && !crate::mail::is_gone(&error)
        {
            eprintln!("nimbra: a sent message's draft was left in Drafts");
        }
        Ok(())
    }

    /// Hands a built message to the server: uploaded, then imported into Drafts and
    /// submitted in one request (see the module's notes). `raw` has no Bcc header;
    /// `recipients` has everyone. Blocking (network).
    fn submit(
        &self,
        raw: &[u8],
        recipients: &[String],
        from: &str,
        message_id: &str,
    ) -> Result<()> {
        let identity = self.identity_for(from).map_err(before_sending)?;
        let (drafts, sent) = self.drafts_and_sent().map_err(before_sending)?;
        let blob = self
            .upload_blob(raw, "message/rfc822")
            .map_err(before_sending)?;
        let account = self.account_id().map_err(before_sending)?;
        let mut filed = Map::new();
        filed.insert(format!("mailboxIds/{drafts}"), Value::Null);
        if let Some(sent) = &sent {
            filed.insert(format!("mailboxIds/{sent}"), Value::Bool(true));
        }
        filed.insert("keywords/$draft".into(), Value::Null);
        let rcpt_to: Vec<Value> = recipients.iter().map(|r| json!({ "email": r })).collect();
        let mut batch = Batch::new();
        let imported = batch.add(
            "Email/import",
            json!({ "accountId": account, "emails": { "m": {
                "blobId": blob, "mailboxIds": { drafts.clone(): true },
                "keywords": { "$draft": true, "$seen": true } } } }),
        );
        let submitted = batch.add(
            "EmailSubmission/set",
            json!({ "accountId": account,
                "create": { "s": {
                    "identityId": identity.id,
                    "emailId": "#m",
                    "envelope": { "mailFrom": { "email": from.trim() }, "rcptTo": rcpt_to },
                } },
                "onSuccessUpdateEmail": { "#s": filed } }),
        );
        self.wrote();
        let answers = match self.call(&batch) {
            Ok(answers) => answers,
            Err(error) if error.is::<MayHaveArrived>() => {
                return self.after_unclear(message_id, &sent, error);
            }
            Err(error) => return Err(error),
        };
        // Not imported: there was nothing to submit.
        let import = answers
            .of(&imported, "Email/import")
            .map_err(before_sending)?;
        if let Some((_, refused)) = refusal(import, "notCreated") {
            return Err(refused.into());
        }
        let copy = import
            .pointer("/created/m/id")
            .and_then(Value::as_str)
            .map(str::to_string);
        let refused = match answers.of(&submitted, "EmailSubmission/set") {
            Ok(answer) => match refusal(answer, "notCreated") {
                Some((_, refused)) => Some(anyhow::Error::from(refused)),
                None if answer.pointer("/created/s").is_some() => None,
                None => Some(
                    anyhow!("The mail server did not say whether it sent the message.")
                        .context(MayHaveArrived),
                ),
            },
            Err(error) => Some(error),
        };
        if let Some(error) = refused {
            if !error.is::<MayHaveArrived>() {
                // Not sent: the copy made for it goes.
                if let Some(copy) = copy {
                    let _ = self.destroy(&[copy]);
                }
            }
            return Err(error);
        }
        Ok(())
    }

    /// The request that sends never answered: whether the message is in Sent (by its
    /// Message-ID), after a moment for the server to file it. In Sent, it went; otherwise
    /// `error` stands (it may have gone), also when Sent cannot be looked in.
    fn after_unclear(
        &self,
        message_id: &str,
        sent: &Option<String>,
        error: anyhow::Error,
    ) -> Result<()> {
        let Some(sent) = sent else {
            return Err(error);
        };
        std::thread::sleep(Duration::from_millis(1500));
        match self.in_mailbox_by_message_id(sent, message_id) {
            Ok(true) => Ok(()),
            _ => Err(error),
        }
    }

    /// Whether a mailbox holds a message with this Message-ID. Blocking (network).
    pub(super) fn in_mailbox_by_message_id(&self, mailbox: &str, message_id: &str) -> Result<bool> {
        if !crate::mail::is_message_id(message_id) {
            bail!("unexpected message id");
        }
        let account = self.account_id()?;
        let mut batch = Batch::new();
        let query = batch.add(
            "Email/query",
            json!({ "accountId": account, "filter": { "operator": "AND", "conditions": [
                { "inMailbox": mailbox },
                { "header": ["Message-ID", message_id] },
            ] }, "limit": 5 }),
        );
        let got = batch.add(
            "Email/get",
            json!({ "accountId": account, "#ids": back(&query, "Email/query", "/ids"),
                "properties": ["id", "mailboxIds"] }),
        );
        let answers = self.call(&batch)?;
        Ok(emails_in(answers.of(&got, "Email/get")?)
            .iter()
            .any(|email| email.is_in(mailbox)))
    }
}
