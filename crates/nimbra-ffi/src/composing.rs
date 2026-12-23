//! `Engine`: what a message being written starts with, and the HTML sent, as the macOS
//! app builds them (`nimbra_core::composing`).

use nimbra_core::composing::{self, Answer};
use nimbra_core::{listing, mail};

use crate::engine::{Engine, Open};
use crate::error::{NimbraError, Result};
use crate::types::*;

/// The row whose latest message a reply or forward of `id` answers, with its messages: a
/// thread's, from the device when it is kept with them, else fetched; or, for a message row
/// (`mail::message_row_id`), that message alone, always fetched, its reply still in its
/// thread.
fn row_to_answer(open: &Open, id: &str) -> Result<listing::Row> {
    if let Some((thread, _)) = mail::message_row(id) {
        let message = open.client.message(id)?;
        let mut row = listing::Row::from_summary(mail::row_of(&*open.client, id, false)?);
        // Before the message is filled in, which says what thread its reply goes in.
        row.id = Some(thread.to_string());
        row.message = None;
        row.fill(vec![message]);
        return Ok(row);
    }
    if let Some(row) = listing::kept_thread(&open.store, id) {
        return Ok(row);
    }
    let mut row = match listing::find_kept(&open.store, id) {
        Some(row) => row,
        None => listing::Row::from_summary(open.client.summary(id, false)?),
    };
    row.fill(open.client.thread(id)?);
    Ok(row)
}

#[uniffi::export]
impl Engine {
    /// What a reply, reply-all or forward of a thread's latest message starts with: its
    /// subject, who it goes to (never the account itself nor one of its aliases, each once;
    /// reply-all keeps Cc and, on the account's own message, Bcc where they were), the
    /// earlier message quoted (a reply only when Quote replies is on), the files a forward
    /// carries (a forward as an attachment: the message itself, as an `.eml`, and nothing
    /// quoted), the account's default signature, and the address it is from (the alias the
    /// message was sent to, else the account's own). `date_text` is that message's date as the app writes
    /// it (it goes into "On …, … wrote:").
    ///
    /// `thread_id` may also be a message's row id (`messages_page`, `search_messages`): then
    /// it answers exactly that message, whatever came after it in its conversation, and
    /// `DraftStart::reply` names the conversation, so the answer joins it.
    ///
    /// From the device when the thread is kept with its messages; else, and always for a
    /// message's row, network.
    pub fn start_answer(
        &self,
        account_id: String,
        thread_id: String,
        kind: AnswerKind,
        date_text: String,
    ) -> Result<DraftStart> {
        let open = self.connect(&account_id)?;
        let row = row_to_answer(&open, &thread_id)?;
        let account = self
            .account(&account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        let own = account.addresses();
        // The address it was sent to, else the one Gmail starts new mail from.
        let from = composing::sent_to(&row.header, &own)
            .or_else(|| account.default_from().map(|p| p.address))
            .unwrap_or_else(|| account.email.clone());
        let sender = row.header.from.label().to_string();
        let answered = composing::answer(
            match kind {
                AnswerKind::Reply => Answer::Reply,
                AnswerKind::ReplyAll => Answer::ReplyAll,
                AnswerKind::Forward => Answer::Forward,
                AnswerKind::ForwardAsAttachment => Answer::ForwardAsAttachment,
            },
            &composing::Source {
                subject: &row.subject,
                sender: &sender,
                header: &row.header,
                body: &row.body,
                html: None,
                reply_to: row.reply.as_ref().map(|(_, reply)| reply.clone()),
                fallback_to: None,
                fallback_all: &[],
            },
            &own,
            date_text.trim(),
            self.preferences().quote_replies,
        );
        let signature = self.signature_for(account_id, Some(from.clone()));
        Ok(DraftStart {
            subject: answered.subject,
            to: answered.to,
            cc: answered.cc,
            bcc: answered.bcc,
            quoted: answered.quoted,
            kept: answered.kept.iter().map(AttachmentInfo::from).collect(),
            reply: answered.reply.map(|reply| ReplyRef {
                thread_id: reply.thread_id,
                message_id: reply.message_id,
                references: reply.references,
            }),
            signature,
            from,
        })
    }
}

/// The HTML part of an outgoing message, as the Mac sends it: what was written, the
/// signature (already cleaned: a `SignatureInfo`'s HTML) in its own block, then the quoted
/// earlier message (as text) in the usual quote block. Memory only.
#[uniffi::export]
pub fn message_html(written: String, signature: Option<String>, quoted: Option<String>) -> String {
    composing::message_html(&written, signature.as_deref(), quoted.as_deref())
}

/// A saved draft's HTML taken apart again: what was written (without the quote) and the
/// signature it was saved with. `None` for what was written when the HTML has no quote
/// block: then all of it was written. Memory only.
#[uniffi::export]
pub fn split_draft_html(html: String) -> DraftParts {
    let own = composing::own_html(&html);
    let (written, signature) = composing::split_signature(own.as_deref().unwrap_or(&html));
    DraftParts { written, signature }
}

/// A saved draft's HTML split at its quote block, for editing it again: what was written
/// (without the wrapper and line breaks `message_html` puts around it; its signature still
/// in it, for `split_draft_html`) and the quote block exactly as the draft has it. Keep the
/// quote and save with `message_html_quoting`, so it goes out as it was, once. `None` when
/// the HTML has no quote block. Memory only.
#[uniffi::export]
pub fn draft_parts(html: String) -> Option<DraftQuote> {
    composing::draft_parts(&html).map(|(written, quote)| DraftQuote { written, quote })
}

/// The HTML part of a draft edited again: what was written and the signature as
/// `message_html` puts them, then the draft's own quote block (`draft_parts`) unchanged.
/// Memory only.
#[uniffi::export]
pub fn message_html_quoting(written: String, signature: Option<String>, quote: String) -> String {
    composing::message_html_quoting(&written, signature.as_deref(), &quote)
}

/// Text as the editor's HTML: escaped, a `<div>` per line. Memory only.
#[uniffi::export]
pub fn text_to_html(text: String) -> String {
    nimbra_core::rich::text_to_html(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{engine, fake_account};

    /// A conversation of two messages, the older from Old, the newer from New.
    fn two(engine: &Engine, email: &str) -> (String, std::sync::Arc<nimbra_core::testing::Fake>) {
        let (id, fake) = fake_account(engine, email);
        fake.add_message("t", "old", &["INBOX"], 1);
        fake.add_message("t", "new", &["INBOX"], 2);
        (id, fake)
    }

    #[test]
    fn a_message_row_is_answered_itself_not_its_conversations_latest() {
        let engine = engine();
        let (id, _fake) = two(&engine, "answer-row@example.com");
        let answer = |row: &str, kind| {
            engine
                .start_answer(id.clone(), row.into(), kind, "Tue".into())
                .unwrap()
        };
        let row = mail::message_row_id("t", "old");
        for kind in [AnswerKind::Reply, AnswerKind::ReplyAll] {
            let start = answer(&row, kind);
            assert_eq!(start.to, ["old@example.com"]);
            assert_eq!(start.subject, "Re: Subject t");
            let reply = start.reply.unwrap();
            assert_eq!(
                reply.thread_id, "t",
                "in its conversation, never the row's id"
            );
            assert_eq!(reply.message_id, format!("<{row}@example.com>"));
        }
        let forward = answer(&row, AnswerKind::Forward);
        assert_eq!(forward.subject, "Fwd: Subject t");
        assert!(forward.to.is_empty() && forward.reply.is_none());
        let quoted = forward.quoted.unwrap();
        assert!(quoted.contains("old@example.com") && !quoted.contains("new@example.com"));
        assert!(quoted.contains(&format!("Body of {row}")), "{quoted}");
        let attached = answer(&row, AnswerKind::ForwardAsAttachment);
        assert_eq!(attached.kept.len(), 1);
        assert_eq!(attached.kept[0].message_id, "old");
        // The conversation still answers its latest, also once it is kept.
        engine.read_thread(id.clone(), "t".into()).unwrap();
        assert_eq!(answer("t", AnswerKind::Reply).to, ["new@example.com"]);
        assert_eq!(answer(&row, AnswerKind::Reply).to, ["old@example.com"]);
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_trashed_message_is_answered_and_a_deleted_one_is_not_found() {
        let engine = engine();
        let (id, fake) = two(&engine, "answer-gone@example.com");
        fake.add_message("t", "binned", &["TRASH"], 3);
        let start = |message: &str| {
            engine.start_answer(
                id.clone(),
                mail::message_row_id("t", message),
                AnswerKind::Reply,
                String::new(),
            )
        };
        assert_eq!(start("binned").unwrap().to, ["binned@example.com"]);
        assert!(matches!(start("deleted"), Err(NimbraError::NotFound)));
        engine.remove_account(id).unwrap();
    }
}
