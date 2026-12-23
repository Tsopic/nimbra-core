//! Links in mail, as the macOS app follows them: email links (RFC 6068), unsubscribing
//! from a list, and a message's remote images when the user asks for them.

use nimbra_core::{mail, mailto, rich};

use crate::error::{NimbraError, Result};

/// What an email link fills a new message with.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MailtoDraft {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub body: String,
    /// The address `from=` asks to write from (not in RFC 6068), as it is given: the app
    /// starts the message from that account or alias only when it is one of the user's
    /// own, and otherwise leaves From as it would be.
    #[uniffi(default = None)]
    pub from: Option<String>,
}

/// How to leave a mailing list (`MailMessage.unsubscribe`).
#[derive(Clone, Debug, PartialEq, uniffi::Enum)]
pub enum Unsubscribe {
    /// Open it in the browser, where the list asks for confirmation.
    Web { url: String },
    /// Send exactly this message, from the account the mail came to, without a signature:
    /// a program reads it.
    Mail {
        to: String,
        subject: String,
        body: String,
    },
}

/// A `mailto:` link as a new message, or `None` when it is not one. Memory only.
#[uniffi::export]
pub fn parse_mailto(link: String) -> Option<MailtoDraft> {
    let found = mailto::parse(&link)?;
    Some(MailtoDraft {
        to: found.to,
        cc: found.cc,
        bcc: found.bcc,
        subject: found.subject,
        body: found.body,
        from: found.from,
    })
}

/// The `nimbra://message/…` link to the email with this Message-ID (with or without its
/// angle brackets), to copy and open again in Nimbra on any device that has it; `None`
/// when it is not a Message-ID. The link names the email only: opening one only ever shows
/// it. Memory only.
#[uniffi::export]
pub fn message_link(message_id: String) -> Option<String> {
    nimbra_core::links::message_link(&message_id)
}

/// The Message-ID (in angle brackets) a Nimbra link names, for `Engine::find_linked_message`;
/// `None` when it is not one this version understands (another scheme, another kind, too
/// long, or not a Message-ID). Memory only.
#[uniffi::export]
pub fn parse_message_link(link: String) -> Option<String> {
    match nimbra_core::links::parse(&link)? {
        nimbra_core::links::Link::Message(id) => Some(id),
    }
}

/// Whether `text` is a Nimbra link at all (`nimbra:`), understood or not: one
/// `parse_message_link` does not read is then from a newer version. Memory only.
#[uniffi::export]
pub fn is_nimbra_link(text: String) -> bool {
    nimbra_core::links::is_link(&text)
}

/// What a list's unsubscribe link asks for, or `None` when it is not valid. A `mailto:`
/// link gives one address, a subject and a plain body: never a Cc or a Bcc. Memory only.
#[uniffi::export]
pub fn unsubscribe_action(link: String) -> Option<Unsubscribe> {
    let link = link.trim();
    if link.to_ascii_lowercase().starts_with("https://") {
        return Some(Unsubscribe::Web {
            url: link.to_string(),
        });
    }
    let found = mail::unsubscribe_mail(link)?;
    Some(Unsubscribe::Mail {
        to: found.to,
        subject: found.subject,
        body: found.body,
    })
}

/// Downloads one of a message's remote images, when the user asked for them: https on a
/// public host only (checked at every redirect, so a message cannot probe the local
/// network), size-capped, with a timeout, its format read from the bytes. Network.
#[uniffi::export]
pub fn fetch_remote_image(url: String) -> Result<Vec<u8>> {
    rich::fetch_image(&url)
        .map(|(_, bytes)| bytes)
        .map_err(|error| NimbraError::invalid(format!("{error:#}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_are_read_as_on_the_mac() {
        let draft =
            parse_mailto("mailto:ana@example.com?subject=Hi&cc=ben@example.com".into()).unwrap();
        assert_eq!(draft.to, ["ana@example.com"]);
        assert_eq!(draft.subject, "Hi");
        assert_eq!(
            unsubscribe_action("https://example.com/leave".into()),
            Some(Unsubscribe::Web {
                url: "https://example.com/leave".into()
            })
        );
        match unsubscribe_action("mailto:leave@example.com?subject=out&cc=x@example.com".into()) {
            Some(Unsubscribe::Mail { to, subject, .. }) => {
                assert_eq!(
                    (to.as_str(), subject.as_str()),
                    ("leave@example.com", "out")
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(unsubscribe_action("javascript:alert(1)".into()).is_none());
        assert!(fetch_remote_image("http://127.0.0.1/x.png".into()).is_err());
    }

    #[test]
    fn a_mailto_link_says_who_it_asks_to_write_from() {
        let draft = parse_mailto("mailto:ana@example.com?from=me@example.com".into()).unwrap();
        assert_eq!(draft.from.as_deref(), Some("me@example.com"));
        assert_eq!(
            parse_mailto("mailto:ana@example.com".into()).unwrap().from,
            None
        );
    }

    #[test]
    fn a_message_link_is_made_and_read_back() {
        let link = message_link("abc@example.com".into()).unwrap();
        assert!(link.starts_with("nimbra://message/"));
        assert!(is_nimbra_link(link.clone()));
        assert_eq!(
            parse_message_link(link).as_deref(),
            Some("<abc@example.com>")
        );
        assert_eq!(parse_message_link("nimbra://other/x".into()), None);
        assert!(is_nimbra_link("NIMBRA://other/x".into()));
        assert!(!is_nimbra_link("https://example.com".into()));
        assert_eq!(message_link(String::new()), None);
    }
}
