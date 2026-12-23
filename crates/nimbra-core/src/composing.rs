//! What a message being written is made of: the HTML part sent (what was written, the
//! signature apart, then the quoted earlier message), finding the signature again in a
//! draft, and what a reply or a forward starts with. The apps own the editor; both build
//! what is sent here.

use crate::listing::Header;
use crate::mail::{Attachment, ReplyTo};
use crate::rich::{Block, escape};

/// The class of the block a signature is sent in, which is how a draft's signature is told
/// from what was written when it is opened again.
const SIGNATURE_CLASS: &str = "nimbra-signature";

/// The HTML part of an outgoing message: what was written, the signature (already
/// `signature::clean`), then the quoted earlier message (kept as text) in Gmail's usual
/// quote block.
pub fn message_html(written: &str, signature: Option<&str>, quoted: Option<&str>) -> String {
    let signature = signature
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!("<br><div class=\"{SIGNATURE_CLASS}\">{s}</div>"))
        .unwrap_or_default();
    let mut html = format!("<div dir=\"ltr\">{written}{signature}</div>");
    if let Some(quoted) = quoted.filter(|q| !q.trim().is_empty()) {
        let mut lines = quoted.lines().peekable();
        html.push_str("<br><div class=\"nimbra-quote\">");
        // A reply: "On …, … wrote:" (on one line, or two as Gmail's plain text wraps it),
        // then the quoted lines (without their "> ").
        let all: Vec<&str> = quoted.lines().collect();
        let wrapped = all.len() > 1
            && all[0].trim_start().starts_with("On ")
            && !all[0].trim_end().ends_with("wrote:")
            && all[1].trim_end().ends_with("wrote:");
        let intro = if wrapped {
            lines.next();
            lines
                .next()
                .map(|end| format!("{} {}", all[0].trim_end(), end.trim()))
        } else {
            lines
                .next_if(|l| l.trim_end().ends_with("wrote:"))
                .map(str::to_string)
        };
        if let Some(intro) = intro {
            // Gmail leaves an empty line under it.
            lines.next_if(|l| l.trim().is_empty() && wrapped);
            html.push_str(&format!("<div>{}</div>", escape(&intro)));
            html.push_str(
                "<blockquote style=\"margin:0 0 0 .8ex;border-left:1px solid #ccc;padding-left:1ex\">",
            );
            for line in lines {
                let line = line
                    .strip_prefix("> ")
                    .or(line.strip_prefix('>'))
                    .unwrap_or(line);
                html.push_str(&escape(line));
                html.push_str("<br>");
            }
            html.push_str("</blockquote>");
        } else {
            for line in lines {
                html.push_str(&escape(line));
                html.push_str("<br>");
            }
        }
        html.push_str("</div>");
    }
    html
}

/// The part of a saved draft's HTML the user wrote: everything before the quote block.
pub fn own_html(html: &str) -> Option<String> {
    let marker = [
        "class=\"gmail_quote",
        "class=\"nimbra-quote",
        "class=gmail_quote",
    ]
    .iter()
    .filter_map(|m| html.find(m))
    .min()?;
    let start = html[..marker].rfind('<')?;
    Some(html[..start].to_string())
}

/// A saved draft's HTML split at its quote block (`own_html`): what was written, as an
/// editor loads it, and the quote block itself, kept as it was. What was written loses the
/// trailing line breaks and the one `<div dir="ltr">` that `message_html` (and Gmail) put
/// around it, so saving it again with `message_html_quoting` adds them once, not once more
/// each time. `None` when the HTML has no quote block.
pub fn draft_parts(html: &str) -> Option<(String, String)> {
    let own = own_html(html)?;
    let quote = html[own.len()..].to_string();
    Some((unwrapped(&own), quote))
}

/// What was written, without the line breaks at its end and the one `<div dir="ltr">`
/// (with no other attribute) around all of it.
fn unwrapped(own: &str) -> String {
    let mut own = own.trim_end();
    loop {
        let lower = own.to_ascii_lowercase();
        let Some(cut) = ["<br>", "<br/>", "<br />"]
            .iter()
            .find(|br| lower.ends_with(**br))
            .map(|br| own.len() - br.len())
        else {
            break;
        };
        own = own[..cut].trim_end();
    }
    let fragment = scraper::Html::parse_fragment(own);
    let root = fragment.root_element();
    let mut children = root
        .children()
        .filter(|n| n.value().as_text().is_none_or(|t| !t.trim().is_empty()));
    if let (Some(only), None) = (children.next(), children.next())
        && let Some(div) = scraper::ElementRef::wrap(only)
        && div.value().name() == "div"
        && div.value().attr("dir") == Some("ltr")
        && div.value().attrs().count() == 1
    {
        return div.inner_html();
    }
    own.to_string()
}

/// The HTML part of a draft edited again: what was written and the signature as
/// `message_html` puts them, then the draft's own quote block (`draft_parts`) exactly as
/// it was, so the quote is never rebuilt from text, lost or repeated.
pub fn message_html_quoting(written: &str, signature: Option<&str>, quote: &str) -> String {
    let mut html = message_html(written, signature, None);
    if !quote.trim().is_empty() {
        html.push_str("<br>");
        html.push_str(quote);
    }
    html
}

/// A draft's own part split into what was written and the signature it was saved with
/// (`message_html`). A draft from before signatures were kept apart has its signature in
/// what was written, and stays as it is.
pub fn split_signature(own: &str) -> (String, Option<String>) {
    let mut fragment = scraper::Html::parse_fragment(own);
    let found = fragment
        .root_element()
        .descendants()
        .filter_map(scraper::ElementRef::wrap)
        .find(|e| e.value().classes().any(|c| c == SIGNATURE_CLASS))
        .map(|e| {
            // The line break `message_html` puts before it goes with it.
            let before = e
                .prev_sibling()
                .and_then(scraper::ElementRef::wrap)
                .filter(|b| b.value().name() == "br")
                .map(|b| b.id());
            (e.id(), e.inner_html(), before)
        });
    let Some((id, signature, before)) = found else {
        return (own.to_string(), None);
    };
    for id in std::iter::once(id).chain(before) {
        if let Some(mut node) = fragment.tree.get_mut(id) {
            node.detach();
        }
    }
    (fragment.root_element().inner_html(), Some(signature))
}

/// What a new message answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Reply,
    ReplyAll,
    Forward,
    /// A forward with the message as it arrived attached (`mail::Attachment::original`),
    /// in place of it quoted under what is written. A message without a key
    /// (`Header::key`) is forwarded as `Forward` is.
    ForwardAsAttachment,
}

/// The message a reply or forward is about.
pub struct Source<'a> {
    pub subject: &'a str,
    pub sender: &'a str,
    pub header: &'a Header,
    pub body: &'a [Block],
    /// The message's own HTML, as kept when it was read (its embedded pictures as `data:`
    /// URLs): a forward or reply quotes it as it was (`Answered::quoted_html`).
    pub html: Option<&'a str>,
    pub reply_to: Option<ReplyTo>,
    /// For sample data, which has no real headers.
    pub fallback_to: Option<String>,
    pub fallback_all: &'a [String],
}

/// What a reply or forward starts with.
#[derive(Clone, Default)]
pub struct Answered {
    pub subject: String,
    /// The addresses it goes to (none for a forward).
    pub to: Vec<String>,
    /// For reply-all, who was on Cc goes on Cc again, and on my own message who was on Bcc
    /// goes on Bcc (`Header::bcc`): each where they were.
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    /// The earlier message, as text, folded under what is written and added when sent.
    pub quoted: Option<String>,
    /// A message with HTML, forwarded or replied to: as it was, cleaned
    /// (`signature::clean_message`), in Gmail's forward or reply block (`class="gmail_quote"`,
    /// which `own_html` finds again), to go under what is written in place of `quoted`'s text.
    pub quoted_html: Option<String>,
    /// The files that go along (a forward's).
    pub kept: Vec<Attachment>,
    pub reply: Option<ReplyTo>,
}

/// What a reply, reply-all or forward of `source` starts with. `own` is every address of
/// the account it is sent from, its own and its aliases (`settings::AccountRef::addresses`):
/// none is ever answered to or copied, and a message from any of them is the user's own.
/// `when` is the earlier message's date as the app writes it (empty when unknown);
/// `quote_replies`: a reply quotes the message it answers.
pub fn answer(
    kind: Answer,
    source: &Source,
    own: &[impl AsRef<str>],
    when: &str,
    quote_replies: bool,
) -> Answered {
    if kind == Answer::ForwardAsAttachment && source.header.key.is_empty() {
        return answer(Answer::Forward, source, own, when, quote_replies);
    }
    let own: Vec<&str> = own
        .iter()
        .map(|a| a.as_ref().trim())
        .filter(|a| !a.is_empty())
        .collect();
    let own = own.as_slice();
    let forward = matches!(kind, Answer::Forward | Answer::ForwardAsAttachment);
    let subject = if marked(source.subject, forward) {
        source.subject.to_string()
    } else {
        format!(
            "{} {}",
            if forward { "Fwd:" } else { "Re:" },
            source.subject
        )
    };
    let header = source.header;
    if kind == Answer::ForwardAsAttachment {
        // Its own files are in it.
        return Answered {
            subject,
            kept: vec![Attachment {
                rfc_message_id: Some(header.message_id.clone())
                    .filter(|id| crate::mail::is_message_id(id)),
                ..Attachment::original(&header.key, source.subject)
            }],
            ..Answered::default()
        };
    }
    let from = if header.from.address.is_empty() {
        source.sender.to_string()
    } else if header.from.name.is_empty() {
        header.from.address.clone()
    } else {
        format!("{} <{}>", header.from.name, header.from.address)
    };
    let body: Vec<String> = source
        .body
        .iter()
        .flat_map(|block| {
            block
                .text
                .lines()
                .map(str::to_string)
                .chain([String::new()])
        })
        .take(2000)
        .collect();
    if kind == Answer::Forward {
        let to = header
            .to
            .iter()
            .map(|p| p.address.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let mut quoted = vec![
            "---------- Forwarded message ----------".to_string(),
            format!("From: {from}"),
        ];
        if !when.is_empty() {
            quoted.push(format!("Date: {when}"));
        }
        quoted.push(format!("Subject: {}", source.subject));
        if !to.is_empty() {
            quoted.push(format!("To: {to}"));
        }
        let quoted_html = source
            .html
            .map(crate::signature::clean_message)
            .filter(|html| !html.trim().is_empty())
            .map(|html| {
                let (name, address) = (&header.from.name, &header.from.address);
                let from = match (name.is_empty(), address.is_empty()) {
                    (_, true) => format!("<b>{}</b>", escape(source.sender)),
                    (true, false) => escape(address),
                    (false, false) => format!(
                        "<b>{}</b> &lt;{}&gt;",
                        escape(name),
                        escape(address)
                    ),
                };
                let mut intro = format!("---------- Forwarded message ---------<br>From: {from}<br>");
                if !when.is_empty() {
                    intro.push_str(&format!("Date: {}<br>", escape(when)));
                }
                intro.push_str(&format!("Subject: {}<br>", escape(source.subject)));
                if !to.is_empty() {
                    intro.push_str(&format!("To: {}<br>", escape(&to)));
                }
                format!(
                    "<div class=\"gmail_quote\"><div dir=\"ltr\" class=\"gmail_attr\">{intro}</div><br><br>{html}</div>"
                )
            });
        quoted.push(String::new());
        quoted.extend(body);
        return Answered {
            subject,
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            quoted: Some(quoted.join("\n").trim_end().to_string()),
            quoted_html,
            kept: header.attachments.clone(),
            reply: None,
        };
    }
    let address = if header.from.address.is_empty() {
        source.fallback_to.clone()
    } else {
        Some(header.reply_address().to_string())
    };
    // Each address once, across the three fields, and never one of mine.
    #[derive(Default)]
    struct Fields {
        to: Vec<String>,
        cc: Vec<String>,
        bcc: Vec<String>,
    }
    impl Fields {
        fn add(&mut self, field: usize, address: &str, own: &[&str]) {
            let known = |list: &[String]| list.iter().any(|a| a.eq_ignore_ascii_case(address));
            if address.is_empty()
                || is_own(own, address)
                || known(&self.to)
                || known(&self.cc)
                || known(&self.bcc)
            {
                return;
            }
            match field {
                0 => self.to.push(address.to_string()),
                1 => self.cc.push(address.to_string()),
                _ => self.bcc.push(address.to_string()),
            }
        }
        fn is_empty(&self) -> bool {
            self.to.is_empty() && self.cc.is_empty() && self.bcc.is_empty()
        }
    }
    let mut fields = Fields::default();
    let all = kind == Answer::ReplyAll;
    // My own message: answered to whom it went, as mail apps do, not back to me: its To,
    // and for reply-all its Cc and Bcc, each in its own field. Only a note to myself comes
    // back to me.
    let mine = is_own(own, &header.from.address);
    if mine {
        for person in &header.to {
            fields.add(0, &person.address, own);
        }
        if all {
            for person in &header.cc {
                fields.add(1, &person.address, own);
            }
            for person in &header.bcc {
                fields.add(2, &person.address, own);
            }
        }
    }
    if !(mine && !fields.is_empty())
        && let Some(address) = address
    {
        if is_own(own, &address) {
            // A note to myself.
            fields.to.push(address);
        } else {
            fields.add(0, &address, own);
        }
        if all {
            if header.from.address.is_empty() {
                // Sample mail: who else, with no fields to tell them apart.
                for other in source.fallback_all {
                    fields.add(0, other, own);
                }
            } else {
                // The sender's To with the sender, and their Cc on Cc.
                for person in &header.to {
                    fields.add(0, &person.address, own);
                }
                for person in &header.cc {
                    fields.add(1, &person.address, own);
                }
            }
        }
    }
    let Fields { to, cc, bcc } = fields;
    let intro = if when.is_empty() {
        format!("{from} wrote:")
    } else {
        format!("On {when}, {from} wrote:")
    };
    // With HTML, quoted as it was (links, emphasis, colours kept), as Gmail does.
    let quoted_html = source
        .html
        .filter(|_| quote_replies)
        .map(crate::signature::clean_message)
        .filter(|html| !html.trim().is_empty())
        .map(|html| {
            format!(
                "<div class=\"gmail_quote\"><div dir=\"ltr\" class=\"gmail_attr\">{}<br></div>\
                 <blockquote class=\"gmail_quote\" style=\"margin:0 0 0 .8ex;border-left:1px solid #ccc;padding-left:1ex\">{html}</blockquote></div>",
                escape(&intro)
            )
        });
    let quoted: Vec<String> = std::iter::once(intro)
        .chain(body.iter().map(|line| format!("> {line}")))
        .collect();
    Answered {
        subject,
        to,
        cc,
        bcc,
        quoted: quote_replies.then(|| quoted.join("\n").trim_end().to_string()),
        quoted_html,
        kept: Vec::new(),
        reply: source.reply_to.clone(),
    }
}

/// Whether `subject` already starts with a reply mark ("Re:", "RE[2]:", "AW:", "SV:"…) or,
/// for a forward, a forward mark ("Fwd:", "Fw:", "WG:", "TR:"…): it is kept as it is,
/// so no second one goes in front of it.
pub(crate) fn marked(subject: &str, forward: bool) -> bool {
    const REPLY: &[&str] = &["re", "aw", "sv", "antw", "odp", "vs"];
    const FORWARD: &[&str] = &["fwd", "fw", "wg", "tr", "rv", "vb", "vl", "doorst"];
    let Some((word, _)) = subject.trim_start().split_once(':') else {
        return false;
    };
    // "Re[2]:" and "Re (2):" count the replies.
    let word = word
        .split(['[', '('])
        .next()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if forward { FORWARD } else { REPLY }.contains(&word.as_str())
}

/// Whether `address` is one of `own`, in any case.
fn is_own(own: &[&str], address: &str) -> bool {
    let address = address.trim();
    !address.is_empty() && own.iter().any(|a| a.eq_ignore_ascii_case(address))
}

/// Which of the account's addresses (`own`, its own first, then its aliases:
/// `settings::AccountRef::addresses`) a reply to the message with this header goes out
/// from: on the user's own message, the address it was sent from; else the first of them
/// in its To, then its Cc, then where it was delivered (`Header::delivered_to`, for mail
/// that reached an alias by Bcc or a list). Given as `own` spells it. `None` when none of
/// them is there: the account's own address, or the one the user picked. Memory only.
pub fn sent_to(header: &Header, own: &[impl AsRef<str>]) -> Option<String> {
    let find = |address: &str| {
        let address = address.trim();
        own.iter()
            .map(|a| a.as_ref().trim())
            .find(|a| !a.is_empty() && a.eq_ignore_ascii_case(address))
            .map(str::to_string)
    };
    find(&header.from.address)
        .or_else(|| header.to.iter().find_map(|p| find(&p.address)))
        .or_else(|| header.cc.iter().find_map(|p| find(&p.address)))
        .or_else(|| header.delivered_to.iter().find_map(|a| find(a)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::Person;

    /// Edit draft, type a line at the end, close, for each line: what is saved.
    fn edited(mut html: String, typed: &[&str]) -> String {
        for line in typed {
            let (own, quote) = draft_parts(&html).expect("a quote");
            html = message_html_quoting(&format!("{own}<div>{line}</div>"), None, &quote);
        }
        html
    }

    #[test]
    fn a_draft_edited_again_keeps_one_copy_of_its_quote_as_it_was() {
        let quote = "<div class=\"gmail_quote gmail_quote_container\"><div dir=\"ltr\" \
                     class=\"gmail_attr\">On Fri, 27 Nov 2026 at 11:54, Kristina \
                     &lt;kristina@example.com&gt; wrote:<br></div><blockquote class=\"gmail_quote\">\
                     <div>1x C-01</div><div>On 27 Nov 2026 at 10:48 +0100, Kristina wrote:</div>\
                     <blockquote>older</blockquote></blockquote></div>";
        let gmail = format!("<div dir=\"ltr\"><div>1x PLA</div><div>16kg</div></div><br>{quote}");
        let saved = edited(gmail, &["test", "test 123", "again"]);
        let (own, kept) = draft_parts(&saved).unwrap();
        assert_eq!(
            own,
            "<div>1x PLA</div><div>16kg</div><div>test</div><div>test 123</div><div>again</div>"
        );
        assert_eq!(kept, quote);
        assert_eq!(
            saved.matches("wrote:").count(),
            2,
            "the quote and the one inside it"
        );
        assert_eq!(saved.matches("gmail_quote_container").count(), 1);
        assert_eq!(saved, format!("<div dir=\"ltr\">{own}</div><br>{quote}"));
    }

    #[test]
    fn a_draft_saved_here_edited_again_is_saved_the_same_way() {
        let first = message_html(
            "<div>Sounds good.</div>",
            Some("<b>Luan</b>"),
            Some("On Fri, 27 Nov 2026 at 11:54, Kristina wrote:\n> Lunch?\n> > older"),
        );
        let (own, quote) = draft_parts(&first).unwrap();
        let (written, signature) = split_signature(&own);
        assert_eq!(written, "<div>Sounds good.</div>");
        // Saved again without a change: the very same HTML.
        assert_eq!(
            message_html_quoting(&written, signature.as_deref(), &quote),
            first
        );
        let saved = edited(
            message_html("<div>Hi</div>", None, Some("Ana wrote:\n> x")),
            &["a", "b"],
        );
        assert_eq!(saved.matches("nimbra-quote").count(), 1);
        assert_eq!(saved.matches("Ana wrote:").count(), 1);
        assert_eq!(
            draft_parts(&saved).unwrap().0,
            "<div>Hi</div><div>a</div><div>b</div>"
        );
        assert!(draft_parts("<div>No quote</div>").is_none());
        assert_eq!(
            message_html_quoting("<div>x</div>", None, " "),
            message_html("<div>x</div>", None, None)
        );
    }

    #[test]
    fn what_was_written_keeps_its_own_wrappers_and_breaks() {
        assert_eq!(
            unwrapped("<div dir=\"ltr\">Hi<br><br></div><br> <br/>"),
            "Hi<br><br>"
        );
        assert_eq!(
            unwrapped("<div dir=\"rtl\">Hi</div><br>"),
            "<div dir=\"rtl\">Hi</div>"
        );
        assert_eq!(
            unwrapped("<div dir=\"ltr\" class=\"x\">Hi</div>"),
            "<div dir=\"ltr\" class=\"x\">Hi</div>"
        );
        assert_eq!(
            unwrapped("<div>a</div><div>b</div><br>"),
            "<div>a</div><div>b</div>"
        );
        assert_eq!(unwrapped("Hi<br>"), "Hi");
        // A quote inside the wrapper (some mail apps): the wrapper is left unclosed.
        assert_eq!(unwrapped("<div dir=\"ltr\">Hi<br>"), "Hi");
    }

    #[test]
    fn a_quote_whose_attribution_gmail_wrapped_is_quoted_as_one() {
        let html = message_html(
            "Yes.",
            None,
            Some("On Fri, 27 Nov 2026 at 11:54, Ana <a@x.co>\nwrote:\n\n> Lunch?\n> > older"),
        );
        assert!(html.contains(
            "<div>On Fri, 27 Nov 2026 at 11:54, Ana &lt;a@x.co&gt; wrote:</div><blockquote"
        ));
        assert!(html.contains(">Lunch?<br>&gt; older<br></blockquote>"));
    }

    #[test]
    fn outgoing_html_escapes_and_quotes() {
        assert_eq!(
            crate::rich::text_to_html("a<b>\n\nc"),
            "<div>a&lt;b&gt;</div><div><br></div><div>c</div>"
        );
        let html = message_html(
            "<div>Hi</div>",
            None,
            Some("On Tue, Ana <a@x.co> wrote:\n> old <tag>\n> more"),
        );
        assert!(html.starts_with("<div dir=\"ltr\"><div>Hi</div></div>"));
        assert!(html.contains("On Tue, Ana &lt;a@x.co&gt; wrote:"));
        assert!(html.contains("<blockquote") && html.contains("old &lt;tag&gt;<br>more<br>"));
        assert_eq!(message_html("x", None, None), "<div dir=\"ltr\">x</div>");
        assert_eq!(
            message_html("x", Some("  "), None),
            "<div dir=\"ltr\">x</div>"
        );
    }

    #[test]
    fn a_drafts_own_part_stops_at_the_quote() {
        let html = "<div dir=\"ltr\"><b>Hi</b></div><br><div class=\"gmail_quote\">old</div>";
        assert_eq!(
            own_html(html).as_deref(),
            Some("<div dir=\"ltr\"><b>Hi</b></div><br>")
        );
        assert_eq!(own_html("<div>no quote</div>"), None);
    }

    #[test]
    fn a_signature_is_sent_apart_and_found_again_in_a_draft() {
        let html = message_html(
            "<div>Hi</div><div><br></div>",
            Some("<div><b>Luan</b></div>"),
            Some("On Tue, Ana wrote:\n> old"),
        );
        assert!(html.starts_with(
            "<div dir=\"ltr\"><div>Hi</div><div><br></div><br><div class=\"nimbra-signature\"><div><b>Luan</b></div></div></div>"
        ));
        let own = own_html(&html).unwrap();
        let (written, signature) = split_signature(&own);
        assert_eq!(signature.as_deref(), Some("<div><b>Luan</b></div>"));
        assert_eq!(
            written,
            "<div dir=\"ltr\"><div>Hi</div><div><br></div></div><br>"
        );
        // Older drafts keep their signature in what was written.
        let old = "<div dir=\"ltr\"><div>Hi</div><div class=\"sig\">Luan</div></div>";
        assert_eq!(split_signature(old), (old.to_string(), None));
    }

    fn header() -> Header {
        let person = |name: &str, address: &str| Person {
            name: name.into(),
            address: address.into(),
        };
        Header {
            from: person("Ana", "ana@example.com"),
            to: vec![
                person("", "me@example.com"),
                person("Ben", "ben@example.com"),
            ],
            cc: vec![person("", "ANA@example.com"), person("", "cy@example.com")],
            ..Header::default()
        }
    }

    #[test]
    fn a_reply_all_goes_to_everyone_but_me_once() {
        let header = header();
        let body = crate::rich::from_text(vec!["Lunch?".into()]);
        let source = Source {
            subject: "Lunch",
            sender: "Ana",
            header: &header,
            body: &body,
            html: None,
            reply_to: None,
            fallback_to: None,
            fallback_all: &[],
        };
        let all = answer(Answer::ReplyAll, &source, &["Me@example.com"], "Tue", true);
        assert_eq!(all.subject, "Re: Lunch");
        // The sender and their To on To, their Cc on Cc (Ana once, me never).
        assert_eq!(all.to, ["ana@example.com", "ben@example.com"]);
        assert_eq!(all.cc, ["cy@example.com"]);
        assert!(all.bcc.is_empty());
        assert!(
            all.quoted
                .unwrap()
                .starts_with("On Tue, Ana <ana@example.com> wrote:\n> Lunch?")
        );
        let reply = answer(Answer::Reply, &source, &["me@example.com"], "", false);
        assert_eq!(reply.to, ["ana@example.com"]);
        // My own message (sent from me): answered to whom it went, not to me.
        let sent = Header {
            from: Person {
                name: "Me".into(),
                address: "me@example.com".into(),
            },
            ..header.clone()
        };
        let mine = Source {
            subject: "Lunch",
            sender: "Me",
            header: &sent,
            body: &body,
            html: None,
            reply_to: None,
            fallback_to: None,
            fallback_all: &[],
        };
        let reply = answer(Answer::Reply, &mine, &["ME@example.com"], "", false);
        assert_eq!(reply.to, ["ben@example.com"]);
        assert!(reply.cc.is_empty() && reply.bcc.is_empty());
        let all = answer(Answer::ReplyAll, &mine, &["me@example.com"], "", false);
        assert_eq!(all.to, ["ben@example.com"]);
        assert_eq!(all.cc, ["ANA@example.com", "cy@example.com"]);
        // Who I sent it to unseen stays unseen: on Bcc again, and only for reply-all.
        let sent_bcc = Header {
            bcc: vec![Person {
                name: String::new(),
                address: "hidden@example.com".into(),
            }],
            ..sent.clone()
        };
        let mine_bcc = Source {
            subject: "Lunch",
            sender: "Me",
            header: &sent_bcc,
            body: &body,
            html: None,
            reply_to: None,
            fallback_to: None,
            fallback_all: &[],
        };
        let all = answer(Answer::ReplyAll, &mine_bcc, &["me@example.com"], "", false);
        assert_eq!(all.bcc, ["hidden@example.com"]);
        assert!(!all.to.contains(&"hidden@example.com".to_string()));
        assert!(
            answer(Answer::Reply, &mine_bcc, &["me@example.com"], "", false)
                .bcc
                .is_empty()
        );
        // A note to myself only: the reply comes back to me.
        let note = Header {
            to: vec![Person {
                name: String::new(),
                address: "me@example.com".into(),
            }],
            cc: Vec::new(),
            ..sent.clone()
        };
        let to_me = Source {
            subject: "Lunch",
            sender: "Me",
            header: &note,
            body: &body,
            html: None,
            reply_to: None,
            fallback_to: None,
            fallback_all: &[],
        };
        assert_eq!(
            answer(Answer::Reply, &to_me, &["me@example.com"], "", false).to,
            ["me@example.com"]
        );
        assert!(reply.quoted.is_none(), "replies are quoted only when asked");
        let again = Source {
            subject: "RE: Lunch",
            ..source
        };
        assert_eq!(
            answer(Answer::Reply, &again, &[""], "", true).subject,
            "RE: Lunch"
        );
    }

    #[test]
    fn a_subject_already_marked_gets_no_second_mark() {
        for (subject, forward, kept) in [
            ("Lunch", false, false),
            ("RE: Lunch", false, true),
            ("Re[2]: Lunch", false, true),
            ("AW: Lunch", false, true),
            ("SV: Lunch", false, true),
            ("Antw: Lunch", false, true),
            ("Fwd: Lunch", false, false),
            ("Plan: Q3", false, false),
            ("Fw: Lunch", true, true),
            ("WG: Lunch", true, true),
            ("Re: Lunch", true, false),
            ("Area: Lunch", true, false),
        ] {
            assert_eq!(marked(subject, forward), kept, "{subject}");
        }
    }

    fn person(name: &str, address: &str) -> Person {
        Person {
            name: name.into(),
            address: address.into(),
        }
    }

    #[test]
    fn a_reply_never_goes_to_or_copies_my_aliases() {
        // Ana wrote to my alias and copied my own address.
        let header = Header {
            from: person("Ana", "ana@example.com"),
            to: vec![
                person("", "Hello@Work.example"),
                person("Ben", "ben@example.com"),
            ],
            cc: vec![person("", "me@example.com"), person("", "cy@example.com")],
            ..Header::default()
        };
        let body = crate::rich::from_text(vec!["Lunch?".into()]);
        let source = Source {
            subject: "Lunch",
            sender: "Ana",
            header: &header,
            body: &body,
            html: None,
            reply_to: None,
            fallback_to: None,
            fallback_all: &[],
        };
        let own = ["me@example.com", "hello@work.example"];
        let all = answer(Answer::ReplyAll, &source, &own, "", false);
        assert_eq!(all.to, ["ana@example.com", "ben@example.com"]);
        assert_eq!(all.cc, ["cy@example.com"]);
        // Given as Strings, as the settings keep them, it is the same.
        let owned: Vec<String> = own.iter().map(|a| a.to_string()).collect();
        assert_eq!(
            answer(Answer::ReplyAll, &source, &owned, "", false).cc,
            all.cc
        );
        // My own message sent from the alias is mine: answered to whom it went.
        let sent = Header {
            from: person("Luan", "HELLO@work.example"),
            ..header.clone()
        };
        let mine = Source {
            header: &sent,
            reply_to: None,
            fallback_to: None,
            ..source
        };
        let reply = answer(Answer::Reply, &mine, &own, "", false);
        assert_eq!(reply.to, ["ben@example.com"]);
        // A note from one of my addresses to another comes back to me.
        let note = Header {
            from: person("", "hello@work.example"),
            to: vec![person("", "me@example.com")],
            cc: Vec::new(),
            ..Header::default()
        };
        let to_me = Source {
            header: &note,
            ..source
        };
        assert_eq!(
            answer(Answer::Reply, &to_me, &own, "", false).to,
            ["hello@work.example"]
        );
    }

    #[test]
    fn a_reply_is_sent_from_the_address_the_message_reached() {
        let own = ["me@example.com", "hello@work.example", "news@work.example"];
        let mut header = Header {
            from: person("Ana", "ana@example.com"),
            to: vec![
                person("", "team@example.com"),
                person("", "NEWS@work.example"),
            ],
            cc: vec![person("", "hello@work.example")],
            delivered_to: vec!["me@example.com".into()],
            ..Header::default()
        };
        // To before Cc, as `own` spells it.
        assert_eq!(sent_to(&header, &own).as_deref(), Some("news@work.example"));
        header.to.pop();
        assert_eq!(
            sent_to(&header, &own).as_deref(),
            Some("hello@work.example")
        );
        // Neither To nor Cc: where it was delivered (a Bcc, a list).
        header.cc.clear();
        header.delivered_to = vec!["other@example.com".into(), "Hello@Work.example".into()];
        assert_eq!(
            sent_to(&header, &own).as_deref(),
            Some("hello@work.example")
        );
        header.delivered_to.clear();
        assert_eq!(sent_to(&header, &own), None);
        // My own message: from where I sent it, whoever it went to.
        header.from = person("Luan", "news@work.example");
        header.to = vec![person("", "me@example.com")];
        assert_eq!(sent_to(&header, &own).as_deref(), Some("news@work.example"));
        let none: [&str; 0] = [];
        assert_eq!(sent_to(&header, &none), None);
    }

    #[test]
    fn a_forward_carries_the_message_and_its_files() {
        let mut header = header();
        header.attachments.push(Attachment {
            message_id: "m".into(),
            attachment_id: "a".into(),
            name: "plan.pdf".into(),
            mime: "application/pdf".into(),
            size: 3,
            rfc_message_id: None,
        });
        let body = crate::rich::from_text(vec!["See attached.".into()]);
        let source = Source {
            subject: "Plan",
            sender: "Ana",
            header: &header,
            body: &body,
            html: None,
            reply_to: None,
            fallback_to: None,
            fallback_all: &[],
        };
        let forward = answer(Answer::Forward, &source, &["me@example.com"], "Tue", true);
        assert_eq!(forward.subject, "Fwd: Plan");
        assert!(forward.to.is_empty());
        let quoted = forward.quoted.unwrap();
        assert!(quoted.starts_with("---------- Forwarded message ----------\nFrom: Ana <ana@example.com>\nDate: Tue\nSubject: Plan"));
        assert_eq!(forward.kept.len(), 1);
    }

    #[test]
    fn a_forward_of_html_mail_carries_it_as_it_was() {
        let header = Header {
            from: crate::mail::Person {
                name: "Ana <&>".into(),
                address: "ana@example.com".into(),
            },
            ..Header::default()
        };
        let body = crate::rich::from_text(vec!["Sale".into()]);
        let mut source = Source {
            subject: "Sale <today>",
            sender: "Ana",
            header: &header,
            body: &body,
            html: Some(
                "<head><style>p{}</style></head><body><h1 style=\"color:#c00\">Sale</h1><script>x()</script></body>",
            ),
            reply_to: None,
            fallback_to: None,
            fallback_all: &[],
        };
        let forward = answer(Answer::Forward, &source, &["me@example.com"], "Tue", true);
        let html = forward.quoted_html.unwrap();
        assert_eq!(
            html,
            "<div class=\"gmail_quote\"><div dir=\"ltr\" class=\"gmail_attr\">\
             ---------- Forwarded message ---------<br>From: <b>Ana &lt;&amp;&gt;</b> \
             &lt;ana@example.com&gt;<br>Date: Tue<br>Subject: Sale &lt;today&gt;<br></div>\
             <br><br><div class=\"nimbra-forwarded\">\
             <h1 style=\"color:#c00\">Sale</h1></div></div>"
        );
        // The text stays for the plain part and the folded preview.
        assert!(forward.quoted.unwrap().ends_with("Sale"));
        // Sent under what is written, and found again when the draft is saved.
        let sent = message_html_quoting("<div>FYI</div>", None, &html);
        assert_eq!(
            own_html(&sent).as_deref(),
            Some("<div dir=\"ltr\"><div>FYI</div></div><br>")
        );
        // Without HTML (or with nothing left of it), a forward is text as before.
        source.html = None;
        assert!(
            answer(Answer::Forward, &source, &[""], "", true)
                .quoted_html
                .is_none()
        );
        source.html = Some("<script>x()</script>");
        assert!(
            answer(Answer::Forward, &source, &[""], "", true)
                .quoted_html
                .is_none()
        );
        // A reply quotes it too, with its links and emphasis, unless replies quote nothing.
        source.html = Some("<b>x</b> <a href=\"https://example.com\">y</a>");
        let reply = answer(Answer::Reply, &source, &[""], "Tue", true);
        let html = reply.quoted_html.unwrap();
        assert!(html.starts_with("<div class=\"gmail_quote\"><div dir=\"ltr\" class=\"gmail_attr\">On Tue, Ana &lt;&amp;&gt; &lt;ana@example.com&gt; wrote:<br></div><blockquote"));
        assert!(html.contains("<b>x</b>") && html.contains("href=\"https://example.com/\""));
        assert!(own_html(&message_html_quoting("Yes.", None, &html)).is_some());
        assert!(
            answer(Answer::Reply, &source, &[""], "", false)
                .quoted_html
                .is_none()
        );
    }

    #[test]
    fn a_forward_as_an_attachment_carries_the_message_as_it_arrived() {
        let mut header = header();
        header.key = "18c2f".into();
        header.message_id = "<plan@example.com>".into();
        header.attachments.push(Attachment {
            message_id: "18c2f".into(),
            attachment_id: "a".into(),
            name: "plan.pdf".into(),
            mime: "application/pdf".into(),
            size: 3,
            rfc_message_id: None,
        });
        let body = crate::rich::from_text(vec!["See attached.".into()]);
        let source = Source {
            subject: "Plan: Q3/Q4",
            sender: "Ana",
            header: &header,
            body: &body,
            html: Some("<p>See attached.</p>"),
            reply_to: None,
            fallback_to: None,
            fallback_all: &[],
        };
        let forward = answer(
            Answer::ForwardAsAttachment,
            &source,
            &["me@example.com"],
            "Tue",
            true,
        );
        assert_eq!(forward.subject, "Fwd: Plan: Q3/Q4");
        assert!(forward.to.is_empty() && forward.cc.is_empty() && forward.bcc.is_empty());
        assert!(forward.quoted.is_none() && forward.quoted_html.is_none());
        assert!(forward.reply.is_none());
        // Its own files are inside it, not beside it.
        assert_eq!(
            forward.kept,
            [Attachment {
                message_id: "18c2f".into(),
                attachment_id: crate::mail::ORIGINAL.into(),
                name: "Plan_ Q3_Q4.eml".into(),
                mime: "message/rfc822".into(),
                size: 0,
                // To find it again by, if it moves on the server.
                rfc_message_id: Some("<plan@example.com>".into()),
            }]
        );
    }

    #[test]
    fn a_message_without_a_key_is_forwarded_as_text() {
        let header = header();
        let body = crate::rich::from_text(vec!["Hi".into()]);
        let source = Source {
            subject: "Fwd: Hi",
            sender: "Ana",
            header: &header,
            body: &body,
            html: None,
            reply_to: None,
            fallback_to: None,
            fallback_all: &[],
        };
        let forward = answer(Answer::ForwardAsAttachment, &source, &[""], "", true);
        assert_eq!(forward.subject, "Fwd: Hi");
        assert!(forward.quoted.unwrap().contains("Subject: Fwd: Hi"));
        assert!(forward.kept.is_empty());
    }
}
