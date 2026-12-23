//! Turns an email body into a flat list of styled blocks the UI can draw natively.
//!
//! This is deliberately not a browser: scripts, styles, forms and embedded frames are
//! dropped, hidden preheader text is skipped, layout tables are flattened into reading
//! order, and remote images are only described here, never fetched. Fetching happens
//! separately, on request, through [`fetch_image`].

use std::io::Read as _;
use std::ops::Range;
use std::time::Duration;

use anyhow::{Result, bail};
use scraper::{ElementRef, Html, Node};

const MAX_BLOCKS: usize = 600;
const MAX_CHARS: usize = 60_000;
/// The most paragraphs of a plain-text message: its text is already capped
/// (`mail::MAX_TEXT_CHARS`), so this only guards against one of empty lines.
const MAX_TEXT_BLOCKS: usize = 200_000;
const MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Block {
    pub kind: Kind,
    /// Nesting depth inside quoted text.
    pub quote: u8,
    pub text: String,
    /// Styled runs, in order and never overlapping.
    pub spans: Vec<Span>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Kind {
    Paragraph,
    Heading(u8),
    Item {
        marker: String,
        depth: u8,
    },
    Code,
    Rule,
    /// A picture, with the size its HTML gave it (`width` and `height`, as attributes or
    /// in its style), in CSS pixels: a signature's icons are drawn small, as the mail
    /// meant. `None` when not given. Blocks kept before sizes were read have none.
    Image {
        src: String,
        alt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        height: Option<u32>,
    },
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Span {
    pub range: Range<usize>,
    pub bold: bool,
    pub italic: bool,
    pub code: bool,
    /// Destination, already limited to http, https, mailto and links to an email
    /// (`links::parse`: `nimbra://message/…`).
    pub link: Option<String>,
}

impl Block {
    fn plain(kind: Kind, text: String) -> Self {
        Block {
            kind,
            quote: 0,
            text,
            spans: Vec::new(),
        }
    }
}

/// Remote images referenced by these blocks, in order, without duplicates.
pub fn image_sources(blocks: &[Block]) -> Vec<String> {
    let mut sources = Vec::new();
    for block in blocks {
        if let Kind::Image { src, .. } = &block.kind
            && !sources.contains(src)
        {
            sources.push(src.clone());
        }
    }
    sources
}

// ------------------------------------------------------------------ plain text

/// Plain-text mail: one block per paragraph, with bare URLs made clickable.
pub fn from_text(paragraphs: Vec<String>) -> Vec<Block> {
    paragraphs
        .into_iter()
        .take(MAX_TEXT_BLOCKS)
        .map(|text| {
            let spans = find_urls(&text)
                .into_iter()
                .map(|range| Span {
                    link: Some(link_to(&text[range.clone()])),
                    range,
                    bold: false,
                    italic: false,
                    code: false,
                })
                .collect();
            Block {
                spans,
                ..Block::plain(Kind::Paragraph, text)
            }
        })
        .collect()
}

/// Where `text` writes out an address to link: a web address (`http://`, `https://`,
/// `www.` or a bare domain with a common ending), a link to an email (`message_links`) or an
/// email address. `link_to` gives each one's destination.
fn find_urls(text: &str) -> Vec<Range<usize>> {
    let mut found = web_addresses(text);
    // One inside a web address (`https://x.example/?to=nimbra:message/…`) is part of it.
    for link in message_links(text) {
        if !found
            .iter()
            .any(|url| url.start < link.end && link.start < url.end)
        {
            found.push(link);
        }
    }
    for email in emails(text).into_iter().chain(bare_domains(text)) {
        if !found
            .iter()
            .any(|url| url.start < email.end && email.start < url.end)
        {
            found.push(email);
        }
    }
    found.sort_by_key(|range| range.start);
    found
}

/// Where a link to `address`, written out in mail as `find_urls` finds it, goes: a web
/// address without its scheme opens as https, an email address writes to it.
fn link_to(address: &str) -> String {
    if address.contains("://") || crate::links::is_link(address) {
        address.to_string()
    } else if address.contains('@') && !address.contains(['/', '?', '#', ':']) {
        format!("mailto:{address}")
    } else {
        format!("https://{address}")
    }
}

/// Sentence punctuation right after an address is not part of it.
const TRAILING: [char; 9] = ['.', ',', ')', ']', ';', ':', '!', '?', '\''];

fn web_addresses(text: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(offset) = text[from..].find(['h', 'H', 'w', 'W']) {
        let start = from + offset;
        let rest = &text[start..];
        let starts = |prefix: &str| {
            rest.as_bytes()
                .get(..prefix.len())
                .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
        };
        let scheme = if starts("https://") {
            "https://".len()
        } else if starts("http://") {
            "http://".len()
        } else if starts("www.") && !text[..start].ends_with(continues_word) {
            0
        } else {
            from = start + 1;
            continue;
        };
        let len = rest
            .find(|c: char| c.is_whitespace() || "<>\"".contains(c))
            .unwrap_or(rest.len());
        let len = before_entity(&rest[..len]);
        let url = rest[..len].trim_end_matches(TRAILING);
        // After `www.`, a host name of its own: `www.example.com`, not `www.nodomain`.
        let linked = if scheme > 0 {
            url.len() > scheme
        } else {
            // A `www.` cut to `www` by its trailing dot names no host (and has no byte 4).
            url.get(4..).is_some_and(|rest| {
                host_named(&rest[..rest.find(['/', '?', '#', ':']).unwrap_or(rest.len())])
            })
        };
        if linked {
            found.push(start..start + url.len());
        }
        from = start + len.max(1);
    }
    found
}

/// Links to an email written out in `text`, only those `links::parse` reads: any other
/// `nimbra:` address stays text.
fn message_links(text: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(offset) = find_ascii_ci(&text[from..], "nimbra:") {
        let start = from + offset;
        let rest = &text[start..];
        let len = rest
            .find(|c: char| c.is_whitespace() || "<>\"".contains(c))
            .unwrap_or(rest.len());
        let link = rest[..before_entity(&rest[..len])].trim_end_matches(TRAILING);
        if !text[..start].ends_with(continues_word) && crate::links::parse(link).is_some() {
            found.push(start..start + link.len());
        }
        from = start + len;
    }
    found
}

/// Endings a bare domain (`google.com/maps`) is linked with: common ones only, and none that
/// is also a file type (`.zip`, `.mov`, `.md`, `.sh`), so file names and `node.js` stay text.
const BARE_ENDINGS: &[&str] = &[
    "com", "org", "net", "edu", "gov", "io", "co", "ai", "app", "dev", "me", "us", "uk", "ca",
    "de", "fr", "nl", "eu", "au", "nz", "in", "jp", "it", "es", "ch", "se", "no", "dk", "fi", "be",
    "at", "ie", "pl", "br", "mx", "cn", "ru", "kr", "tw", "hk", "sg", "za", "ar", "cl", "pt", "gr",
    "cz", "tr", "il", "ua", "ro", "hu", "vn", "tv", "info", "biz", "xyz", "online", "site",
    "store", "tech", "blog", "shop", "cloud", "news", "email", "studio", "design",
];

/// Bare domains written out as words, with a path or not: `google.com`, `shop.co.uk/sale`.
fn bare_domains(text: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut at = 0;
    // `;` too: in markup, `&nbsp;google.com&gt;` is a domain between entities.
    for word in text.split(|c: char| c.is_whitespace() || "<>\"(;".contains(c)) {
        let start = at;
        at += word.len()
            + text[at + word.len()..]
                .chars()
                .next()
                .map_or(0, char::len_utf8);
        let word = word[..before_entity(word)].trim_end_matches(TRAILING);
        let host = &word[..word.find(['/', '?', '#', ':']).unwrap_or(word.len())];
        let ending = host.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        if host_named(host) && BARE_ENDINGS.contains(&ending.as_str()) {
            found.push(start..start + word.len());
        }
    }
    found
}

/// How much of `address` comes before an entity that ends it in markup (`URL_ENDS`).
fn before_entity(address: &str) -> usize {
    URL_ENDS
        .iter()
        .filter_map(|e| address.find(e))
        .fold(address.len(), usize::min)
}

/// Whether a character before `www.` or an email address makes it part of a longer word.
fn continues_word(c: char) -> bool {
    c.is_alphanumeric() || "._%+-/@".contains(c)
}

/// A host name with a top-level domain: `example.com`, not `localhost` or `1.2.3`.
fn host_named(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.chars().count() >= 2 && tld.chars().all(char::is_alphabetic))
}

fn emails(text: &str) -> Vec<Range<usize>> {
    let local_char = |c: char| c.is_ascii_alphanumeric() || "._%+-".contains(c);
    let domain_char = |c: char| c.is_alphanumeric() || c == '.' || c == '-';
    let mut found = Vec::new();
    for (at, _) in text.match_indices('@') {
        let before = &text[..at];
        let start = before
            .char_indices()
            .rev()
            .take_while(|&(_, c)| local_char(c))
            .last()
            .map_or(at, |(i, _)| i);
        let after = &text[at + 1..];
        let domain = after[..after.find(|c: char| !domain_char(c)).unwrap_or(after.len())]
            .trim_end_matches(TRAILING);
        let local = &text[start..at];
        if local.is_empty()
            || local.starts_with('.')
            || local.ends_with('.')
            || text[..start].ends_with(continues_word)
            || !host_named(domain)
        {
            continue;
        }
        found.push(start..at + 1 + domain.len());
    }
    found
}

/// Elements whose text is never linked: a link already, or text not shown as such.
const UNLINKED: &[&str] = &[
    "a", "head", "title", "script", "style", "textarea", "svg", "math", "noscript", "template",
    "button", "select", "option", "iframe", "object",
];
/// Of those, the ones whose content is text up to their end tag, never markup.
const RAW_TEXT: &[&str] = &["title", "script", "style", "textarea"];
/// Entities that end a web address written in markup (a `;` after one is trimmed with the
/// punctuation): `&amp;` is part of one, these never.
const URL_ENDS: &[&str] = &["&lt", "&gt", "&quot", "&apos", "&nbsp", "&#"];

/// `html` with each web address written out as text (`http://` or `https://`, outside a
/// link) made a link, as Gmail shows one, for the email's own view: the reader links them
/// itself (`from_html`). Links to an email (`nimbra://message/…`) stay text here: that view
/// follows only web and mail links. Only text between tags changes; tags, comments and the text of
/// links, scripts, styles and form fields stay byte for byte.
pub fn link_bare_urls(html: &str) -> String {
    let mut out = String::with_capacity(html.len() + html.len() / 64);
    // The unlinked element the text is in, and how deep in elements of that name.
    let mut inside: Option<(String, usize)> = None;
    let mut at = 0;
    while at < html.len() {
        let Some(offset) = html[at..].find('<') else {
            push_linked(&mut out, &html[at..], inside.is_none());
            break;
        };
        let lt = at + offset;
        push_linked(&mut out, &html[at..lt], inside.is_none());
        let rest = &html[lt..];
        let end = if let Some(comment) = rest.strip_prefix("<!--") {
            comment.find("-->").map_or(html.len(), |e| lt + 4 + e + 3)
        } else if rest.starts_with("<!") || rest.starts_with("<?") {
            rest.find('>').map_or(html.len(), |e| lt + e + 1)
        } else if let Some(name) = tag_name(&rest[1..]) {
            let end = tag_end(html, lt);
            // By the tag's text, not by bytes: what comes before its `>` may be a character
            // of several bytes (an unquoted attribute's `”`).
            let closing = html[lt..end].ends_with("/>");
            if !closing && RAW_TEXT.contains(&name.as_str()) {
                // Its text, to its end tag, as it is: never markup, wherever it is.
                let close = format!("</{name}");
                let text_end = find_ascii_ci(&html[end..], &close).map_or(html.len(), |e| end + e);
                out.push_str(&html[lt..text_end]);
                at = text_end;
                continue;
            }
            match &mut inside {
                Some((open, depth)) if *open == name && !closing => *depth += 1,
                None if !closing && UNLINKED.contains(&name.as_str()) => {
                    inside = Some((name, 1));
                }
                _ => {}
            }
            end
        } else if let Some(name) = rest.strip_prefix("</").and_then(tag_name) {
            if let Some((open, depth)) = &mut inside
                && *open == name
            {
                *depth -= 1;
                if *depth == 0 {
                    inside = None;
                }
            }
            tag_end(html, lt)
        } else {
            // A `<` that starts no tag is text.
            out.push('<');
            at = lt + 1;
            continue;
        };
        out.push_str(&html[lt..end]);
        at = end;
    }
    out
}

/// The lowercase name of a tag that starts `rest` (after its `<` or `</`).
fn tag_name(rest: &str) -> Option<String> {
    if !rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return None;
    }
    let len = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == ':'))
        .unwrap_or(rest.len());
    Some(rest[..len].to_ascii_lowercase())
}

/// Where the tag starting at `lt` ends, after its `>`: a `>` in a quoted attribute does not
/// end it.
fn tag_end(html: &str, lt: usize) -> usize {
    let mut quote = None;
    for (i, c) in html[lt..].char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, '>') => return lt + i + 1,
            _ => {}
        }
    }
    html.len()
}

/// Where `needle` (ASCII) first is in `hay`, case aside.
fn find_ascii_ci(hay: &str, needle: &str) -> Option<usize> {
    hay.as_bytes()
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Text from between tags, with its web addresses linked when `link`.
fn push_linked(out: &mut String, text: &str, link: bool) {
    if !link || !(text.contains('.') || text.contains("://")) {
        out.push_str(text);
        return;
    }
    let mut at = 0;
    for url in find_urls(text) {
        let address = &text[url.clone()];
        if crate::links::is_link(address) {
            continue;
        }
        out.push_str(&text[at..url.start]);
        out.push_str(&format!("<a href=\"{}\">{address}</a>", link_to(address)));
        at = url.start + address.len();
    }
    out.push_str(&text[at..]);
}

// ------------------------------------------------------------------ html

pub fn from_html(html: &str) -> Vec<Block> {
    let document = Html::parse_document(html);
    let mut builder = Builder::default();
    builder.walk(document.root_element());
    builder.flush();
    builder.blocks
}

/// What is left to do, the next step last. A stack, not recursion: a message can nest
/// elements deeper than a thread's stack can follow.
enum Step<'a> {
    Text(&'a str),
    Element(ElementRef<'a>),
    Leave(Leave),
}

/// What closing an element undoes.
enum Leave {
    Link(Option<String>),
    Styled(fn(&mut Builder) -> &mut u32),
    Heading,
    Quote(u8),
    Pre,
    List,
    Item,
    Block,
    /// A `<div>`, and where its text starts (`Builder::leave`).
    Div(usize),
    Forward,
}

#[derive(Default)]
struct Builder {
    blocks: Vec<Block>,
    text: String,
    spans: Vec<Span>,
    chars: usize,
    bold: u32,
    italic: u32,
    code: u32,
    link: Option<String>,
    quote: u8,
    heading: Option<u8>,
    preformatted: bool,
    /// One entry per open list: `Some(n)` is the next number of an ordered list.
    lists: Vec<Option<u32>>,
    /// Marker waiting for the first text of the current list item.
    marker: Option<String>,
    /// Gmail quote blocks open around the current element that were kept (a forward).
    forwards: u32,
}

const SKIPPED: &[&str] = &[
    "script", "style", "head", "title", "meta", "link", "svg", "noscript", "template", "iframe",
    "object", "embed", "form", "input", "button", "select", "textarea", "video", "audio",
];

const BLOCKS: &[&str] = &[
    "p",
    "div",
    "section",
    "article",
    "header",
    "footer",
    "main",
    "aside",
    "table",
    "tbody",
    "thead",
    "tfoot",
    "tr",
    "td",
    "th",
    "ul",
    "ol",
    "li",
    "blockquote",
    "pre",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "center",
    "address",
    "figure",
    "figcaption",
    "dl",
    "dt",
    "dd",
];

impl Builder {
    fn full(&self) -> bool {
        self.blocks.len() >= MAX_BLOCKS || self.chars >= MAX_CHARS
    }

    fn walk(&mut self, root: ElementRef) {
        let mut steps = Vec::new();
        push_children(&mut steps, root);
        while let Some(step) = steps.pop() {
            match step {
                Step::Leave(leave) => self.leave(leave),
                _ if self.full() => {}
                Step::Text(text) => self.push_text(text),
                Step::Element(element) => self.element(element, &mut steps),
            }
        }
    }

    fn element<'a>(&mut self, element: ElementRef<'a>, steps: &mut Vec<Step<'a>>) {
        let value = element.value();
        let name = value.name();
        if SKIPPED.contains(&name) || is_hidden(value.attr("style")) {
            return;
        }
        // Gmail wraps the quoted earlier messages in these; the thread view shows them
        // as their own messages instead. A forward sits in the same block, but it is the
        // message itself, so only a block that quotes a reply is left out, and nothing
        // inside a forward is.
        if is_gmail_quote(element) {
            if self.forwards == 0 && quotes_a_reply(element) {
                return;
            }
            self.forwards += 1;
            steps.push(Step::Leave(Leave::Forward));
        }
        let leave = match name {
            "br" => {
                if !self.text.is_empty() {
                    self.text.push('\n');
                }
                return;
            }
            "hr" => {
                self.flush();
                self.blocks.push(Block {
                    quote: self.quote,
                    ..Block::plain(Kind::Rule, String::new())
                });
                return;
            }
            "img" => {
                self.image(element);
                return;
            }
            "b" | "strong" => self.styled(|b| &mut b.bold),
            "i" | "em" => self.styled(|b| &mut b.italic),
            "code" | "tt" | "kbd" => self.styled(|b| &mut b.code),
            "a" => {
                let previous = self.link.take();
                self.link = value.attr("href").and_then(safe_link).or(previous.clone());
                Leave::Link(previous)
            }
            _ if BLOCKS.contains(&name) => self.block(name),
            _ => {
                push_children(steps, element);
                return;
            }
        };
        steps.push(Step::Leave(leave));
        push_children(steps, element);
    }

    fn styled(&mut self, counter: fn(&mut Self) -> &mut u32) -> Leave {
        *counter(self) += 1;
        Leave::Styled(counter)
    }

    fn block(&mut self, name: &str) -> Leave {
        if name == "div" {
            // A line of its own: under the text before it, in the same block; after an
            // empty line (a `<br>` between two `<div>`s), a block of its own.
            if self.text.ends_with("\n\n") {
                self.flush();
            } else if !self.text.is_empty() && !self.text.ends_with('\n') {
                self.text.push('\n');
            }
        } else {
            self.flush();
        }
        match name {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.heading = Some(name.as_bytes()[1] - b'0');
                Leave::Heading
            }
            "blockquote" => {
                let outer = self.quote;
                self.quote = outer.saturating_add(1);
                Leave::Quote(outer)
            }
            "pre" => {
                self.preformatted = true;
                Leave::Pre
            }
            "ul" | "ol" => {
                self.lists.push((name == "ol").then_some(1));
                Leave::List
            }
            // Editors write one `<div>` a line (Gmail, Outlook, Nimbra's own composer), and
            // a browser shows those lines one under the other, with no room between: a
            // line goes on in the same block, after a line break. A `<div>` with nothing
            // but a line break in it is the empty line between paragraphs (`leave`).
            "div" => Leave::Div(self.text.len()),
            "li" => {
                self.marker = Some(match self.lists.last_mut() {
                    Some(Some(number)) => {
                        *number += 1;
                        format!("{}.", *number - 1)
                    }
                    _ => "•".to_string(),
                });
                Leave::Item
            }
            _ => Leave::Block,
        }
    }

    fn leave(&mut self, leave: Leave) {
        match leave {
            Leave::Link(outer) => self.link = outer,
            Leave::Styled(counter) => *counter(self) -= 1,
            Leave::Heading => {
                self.flush();
                self.heading = None;
            }
            Leave::Quote(outer) => {
                self.flush();
                self.quote = outer;
            }
            Leave::Pre => {
                self.flush();
                self.preformatted = false;
            }
            Leave::List => {
                self.flush();
                self.lists.pop();
            }
            Leave::Item => {
                self.flush();
                self.marker = None;
            }
            Leave::Block => self.flush(),
            Leave::Div(start) => {
                if self
                    .text
                    .get(start..)
                    .is_none_or(|line| line.trim().is_empty())
                {
                    // An empty line (or a `<div>` that held only blocks): the paragraph
                    // ends here.
                    self.flush();
                } else if !self.text.ends_with('\n') {
                    self.text.push('\n');
                }
            }
            Leave::Forward => self.forwards -= 1,
        }
    }

    fn image(&mut self, element: ElementRef) {
        let value = element.value();
        let Some(src) = value.attr("src").filter(|src| is_remote_image(src)) else {
            return;
        };
        // 1x1 and similar are tracking pixels, not content.
        let tiny = |attr: &str| {
            value
                .attr(attr)
                .and_then(|v| v.trim_end_matches("px").parse::<u32>().ok())
                .is_some_and(|v| v <= 3)
        };
        if tiny("width") || tiny("height") {
            return;
        }
        let style = value.attr("style").unwrap_or("");
        self.flush();
        self.blocks.push(Block {
            quote: self.quote,
            ..Block::plain(
                Kind::Image {
                    src: src.to_string(),
                    alt: clean(value.attr("alt").unwrap_or("")),
                    width: style_pixels(style, "width").or_else(|| pixels(value.attr("width"))),
                    height: style_pixels(style, "height").or_else(|| pixels(value.attr("height"))),
                },
                String::new(),
            )
        });
    }

    fn push_text(&mut self, raw: &str) {
        let start = self.text.len();
        if self.preformatted {
            self.text.push_str(raw);
        } else {
            for c in raw.chars() {
                if matches!(
                    c,
                    '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' | '\u{34f}' | '\u{ad}'
                ) {
                    continue;
                }
                if c.is_whitespace() || c == '\u{a0}' {
                    if !self.text.is_empty() && !self.text.ends_with([' ', '\n']) {
                        self.text.push(' ');
                    }
                } else {
                    self.text.push(c);
                }
            }
        }
        let end = self.text.len();
        self.chars += end - start;
        if end <= start {
            return;
        }
        // A web address written out as text, outside a link, is linked as plain-text mail's
        // are: its own span, with the styles of the text around it.
        let urls = if self.link.is_none() {
            find_urls(&self.text[start..end])
        } else {
            Vec::new()
        };
        let styled = self.bold > 0 || self.italic > 0 || self.code > 0 || self.link.is_some();
        let mut at = start;
        for url in urls {
            let url = start + url.start..start + url.end;
            if styled && at < url.start {
                self.push_span(at..url.start, self.link.clone());
            }
            let link = link_to(&self.text[url.clone()]);
            self.push_span(url.clone(), Some(link));
            at = url.end;
        }
        if styled && at < end {
            self.push_span(at..end, self.link.clone());
        }
    }

    fn push_span(&mut self, range: Range<usize>, link: Option<String>) {
        self.spans.push(Span {
            range,
            bold: self.bold > 0,
            italic: self.italic > 0,
            code: self.code > 0,
            link,
        });
    }

    /// Ends the current block, if it has any text.
    fn flush(&mut self) {
        let mut text = std::mem::take(&mut self.text);
        let mut spans = std::mem::take(&mut self.spans);
        text.truncate(text.trim_end().len());
        if text.is_empty() {
            return;
        }
        for span in &mut spans {
            span.range.end = span.range.end.min(text.len());
        }
        spans.retain(|span| span.range.start < span.range.end);
        let kind = if self.preformatted {
            Kind::Code
        } else if let Some(level) = self.heading {
            Kind::Heading(level)
        } else if let Some(marker) = self.marker.take() {
            Kind::Item {
                marker,
                depth: u8::try_from(self.lists.len().saturating_sub(1)).unwrap_or(u8::MAX),
            }
        } else {
            Kind::Paragraph
        };
        self.blocks.push(Block {
            kind,
            quote: self.quote,
            text,
            spans,
        });
    }
}

/// A size in CSS pixels, as an attribute gives it ("24" or "24px"); not a percentage, not
/// zero, and at most a screen's width.
fn pixels(value: Option<&str>) -> Option<u32> {
    let value = value?.trim();
    let number = value.strip_suffix("px").unwrap_or(value).trim();
    let pixels = number.parse::<f32>().ok()?;
    (1. ..=4096.)
        .contains(&pixels)
        .then(|| pixels.round() as u32)
}

/// `property` (width or height) in a `style` attribute, in pixels: "width: 24px".
fn style_pixels(style: &str, property: &str) -> Option<u32> {
    style.split(';').find_map(|declaration| {
        let (name, value) = declaration.split_once(':')?;
        if !name.trim().eq_ignore_ascii_case(property) {
            return None;
        }
        let value = value.trim().trim_end_matches("!important").trim();
        value.ends_with("px").then(|| pixels(Some(value))).flatten()
    })
}

/// An element's text and elements, queued so the first comes off the stack first.
fn push_children<'a>(steps: &mut Vec<Step<'a>>, element: ElementRef<'a>) {
    let first = steps.len();
    for child in element.children() {
        match child.value() {
            Node::Text(text) => steps.push(Step::Text(text)),
            Node::Element(_) => steps.extend(ElementRef::wrap(child).map(Step::Element)),
            _ => {}
        }
    }
    steps[first..].reverse();
}

fn is_gmail_quote(element: ElementRef) -> bool {
    element
        .value()
        .classes()
        .any(|c| c == "gmail_quote" || c == "gmail_extra")
}

/// Whether a Gmail quote block holds a reply's history: a `blockquote` right inside it, or
/// inside the quote blocks right inside it (older mail nests `gmail_quote` in
/// `gmail_extra`). A forward's block holds the forwarded message as it is, unquoted.
fn quotes_a_reply(element: ElementRef) -> bool {
    let mut blocks = vec![element];
    while let Some(block) = blocks.pop() {
        for child in block.children().filter_map(ElementRef::wrap) {
            if child.value().name() == "blockquote" {
                return true;
            }
            if is_gmail_quote(child) {
                blocks.push(child);
            }
        }
    }
    false
}

fn is_hidden(style: Option<&str>) -> bool {
    let Some(style) = style else {
        return false;
    };
    let style: String = style.chars().filter(|c| !c.is_whitespace()).collect();
    let style = style.to_ascii_lowercase();
    style.contains("display:none") || style.contains("visibility:hidden")
}

/// Only schemes that are safe to hand to the system: no `javascript:`, `file:`, `data:`. Of
/// `nimbra:`, only a link to an email, which only ever opens it (`links`).
fn safe_link(href: &str) -> Option<String> {
    let href = href.trim();
    let lower = href.to_ascii_lowercase();
    (lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:")
        || crate::links::parse(href).is_some())
    .then(|| href.to_string())
}

fn is_remote_image(src: &str) -> bool {
    src.trim().to_ascii_lowercase().starts_with("https://")
}

fn clean(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ------------------------------------------------------------------ images

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageKind {
    Png,
    Jpeg,
    Gif,
    Webp,
}

/// Downloads one remote image, on the user's request.
///
/// Limited to https on a public host name, at every redirect, and to hosts whose
/// addresses are all public, so a message cannot make the app probe the local network.
/// With a size cap and a timeout. The format is taken from the bytes, not from what the
/// server claims.
pub fn fetch_image(url: &str) -> Result<(ImageKind, Vec<u8>)> {
    const MAX_REDIRECTS: usize = 3;
    let mut url = image_url(url)?;
    // The checked addresses are the ones connected to: no second lookup can swap them.
    let agent = crate::http::build(
        crate::http::settings()
            .max_redirects(0)
            .https_only(true)
            .timeout_global(Some(Duration::from_secs(10)))
            .build(),
        Some(public_addresses),
    );
    let mut redirects = 0;
    let response = loop {
        let response = agent
            .get(url.as_str())
            .call()
            .map_err(|_| anyhow::anyhow!("image could not be loaded"))?;
        if !(300..400).contains(&response.status()) {
            break response;
        }
        redirects += 1;
        if redirects > MAX_REDIRECTS {
            bail!("image could not be loaded");
        }
        let Some(location) = response.header("location") else {
            bail!("image could not be loaded");
        };
        url = image_url(url.join(location)?.as_str())?;
    };
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(MAX_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        bail!("image is too large");
    }
    let kind = sniff(&bytes).ok_or_else(|| anyhow::anyhow!("not a supported image"))?;
    Ok((kind, bytes))
}

/// An https URL on a public-looking host name: no IP literals, no names for this Mac or
/// its local network.
pub(crate) fn image_url(url: &str) -> Result<url::Url> {
    let parsed = url::Url::parse(url)?;
    let host = match (parsed.scheme(), parsed.host()) {
        ("https", Some(url::Host::Domain(host))) => host.to_ascii_lowercase(),
        _ => bail!("only https images on a named host are loaded"),
    };
    let host = host.trim_end_matches('.');
    if host == "localhost"
        || [".localhost", ".local", ".internal", ".home.arpa", ".lan"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
        || !host.contains('.')
    {
        bail!("local addresses are not loaded");
    }
    Ok(parsed)
}

/// The addresses of `netloc` ("host:port"), refused unless every one is public.
pub(crate) fn public_addresses(netloc: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs as _;
    let addresses: Vec<_> = netloc.to_socket_addrs()?.collect();
    if addresses.is_empty() || addresses.iter().any(|a| !is_public(a.ip())) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "local addresses are not loaded",
        ));
    }
    Ok(addresses)
}

/// Reachable on the internet: not this machine, a private or shared network, link-local,
/// multicast or reserved. IPv6 forms that carry an IPv4 address are judged by it.
pub(crate) fn is_public(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    let v4 = |ip: Ipv4Addr| {
        let [a, b, c, _] = ip.octets();
        !(a == 0
            || a == 10
            || a == 127
            || (a == 100 && (64..128).contains(&b))
            || (a == 169 && b == 254)
            || (a == 172 && (16..32).contains(&b))
            || (a == 192 && b == 168)
            || (a == 192 && b == 0 && (c == 0 || c == 2))
            || (a == 198 && (b == 18 || b == 19))
            || (a == 198 && b == 51 && c == 100)
            || (a == 203 && b == 0 && c == 113)
            || a >= 224)
    };
    match ip {
        IpAddr::V4(ip) => v4(ip),
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let embedded = |high: u16, low: u16| {
                Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
            };
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return v4(mapped);
            }
            match s {
                // Unspecified, loopback and the old IPv4-compatible form.
                [0, 0, 0, 0, 0, 0, _, _] => false,
                // IPv4-translated.
                [0, 0, 0, 0, 0xffff, 0, _, _] => false,
                // NAT64.
                [0x64, 0xff9b, 0, 0, 0, 0, high, low] => v4(embedded(high, low)),
                // Local NAT64 and Teredo: what they lead to cannot be told from here.
                [0x64, 0xff9b, 1, ..] | [0x2001, 0, ..] => false,
                // 6to4.
                [0x2002, high, low, ..] => v4(embedded(high, low)),
                // Documentation.
                [0x2001, 0xdb8, ..] => false,
                // Unique local, link-local and site-local, multicast.
                [first, ..] => {
                    !((first & 0xfe00) == 0xfc00
                        || (first & 0xffc0) == 0xfe80
                        || (first & 0xffc0) == 0xfec0
                        || (first & 0xff00) == 0xff00)
                }
            }
        }
    }
}

pub fn sniff(bytes: &[u8]) -> Option<ImageKind> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ImageKind::Png)
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some(ImageKind::Jpeg)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(ImageKind::Gif)
    } else if bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(ImageKind::Webp)
    } else {
        None
    }
}

/// Text for the editor: escaped, one line per `<div>` (as the page itself writes them).
pub fn text_to_html(text: &str) -> String {
    text.lines()
        .map(|line| {
            if line.is_empty() {
                "<div><br></div>".to_string()
            } else {
                format!("<div>{}</div>", escape(line))
            }
        })
        .collect()
}

pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(blocks: &[Block]) -> Vec<&str> {
        blocks.iter().map(|b| b.text.as_str()).collect()
    }

    #[test]
    fn paragraphs_and_inline_styles() {
        let blocks = from_html("<p>Hello <b>bold</b> and <i>it</i>\n   spaced</p><p>Second</p>");
        assert_eq!(texts(&blocks), ["Hello bold and it spaced", "Second"]);
        let spans = &blocks[0].spans;
        assert_eq!(&blocks[0].text[spans[0].range.clone()], "bold");
        assert!(spans[0].bold && !spans[0].italic);
        assert_eq!(&blocks[0].text[spans[1].range.clone()], "it");
        assert!(spans[1].italic);
    }

    #[test]
    fn headings_lists_quotes_rules() {
        let blocks = from_html(
            "<h2>Title</h2><ul><li>One</li><li>Two</li></ul><ol><li>A</li><li>B</li></ol>\
             <blockquote><p>Quoted</p></blockquote><hr><pre>a\n  b</pre>",
        );
        assert_eq!(blocks[0].kind, Kind::Heading(2));
        assert_eq!(
            blocks[1].kind,
            Kind::Item {
                marker: "•".into(),
                depth: 0
            }
        );
        assert_eq!(
            blocks[3].kind,
            Kind::Item {
                marker: "1.".into(),
                depth: 0
            }
        );
        assert_eq!(
            blocks[4].kind,
            Kind::Item {
                marker: "2.".into(),
                depth: 0
            }
        );
        assert_eq!((blocks[5].quote, blocks[5].text.as_str()), (1, "Quoted"));
        assert_eq!(blocks[6].kind, Kind::Rule);
        assert_eq!(
            (&blocks[7].kind, blocks[7].text.as_str()),
            (&Kind::Code, "a\n  b")
        );
    }

    #[test]
    fn links_keep_only_safe_schemes() {
        let blocks = from_html(
            "<p><a href='https://example.com/x'>ok</a> <a href='javascript:alert(1)'>bad</a> \
             <a href='file:///etc/passwd'>worse</a> <a href='mailto:a@b.co'>mail</a></p>",
        );
        let links: Vec<_> = blocks[0]
            .spans
            .iter()
            .filter_map(|s| s.link.as_deref())
            .collect();
        assert_eq!(links, ["https://example.com/x", "mailto:a@b.co"]);
        assert_eq!(blocks[0].text, "ok bad worse mail");
    }

    #[test]
    fn links_to_an_email_are_kept_and_no_other_nimbra_link_is() {
        let good = "nimbra://message/%3CCAF1%2Bx@mail.gmail.com%3E";
        let links = |blocks: &[Block]| -> Vec<(String, String)> {
            let of = |b: &Block| {
                let found = b.spans.iter().filter_map(|s| {
                    let link = s.link.clone()?;
                    Some((b.text[s.range.clone()].to_string(), link))
                });
                found.collect::<Vec<_>>()
            };
            blocks.iter().flat_map(of).collect()
        };
        let same = |link: &str| (link.to_string(), link.to_string());
        // A link in the email, and one written out in it or in plain text.
        assert_eq!(
            links(&from_html(&format!(
                "<p><a href='{good}'>the email</a></p>"
            ))),
            [("the email".to_string(), good.to_string())]
        );
        assert_eq!(
            links(&from_html(&format!("<p>See {good}.</p>"))),
            [same(good)]
        );
        let text = format!("é ({good}), NIMBRA:message/1~a@x.example; www.x.example");
        assert_eq!(
            links(&from_text(vec![text])),
            [
                same(good),
                same("NIMBRA:message/1~a@x.example"),
                ("www.x.example".into(), "https://www.x.example".into())
            ]
        );
        // Part of a web address, it is that address's.
        let web = format!("https://x.example/?to={good}");
        assert_eq!(links(&from_text(vec![web.clone()])), [same(&web)]);

        for bad in [
            "nimbra://thread/1",
            "nimbra://inbox/a",
            "nimbra://notification?id=1",
            "nimbra://message/",
            "nimbra://message/%3Ca%20b%3E",
            "nimbra://message/%ZZ",
            "nimbra-image:https",
            "xnimbra://message/1",
            "message://%3C1%3E",
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
            "tel:123",
        ] {
            let html = format!("<p><a href='{bad}'>open</a></p>");
            assert_eq!(links(&from_html(&html)), [], "{bad}");
            assert_eq!(links(&from_text(vec![bad.into()])), [], "{bad}");
        }
        // The email's own view is left as it is.
        let html = format!("<p>See {good} now.</p>");
        assert_eq!(link_bare_urls(&html), html);
    }

    #[test]
    fn scripts_styles_and_hidden_text_are_dropped() {
        let blocks = from_html(
            "<html><head><style>p{color:red}</style></head><body>\
             <div style='display: none'>preheader</div><script>alert(1)</script>\
             <p>Visible</p><form><input value='x'><button>Go</button></form>\
             <iframe src='https://x.test'></iframe></body></html>",
        );
        assert_eq!(texts(&blocks), ["Visible"]);
    }

    #[test]
    fn gmail_quoted_history_is_dropped() {
        let blocks = from_html(
            "<div>Reply</div><div class='gmail_quote gmail_quote_container'>\
             <div class='gmail_attr'>On Fri, Ana wrote:<br></div>\
             <blockquote class='gmail_quote'><p>Old message</p></blockquote></div>",
        );
        assert_eq!(texts(&blocks), ["Reply"]);
        // Older Gmail nests the quote block in another one.
        let blocks = from_html(
            "<div>Reply</div><div class='gmail_extra'><br><div class='gmail_quote'>\
             On Fri, Ana wrote:<br><blockquote class='gmail_quote'>Old message</blockquote>\
             </div></div>",
        );
        assert_eq!(texts(&blocks), ["Reply"]);
    }

    #[test]
    fn a_gmail_forward_keeps_the_forwarded_message() {
        let blocks = from_html(
            "<div dir='ltr'>FYI</div><br><div class='gmail_quote gmail_quote_container'>\
             <div dir='ltr' class='gmail_attr'>---------- Forwarded message ---------<br>\
             From: <strong class='gmail_sendername'>Billing</strong><br>Subject: Receipt<br>\
             </div><br><br><div dir='ltr'><p>Thanks for your payment.</p>\
             <div class='gmail_quote'>On Mon, Ben wrote:<br>\
             <blockquote class='gmail_quote'>Old reply</blockquote></div></div></div>",
        );
        assert_eq!(
            texts(&blocks),
            [
                "FYI",
                "---------- Forwarded message ---------\nFrom: Billing\nSubject: Receipt",
                "Thanks for your payment.",
                "On Mon, Ben wrote:",
                "Old reply"
            ]
        );
    }

    #[test]
    fn layout_tables_flatten_in_reading_order() {
        let blocks =
            from_html("<table><tr><td>Left</td><td>Right</td></tr><tr><td>Below</td></tr></table>");
        assert_eq!(texts(&blocks), ["Left", "Right", "Below"]);
    }

    #[test]
    fn images_are_listed_but_trackers_and_unsafe_sources_are_not() {
        let blocks = from_html(
            "<img src='https://cdn.example.com/hero.png' alt=' Hero  image '>\
             <img src='https://t.example.com/pixel.gif' width='1' height='1'>\
             <img src='http://plain.example.com/a.png'><img src='data:image/png;base64,AAAA'>\
             <img src='cid:part1'>",
        );
        assert_eq!(image_sources(&blocks), ["https://cdn.example.com/hero.png"]);
        assert_eq!(
            blocks[0].kind,
            Kind::Image {
                src: "https://cdn.example.com/hero.png".into(),
                alt: "Hero image".into(),
                width: None,
                height: None,
            }
        );
    }

    #[test]
    fn an_image_keeps_the_size_its_html_gave_it() {
        let blocks = from_html(
            "<img src='https://cdn.example.com/x.png' width='24' height='24px'>\
             <img src='https://cdn.example.com/in.png' style='width: 20px; height:20px !important'>\
             <img src='https://cdn.example.com/both.png' width='300' style='width:32px'>\
             <img src='https://cdn.example.com/wide.png' width='100%'>",
        );
        let sizes: Vec<_> = blocks
            .iter()
            .map(|b| match b.kind {
                Kind::Image { width, height, .. } => (width, height),
                _ => panic!("not an image"),
            })
            .collect();
        assert_eq!(
            sizes,
            [
                (Some(24), Some(24)),
                (Some(20), Some(20)),
                // The style wins, as in a browser.
                (Some(32), None),
                // A percentage isn't a size the reader can use.
                (None, None),
            ]
        );
    }

    #[test]
    fn an_image_kept_before_sizes_were_read_still_loads() {
        let kept = r#"{"kind":{"Image":{"src":"https://a.example/x.png","alt":""}},"quote":0,"text":"","spans":[]}"#;
        let block: Block = serde_json::from_str(kept).expect("an older block");
        assert!(matches!(
            block.kind,
            Kind::Image {
                width: None,
                height: None,
                ..
            }
        ));
    }

    #[test]
    fn lines_written_one_div_each_stay_together() {
        // What a composer writes: a line a `<div>`, an empty `<div>` between paragraphs.
        let blocks = from_html(
            "<div dir='ltr'><div>A list:</div><div>- one</div><div>- two</div>\
             <div><br></div><div>Next paragraph</div></div>",
        );
        let texts: Vec<_> = blocks.iter().map(|b| b.text.as_str()).collect();
        assert_eq!(texts, ["A list:\n- one\n- two", "Next paragraph"]);
    }

    #[test]
    fn paragraphs_stay_apart_and_divs_around_blocks_add_no_lines() {
        let blocks = from_html(
            "<div><p>First</p><p>Second</p></div><div><ul><li>Item</li></ul></div><div>After</div>",
        );
        let texts: Vec<_> = blocks.iter().map(|b| b.text.as_str()).collect();
        assert_eq!(texts, ["First", "Second", "Item", "After"]);
    }

    #[test]
    fn text_to_html_reads_back_as_it_was_written() {
        let blocks = from_html(&text_to_html("Hi Ana,\n\nThanks.\nPaying today.\n\nLuan"));
        let texts: Vec<_> = blocks.iter().map(|b| b.text.as_str()).collect();
        assert_eq!(texts, ["Hi Ana,", "Thanks.\nPaying today.", "Luan"]);
    }

    #[test]
    fn plain_text_urls_become_links() {
        let blocks = from_text(vec![
            "See https://example.com/a?b=1, then (http://x.test/y).".into(),
        ]);
        let links: Vec<_> = blocks[0]
            .spans
            .iter()
            .filter_map(|s| s.link.as_deref())
            .collect();
        assert_eq!(links, ["https://example.com/a?b=1", "http://x.test/y"]);
    }

    #[test]
    fn www_and_email_addresses_written_as_text_become_links() {
        let blocks = from_text(vec![
            "Order at www.Example.com/shop?id=2. Mail ana.b+x@mail.example.org, or \
             <sales@example.co.uk>; WWW.caps.example works too."
                .into(),
        ]);
        let text = &blocks[0].text;
        let links: Vec<_> = blocks[0]
            .spans
            .iter()
            .map(|s| (&text[s.range.clone()], s.link.as_deref().unwrap()))
            .collect();
        assert_eq!(
            links,
            [
                (
                    "www.Example.com/shop?id=2",
                    "https://www.Example.com/shop?id=2"
                ),
                (
                    "ana.b+x@mail.example.org",
                    "mailto:ana.b+x@mail.example.org"
                ),
                ("sales@example.co.uk", "mailto:sales@example.co.uk"),
                ("WWW.caps.example", "https://WWW.caps.example"),
            ]
        );
    }

    #[test]
    fn bare_domains_with_a_common_ending_become_links() {
        let blocks = from_text(vec![
            "Try google.com, (shop.co.uk/sale) or medium.com/@ana; not notes.md.".into(),
        ]);
        let text = &blocks[0].text;
        let links: Vec<_> = blocks[0]
            .spans
            .iter()
            .map(|s| (&text[s.range.clone()], s.link.as_deref().unwrap()))
            .collect();
        assert_eq!(
            links,
            [
                ("google.com", "https://google.com"),
                ("shop.co.uk/sale", "https://shop.co.uk/sale"),
                ("medium.com/@ana", "https://medium.com/@ana"),
            ]
        );
    }

    #[test]
    fn look_alikes_of_www_and_email_addresses_are_not_links() {
        for text in [
            "node.js, report.pdf, archive.zip, e.g. and v1.2.3",
            "www.nodomain and xwww.nodomain",
            "Go to www. now, or www.) and (www.), then www.",
            "WWW.",
            "@handle, me@localhost, pkg@1.2.3, a@b.c and .a@example.com",
            "See https://x.example/@ana@b.example for it",
        ] {
            let links: Vec<_> = from_text(vec![text.into()])[0]
                .spans
                .iter()
                .filter_map(|s| s.link.clone())
                .collect();
            let expected: &[&str] = if text.starts_with("See") {
                &["https://x.example/@ana@b.example"]
            } else {
                &[]
            };
            assert_eq!(links, expected, "{text}");
        }
    }

    #[test]
    fn image_fetch_refuses_local_and_non_https_targets() {
        for url in [
            "http://example.com/a.png",
            "https://127.0.0.1/a.png",
            "https://[::1]/a.png",
            "https://localhost/a.png",
            "https://router/a.png",
            "https://printer.local/a.png",
            "https://localhost./a.png",
            "https://2130706433/a.png",
            "file:///etc/passwd",
        ] {
            assert!(fetch_image(url).is_err(), "{url} should be refused");
        }
    }

    #[test]
    fn image_url_refuses_hosts_that_name_this_machine_or_its_network() {
        for url in [
            "https://2130706433/a.png",
            "https://0x7f.1/a.png",
            "https://[::ffff:127.0.0.1]/a.png",
            "https://localhost./a.png",
            "https://LOCALHOST/a.png",
            "https://app.localhost/a.png",
            "https://nas.home.arpa/a.png",
            "https://printer.local./a.png",
            "http://cdn.example.com/a.png",
        ] {
            assert!(image_url(url).is_err(), "{url} should be refused");
        }
    }

    #[test]
    fn image_url_accepts_a_public_https_name() {
        let url = image_url("https://cdn.example.com/a.png");
        assert!(url.is_ok(), "{:?}", url.err());
    }

    #[test]
    fn non_public_addresses_are_recognised() {
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:c0a8:101::1",
            "::ffff:0:7f00:1",
            "::ffff:0:5db8:d70e",
            "64:ff9b:1::a00:1",
            "64:ff9b:1:ffff::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        ] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            assert!(!is_public(ip), "{ip} should not count as public");
        }
    }

    #[test]
    fn public_addresses_are_allowed() {
        for ip in [
            "93.184.215.14",
            "100.63.255.255",
            "100.128.0.1",
            "172.32.0.1",
            "2606:4700::1111",
            "::ffff:93.184.215.14",
        ] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            assert!(is_public(ip), "{ip} should count as public");
        }
    }

    #[test]
    fn resolver_refuses_a_name_for_this_machine() {
        assert!(public_addresses("localhost:443").is_err());
    }

    #[test]
    fn image_format_comes_from_the_bytes() {
        assert!(matches!(
            sniff(b"\x89PNG\r\n\x1a\n...."),
            Some(ImageKind::Png)
        ));
        assert!(matches!(
            sniff(&[0xff, 0xd8, 0xff, 0xe0]),
            Some(ImageKind::Jpeg)
        ));
        assert!(sniff(b"<svg onload=alert(1)>").is_none());
    }

    #[test]
    fn deep_nesting_does_not_overflow_a_small_stack() {
        let html = format!("{}deep", "<span>".repeat(100_000));
        let blocks = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || from_html(&html))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(texts(&blocks), ["deep"]);
    }

    #[test]
    fn quote_depth_returns_to_zero_after_more_than_255_nested_quotes() {
        let html = format!(
            "{}deep{}<p>after</p>",
            "<blockquote>".repeat(300),
            "</blockquote>".repeat(300)
        );
        let blocks = from_html(&html);
        assert_eq!(
            blocks.last().map(|b| (b.text.as_str(), b.quote)),
            Some(("after", 0))
        );
    }

    #[test]
    fn list_depth_saturates_instead_of_wrapping() {
        let html = format!("{}<li>deep</li>", "<ul>".repeat(300));
        let blocks = from_html(&html);
        assert_eq!(
            blocks[0].kind,
            Kind::Item {
                marker: "•".into(),
                depth: u8::MAX
            }
        );
    }

    #[test]
    fn huge_documents_are_capped() {
        let html = "<p>x</p>".repeat(5_000);
        assert_eq!(from_html(&html).len(), MAX_BLOCKS);
    }

    #[test]
    fn a_web_address_written_as_text_in_html_mail_is_linked() {
        let blocks = from_html(
            "<p>Get it at https://wormhole.app/x. Or <b>bold http://b.example/y</b> \
             <a href='https://kept.example'>https://shown.example</a></p>",
        );
        let text = &blocks[0].text;
        let links: Vec<(&str, Option<&str>, bool)> = blocks[0]
            .spans
            .iter()
            .map(|s| (&text[s.range.clone()], s.link.as_deref(), s.bold))
            .collect();
        assert_eq!(
            links,
            [
                (
                    "https://wormhole.app/x",
                    Some("https://wormhole.app/x"),
                    false
                ),
                ("bold ", None, true),
                ("http://b.example/y", Some("http://b.example/y"), true),
                // A link's own text keeps its link.
                ("https://shown.example", Some("https://kept.example"), false),
            ]
        );
    }

    #[test]
    fn the_emails_own_view_links_web_addresses_written_as_text() {
        let html = "<p class=\"x>y\">See https://wormhole.app/a?b=1&amp;c=2, then \
                    &lt;https://angle.example/p&gt; and https://</p>";
        assert_eq!(
            link_bare_urls(html),
            "<p class=\"x>y\">See <a href=\"https://wormhole.app/a?b=1&amp;c=2\">\
             https://wormhole.app/a?b=1&amp;c=2</a>, then &lt;<a href=\"https://angle.example/p\">\
             https://angle.example/p</a>&gt; and https://</p>"
        );
    }

    #[test]
    fn the_emails_own_view_links_www_and_email_addresses_written_as_text() {
        let html = "<p>Ana &lt;ana@example.com&gt; at www.example.com/a?b=1&amp;c=2.&nbsp;google.com&gt; \
                    <a href='mailto:x@y.example'>x@y.example</a></p>";
        assert_eq!(
            link_bare_urls(html),
            "<p>Ana &lt;<a href=\"mailto:ana@example.com\">ana@example.com</a>&gt; at \
             <a href=\"https://www.example.com/a?b=1&amp;c=2\">www.example.com/a?b=1&amp;c=2</a>.&nbsp;\
             <a href=\"https://google.com\">google.com</a>&gt; \
             <a href='mailto:x@y.example'>x@y.example</a></p>"
        );
    }

    #[test]
    fn the_emails_own_view_leaves_links_scripts_styles_and_comments_alone() {
        let html = "<head><title>https://t.example</title>\
                    <style>a::after{content:'https://s.example </a>'}</style></head>\
                    <body><!-- https://c.example --><a href='https://a.example'><b>https://in.example</b></a>\
                    <textarea>https://f.example</textarea><SCRIPT>x='</a>https://j.example'</SCRIPT>\
                    <br/>https://out.example</body>";
        let linked = link_bare_urls(html);
        assert_eq!(
            linked,
            html.replace(
                "https://out.example",
                "<a href=\"https://out.example\">https://out.example</a>"
            )
        );
        // Nothing to link: the same text.
        assert_eq!(link_bare_urls("<p>a < b</p>"), "<p>a < b</p>");
    }

    #[test]
    fn a_tag_ending_in_a_character_of_several_bytes_is_read_whole() {
        // Curly quotes around an attribute, as some senders write them: the `”` (3 bytes)
        // is right before the `>`.
        let html = "<p class=”note”>See https://a.example</p><img alt=é/>";
        assert_eq!(
            link_bare_urls(html),
            "<p class=”note”>See <a href=\"https://a.example\">https://a.example</a></p><img alt=é/>"
        );
        // Under a link opened that way, the text stays as it is.
        let html = "<a href=”x”>https://in.example</a>";
        assert_eq!(link_bare_urls(html), html);
    }
}
