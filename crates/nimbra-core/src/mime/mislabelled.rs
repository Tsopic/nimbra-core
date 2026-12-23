//! Header text in UTF-8 that the sender labelled Latin-1, Windows-1252 or ASCII.
//!
//! Mail software that is never told the charset of its text labels it with its default:
//! PHPMailer, for one, writes `=?iso-8859-1?B?...?=` around UTF-8 unless set otherwise.
//! Read as the label says, every Chinese, Japanese, Korean, Cyrillic or Arabic letter in
//! the subject or a name turns into two or three Western ones (`邮箱` as `é‚®ç®±`).
//!
//! Before the header block is parsed, each run of encoded words with one of those labels
//! whose bytes are valid UTF-8 and not plain ASCII is written back as one UTF-8 encoded
//! word. Real Latin-1 or Windows-1252 text is almost never valid UTF-8 as well: that
//! needs a capital accented letter (À to ß) followed by a symbol such as `°` or `’`, and
//! no other accented letter anywhere in the run.

use base64::Engine as _;

/// The longest encoded word looked at: RFC 2047 allows 75 characters, senders write longer.
const MAX_WORD: usize = 1024;

/// `raw`'s header block with mislabelled UTF-8 encoded words relabelled, or `None` when it
/// has none (the usual case, which costs one scan for `=?`).
pub(super) fn relabelled(raw: &[u8]) -> Option<Vec<u8>> {
    let head = &raw[..header_end(raw)];
    let mut out: Option<Vec<u8>> = None;
    let mut copied = 0;
    let mut at = 0;
    while let Some(found) = find(&head[at..], b"=?") {
        let start = at + found;
        let Some(run) = run_at(head, start) else {
            at = start + 2;
            continue;
        };
        if let Some(text) = run.text() {
            let out = out.get_or_insert_with(|| Vec::with_capacity(raw.len() + 16));
            out.extend_from_slice(&raw[copied..start]);
            out.extend_from_slice(b"=?utf-8?B?");
            out.extend_from_slice(
                base64::engine::general_purpose::STANDARD
                    .encode(text)
                    .as_bytes(),
            );
            out.extend_from_slice(b"?=");
            copied = run.end;
        }
        at = run.end;
    }
    let mut out = out?;
    out.extend_from_slice(&raw[copied..]);
    Some(out)
}

/// Where the top-level header block ends: after its empty line, or the end of `raw` for a
/// header block alone.
fn header_end(raw: &[u8]) -> usize {
    let mut at = 0;
    while let Some(found) = find(&raw[at..], b"\n") {
        let next = at + found + 1;
        let rest = &raw[next..];
        if rest.starts_with(b"\n") || rest.starts_with(b"\r\n") {
            return next;
        }
        at = next;
    }
    raw.len()
}

/// Adjacent encoded words with a mislabelling charset, from `start` (at a `=?`).
struct Run {
    /// Their bytes, decoded and joined: one character may be split between two words.
    bytes: Vec<u8>,
    /// Just past the last word.
    end: usize,
}

impl Run {
    /// The run's text when it is UTF-8 beyond ASCII, as relabelling needs.
    fn text(&self) -> Option<&str> {
        let text = std::str::from_utf8(&self.bytes).ok()?;
        (!text.is_ascii()).then_some(text)
    }
}

/// The run of encoded words at `start`, each with a mislabelling charset and only
/// whitespace between them (which RFC 2047 says to drop); `None` when the word at `start`
/// is not one of those.
fn run_at(head: &[u8], start: usize) -> Option<Run> {
    let (mut bytes, mut end) = word_at(head, start)?;
    loop {
        let gap = head[end..]
            .iter()
            .take_while(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        let next = end + gap;
        // A line break that isn't folding (no space after it) ends the header.
        if gap == 0 || !head[next..].starts_with(b"=?") || ends_header(&head[end..next]) {
            break;
        }
        let Some((more, after)) = word_at(head, next) else {
            break;
        };
        bytes.extend(more);
        end = after;
    }
    Some(Run { bytes, end })
}

/// A line break in `gap` with no space or tab after it.
fn ends_header(gap: &[u8]) -> bool {
    gap.ends_with(b"\n")
}

/// The decoded bytes of the encoded word at `start` and where it ends, when its charset is
/// one senders put on UTF-8 by mistake.
fn word_at(head: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let rest = head.get(start + 2..)?;
    let rest = &rest[..rest.len().min(MAX_WORD)];
    let charset_end = rest.iter().position(|&byte| byte == b'?')?;
    let charset = &rest[..charset_end];
    // RFC 2231 adds a language after `*`.
    let charset = charset.split(|&byte| byte == b'*').next()?;
    if !mislabels(charset) {
        return None;
    }
    let encoding = *rest.get(charset_end + 1)?;
    if rest.get(charset_end + 2) != Some(&b'?') {
        return None;
    }
    let text_start = charset_end + 3;
    let text_len = find(&rest[text_start..], b"?=")?;
    let text = &rest[text_start..text_start + text_len];
    if text.iter().any(|byte| byte.is_ascii_whitespace()) {
        return None;
    }
    let bytes = match encoding.to_ascii_uppercase() {
        b'B' => base64::engine::general_purpose::STANDARD
            .decode(text)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(text))
            .ok()?,
        b'Q' => q_decoded(text)?,
        _ => return None,
    };
    Some((bytes, start + 2 + text_start + text_len + 2))
}

/// The labels mail software puts on UTF-8 when nobody set its charset: Latin-1 and
/// Windows-1252 (which UTF-8 bytes always decode in, to the wrong letters), and ASCII
/// (which can't hold those bytes at all).
fn mislabels(charset: &[u8]) -> bool {
    const LABELS: [&[u8]; 10] = [
        b"iso-8859-1",
        b"iso8859-1",
        b"iso_8859-1",
        b"latin1",
        b"l1",
        b"windows-1252",
        b"cp1252",
        b"us-ascii",
        b"ascii",
        b"us",
    ];
    LABELS
        .iter()
        .any(|label| charset.eq_ignore_ascii_case(label))
}

/// RFC 2047's Q encoding: `_` is a space, `=XX` a byte.
fn q_decoded(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.iter();
    while let Some(&byte) = bytes.next() {
        out.push(match byte {
            b'_' => b' ',
            b'=' => {
                let high = (*bytes.next()? as char).to_digit(16)?;
                let low = (*bytes.next()? as char).to_digit(16)?;
                (high * 16 + low) as u8
            }
            byte => byte,
        });
    }
    Some(out)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::relabelled;

    fn fixed(raw: &str) -> Option<String> {
        relabelled(raw.as_bytes()).map(|bytes| String::from_utf8(bytes).unwrap())
    }

    #[test]
    fn leaves_mail_without_mislabelled_words_alone() {
        assert_eq!(fixed("Subject: Hello\r\n\r\nbody"), None);
        assert_eq!(fixed("Subject: =?utf-8?B?5bCP?=\r\n\r\n"), None);
        // Real Latin-1: `Café` is E9 alone, not UTF-8.
        assert_eq!(fixed("Subject: =?iso-8859-1?Q?Caf=E9?=\r\n\r\n"), None);
        assert_eq!(fixed("Subject: =?iso-8859-1?B?Q2Fm6Q==?=\r\n\r\n"), None);
        // Plain ASCII under any label is read the same either way.
        assert_eq!(fixed("Subject: =?iso-8859-1?Q?Hello?=\r\n\r\n"), None);
        // Some other charset is the sender's to say.
        assert_eq!(fixed("Subject: =?gb2312?B?5bCP?=\r\n\r\n"), None);
    }

    #[test]
    fn relabels_utf8_written_as_latin1() {
        assert_eq!(
            fixed("Subject: =?iso-8859-1?B?5bCP?= x\r\n\r\n=?iso-8859-1?B?5bCP?=").as_deref(),
            Some("Subject: =?utf-8?B?5bCP?= x\r\n\r\n=?iso-8859-1?B?5bCP?="),
        );
        assert_eq!(
            fixed("Subject: =?US-ASCII?Q?=E5=B0=8F?=\r\n\r\n").as_deref(),
            Some("Subject: =?utf-8?B?5bCP?=\r\n\r\n"),
        );
    }

    #[test]
    fn joins_a_character_split_between_words() {
        // 小 is E5 B0 8F, split after its first byte.
        assert_eq!(
            fixed("Subject: =?windows-1252?Q?=E5?=\r\n =?windows-1252?Q?=B0=8F?=\r\n\r\n")
                .as_deref(),
            Some("Subject: =?utf-8?B?5bCP?=\r\n\r\n"),
        );
    }

    #[test]
    fn stops_at_the_end_of_a_header() {
        assert_eq!(
            fixed("Subject: =?latin1?B?5bCP?=\r\nX-A: =?latin1?B?5bCP?=\r\n\r\n").as_deref(),
            Some("Subject: =?utf-8?B?5bCP?=\r\nX-A: =?utf-8?B?5bCP?=\r\n\r\n"),
        );
    }

    #[test]
    fn ignores_what_only_looks_like_a_word() {
        assert_eq!(
            fixed("Subject: =? or =?latin1?X?abc?= =?latin1?B?\r\n\r\n"),
            None
        );
    }
}
