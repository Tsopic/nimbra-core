//! The bytes of a signed or encrypted message, as both standards take them apart: where
//! its body starts, a multipart body's parts exactly as they were signed, and the message
//! inside put back under the outer headers.

use mail_parser::MessageParser;

/// The message inside: the outer headers but its `Content-*` ones, then `entity`'s
/// `Content-*` headers and its body.
///
/// `entity` gives no other header. A signed part may carry a From, a Reply-To or an
/// `Authentication-Results` of its own, and where a header comes twice the last is the one
/// read: taken along, it would stand in for the sender the provider checked, whoever
/// signed the part, or with no signature at all.
pub(crate) fn spliced(raw: &[u8], entity: &[u8]) -> Vec<u8> {
    spliced_with(raw, entity, &[])
}

/// `spliced`, but for the headers `spoken_for` (lowercase), which `entity` gives in place
/// of the outer ones where it has them (protected headers).
pub(crate) fn spliced_with(raw: &[u8], entity: &[u8], spoken_for: &[&str]) -> Vec<u8> {
    let (outer, _) = read_head(raw);
    let (mut inner, body) = read_head(entity);
    inner.retain(|(name, _)| is_content(name) || spoken_for.contains(&name.as_str()));
    let outer = outer
        .iter()
        .filter(|(name, _)| !is_content(name) && !inner.iter().any(|(given, _)| given == name));
    let mut out = Vec::with_capacity(raw.len().min(16 * 1024) + entity.len());
    for (_, field) in outer.chain(&inner) {
        out.extend_from_slice(field);
        if !field.ends_with(b"\n") {
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&entity[body..]);
    out
}

fn is_content(name: &str) -> bool {
    name.starts_with("content-")
}

/// The header fields `raw` starts with (their names lowercase, and their bytes with the
/// folded lines and line breaks) and where its body starts, as `mail_parser` reads them:
/// it reads the spliced message too, and a field the two saw differently
/// (`Content-Note\r\n From: …` is a From to it) would pass for one that may be kept.
fn read_head(raw: &[u8]) -> (Vec<(String, &[u8])>, usize) {
    let Some(head) = MessageParser::default().parse_headers(raw) else {
        return (Vec::new(), 0);
    };
    let part = head.root_part();
    let fields = part
        .headers()
        .iter()
        .filter_map(|header| {
            let field = raw.get(header.offset_field() as usize..header.offset_end() as usize)?;
            Some((header.raw_name().trim().to_ascii_lowercase(), field))
        })
        .collect();
    (fields, (part.offset_body() as usize).min(raw.len()))
}

/// A header block's fields, each with its folded lines and line breaks.
pub(crate) fn fields(head: &[u8]) -> Vec<&[u8]> {
    let mut fields: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    for (at, _) in head.iter().enumerate().filter(|(_, b)| **b == b'\n') {
        let next = at + 1;
        let folded = matches!(head.get(next), Some(b' ' | b'\t'));
        if !folded {
            let field = &head[start..next];
            if !field.trim_ascii().is_empty() {
                fields.push(field);
            }
            start = next;
        }
    }
    fields
}

/// Where the body starts: after the first empty line.
pub(crate) fn body_offset(raw: &[u8]) -> Option<usize> {
    let crlf = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|at| at + 4);
    let lf = raw.windows(2).position(|w| w == b"\n\n").map(|at| at + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// A multipart body's parts (RFC 2046), each without the line break before the next
/// boundary, which belongs to the boundary.
pub(crate) fn parts<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delimiter = format!("--{boundary}");
    let delimiter = delimiter.as_bytes();
    let mut parts = Vec::new();
    let mut open: Option<usize> = None;
    let line_starts = std::iter::once(0).chain(
        body.iter()
            .enumerate()
            .filter_map(|(at, b)| (*b == b'\n').then_some(at + 1)),
    );
    for at in line_starts {
        let Some(rest) = body[at..].strip_prefix(delimiter) else {
            continue;
        };
        // A longer boundary that starts with this one is not this one, nor one that goes on
        // after a single dash (a PEC envelope's `----=_Part_1-outer` inside the signature's
        // `----=_Part_1`): only the closing `--` or the end of the line may follow.
        let closing = rest.starts_with(b"--");
        if !closing && !matches!(rest.first(), None | Some(b'\r' | b'\n' | b' ' | b'\t')) {
            continue;
        }
        if let Some(start) = open {
            let mut end = at;
            if end > start && body[end - 1] == b'\n' {
                end -= 1;
                if end > start && body[end - 1] == b'\r' {
                    end -= 1;
                }
            }
            parts.push(&body[start..end]);
        }
        if closing {
            break;
        }
        let next_line = body[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(body.len(), |end| at + end + 1);
        open = Some(next_line);
    }
    parts
}

/// What was signed, with CRLF line breaks as it was signed: a server or a file that kept
/// bare LFs changed only that.
pub(crate) fn canonical(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + content.len() / 32);
    let mut previous = 0u8;
    for &b in content {
        if b == b'\n' && previous != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        previous = b;
    }
    out
}
