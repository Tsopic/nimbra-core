//! Gmail's batch requests: several API calls in one HTTP request, as `multipart/mixed`
//! (https://developers.google.com/gmail/api/guides/batch). Only building the request and
//! reading the answer are here; sending it is `gmail::Client::batch_calls`, for rows
//! (`summaries`, GET calls) and for changes (`change_many`, `relabel_many`, POST calls).
//!
//! Security notes:
//! - The answer's boundary is taken from its `Content-Type` only, and only if it is a
//!   valid RFC 2046 boundary. A delimiter counts only at the start of a line and followed
//!   by the end of that line (or `--`): Gmail's JSON never holds a raw line break, so mail
//!   content (a subject, a snippet) cannot end a part or start one.
//! - Each part is matched to the call it answers by its `Content-ID`, which must name one
//!   that was asked for, once. Anything else makes the whole answer unusable, and the
//!   caller falls back to asking one by one.
//! - The answer is read up to `MAX_REPLY_BYTES`; the caller stops reading there.
//! - Nothing here holds or prints the sign-in: the access token is on the outer request.
//! - A call's path and JSON body are on lines of their own: neither may hold a line break
//!   (serialized JSON never does), so neither can end its part or add a header.

use anyhow::{Result, bail};

/// Where batch requests go.
pub(crate) const ENDPOINT: &str = "https://gmail.googleapis.com/batch/gmail/v1";
/// Calls in one batch. Gmail takes up to 100 but advises no more than 50, as larger ones
/// run into its rate limits.
pub(crate) const MOST_CALLS: usize = 50;
/// The largest answer read: 50 threads' metadata is far less.
pub(crate) const MAX_REPLY_BYTES: u64 = 32 * 1024 * 1024;

/// One call's answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    /// Its HTTP status.
    pub status: u16,
    /// Its body (JSON).
    pub body: String,
}

/// One call in a batch: a GET, or a POST with a JSON body, to a path with its query on
/// `gmail.googleapis.com` (`/gmail/v1/users/me/...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Call {
    path: String,
    /// The POST's body, serialized; `None` for a GET.
    json: Option<String>,
}

impl Call {
    /// A GET of `path`.
    pub(crate) fn get(path: String) -> Self {
        Call { path, json: None }
    }

    /// Its path, with its query: what its quota cost is told by (`quota::cost_of`).
    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    /// A POST of `body` to `path`. Gmail refuses a POST without a body (HTTP 411), so
    /// there always is one, `{}` at least.
    pub(crate) fn post(path: String, body: &serde_json::Value) -> Self {
        Call {
            path,
            json: Some(body.to_string()),
        }
    }
}

/// The body of a batch request of these calls. Call `i` is `<item{i}>`.
pub(crate) fn body(boundary: &str, calls: &[Call]) -> Vec<u8> {
    let mut body = String::new();
    for (i, call) in calls.iter().enumerate() {
        let path = &call.path;
        debug_assert!(path.starts_with('/') && !path.contains(['\r', '\n', ' ']));
        body.push_str(&format!(
            "--{boundary}\r\nContent-Type: application/http\r\nContent-ID: <item{i}>\r\n\r\n"
        ));
        match &call.json {
            None => body.push_str(&format!("GET {path}\r\n\r\n")),
            Some(json) => {
                debug_assert!(!json.contains(['\r', '\n']));
                body.push_str(&format!(
                    "POST {path}\r\nContent-Type: application/json; charset=UTF-8\r\n\
                     Content-Length: {}\r\n\r\n{json}\r\n",
                    json.len()
                ));
            }
        }
    }
    body.push_str(&format!("--{boundary}--\r\n"));
    body.into_bytes()
}

/// The `Content-Type` of a batch request with this boundary.
pub(crate) fn content_type(boundary: &str) -> String {
    format!("multipart/mixed; boundary={boundary}")
}

/// The answers to a batch of `count` calls, by call: `None` for a call it has no answer
/// for. Fails when the answer is not a well-formed batch answer to these calls.
pub(crate) fn parse(content_type: &str, body: &str, count: usize) -> Result<Vec<Option<Reply>>> {
    let boundary = boundary_of(content_type)?;
    let delimiter = format!("--{boundary}");
    let mut replies: Vec<Option<Reply>> = (0..count).map(|_| None).collect();
    let mut parts = 0usize;
    let mut rest = body;
    // Everything before the first delimiter is a preamble, and ignored.
    let Some(start) = delimiter_at(rest, &delimiter) else {
        bail!("no parts in Gmail's batch answer");
    };
    rest = &rest[start..];
    loop {
        // `rest` starts with a delimiter.
        let after = &rest[delimiter.len()..];
        if after.starts_with("--") {
            break;
        }
        let Some(line_end) = after.find('\n') else {
            bail!("Gmail's batch answer ends in a part");
        };
        if !after[..line_end].trim().is_empty() {
            bail!("unexpected text after a boundary");
        }
        let content = &after[line_end + 1..];
        let Some(next) = delimiter_at(content, &delimiter) else {
            bail!("Gmail's batch answer was cut short");
        };
        let part = content[..next]
            .strip_suffix('\n')
            .map(|p| p.strip_suffix('\r').unwrap_or(p))
            .unwrap_or(&content[..next]);
        parts += 1;
        if parts > count {
            bail!("more answers than calls in Gmail's batch answer");
        }
        let (index, reply) = part_reply(part, count)?;
        if replies[index].replace(reply).is_some() {
            bail!("two answers to one call in Gmail's batch answer");
        }
        rest = &content[next..];
    }
    Ok(replies)
}

/// Where the next delimiter starts: at the start of `text` or of a line, and followed by
/// the end of its line or by `--`.
fn delimiter_at(text: &str, delimiter: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(found) = text[from..].find(delimiter) {
        let at = from + found;
        let line_start = at == 0 || text.as_bytes()[at - 1] == b'\n';
        let after = &text[at + delimiter.len()..];
        let line_rest = after.split('\n').next().unwrap_or("");
        if line_start && (after.starts_with("--") || line_rest.trim().is_empty()) {
            return Some(at);
        }
        from = at + delimiter.len();
    }
    None
}

/// The boundary a `multipart/mixed` Content-Type names, if it is a valid one (RFC 2046:
/// 1 to 70 characters from a small set, not ending in a space).
pub(crate) fn boundary_of(content_type: &str) -> Result<&str> {
    let mut params = content_type.split(';');
    let kind = params.next().unwrap_or("").trim();
    if !kind.eq_ignore_ascii_case("multipart/mixed") {
        bail!("Gmail's batch answer is not multipart");
    }
    let boundary = params
        .filter_map(|p| p.split_once('='))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("boundary"))
        .map(|(_, value)| value.trim())
        .map(|v| {
            v.strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(v)
        });
    let Some(boundary) = boundary else {
        bail!("Gmail's batch answer has no boundary");
    };
    let valid = (1..=70).contains(&boundary.len())
        && !boundary.ends_with(' ')
        && boundary
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "'()+_,-./:=? ".contains(c));
    if !valid {
        bail!("Gmail's batch answer has an unexpected boundary");
    }
    Ok(boundary)
}

/// One part: its headers (with the Content-ID), then the call's HTTP answer.
fn part_reply(part: &str, count: usize) -> Result<(usize, Reply)> {
    let (headers, inner) = split_head(part);
    let id = header(headers, "Content-ID").unwrap_or("");
    let index = id
        .trim()
        .strip_prefix('<')
        .and_then(|id| id.strip_suffix('>'))
        .and_then(|id| id.strip_prefix("response-"))
        .and_then(|id| id.strip_prefix("item"))
        .filter(|n| !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<usize>().ok())
        .filter(|&i| i < count);
    let Some(index) = index else {
        bail!("an answer to no call asked for in Gmail's batch answer");
    };
    let (head, body) = split_head(inner);
    let status_line = head.lines().next().unwrap_or("");
    let mut words = status_line.split_whitespace();
    let status = match (words.next(), words.next()) {
        (Some(version), Some(code)) if version.starts_with("HTTP/") && code.len() == 3 => {
            code.parse::<u16>().ok().filter(|c| (100..=599).contains(c))
        }
        _ => None,
    };
    let Some(status) = status else {
        bail!("an answer without a status in Gmail's batch answer");
    };
    Ok((
        index,
        Reply {
            status,
            body: body.trim().to_string(),
        },
    ))
}

/// Headers, and what follows the blank line after them.
fn split_head(text: &str) -> (&str, &str) {
    let text = text.trim_start_matches(['\r', '\n']);
    match (text.find("\r\n\r\n"), text.find("\n\n")) {
        (Some(crlf), Some(lf)) if lf < crlf => (&text[..lf], &text[lf + 2..]),
        (Some(crlf), _) => (&text[..crlf], &text[crlf + 4..]),
        (None, Some(lf)) => (&text[..lf], &text[lf + 2..]),
        (None, None) => (text, ""),
    }
}

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TYPE: &str = "multipart/mixed; boundary=batch_abc123";

    fn part(id: &str, status: &str, body: &str) -> String {
        format!(
            "--batch_abc123\r\nContent-Type: application/http\r\nContent-ID: <response-{id}>\r\n\r\n\
             HTTP/1.1 {status}\r\nContent-Type: application/json; charset=UTF-8\r\nVary: Origin\r\n\r\n\
             {body}\r\n"
        )
    }

    fn answer(parts: &[String]) -> String {
        format!("{}--batch_abc123--\r\n", parts.concat())
    }

    #[test]
    fn a_batch_request_names_each_call() {
        let calls = [
            Call::get("/gmail/v1/users/me/threads/a1?format=metadata".to_string()),
            Call::get("/gmail/v1/users/me/threads/b2?format=metadata".to_string()),
        ];
        let body = String::from_utf8(body("nimbra-x", &calls)).unwrap();
        assert_eq!(
            body,
            "--nimbra-x\r\nContent-Type: application/http\r\nContent-ID: <item0>\r\n\r\n\
             GET /gmail/v1/users/me/threads/a1?format=metadata\r\n\r\n\
             --nimbra-x\r\nContent-Type: application/http\r\nContent-ID: <item1>\r\n\r\n\
             GET /gmail/v1/users/me/threads/b2?format=metadata\r\n\r\n\
             --nimbra-x--\r\n"
        );
        assert_eq!(
            content_type("nimbra-x"),
            "multipart/mixed; boundary=nimbra-x"
        );
        // What it builds, it reads back as a boundary.
        assert_eq!(boundary_of(&content_type("nimbra-x")).unwrap(), "nimbra-x");
    }

    #[test]
    fn a_post_call_carries_its_json_body_with_its_length() {
        let calls = [
            Call::post(
                "/gmail/v1/users/me/threads/a1/modify".to_string(),
                &serde_json::json!({ "addLabelIds": [], "removeLabelIds": ["INBOX"] }),
            ),
            Call::post(
                "/gmail/v1/users/me/threads/b2/trash".to_string(),
                &serde_json::json!({}),
            ),
        ];
        let body = String::from_utf8(body("nimbra-x", &calls)).unwrap();
        let modify = r#"{"addLabelIds":[],"removeLabelIds":["INBOX"]}"#;
        assert_eq!(
            body,
            format!(
                "--nimbra-x\r\nContent-Type: application/http\r\nContent-ID: <item0>\r\n\r\n\
                 POST /gmail/v1/users/me/threads/a1/modify\r\n\
                 Content-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\n\r\n\
                 {modify}\r\n\
                 --nimbra-x\r\nContent-Type: application/http\r\nContent-ID: <item1>\r\n\r\n\
                 POST /gmail/v1/users/me/threads/b2/trash\r\n\
                 Content-Type: application/json; charset=UTF-8\r\nContent-Length: 2\r\n\r\n\
                 {{}}\r\n\
                 --nimbra-x--\r\n",
                modify.len()
            )
        );
        // A label name with a line break in it stays on its line, escaped.
        let odd = Call::post(
            "/gmail/v1/users/me/threads/a1/modify".to_string(),
            &serde_json::json!({ "addLabelIds": ["a\r\n--nimbra-x--"] }),
        );
        let body = String::from_utf8(super::body("nimbra-x", &[odd])).unwrap();
        assert_eq!(body.matches("\n--nimbra-x").count(), 1);
        assert!(body.ends_with("\r\n--nimbra-x--\r\n"));
    }

    #[test]
    fn answers_are_matched_to_calls_by_content_id_not_order() {
        let text = answer(&[
            part("item1", "404 Not Found", r#"{"error":{"code":404}}"#),
            part("item0", "200 OK", r#"{"id":"a1","messages":[]}"#),
        ]);
        let replies = parse(TYPE, &text, 3).unwrap();
        assert_eq!(
            replies[0],
            Some(Reply {
                status: 200,
                body: r#"{"id":"a1","messages":[]}"#.into()
            })
        );
        assert_eq!(replies[1].as_ref().unwrap().status, 404);
        // No answer for the third: the caller asks for it again.
        assert_eq!(replies[2], None);
    }

    #[test]
    fn rate_limited_parts_come_back_with_their_status_and_reason() {
        let busy = r#"{"error":{"code":429,"errors":[{"reason":"rateLimitExceeded"}]}}"#;
        let quota = r#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"}]}}"#;
        let text = answer(&[
            part("item0", "429 Too Many Requests", busy),
            part("item1", "403 Forbidden", quota),
        ]);
        let replies = parse(TYPE, &text, 2).unwrap();
        assert_eq!(replies[0].as_ref().unwrap().status, 429);
        let quota_reply = replies[1].as_ref().unwrap();
        assert_eq!(quota_reply.status, 403);
        assert!(quota_reply.body.contains("userRateLimitExceeded"));
    }

    #[test]
    fn plain_line_feeds_a_quoted_boundary_and_a_preamble_are_read() {
        let text = "This is a preamble\n--b\"x\nContent-ID: <response-item0>\n\nHTTP/1.1 200 OK\n\n{}\n--b\"x--\n";
        // A quote is not a boundary character, so that one is refused...
        assert!(parse("multipart/mixed; boundary=\"b\"x\"", text, 1).is_err());
        let text = text.replace("b\"x", "b x");
        // ...but a quoted boundary with a space in it is fine.
        let replies = parse("Multipart/Mixed; charset=x; Boundary=\"b x\"", &text, 1).unwrap();
        assert_eq!(replies[0].as_ref().unwrap().body, "{}");
    }

    #[test]
    fn the_boundary_text_inside_a_body_does_not_split_it() {
        // A subject holding the boundary: inside JSON it is never at a line start.
        let body = r#"{"snippet":"see --batch_abc123-- and\r\n--batch_abc123 here"}"#;
        let text = answer(&[part("item0", "200 OK", body)]);
        let replies = parse(TYPE, &text, 1).unwrap();
        assert_eq!(replies[0].as_ref().unwrap().body, body);
    }

    #[test]
    fn a_malformed_answer_is_refused() {
        let ok = part("item0", "200 OK", "{}");
        // Not multipart, no boundary, a boundary out of spec.
        assert!(parse("application/json", &answer(std::slice::from_ref(&ok)), 1).is_err());
        assert!(parse("multipart/mixed", &answer(std::slice::from_ref(&ok)), 1).is_err());
        assert!(parse("multipart/mixed; boundary=", &ok, 1).is_err());
        let long = format!("multipart/mixed; boundary={}", "a".repeat(71));
        assert!(parse(&long, &ok, 1).is_err());
        assert!(parse("multipart/mixed; boundary=a<b", &ok, 1).is_err());
        // The boundary in the header is not the one in the body.
        assert!(
            parse(
                "multipart/mixed; boundary=other",
                &answer(std::slice::from_ref(&ok)),
                1
            )
            .is_err()
        );
        // Cut short: no closing delimiter.
        assert!(parse(TYPE, &ok, 1).is_err());
        // No parts at all.
        assert!(parse(TYPE, "", 1).is_err());
        // Answers to calls not asked for, twice to one call, or more than were asked.
        let stray = answer(&[part("item7", "200 OK", "{}")]);
        assert!(parse(TYPE, &stray, 2).is_err());
        let twice = answer(&[ok.clone(), ok.clone()]);
        assert!(parse(TYPE, &twice, 2).is_err());
        assert!(parse(TYPE, &twice, 1).is_err());
        let unnamed = answer(&[ok.replace("<response-item0>", "<item-zero>")]);
        assert!(parse(TYPE, &unnamed, 1).is_err());
        // A part without a status line.
        let statusless = answer(&[ok.replace("HTTP/1.1 200 OK", "hello")]);
        assert!(parse(TYPE, &statusless, 1).is_err());
        // An empty batch answer to no calls is fine.
        assert!(parse(TYPE, "--batch_abc123--\r\n", 0).unwrap().is_empty());
    }
}
