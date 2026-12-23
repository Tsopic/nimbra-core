use nom::{
    branch::alt,
    bytes::streaming::{tag, tag_no_case},
    character::streaming::char,
    combinator::{map, opt},
    multi::many1,
    sequence::{delimited, preceded, tuple},
    IResult,
};
use std::borrow::Cow;

use crate::{
    parser::{core::*, rfc3501::envelope},
    types::*,
};

/// Nimbra: the deepest a body structure, or an extension's lists, may nest. Each level is
/// a call inside another, and the sender of a message chooses how deep its parts go: 80
/// messages attached one in another ran a 512 KiB thread out of stack, which ends the app.
/// Deeper, the reply does not parse.
const MAX_DEPTH: usize = 32;

/// Nimbra: `parser` for what is `depth` levels down, or a failure past `MAX_DEPTH`.
fn nested<'a, O>(
    depth: usize,
    i: &'a [u8],
    parser: impl FnOnce(&'a [u8]) -> IResult<&'a [u8], O>,
) -> IResult<&'a [u8], O> {
    if depth > MAX_DEPTH {
        return Err(nom::Err::Failure(nom::error::Error::new(
            i,
            nom::error::ErrorKind::TooLarge,
        )));
    }
    parser(i)
}

// body-fields     = body-fld-param SP body-fld-id SP body-fld-desc SP
//                   body-fld-enc SP body-fld-octets
fn body_fields(i: &[u8]) -> IResult<&[u8], BodyFields<'_>> {
    let (i, (param, _, id, _, description, _, transfer_encoding, _, octets)) = tuple((
        body_param,
        tag(" "),
        // body id seems to refer to the Message-ID or possibly Content-ID header, which
        // by the definition in RFC 2822 seems to resolve to all ASCII characters (through
        // a large amount of indirection which I did not have the patience to fully explore)
        nstring_text,
        tag(" "),
        // Per https://tools.ietf.org/html/rfc2045#section-8, description should be all ASCII
        nstring_text,
        tag(" "),
        body_encoding,
        tag(" "),
        number,
    ))(i)?;
    Ok((
        i,
        BodyFields {
            param,
            id,
            description,
            transfer_encoding,
            octets,
        },
    ))
}

// body-ext-1part  = body-fld-md5 [SP body-fld-dsp [SP body-fld-lang
//                   [SP body-fld-loc *(SP body-extension)]]]
//                     ; MUST NOT be returned on non-extensible
//                     ; "BODY" fetch
fn body_ext_1part(i: &[u8]) -> IResult<&[u8], BodyExt1Part<'_>> {
    let (i, (md5, disposition, language, location, extension)) = tuple((
        // Per RFC 1864, MD5 values are base64-encoded
        opt_opt(preceded(tag(" "), nstring_utf8)),
        opt_opt(preceded(tag(" "), body_disposition)),
        opt_opt(preceded(tag(" "), body_lang)),
        // Location appears to reference a URL, which by RFC 1738 (section 2.2) should be ASCII
        opt_opt(preceded(tag(" "), nstring_text)),
        opt(preceded(tag(" "), body_extension)),
    ))(i)?;
    Ok((
        i,
        BodyExt1Part {
            md5: md5.map(Cow::Borrowed),
            disposition,
            language,
            location,
            extension,
        },
    ))
}

// body-ext-mpart  = body-fld-param [SP body-fld-dsp [SP body-fld-lang
//                   [SP body-fld-loc *(SP body-extension)]]]
//                     ; MUST NOT be returned on non-extensible
//                     ; "BODY" fetch
fn body_ext_mpart(i: &[u8]) -> IResult<&[u8], BodyExtMPart<'_>> {
    let (i, (param, disposition, language, location, extension)) = tuple((
        opt_opt(preceded(tag(" "), body_param)),
        opt_opt(preceded(tag(" "), body_disposition)),
        opt_opt(preceded(tag(" "), body_lang)),
        // Location appears to reference a URL, which by RFC 1738 (section 2.2) should be ASCII
        opt_opt(preceded(tag(" "), nstring_text)),
        opt(preceded(tag(" "), body_extension)),
    ))(i)?;
    Ok((
        i,
        BodyExtMPart {
            param,
            disposition,
            language,
            location,
            extension,
        },
    ))
}

// Nimbra: backported from imap-proto 0.17. RFC 3501 defines `body-fld-enc` as a string,
// never NIL, but iCloud sends NIL for a part with no Content-Transfer-Encoding header,
// which RFC 2045 s6.1 defaults to 7bit. Rejecting it fails the whole FETCH.
fn body_encoding(i: &[u8]) -> IResult<&[u8], ContentEncoding<'_>> {
    alt((
        map(nil, |_| ContentEncoding::SevenBit),
        delimited(
            char('"'),
            alt((
                map(tag_no_case("7BIT"), |_| ContentEncoding::SevenBit),
                map(tag_no_case("8BIT"), |_| ContentEncoding::EightBit),
                map(tag_no_case("BINARY"), |_| ContentEncoding::Binary),
                map(tag_no_case("BASE64"), |_| ContentEncoding::Base64),
                map(tag_no_case("QUOTED-PRINTABLE"), |_| {
                    ContentEncoding::QuotedPrintable
                }),
            )),
            char('"'),
        ),
        map(string_utf8, |enc| {
            ContentEncoding::Other(Cow::Borrowed(enc))
        }),
    ))(i)
}

fn body_lang(i: &[u8]) -> IResult<&[u8], Option<Vec<Cow<'_, str>>>> {
    alt((
        // body language seems to refer to RFC 3066 language tags, which should be ASCII-only
        map(nstring_utf8, |v| v.map(|s| vec![Cow::Borrowed(s)])),
        map(
            parenthesized_nonempty_list(map(string_utf8, Cow::Borrowed)),
            Option::from,
        ),
    ))(i)
}

fn body_param(i: &[u8]) -> IResult<&[u8], BodyParams<'_>> {
    alt((
        map(nil, |_| None),
        // Nimbra: an empty list as none. Proton Mail Bridge (gluon) writes a disposition
        // with no parameters (`Content-Disposition: inline`) as `("inline" ())`.
        map(tag("()"), |_| None),
        map(
            parenthesized_nonempty_list(map(
                tuple((string_text, tag(" "), string_text)),
                |(key, _, val)| (key, val),
            )),
            Option::from,
        ),
    ))(i)
}

fn body_extension(i: &[u8]) -> IResult<&[u8], BodyExtension<'_>> {
    body_extension_at(0, i)
}

fn body_extension_at(depth: usize, i: &[u8]) -> IResult<&[u8], BodyExtension<'_>> {
    nested(
        depth,
        i,
        alt((
            map(number, BodyExtension::Num),
            // Cannot find documentation on character encoding for body extension values.
            // So far, assuming UTF-8 seems fine, please report if you run into issues here.
            map(nstring_text, BodyExtension::Str),
            map(
                parenthesized_nonempty_list(|i| body_extension_at(depth + 1, i)),
                BodyExtension::List,
            ),
        )),
    )
}

fn body_disposition(i: &[u8]) -> IResult<&[u8], Option<ContentDisposition<'_>>> {
    alt((
        map(nil, |_| None),
        paren_delimited(map(
            tuple((string_utf8, tag(" "), body_param)),
            |(ty, _, params)| {
                Some(ContentDisposition {
                    ty: Cow::Borrowed(ty),
                    params,
                })
            },
        )),
    ))(i)
}

/// A media type or subtype; Nimbra: `NIL` as `default`. Proton Mail Bridge (gluon) writes
/// `NIL NIL` for a part whose Content-Type it cannot read, which RFC 2045 says is
/// text/plain.
fn media_name(default: &'static str) -> impl FnMut(&[u8]) -> IResult<&[u8], &str> {
    move |i| alt((string_utf8, map(nil, |_| default)))(i)
}

fn body_type_basic(i: &[u8]) -> IResult<&[u8], BodyStructure<'_>> {
    map(
        tuple((
            media_name("TEXT"),
            tag(" "),
            media_name("PLAIN"),
            tag(" "),
            body_fields,
            body_ext_1part,
        )),
        |(ty, _, subtype, _, fields, ext)| BodyStructure::Basic {
            common: BodyContentCommon {
                ty: ContentType {
                    ty: Cow::Borrowed(ty),
                    subtype: Cow::Borrowed(subtype),
                    params: fields.param,
                },
                disposition: ext.disposition,
                language: ext.language,
                location: ext.location,
            },
            other: BodyContentSinglePart {
                id: fields.id,
                md5: ext.md5,
                octets: fields.octets,
                description: fields.description,
                transfer_encoding: fields.transfer_encoding,
            },
            extension: ext.extension,
        },
    )(i)
}

fn body_type_text(i: &[u8]) -> IResult<&[u8], BodyStructure<'_>> {
    map(
        tuple((
            tag_no_case("\"TEXT\""),
            tag(" "),
            string_utf8,
            tag(" "),
            body_fields,
            tag(" "),
            number,
            body_ext_1part,
        )),
        |(_, _, subtype, _, fields, _, lines, ext)| BodyStructure::Text {
            common: BodyContentCommon {
                ty: ContentType {
                    ty: Cow::Borrowed("TEXT"),
                    subtype: Cow::Borrowed(subtype),
                    params: fields.param,
                },
                disposition: ext.disposition,
                language: ext.language,
                location: ext.location,
            },
            other: BodyContentSinglePart {
                id: fields.id,
                md5: ext.md5,
                octets: fields.octets,
                description: fields.description,
                transfer_encoding: fields.transfer_encoding,
            },
            lines,
            extension: ext.extension,
        },
    )(i)
}

fn body_type_message(depth: usize, i: &[u8]) -> IResult<&[u8], BodyStructure<'_>> {
    map(
        tuple((
            tag_no_case("\"MESSAGE\" \"RFC822\""),
            tag(" "),
            body_fields,
            tag(" "),
            envelope,
            // Nimbra: optional. Proton Mail Bridge (gluon) writes the attached message's
            // body right after its envelope, `NIL)("text" …`, with no space.
            opt(tag(" ")),
            |i| body_at(depth + 1, i),
            tag(" "),
            number,
            body_ext_1part,
        )),
        |(_, _, fields, _, envelope, _, body, _, lines, ext)| BodyStructure::Message {
            common: BodyContentCommon {
                ty: ContentType {
                    ty: Cow::Borrowed("MESSAGE"),
                    subtype: Cow::Borrowed("RFC822"),
                    params: fields.param,
                },
                disposition: ext.disposition,
                language: ext.language,
                location: ext.location,
            },
            other: BodyContentSinglePart {
                id: fields.id,
                md5: ext.md5,
                octets: fields.octets,
                description: fields.description,
                transfer_encoding: fields.transfer_encoding,
            },
            envelope,
            body: Box::new(body),
            lines,
            extension: ext.extension,
        },
    )(i)
}

fn body_type_multipart(depth: usize, i: &[u8]) -> IResult<&[u8], BodyStructure<'_>> {
    map(
        tuple((
            many1(|i| body_at(depth + 1, i)),
            tag(" "),
            string_utf8,
            body_ext_mpart,
        )),
        |(bodies, _, subtype, ext)| BodyStructure::Multipart {
            common: BodyContentCommon {
                ty: ContentType {
                    ty: Cow::Borrowed("MULTIPART"),
                    subtype: Cow::Borrowed(subtype),
                    params: ext.param,
                },
                disposition: ext.disposition,
                language: ext.language,
                location: ext.location,
            },
            bodies,
            extension: ext.extension,
        },
    )(i)
}

pub(crate) fn body(i: &[u8]) -> IResult<&[u8], BodyStructure<'_>> {
    body_at(0, i)
}

fn body_at(depth: usize, i: &[u8]) -> IResult<&[u8], BodyStructure<'_>> {
    nested(
        depth,
        i,
        paren_delimited(alt((
            body_type_text,
            |i| body_type_message(depth, i),
            body_type_basic,
            |i| body_type_multipart(depth, i),
        ))),
    )
}

pub(crate) fn msg_att_body_structure(i: &[u8]) -> IResult<&[u8], AttributeValue<'_>> {
    map(tuple((tag_no_case("BODYSTRUCTURE "), body)), |(_, body)| {
        AttributeValue::BodyStructure(body)
    })(i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;

    const EMPTY: &[u8] = &[];

    // Nimbra: Dovecot's reply for a file name written in raw Latin-1.
    #[test]
    fn a_file_name_in_latin_1_is_read() {
        let param = body_param(b"(\"name\" {7}\r\nGr\xfc\xdfe.x) ");
        assert_matches!(param, Ok((b" ", Some(params))) => {
            assert_eq!(params, [("name".into(), "Gr\u{fc}\u{df}e.x".into())]);
        });
        let param = body_param("(\"name\" \"Gr\u{fc}\u{df}e.x\") ".as_bytes());
        assert_matches!(param, Ok((b" ", Some(params))) => {
            assert_eq!(params, [("name".into(), "Gr\u{fc}\u{df}e.x".into())]);
        });
        // The same bytes in a quoted string, and in a disposition's parameters.
        let param = body_param(b"(\"name\" \"Gr\xfc\xdfe.x\") ");
        assert_matches!(param, Ok((b" ", Some(params))) => {
            assert_eq!(params, [("name".into(), "Gr\u{fc}\u{df}e.x".into())]);
        });
        let disposition =
            body_disposition(b"(\"attachment\" (\"filename\" {7}\r\nGr\xfc\xdfe.x)) ");
        assert_matches!(disposition, Ok((b" ", Some(ContentDisposition { ty, params: Some(params) }))) => {
            assert_eq!(ty, "attachment");
            assert_eq!(params, [("filename".into(), "Gr\u{fc}\u{df}e.x".into())]);
        });
    }

    // Nimbra: valid UTF-8 is borrowed as before, not copied.
    #[test]
    fn utf_8_text_is_borrowed() {
        assert_matches!(
            string_text("\"Gr\u{fc}\u{df}e.x\" ".as_bytes()),
            Ok((b" ", Cow::Borrowed("Gr\u{fc}\u{df}e.x")))
        );
        assert_matches!(nstring_text(b"NIL "), Ok((b" ", None)));
    }

    const LEAF: &str = r#"("text" "plain" NIL NIL NIL "7bit" 2 1 NIL NIL NIL NIL)"#;

    /// A text part inside `levels` attached messages.
    fn in_messages(levels: usize) -> String {
        around(levels, LEAF)
    }

    /// `leaf` inside `levels` attached messages.
    fn around(levels: usize, leaf: &str) -> String {
        let open = r#"("message" "rfc822" NIL NIL NIL "7bit" 2 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) "#;
        let close = " 1 NIL NIL NIL NIL)";
        format!("{}{leaf}{}", open.repeat(levels), close.repeat(levels))
    }

    /// A text part inside `levels` multiparts.
    fn in_multiparts(levels: usize) -> String {
        let close = r#" "mixed" NIL NIL NIL NIL)"#;
        format!("{}{LEAF}{}", "(".repeat(levels), close.repeat(levels))
    }

    /// A part with an extension of `levels` lists, one in another.
    fn in_extension(levels: usize) -> String {
        format!(
            r#"("text" "plain" NIL NIL NIL "7bit" 2 1 NIL NIL NIL NIL {}1{})"#,
            "(".repeat(levels),
            ")".repeat(levels)
        )
    }

    fn parses(structure: String) -> bool {
        // macOS gives its worker threads 512 KiB, which an optimised build stays well
        // under. An unoptimised one takes some ten times more.
        let stack = if cfg!(debug_assertions) { 8 << 20 } else { 512 << 10 };
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn(move || {
                let reply = format!("* 1 FETCH (UID 1 BODYSTRUCTURE {structure})\r\n");
                crate::parser::parse_response(reply.as_bytes()).is_ok()
            })
            .unwrap()
            .join()
            .unwrap()
    }

    // Nimbra: a sender's nesting ends in an error, never in a stack overflow.
    #[test]
    fn a_structure_nested_too_deep_is_refused() {
        for nest in [in_messages, in_multiparts, in_extension] {
            assert!(parses(nest(1)));
            assert!(parses(nest(MAX_DEPTH)));
            for levels in [MAX_DEPTH + 1, 400, 100_000] {
                assert!(!parses(nest(levels)), "{levels}");
            }
        }
    }

    // Nimbra: an extension's depth is counted from its own part, so the deepest part may
    // carry the deepest extension, and both limits hold together.
    #[test]
    fn the_deepest_part_may_carry_the_deepest_extension() {
        assert!(parses(around(MAX_DEPTH, &in_extension(MAX_DEPTH))));
        assert!(!parses(around(MAX_DEPTH, &in_extension(MAX_DEPTH + 1))));
        assert!(!parses(around(MAX_DEPTH + 1, &in_extension(MAX_DEPTH))));
    }

    // Nimbra: iCloud's reply for a part with no Content-Transfer-Encoding header.
    #[test]
    fn a_nil_encoding_is_7bit() {
        let reply = b"* 14 FETCH (UID 439 BODYSTRUCTURE (\"text\" \"html\" (\"CHARSET\" \"iso-8859-1\") NIL NIL NIL 7139 85 NIL NIL NIL NIL))\r\n";
        assert!(crate::parser::parse_response(reply).is_ok());
        assert_matches!(
            body_encoding(b"NIL "),
            Ok((_, ContentEncoding::SevenBit))
        );
    }

    // body-fld-param SP body-fld-id SP body-fld-desc SP body-fld-enc SP body-fld-octets
    const BODY_FIELDS: &str = r#"("foo" "bar") "id" "desc" "7BIT" 1337"#;
    const BODY_FIELD_PARAM_PAIR: (Cow<'_, str>, Cow<'_, str>) =
        (Cow::Borrowed("foo"), Cow::Borrowed("bar"));
    const BODY_FIELD_ID: Option<Cow<'_, str>> = Some(Cow::Borrowed("id"));
    const BODY_FIELD_DESC: Option<Cow<'_, str>> = Some(Cow::Borrowed("desc"));
    const BODY_FIELD_ENC: ContentEncoding = ContentEncoding::SevenBit;
    const BODY_FIELD_OCTETS: u32 = 1337;

    fn mock_body_text() -> (String, BodyStructure<'static>) {
        (
            format!(r#"("TEXT" "PLAIN" {BODY_FIELDS} 42)"#),
            BodyStructure::Text {
                common: BodyContentCommon {
                    ty: ContentType {
                        ty: Cow::Borrowed("TEXT"),
                        subtype: Cow::Borrowed("PLAIN"),
                        params: Some(vec![BODY_FIELD_PARAM_PAIR]),
                    },
                    disposition: None,
                    language: None,
                    location: None,
                },
                other: BodyContentSinglePart {
                    md5: None,
                    transfer_encoding: BODY_FIELD_ENC,
                    octets: BODY_FIELD_OCTETS,
                    id: BODY_FIELD_ID,
                    description: BODY_FIELD_DESC,
                },
                lines: 42,
                extension: None,
            },
        )
    }

    #[test]
    fn test_body_param_data() {
        assert_matches!(body_param(br#"NIL"#), Ok((EMPTY, None)));

        assert_matches!(
            body_param(br#"("foo" "bar")"#),
            Ok((EMPTY, Some(param))) => {
                assert_eq!(param, vec![(Cow::Borrowed("foo"), Cow::Borrowed("bar"))]);
            }
        );
    }

    #[test]
    fn test_body_lang_data() {
        assert_matches!(
            body_lang(br#""bob""#),
            Ok((EMPTY, Some(langs))) => {
                assert_eq!(langs, vec!["bob"]);
            }
        );

        assert_matches!(
            body_lang(br#"("one" "two")"#),
            Ok((EMPTY, Some(langs))) => {
                assert_eq!(langs, vec!["one", "two"]);
            }
        );

        assert_matches!(body_lang(br#"NIL"#), Ok((EMPTY, None)));
    }

    #[test]
    fn test_body_extension_data() {
        assert_matches!(
            body_extension(br#""blah""#),
            Ok((EMPTY, BodyExtension::Str(Some(Cow::Borrowed("blah")))))
        );

        assert_matches!(
            body_extension(br#"NIL"#),
            Ok((EMPTY, BodyExtension::Str(None)))
        );

        assert_matches!(
            body_extension(br#"("hello")"#),
            Ok((EMPTY, BodyExtension::List(list))) => {
                assert_eq!(list, vec![BodyExtension::Str(Some(Cow::Borrowed("hello")))]);
            }
        );

        assert_matches!(
            body_extension(br#"(1337)"#),
            Ok((EMPTY, BodyExtension::List(list))) => {
                assert_eq!(list, vec![BodyExtension::Num(1337)]);
            }
        );
    }

    #[test]
    fn test_body_disposition_data() {
        assert_matches!(body_disposition(br#"NIL"#), Ok((EMPTY, None)));

        assert_matches!(
            body_disposition(br#"("attachment" ("FILENAME" "pages.pdf"))"#),
            Ok((EMPTY, Some(disposition))) => {
                assert_eq!(disposition, ContentDisposition {
                    ty: Cow::Borrowed("attachment"),
                    params: Some(vec![
                        (Cow::Borrowed("FILENAME"), Cow::Borrowed("pages.pdf"))
                    ])
                });
            }
        );
    }

    #[test]
    fn test_body_structure_text() {
        let (body_str, body_struct) = mock_body_text();

        assert_matches!(
            body(body_str.as_bytes()),
            Ok((_, text)) => {
                assert_eq!(text, body_struct);
            }
        );
    }

    #[test]
    fn test_body_structure_text_with_ext() {
        let body_str = format!(r#"("TEXT" "PLAIN" {BODY_FIELDS} 42 NIL NIL NIL NIL)"#);
        let (_, text_body_struct) = mock_body_text();

        assert_matches!(
            body(body_str.as_bytes()),
            Ok((_, text)) => {
                assert_eq!(text, text_body_struct)
            }
        );
    }

    #[test]
    fn test_body_structure_basic() {
        const BODY: &[u8] = br#"("APPLICATION" "PDF" ("NAME" "pages.pdf") NIL NIL "BASE64" 38838 NIL ("attachment" ("FILENAME" "pages.pdf")) NIL NIL)"#;

        assert_matches!(
            body(BODY),
            Ok((_, basic)) => {
                assert_eq!(basic, BodyStructure::Basic {
                    common: BodyContentCommon {
                        ty: ContentType {
                            ty: Cow::Borrowed("APPLICATION"),
                            subtype: Cow::Borrowed("PDF"),
                            params: Some(vec![(Cow::Borrowed("NAME"), Cow::Borrowed("pages.pdf"))])
                        },
                        disposition: Some(ContentDisposition {
                            ty: Cow::Borrowed("attachment"),
                            params: Some(vec![(Cow::Borrowed("FILENAME"), Cow::Borrowed("pages.pdf"))])
                        }),
                        language: None,
                        location: None,
                    },
                    other: BodyContentSinglePart {
                        transfer_encoding: ContentEncoding::Base64,
                        octets: 38838,
                        id: None,
                        md5: None,
                        description: None,
                    },
                    extension: None,
                })
            }
        );
    }

    #[test]
    fn test_body_structure_message() {
        let (text_body_str, _) = mock_body_text();
        let envelope_str = r#"("Wed, 17 Jul 1996 02:23:25 -0700 (PDT)" "IMAP4rev1 WG mtg summary and minutes" (("Terry Gray" NIL "gray" "cac.washington.edu")) (("Terry Gray" NIL "gray" "cac.washington.edu")) (("Terry Gray" NIL "gray" "cac.washington.edu")) ((NIL NIL "imap" "cac.washington.edu")) ((NIL NIL "minutes" "CNRI.Reston.VA.US") ("John Klensin" NIL "KLENSIN" "MIT.EDU")) NIL NIL "<B27397-0100000@cac.washington.edu>")"#;
        let body_str =
            format!(r#"("MESSAGE" "RFC822" {BODY_FIELDS} {envelope_str} {text_body_str} 42)"#);

        assert_matches!(
            body(body_str.as_bytes()),
            Ok((_, BodyStructure::Message { .. }))
        );

        // As Proton Mail Bridge writes it: no space between the envelope and the body.
        let body_str =
            format!(r#"("MESSAGE" "RFC822" {BODY_FIELDS} {envelope_str}{text_body_str} 42)"#);
        assert_matches!(
            body(body_str.as_bytes()),
            Ok((_, BodyStructure::Message { lines: 42, .. }))
        );
    }

    #[test]
    fn proton_bridge_structures_are_read() {
        // A disposition with no parameters, as `()`.
        assert_matches!(
            body(br#"("text" "plain" NIL NIL NIL "7BIT" 3 1 NIL ("inline" ()) NIL NIL)"#),
            Ok((_, BodyStructure::Text { common, .. })) => {
                let disposition = common.disposition.unwrap();
                assert_eq!(disposition.ty, "inline");
                assert_eq!(disposition.params, None);
            }
        );
        assert_matches!(
            body(br#"("application" "octet-stream" NIL NIL NIL "7BIT" 3 NIL ("attachment" ()) NIL NIL)"#),
            Ok((_, BodyStructure::Basic { .. }))
        );
        // A Content-Type that could not be read: text/plain.
        assert_matches!(
            body(br#"(NIL NIL NIL NIL NIL "7BIT" 3 NIL NIL NIL NIL)"#),
            Ok((_, BodyStructure::Basic { common, other, .. })) => {
                assert_eq!(common.ty.ty, "TEXT");
                assert_eq!(common.ty.subtype, "PLAIN");
                assert_eq!(other.octets, 3);
            }
        );
    }

    #[test]
    fn test_body_structure_multipart() {
        let (text_body_str1, text_body_struct1) = mock_body_text();
        let (text_body_str2, text_body_struct2) = mock_body_text();
        let body_str =
            format!(r#"({text_body_str1}{text_body_str2} "ALTERNATIVE" NIL NIL NIL NIL)"#);

        assert_matches!(
            body(body_str.as_bytes()),
            Ok((_, multipart)) => {
                assert_eq!(multipart, BodyStructure::Multipart {
                    common: BodyContentCommon {
                        ty: ContentType {
                            ty: Cow::Borrowed("MULTIPART"),
                            subtype: Cow::Borrowed("ALTERNATIVE"),
                            params: None
                        },
                        language: None,
                        location: None,
                        disposition: None,
                    },
                    bodies: vec![
                        text_body_struct1,
                        text_body_struct2,
                    ],
                    extension: None
                });
            }
        );
    }
}
