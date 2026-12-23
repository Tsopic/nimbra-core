//! What both standards share: the router, the draft header, and stored shapes read both
//! ways (by this version and by one from before `scheme`).

use serde::Deserialize;

use super::*;

#[test]
fn content_types_go_to_their_standard_by_protocol() {
    let s = Some(Scheme::Smime);
    let p = Some(Scheme::OpenPgp);
    for (kind, protocol, scheme) in [
        ("application/pkcs7-mime", None, s),
        ("Application/X-PKCS7-MIME", None, s),
        ("multipart/signed", Some("application/pkcs7-signature"), s),
        (
            "multipart/signed",
            Some(" Application/X-PKCS7-Signature "),
            s,
        ),
        ("multipart/signed", Some("application/pgp-signature"), p),
        ("MULTIPART/ENCRYPTED", Some("application/PGP-encrypted"), p),
        ("multipart/signed", None, s),
        ("multipart/signed", Some("application/x-unknown"), None),
        ("multipart/encrypted", None, None),
        ("multipart/encrypted", Some("application/pkcs7-mime"), None),
        ("multipart/mixed", Some("application/pgp-signature"), None),
        ("text/plain", None, None),
    ] {
        assert_eq!(scheme_of(kind, protocol), scheme, "{kind} {protocol:?}");
    }
}

#[test]
fn the_draft_header_keeps_s_mime_as_it_was_and_marks_openpgp() {
    let smime = Protection {
        sign: true,
        encrypt: true,
        scheme: Scheme::Smime,
    };
    assert_eq!(smime.header_value(), "sign, encrypt");
    assert_eq!(protection_of("sign, encrypt"), smime);
    let openpgp = Protection {
        scheme: Scheme::OpenPgp,
        ..smime
    };
    assert_eq!(openpgp.header_value(), "openpgp, sign, encrypt");
    assert_eq!(protection_of("openpgp, sign, encrypt"), openpgp);
    assert_eq!(
        protection_of(" OpenPGP ,Encrypt"),
        Protection {
            encrypt: true,
            scheme: Scheme::OpenPgp,
            ..Protection::default()
        }
    );
    // Unknown words are nothing; `openpgp` alone asks for nothing.
    assert!(!protection_of("openpgp, compress").any());
    // An older version reads only the words it knows: an OpenPGP draft asks it for the
    // same, in S/MIME, which fails without a certificate rather than sending the draft.
    let older = |value: &str| {
        let asks = |name: &str| {
            value
                .split(',')
                .any(|w| w.trim().eq_ignore_ascii_case(name))
        };
        (asks("sign"), asks("encrypt"))
    };
    assert_eq!(older(&openpgp.header_value()), (true, true));
}

#[test]
fn nothing_asked_is_the_entity_byte_for_byte_in_either_standard() {
    let entity = b"Content-Type: text/plain\r\n\r\nHi\r\n".to_vec();
    for scheme in [Scheme::Smime, Scheme::OpenPgp] {
        let protection = Protection {
            scheme,
            ..Protection::default()
        };
        let sealed = seal(
            entity.clone(),
            protection,
            &Keys::none(),
            "a@x.test",
            &[],
            &[],
            false,
        );
        assert_eq!(sealed.unwrap(), entity);
        // A draft is never signed: one that asks only for that goes as it is.
        let sign = Protection {
            sign: true,
            scheme,
            ..Protection::default()
        };
        let draft = seal(
            entity.clone(),
            sign,
            &Keys::none(),
            "a@x.test",
            &[],
            &[],
            true,
        );
        assert_eq!(draft.unwrap(), entity);
    }
}

/// `Security` as an older version has it: no `scheme`.
#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
struct OlderSecurity {
    signature: Option<Signature>,
    encryption: Encryption,
}

/// `Protection` as an older version has it.
#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
struct OlderProtection {
    sign: bool,
    encrypt: bool,
}

#[test]
fn stored_shapes_read_the_same_both_ways() {
    // S/MIME writes exactly what it wrote before: no `scheme`.
    let smime = Security {
        signature: Some(Signature {
            verdict: Verdict::Trusted,
            signer: None,
        }),
        encryption: Encryption::Decrypted,
        scheme: Scheme::Smime,
    };
    let json = serde_json::to_string(&smime).unwrap();
    assert_eq!(
        json,
        r#"{"signature":{"verdict":"trusted"},"encryption":"decrypted"}"#
    );
    assert_eq!(serde_json::from_str::<Security>(&json).unwrap(), smime);
    // OpenPGP names itself; an older version reads it as S/MIME-shaped, the same verdict.
    let openpgp = Security {
        encryption: Encryption::Locked,
        scheme: Scheme::OpenPgp,
        ..Security::default()
    };
    let json = serde_json::to_string(&openpgp).unwrap();
    assert_eq!(json, r#"{"encryption":"locked","scheme":"openpgp"}"#);
    assert_eq!(serde_json::from_str::<Security>(&json).unwrap(), openpgp);
    assert_eq!(
        serde_json::from_str::<OlderSecurity>(&json).unwrap(),
        OlderSecurity {
            signature: None,
            encryption: Encryption::Locked,
        }
    );
    // A scheme from a newer version than this one: a row that does not read is lost, so
    // this documents what happens (`Header` falls back as a whole, below).
    assert!(serde_json::from_str::<Security>(r#"{"scheme":"later"}"#).is_err());

    // Protection: S/MIME's settings and queued mail as before.
    let asked = Protection {
        sign: true,
        ..Protection::default()
    };
    assert_eq!(
        serde_json::to_string(&asked).unwrap(),
        r#"{"sign":true,"encrypt":false}"#
    );
    assert_eq!(
        serde_json::from_str::<Protection>(r#"{"sign":true}"#).unwrap(),
        asked
    );
    let openpgp = Protection {
        scheme: Scheme::OpenPgp,
        ..asked
    };
    let json = serde_json::to_string(&openpgp).unwrap();
    assert_eq!(json, r#"{"sign":true,"encrypt":false,"scheme":"openpgp"}"#);
    assert_eq!(serde_json::from_str::<Protection>(&json).unwrap(), openpgp);
    assert_eq!(
        serde_json::from_str::<OlderProtection>(&json).unwrap(),
        OlderProtection {
            sign: true,
            encrypt: false
        }
    );
}

#[test]
fn a_listing_header_with_fields_it_does_not_know_still_reads() {
    let header = crate::listing::Header {
        security: Security {
            encryption: Encryption::Locked,
            scheme: Scheme::OpenPgp,
            ..Security::default()
        },
        ..Default::default()
    };
    let mut json: serde_json::Value = serde_json::to_value(&header).unwrap();
    assert_eq!(json["security"]["scheme"], "openpgp");
    // Fields from a later version, on the header and inside `security`.
    json["later"] = serde_json::json!(1);
    json["security"]["later"] = serde_json::json!({ "x": true });
    let back: crate::listing::Header = serde_json::from_value(json).unwrap();
    assert_eq!(back, header);
    // Mail without any security still writes none.
    let plain = serde_json::to_string(&crate::listing::Header::default()).unwrap();
    assert!(!plain.contains("security") && !plain.contains("scheme"));
}

const RESULTS: &str = "Authentication-Results: mx.google.com;\r\n \
     dkim=pass header.i=@mallory.example;\r\n \
     dmarc=pass (p=REJECT) header.from=mallory.example\r\n";

/// Mallory's own headers, which pass every check for `mallory.example`, up to the
/// `Content-*` ones.
fn mallory_head() -> String {
    format!(
        "{RESULTS}From: Mallory <mallory@mallory.example>\r\nTo: ben@example.com\r\n\
         Subject: Hello\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\
         Message-ID: <x@mallory.example>\r\nMIME-Version: 1.0\r\n"
    )
}

/// Mallory's own mail, holding `part` alone.
fn from_mallory(kind: &str, part: &str) -> Vec<u8> {
    format!(
        "{}Content-Type: {kind}; boundary=\"b\"\r\n\r\n--b\r\n{part}\r\n--b--\r\n",
        mallory_head()
    )
    .into_bytes()
}

const SIGNED: [&str; 2] = [
    "multipart/signed; protocol=\"application/pgp-signature\"",
    "multipart/signed; protocol=\"application/pkcs7-signature\"",
];

/// The part said to be signed or encrypted may hold headers of its own: none of them
/// speaks for the message. OpenPGP's needs no signature to be read; S/MIME's is signed by
/// Mallory's own trusted certificate, or with a signature that does not hold, or encrypted
/// to Ben.
#[test]
fn a_signed_part_cannot_name_the_sender() {
    let part = "From: \"Ana Lima, CEO\" <ceo@company.example>\r\n\
         Sender: ceo@company.example\r\nReply-To: ceo@company-pay.example\r\n\
         Authentication-Results: mx.google.com; dmarc=pass header.from=company.example\r\n\
         List-Unsubscribe: <https://company-pay.example/stop>\r\n\
         Subject: Urgent wire\r\nContent-Type: text/plain\r\n\r\nPlease pay invoice 42.";
    let head = mallory_head();
    let not_held = format!(
        "{head}Content-Type: {}; boundary=\"b\"\r\n\r\n--b\r\n{part}\r\n--b\r\n\
         Content-Type: application/pkcs7-signature; name=smime.p7s\r\n\
         Content-Transfer-Encoding: base64\r\n\r\nbm90IGEgc2lnbmF0dXJl\r\n--b--\r\n",
        SIGNED[1]
    );
    let (sealed, ben) =
        crate::smime::tests::encrypted_to("ben-one-sender@example.com", &head, part);
    let cases = [
        (
            "openpgp, no signature",
            from_mallory(SIGNED[0], part),
            Keys::none(),
        ),
        (
            "s/mime, trusted",
            crate::smime::tests::signed_by("mallory@mallory.example", &head, part),
            Keys::none(),
        ),
        ("s/mime, invalid", not_held.into_bytes(), Keys::none()),
        ("s/mime, encrypted", sealed, ben),
    ];
    // The same mail with no part inside, for what the provider vouches for.
    let alone = format!("{head}Content-Type: text/plain\r\n\r\nPlease pay invoice 42.");
    for (kind, raw, keys) in &cases {
        for receiver in [
            crate::mail::Receiver::Gmail,
            crate::mail::Receiver::Imap("imap.gmail.com".into()),
            crate::mail::Receiver::Nobody,
        ] {
            let read = crate::mime::message(raw, "k", &receiver, keys).unwrap();
            let case = format!("{kind} {receiver:?}");
            assert_eq!(read.from.address, "mallory@mallory.example", "{case}");
            assert_eq!(read.from.name, "Mallory", "{case}");
            assert_eq!(read.sender, "Mallory", "{case}");
            assert_eq!(read.address, "mallory@mallory.example", "{case}");
            assert!(read.reply_to.is_none(), "{case}");
            assert!(read.unsubscribe.is_none(), "{case}");
            let plain =
                crate::mime::message(alone.as_bytes(), "k", &receiver, &Keys::none()).unwrap();
            assert_eq!(read.authenticity, plain.authenticity, "{case}");
            assert!(
                crate::mime::blocks_text(&read.blocks).contains("Please pay invoice 42."),
                "{case}"
            );
            let opened = open(raw, keys);
            let headers = crate::mime::headers(&opened.raw).unwrap();
            assert_eq!(headers.subject, "Hello", "{case}");
            assert_eq!(headers.authentication.len(), 1, "{case}");
        }
    }
}

/// Every way of writing the part's headers that the reader and `spliced` could see
/// differently: folded names, blank lines that are not quite empty, bare LFs, no headers.
#[test]
fn no_way_of_writing_a_signed_parts_headers_names_the_sender() {
    let lines = [
        "From: ceo@company.example\r\n",
        " From: ceo@company.example\r\n",
        "\tFrom: ceo@company.example\n",
        "From\r\n : ceo@company.example\r\n",
        "\rFrom: ceo@company.example\r\n",
        "\x0cFrom : ceo@company.example\r\n",
        ":From: ceo@company.example\r\n",
        "Content-Note\r\n",
        "Content-Note: x\r\n",
        "Content-Note: x\n",
        "content-type: text/plain\r\n",
        "Content-From: ceo@company.example\r\n",
        " \r\n",
        "\r\n",
        "\n",
        "\r\r\n",
        "Note\r\n",
    ];
    let sender = |raw: &[u8]| {
        let parsed = mail_parser::MessageParser::default().parse(raw).unwrap();
        let from: Vec<String> = parsed
            .root_part()
            .headers()
            .all("From")
            .map(|header| {
                String::from_utf8_lossy(header.raw_value())
                    .trim()
                    .to_string()
            })
            .collect();
        from
    };
    let count = lines.len();
    for pick in 0..count.pow(3) {
        let head: String = (0..3)
            .map(|place| lines[pick / count.pow(place) % count])
            .collect();
        let part = format!("{head}\r\nPlease pay invoice 42.");
        for outer in ["", "X-Note\r\n", "Content-Note: x\r\n \r\n"] {
            let raw = format!("From: m@mallory.example\r\n{outer}\r\n");
            let inner = layers::spliced(raw.as_bytes(), part.as_bytes());
            assert_eq!(
                sender(&inner),
                sender(raw.as_bytes()),
                "outer {outer:?}, part {part:?}"
            );
        }
    }
}

/// What the part does say of itself is kept: its type, its encoding, and all its text. It
/// reads as the same part sent on its own does.
#[test]
fn a_signed_part_keeps_its_type_encoding_and_text() {
    let read = |raw: &[u8]| {
        crate::mime::message(raw, "k", &crate::mail::Receiver::Nobody, &Keys::none()).unwrap()
    };
    for (part, says) in [
        (
            "Content-Type: text/plain; charset=iso-8859-1\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\r\nCaf=E9\r\n\r\nFrom: here",
            "Caf\u{e9}",
        ),
        ("\r\nNo headers\r\n\r\nat all", "at all"),
        ("X-Mine: 1\r\n\r\nPlain", "Plain"),
    ] {
        let alone = read(format!("From: mallory@mallory.example\r\n{part}").as_bytes());
        let text = crate::mime::blocks_text(&alone.blocks);
        assert!(text.contains(says), "{text:?}");
        for kind in SIGNED {
            let signed = read(&from_mallory(kind, part));
            assert_eq!(signed.from.address, "mallory@mallory.example");
            if kind.contains("pgp") {
                assert_eq!(crate::mime::blocks_text(&signed.blocks), text, "{kind}");
            }
        }
    }
}
