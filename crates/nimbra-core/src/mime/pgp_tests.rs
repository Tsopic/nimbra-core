//! PGP/MIME mail (RFC 3156) as it is read before OpenPGP support: a signed message reads
//! as ordinary mail, with no S/MIME verdict and no `signature.asc` file, and an encrypted
//! one is `Locked` with its `encrypted.asc` kept as a file and its `Version: 1` part
//! hidden. The armored blocks are only plausible: routing is what is tested here.

use super::*;
use crate::smime::{Encryption, Keys, Scheme};

const ARMORED_SIGNATURE: &str = "-----BEGIN PGP SIGNATURE-----\r\n\
\r\n\
iHUEARYKAB0WIQTr8Zx2WFvVwPmCkKxqQfRcVOg2TwUCZ2gG2wAKCRBqQfRcVOg2\r\n\
TzGHAQC6Fz4Hk7mGnYwUqU3f7z0mQ5qkqk4p3l0Zr9b2b0Uo3wD/fX1t5b2V8pW6\r\n\
=mA1x\r\n\
-----END PGP SIGNATURE-----\r\n";

const ARMORED_MESSAGE: &str = "-----BEGIN PGP MESSAGE-----\r\n\
\r\n\
hF4DqX1Lk3M8u2ESAQdAa2V5IGlzIG5vdCByZWFsLCBvbmx5IHBsYXVzaWJsZSBm\r\n\
b3Igcm91dGluZyB0ZXN0cy4w1n5vdCByZWFsIGNpcGhlcnRleHQgZWl0aGVyLg==\r\n\
=Qx7z\r\n\
-----END PGP MESSAGE-----\r\n";

fn head(subject: &str, content_type: &str) -> String {
    format!(
        "From: Ana <ana@example.com>\r\n\
         To: Me <me@example.com>\r\n\
         Subject: {subject}\r\n\
         Date: Tue, 22 Dec 2026 10:00:00 +0000\r\n\
         Message-ID: <{}@example.com>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: {content_type}\r\n\r\n",
        subject.to_lowercase().replace(' ', "-")
    )
}

/// A PGP/MIME signed message, as Thunderbird writes one, under this `Content-Type`.
fn pgp_signed(content_type: &str) -> Vec<u8> {
    format!(
        "{}This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\r\n\
         --sig\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: 7bit\r\n\r\n\
         Hello from PGP.\r\n\
         --sig\r\n\
         Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n\
         Content-Description: OpenPGP digital signature\r\n\
         Content-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n\
         {ARMORED_SIGNATURE}\r\n\
         --sig--\r\n",
        head("Signed with PGP", content_type)
    )
    .into_bytes()
}

/// A PGP/MIME encrypted message, as Thunderbird writes one.
fn pgp_encrypted() -> Vec<u8> {
    pgp_encrypted_with("Content-Type: application/pgp-encrypted\r\n")
}

/// `pgp_encrypted` with these headers on its `Version: 1` part.
fn pgp_encrypted_with(control: &str) -> Vec<u8> {
    format!(
        "{}This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n\
         --enc\r\n\
         {control}\
         Content-Description: PGP/MIME version identification\r\n\r\n\
         Version: 1\r\n\r\n\
         --enc\r\n\
         Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
         Content-Description: OpenPGP encrypted message\r\n\
         Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n\
         {ARMORED_MESSAGE}\r\n\
         --enc--\r\n",
        head(
            "Encrypted with PGP",
            "multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc\""
        )
    )
    .into_bytes()
}

fn read(raw: &[u8]) -> Message {
    message(raw, "k", &crate::mail::Receiver::Nobody, &Keys::none()).expect("a message")
}

#[test]
fn a_pgp_signed_message_reads_as_ordinary_mail_with_no_s_mime_verdict_and_no_signature_file() {
    for content_type in [
        "multipart/signed; micalg=pgp-sha256; protocol=\"application/pgp-signature\"; boundary=\"sig\"",
        // Unquoted and in any case, as some clients write it.
        "multipart/signed; protocol=Application/PGP-Signature; micalg=PGP-SHA512; boundary=sig",
    ] {
        let read = read(&pgp_signed(content_type));
        // Its made-up signature does not read: an OpenPGP `Invalid`, never S/MIME's.
        assert_eq!(read.security.scheme, Scheme::OpenPgp, "{content_type}");
        assert_eq!(
            read.security.signature.as_ref().map(|s| s.verdict),
            Some(crate::smime::Verdict::Invalid),
            "{content_type}"
        );
        assert!(
            read.attachments.is_empty(),
            "{content_type}: {:?}",
            read.attachments
        );
        assert_eq!(read.snippet, "Hello from PGP.", "{content_type}");
        assert_eq!(
            blocks_text(&read.blocks),
            "Hello from PGP.",
            "{content_type}"
        );
    }
}

#[test]
fn a_pgp_encrypted_message_is_locked_with_its_file_kept_and_its_version_part_hidden() {
    let raw = pgp_encrypted();
    let read = read(&raw);
    assert_eq!(read.security.encryption, Encryption::Locked);
    assert_eq!(read.security.scheme, Scheme::OpenPgp);
    assert!(read.security.signature.is_none());
    let names: Vec<&str> = read.attachments.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["encrypted.asc"]);
    assert!(!read.snippet.contains("Version"), "{}", read.snippet);
    assert!(!blocks_text(&read.blocks).contains("Version"));
    // The file is the armored message, to open where its key is.
    let file = attachment(&raw, &read.attachments[0].attachment_id, &Keys::none()).unwrap();
    assert!(String::from_utf8_lossy(&file).contains("BEGIN PGP MESSAGE"));
    // The control part is not a file either.
    for id in 0..4 {
        if let Some(bytes) = attachment(&raw, &id.to_string(), &Keys::none()) {
            assert!(!String::from_utf8_lossy(&bytes).starts_with("Version"));
        }
    }
}

#[test]
fn a_named_version_part_is_still_no_file() {
    let raw = pgp_encrypted_with(
        "Content-Type: application/pgp-encrypted; name=\"PGPMIME version identification\"\r\n\
         Content-Disposition: attachment; filename=\"PGPMIME version identification\"\r\n",
    );
    let read = read(&raw);
    let names: Vec<&str> = read.attachments.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["encrypted.asc"]);
}

#[test]
fn a_pgp_encrypted_draft_is_not_opened_empty() {
    // Opened empty, a save would replace what this device cannot read.
    assert!(draft(&pgp_encrypted(), "d", "k", "t", &Keys::none()).is_none());
}

#[test]
fn a_signed_message_is_read_as_s_mime_only_when_its_protocol_says_so() {
    // A signature that is no CMS at all, under each S/MIME protocol name: still checked
    // as S/MIME, and found wanting.
    for protocol in [
        "\"application/pkcs7-signature\"",
        "application/x-pkcs7-signature",
        "\"Application/PKCS7-Signature\"",
    ] {
        let raw = format!(
            "{}--s\r\n\
             Content-Type: text/plain\r\n\r\n\
             Hi\r\n\
             --s\r\n\
             Content-Type: application/pkcs7-signature; name=smime.p7s\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename=smime.p7s\r\n\r\n\
             bm90IGEgc2lnbmF0dXJl\r\n\
             --s--\r\n",
            head(
                "Signed with S/MIME",
                &format!("multipart/signed; protocol={protocol}; micalg=sha-256; boundary=s")
            )
        );
        let read = read(raw.as_bytes());
        let signature = read.security.signature.expect(protocol);
        assert_eq!(
            signature.verdict,
            crate::smime::Verdict::Invalid,
            "{protocol}"
        );
        assert_eq!(read.security.scheme, Scheme::Smime);
    }
    // Any other protocol is not S/MIME: no verdict.
    let content_type = "multipart/signed; protocol=\"application/x-unknown\"; boundary=sig";
    let read = read(&pgp_signed(content_type));
    assert!(read.security.is_none(), "{:?}", read.security);
}

#[test]
fn an_s_mime_message_signed_without_a_protocol_is_still_checked_as_s_mime() {
    let raw = format!(
        "{}--s\r\n\
         Content-Type: text/plain\r\n\r\n\
         Hi\r\n\
         --s\r\n\
         Content-Type: application/pkcs7-signature; name=smime.p7s\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment; filename=smime.p7s\r\n\r\n\
         bm90IGEgc2lnbmF0dXJl\r\n\
         --s--\r\n",
        head(
            "Signed with S/MIME",
            "multipart/signed; micalg=sha-256; boundary=s"
        )
    );
    let read = read(raw.as_bytes());
    let signature = read.security.signature.expect("an S/MIME verdict");
    assert_eq!(signature.verdict, crate::smime::Verdict::Invalid);
    assert_eq!(read.security.scheme, Scheme::Smime);
    // Its signature is no file.
    assert!(read.attachments.is_empty(), "{:?}", read.attachments.len());
}

#[test]
fn content_types_are_routed_by_their_protocol() {
    for smime in [
        "multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=a",
        "multipart/signed; boundary=a; protocol=application/x-pkcs7-signature",
        "Multipart/Signed;\r\n protocol=\"APPLICATION/PKCS7-SIGNATURE\"",
        "application/pkcs7-mime; smime-type=enveloped-data",
        "application/x-pkcs7-mime",
    ] {
        assert!(is_smime_type(smime), "{smime}");
        assert!(is_protected_type(smime), "{smime}");
        assert!(!is_openpgp_type(smime), "{smime}");
    }
    for pgp in [
        "multipart/signed; protocol=\"application/pgp-signature\"; boundary=a",
        "multipart/signed; micalg=pgp-sha256; protocol=Application/PGP-Signature",
        "multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b",
        "multipart/encrypted; boundary=b; protocol=APPLICATION/PGP-ENCRYPTED",
    ] {
        assert!(!is_smime_type(pgp), "{pgp}");
        assert!(is_openpgp_type(pgp), "{pgp}");
        assert!(is_protected_type(pgp), "{pgp}");
    }
    // No protocol at all is S/MIME, as it always was read; a boundary that only mentions
    // one is no protocol.
    for smime in [
        "multipart/signed",
        "multipart/signed; boundary=a",
        "multipart/signed; boundary=\"protocol=application/pgp-signature\"",
    ] {
        assert!(is_smime_type(smime), "{smime}");
        assert!(!is_openpgp_type(smime), "{smime}");
    }
    for neither in [
        "multipart/encrypted; protocol=\"application/pkcs7-mime\"",
        "multipart/mixed; protocol=\"application/pgp-signature\"",
        "text/plain",
        "",
    ] {
        assert!(!is_protected_type(neither), "{neither}");
    }
}

#[test]
fn pgp_mail_never_panics_however_it_is_cut() {
    for raw in [
        pgp_signed("multipart/signed; protocol=\"application/pgp-signature\"; boundary=sig"),
        pgp_encrypted(),
    ] {
        for end in (0..raw.len()).step_by(7) {
            let cut = &raw[..end];
            let _ = message(cut, "k", &crate::mail::Receiver::Nobody, &Keys::none());
            let _ = draft(cut, "d", "k", "t", &Keys::none());
            for id in ["0", "1", "2", "3"] {
                let _ = attachment(cut, id, &Keys::none());
            }
        }
    }
}
