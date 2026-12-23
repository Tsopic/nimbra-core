//! OpenPGP reading, against GnuPG's fixtures (`testdata/openpgp`, see its README) and keys
//! made here. Outcomes only: never fingerprints or signature bytes, which change whenever
//! the fixtures are made again.

use super::super::engine_keys;
use super::super::engine_read::{self, NotDecrypted, Outcome, testing as keys};
use super::super::{SecretKey, Trust};
use super::testing::know;
use super::*;
use crate::mail::{Message, Receiver};
use crate::mime::blocks_text;
use crate::protection::{Encryption, Keys, Scheme, Verdict};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/openpgp/",
            $name
        ))
        .as_slice()
    };
}

const ALICE: &[u8] = fixture!("keys/alice.public.asc");
const ALICE_BINARY: &[u8] = fixture!("keys/alice.public.gpg");
const MALLORY: &[u8] = fixture!("keys/mallory.public.asc");
const CAROL: &[u8] = fixture!("keys/carol.public.asc");

fn alice_secret() -> SecretKey {
    keys::secret(fixture!("keys/alice.secret.TEST-ONLY.asc"), None)
}

/// Bob's key, unlocked once: its passphrase takes GnuPG's 65 million S2K rounds.
fn bob_secret() -> SecretKey {
    static BOB: std::sync::OnceLock<SecretKey> = std::sync::OnceLock::new();
    BOB.get_or_init(|| {
        keys::secret(
            fixture!("keys/bob.secret.TEST-ONLY.asc"),
            Some("test-passphrase-bob"),
        )
    })
    .clone()
}

fn carol_secret() -> SecretKey {
    keys::secret(fixture!("keys/carol.secret.TEST-ONLY.asc"), None)
}

fn mallory_secret() -> SecretKey {
    keys::secret(fixture!("keys/mallory.secret.TEST-ONLY.asc"), None)
}

fn bob() -> Keys {
    Keys::holding_openpgp(bob_secret(), "bob@example.net")
}

fn read(raw: &[u8], keys: &Keys) -> Message {
    crate::mime::message(raw, "k", &Receiver::Nobody, keys).expect("a message")
}

fn text(message: &Message) -> String {
    blocks_text(&message.blocks)
}

fn names(message: &Message) -> Vec<&str> {
    message
        .attachments
        .iter()
        .map(|attachment| attachment.name.as_str())
        .collect()
}

fn subject(raw: &[u8], keys: &Keys) -> String {
    let opened = open(raw, keys);
    crate::mime::headers(&opened.raw).expect("headers").subject
}

// PGP/MIME signed.

#[test]
fn a_signature_by_a_key_the_book_has_unverified_is_untrusted_and_names_its_signer() {
    know(keys::public(ALICE), Trust::Unverified);
    let read = read(fixture!("messages/pgpmime-signed.eml"), &Keys::none());
    let signature = read.security.signature.clone().expect("a signature");
    assert_eq!(signature.verdict, Verdict::Untrusted);
    assert_eq!(read.security.scheme, Scheme::OpenPgp);
    assert_eq!(read.security.encryption, Encryption::None);
    let signer = signature.signer.expect("its signer");
    assert_eq!(signer.name, "Alice Example");
    assert!(signer.is_for("alice@example.org"));
    // Its text as signed, quoted-printable undone, and no signature file.
    assert!(text(&read).contains("Thursday at 10:00"), "{}", text(&read));
    assert!(text(&read).contains("café"), "{}", text(&read));
    assert!(read.attachments.is_empty(), "{:?}", names(&read));
}

#[test]
fn a_signature_by_a_verified_key_is_trusted() {
    know(keys::public(ALICE_BINARY), Trust::Verified);
    for fixture in [
        fixture!("messages/pgpmime-signed.eml"),
        fixture!("messages/pgpmime-signed-html.eml"),
    ] {
        let read = read(fixture, &Keys::none());
        assert_eq!(
            read.security.signature.expect("a signature").verdict,
            Verdict::Trusted
        );
    }
}

#[test]
fn a_changed_key_is_not_trusted() {
    know(keys::public(ALICE), Trust::Changed);
    let read = read(fixture!("messages/pgpmime-signed.eml"), &Keys::none());
    assert_eq!(
        read.security.signature.clone().unwrap().verdict,
        Verdict::Untrusted
    );
}

#[test]
fn a_signature_by_an_unknown_key_is_untrusted_with_no_signer() {
    let read = read(fixture!("messages/pgpmime-signed.eml"), &Keys::none());
    let signature = read.security.signature.expect("a signature");
    assert_eq!(signature.verdict, Verdict::Untrusted);
    assert!(signature.signer.is_none());
}

#[test]
fn a_message_changed_after_signing_is_invalid() {
    know(keys::public(ALICE), Trust::Verified);
    let read = read(
        fixture!("messages/pgpmime-signed-tampered.eml"),
        &Keys::none(),
    );
    let signature = read.security.signature.expect("a signature");
    assert_eq!(signature.verdict, Verdict::Invalid);
    assert!(signature.signer.is_none());
}

#[test]
fn a_signature_by_someone_else_than_the_sender_is_a_mismatch() {
    know(keys::public(ALICE), Trust::Verified);
    know(keys::public(MALLORY), Trust::Verified);
    let read = read(
        fixture!("messages/pgpmime-signed-mismatch.eml"),
        &Keys::none(),
    );
    let signature = read.security.signature.expect("a signature");
    assert_eq!(signature.verdict, Verdict::Mismatch);
    assert!(
        signature
            .signer
            .expect("its signer")
            .is_for("mallory@example.net")
    );
}

#[test]
fn a_sha1_signature_is_invalid_however_its_key_is_trusted() {
    know(keys::public(ALICE), Trust::Verified);
    let read = read(fixture!("messages/sha1-signed.eml"), &Keys::none());
    assert_eq!(
        read.security.signature.clone().unwrap().verdict,
        Verdict::Invalid
    );
}

#[test]
fn a_signed_part_inside_a_plain_message_gives_it_no_verdict() {
    know(keys::public(ALICE), Trust::Verified);
    let read = read(fixture!("messages/mime-wrapped-signed.eml"), &Keys::none());
    assert!(read.security.is_none(), "{:?}", read.security);
}

#[test]
fn the_accounts_own_key_signs_its_own_mail_trusted() {
    let me = keys::generate("Me <me@example.com>");
    let entity = b"Content-Type: text/plain\r\n\r\nFrom me.\r\n";
    let signature = keys::sign(&me, entity, "sha256");
    let raw = signed_message("me@example.com", entity, &signature);
    let read = read(&raw, &Keys::holding_openpgp(me, "me@example.com"));
    assert_eq!(
        read.security.signature.clone().unwrap().verdict,
        Verdict::Trusted
    );
    assert_eq!(text(&read), "From me.");
}

#[test]
fn a_key_attached_inside_the_signed_part_checks_it_but_is_not_trusted() {
    let ana = keys::generate("Ana <ana@example.com>");
    let public = ana.public();
    let armored = keys::armored(&public);
    let entity = format!(
        "Content-Type: multipart/mixed; boundary=in\r\n\r\n\
         --in\r\nContent-Type: text/plain\r\n\r\nMy key is attached.\r\n\
         --in\r\nContent-Type: application/pgp-keys; name=key.asc\r\n\
         Content-Disposition: attachment; filename=key.asc\r\n\r\n{armored}\r\n--in--\r\n"
    );
    // As mail carries it: CRLF.
    let entity =
        String::from_utf8(crate::protection::layers::canonical(entity.as_bytes())).unwrap();
    let signature = keys::sign(&ana, entity.as_bytes(), "sha256");
    let raw = signed_message("ana@example.com", entity.as_bytes(), &signature);
    let read = read(&raw, &Keys::none());
    let signature = read.security.signature.clone().expect("a signature");
    assert_eq!(signature.verdict, Verdict::Untrusted);
    assert!(
        signature
            .signer
            .expect("its signer")
            .is_for("ana@example.com")
    );
    assert_eq!(names(&read), ["key.asc"]);
}

#[test]
fn a_signature_that_is_no_signature_is_invalid() {
    let raw = signed_message(
        "ana@example.com",
        b"Content-Type: text/plain\r\n\r\nHi\r\n",
        "-----BEGIN PGP SIGNATURE-----\r\n\r\nbm90IGEgc2lnbmF0dXJl\r\n-----END PGP SIGNATURE-----\r\n",
    );
    let read = read(&raw, &Keys::none());
    assert_eq!(
        read.security.signature.clone().unwrap().verdict,
        Verdict::Invalid
    );
    assert_eq!(text(&read), "Hi");
}

/// A `multipart/signed` message from `from` signing `entity` with `signature`.
fn signed_message(from: &str, entity: &[u8], signature: &str) -> Vec<u8> {
    let mut raw = format!(
        "From: <{from}>\r\nTo: <bob@example.net>\r\nSubject: Signed\r\n\
         Content-Type: multipart/signed; micalg=pgp-sha256;\r\n \
         protocol=\"application/pgp-signature\"; boundary=\"sig\"\r\n\r\n--sig\r\n"
    )
    .into_bytes();
    raw.extend_from_slice(entity);
    raw.extend_from_slice(
        format!(
            "\r\n--sig\r\nContent-Type: application/pgp-signature; name=signature.asc\r\n\r\n\
             {signature}\r\n--sig--\r\n"
        )
        .as_bytes(),
    );
    raw
}

// PGP/MIME encrypted.

#[test]
fn an_encrypted_message_is_decrypted_with_the_accounts_key() {
    let read = read(fixture!("messages/pgpmime-encrypted.eml"), &bob());
    assert_eq!(read.security.encryption, Encryption::Decrypted);
    assert_eq!(read.security.scheme, Scheme::OpenPgp);
    assert!(read.security.signature.is_none());
    assert!(text(&read).contains("4711"), "{}", text(&read));
    assert!(read.attachments.is_empty(), "{:?}", names(&read));
}

#[test]
fn an_encrypted_message_with_no_key_here_is_locked_with_its_file_kept() {
    let raw = fixture!("messages/pgpmime-encrypted.eml");
    for keys in [
        Keys::none(),
        // A key it is not encrypted to.
        Keys::holding_openpgp(mallory_secret(), "bob@example.net"),
    ] {
        let read = read(raw, &keys);
        assert_eq!(read.security.encryption, Encryption::Locked);
        assert_eq!(read.security.scheme, Scheme::OpenPgp);
        assert_eq!(names(&read), ["encrypted.asc"]);
        assert!(!text(&read).contains("4711"));
    }
}

#[test]
fn a_signed_and_encrypted_message_is_decrypted_and_its_signature_checked() {
    know(keys::public(ALICE), Trust::Verified);
    let read = read(fixture!("messages/pgpmime-signed-encrypted.eml"), &bob());
    assert_eq!(read.security.encryption, Encryption::Decrypted);
    let signature = read.security.signature.expect("a signature");
    assert_eq!(signature.verdict, Verdict::Trusted);
    assert!(signature.signer.unwrap().is_for("alice@example.org"));
}

#[test]
fn an_encrypted_attachment_is_read_and_saved_decrypted() {
    let raw = fixture!("messages/pgpmime-encrypted-attachment.eml");
    let keys = bob();
    let read = read(raw, &keys);
    assert_eq!(names(&read), ["agenda.txt"]);
    assert!(
        text(&read).contains("agenda for Thursday"),
        "{}",
        text(&read)
    );
    let file =
        crate::mime::attachment(raw, &read.attachments[0].attachment_id, &keys).expect("the file");
    assert!(String::from_utf8_lossy(&file).starts_with("Agenda, Thursday"));
}

#[test]
fn gnupgs_ocb_packet_is_decrypted() {
    let read = read(fixture!("messages/pgpmime-encrypted-ocb.eml"), &bob());
    assert_eq!(read.security.encryption, Encryption::Decrypted);
    assert!(text(&read).contains("4711"), "{}", text(&read));
}

#[test]
fn an_rsa_key_decrypts_too() {
    let keys = Keys::holding_openpgp(carol_secret(), "carol@example.org");
    let read = read(fixture!("messages/encrypted-to-carol-rsa.eml"), &keys);
    assert_eq!(read.security.encryption, Encryption::Decrypted);
}

#[test]
fn a_message_without_integrity_protection_is_never_shown() {
    let raw = fixture!("messages/encrypted-no-mdc.eml");
    let read = read(raw, &bob());
    assert_eq!(read.security.encryption, Encryption::Locked);
    assert_eq!(names(&read), ["encrypted.asc"]);
    assert!(!text(&read).contains("4711"), "{}", text(&read));
    // And the engine says why.
    let ciphertext = armored_block(raw, "MESSAGE");
    assert_eq!(
        engine_read::decrypt(&ciphertext, &bob_secret(), &[]).err(),
        Some(NotDecrypted::Integrity)
    );
}

#[test]
fn a_ciphertext_changed_in_transit_gives_no_plaintext() {
    let bob_public = bob_secret().public();
    for v2 in [false, true] {
        let armored = keys::encrypt(b"Secret plans", &bob_public, None, v2);
        // Change one byte near the end of the binary message (inside the encrypted data).
        let binary = dearmored(&armored);
        let mut changed = binary.clone();
        let at = changed.len() - 30;
        changed[at] ^= 0x01;
        assert!(engine_read::decrypt(&binary, &bob_secret(), &[]).is_ok());
        assert!(matches!(
            engine_read::decrypt(&changed, &bob_secret(), &[]),
            Err(NotDecrypted::Integrity | NotDecrypted::Malformed)
        ));
    }
}

#[test]
fn seipd_v2_is_read_and_its_signature_checked() {
    let ana = keys::generate("Ana <ana@example.com>");
    let armored = keys::encrypt(b"Hello v2", &bob_secret().public(), Some(&ana), true);
    let decrypted =
        engine_read::decrypt(armored.as_bytes(), &bob_secret(), &[ana.public()]).expect("read");
    assert_eq!(decrypted.plaintext, b"Hello v2");
    assert!(matches!(
        decrypted.signatures.as_slice(),
        [check] if matches!(&check.outcome, Outcome::Good(info) if info.is_for("ana@example.com"))
    ));
    // Without the signer's key, it is unknown, not bad.
    let decrypted = engine_read::decrypt(armored.as_bytes(), &bob_secret(), &[]).unwrap();
    assert_eq!(decrypted.signatures[0].outcome, Outcome::UnknownKey);
    assert!(decrypted.signatures[0].issuer.is_some());
}

#[test]
fn a_detached_sha1_or_md5_signature_is_weak() {
    let ana = keys::generate("Ana <ana@example.com>");
    let data = b"data";
    let good = keys::sign(&ana, data, "sha256");
    let checked = engine_read::verify_detached(data, good.as_bytes(), &[ana.public()]);
    assert!(matches!(checked[0].outcome, Outcome::Good(_)));
    let checked = engine_read::verify_detached(b"datA", good.as_bytes(), &[ana.public()]);
    assert_eq!(checked[0].outcome, Outcome::Bad);
    // rPGP will not make an Ed25519 signature over SHA-1 (`sha1-signed.eml` is GnuPG's);
    // an RSA key will.
    let carol = carol_secret();
    let sha1 = keys::sign(&carol, data, "sha1");
    let checked = engine_read::verify_detached(data, sha1.as_bytes(), &[carol.public()]);
    assert_eq!(checked[0].outcome, Outcome::Weak);
}

// Protected headers.

#[test]
fn thunderbirds_protected_subject_is_read() {
    let raw = fixture!("messages/pgpmime-encrypted-protected-headers.eml");
    assert_eq!(subject(raw, &bob()), "Acquisition talks with Initech");
    // Without the key, the outer one.
    assert_eq!(subject(raw, &Keys::none()), "...");
    let read = read(raw, &bob());
    assert!(text(&read).contains("subject of this message is encrypted"));
}

#[test]
fn rfc_9788s_protected_subject_is_read_and_its_legacy_display_hidden() {
    let raw = fixture!("messages/pgpmime-encrypted-rfc9788.eml");
    let keys = bob();
    assert_eq!(subject(raw, &keys), "Board meeting moved to the 30th");
    let read = read(raw, &keys);
    assert!(!text(&read).contains("Subject:"), "{}", text(&read));
    assert!(text(&read).starts_with("Hi Bob"), "{}", text(&read));
    // From is the outer one, the one the provider vouched for.
    assert_eq!(read.from.address, "alice@example.org");
}

#[test]
fn an_unmarked_inner_entity_does_not_replace_the_subject() {
    let raw = fixture!("messages/pgpmime-encrypted.eml");
    assert_eq!(subject(raw, &bob()), "Lab door code");
}

// Inline PGP and Exchange.

#[test]
fn an_inline_cleartext_signature_is_checked_and_its_armor_hidden() {
    know(keys::public(ALICE), Trust::Unverified);
    let read = read(
        fixture!("messages/inline-cleartext-signed.eml"),
        &Keys::none(),
    );
    let signature = read.security.signature.clone().expect("a signature");
    assert_eq!(signature.verdict, Verdict::Untrusted);
    assert_eq!(read.security.scheme, Scheme::OpenPgp);
    let text = text(&read);
    assert!(!text.contains("BEGIN PGP"), "{text}");
    assert!(text.contains("signed inline"), "{text}");
    // Dash-escaping undone.
    assert!(!text.contains("- --"), "{text}");
}

#[test]
fn an_inline_encrypted_message_is_decrypted() {
    let raw = fixture!("messages/inline-encrypted.eml");
    let read_here = read(raw, &bob());
    assert_eq!(read_here.security.encryption, Encryption::Decrypted);
    assert!(
        !text(&read_here).contains("BEGIN PGP"),
        "{}",
        text(&read_here)
    );
    let locked = read(raw, &Keys::none());
    assert_eq!(locked.security.encryption, Encryption::Locked);
    assert_eq!(locked.security.scheme, Scheme::OpenPgp);
}

#[test]
fn an_armored_block_inside_other_text_is_left_alone() {
    let armored = std::str::from_utf8(&armored_block(
        fixture!("messages/inline-encrypted.eml"),
        "MESSAGE",
    ))
    .unwrap()
    .to_string();
    let raw = format!(
        "From: <mallory@example.net>\r\nTo: <bob@example.net>\r\nSubject: Hi\r\n\
         Content-Type: text/plain\r\n\r\nWhat do you make of this?\r\n\r\n{armored}"
    );
    let first = read(raw.as_bytes(), &bob());
    assert!(first.security.is_none(), "{:?}", first.security);
    assert!(text(&first).contains("BEGIN PGP MESSAGE"));
    // Nor in a part of a plain message.
    let raw = format!(
        "From: <mallory@example.net>\r\nSubject: Hi\r\n\
         Content-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nQuote me.\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\n{armored}\r\n--b--\r\n"
    );
    let read = read(raw.as_bytes(), &bob());
    assert!(read.security.is_none(), "{:?}", read.security);
    assert!(!text(&read).contains("4711"));
}

#[test]
fn exchanges_mixed_up_message_is_repaired() {
    let raw = fixture!("messages/exchange-mixed-up.eml");
    let read_here = read(raw, &bob());
    assert_eq!(read_here.security.encryption, Encryption::Decrypted);
    assert!(text(&read_here).contains("4711"), "{}", text(&read_here));
    assert!(read_here.attachments.is_empty(), "{:?}", names(&read_here));
    let locked = read(raw, &Keys::none());
    assert_eq!(locked.security.encryption, Encryption::Locked);
    assert_eq!(names(&locked), ["encrypted.asc"]);
}

// Keys in mail, plain mail.

#[test]
fn plain_mail_with_a_key_or_an_autocrypt_header_reads_as_before() {
    for raw in [
        fixture!("messages/attached-key.eml"),
        fixture!("messages/autocrypt.eml"),
    ] {
        let opened = open(raw, &bob());
        assert!(opened.security.is_none());
        assert!(matches!(opened.raw, std::borrow::Cow::Borrowed(_)));
    }
    let read = read(fixture!("messages/attached-key.eml"), &bob());
    assert_eq!(read.attachments.len(), 1, "{:?}", names(&read));
    assert!(!engine_read::attached_keys(CAROL).is_empty());
}

#[test]
fn plain_mail_is_handed_back_untouched() {
    let raw = b"From: <a@example.com>\r\nSubject: Hi\r\nContent-Type: text/plain\r\n\r\nHello\r\n";
    let opened = open(raw, &bob());
    assert!(matches!(opened.raw, std::borrow::Cow::Borrowed(_)));
    assert!(opened.security.is_none());
}

// Robustness.

#[test]
fn no_fixture_panics_however_it_is_cut() {
    know(keys::public(ALICE), Trust::Verified);
    let keys = bob();
    for raw in [
        fixture!("messages/pgpmime-signed.eml").to_vec(),
        fixture!("messages/pgpmime-signed-encrypted.eml").to_vec(),
        fixture!("messages/pgpmime-encrypted-ocb.eml").to_vec(),
        fixture!("messages/pgpmime-encrypted-rfc9788.eml").to_vec(),
        fixture!("messages/inline-cleartext-signed.eml").to_vec(),
        fixture!("messages/inline-encrypted.eml").to_vec(),
        fixture!("messages/exchange-mixed-up.eml").to_vec(),
    ] {
        for end in (0..raw.len()).step_by(11) {
            let _ = open(&raw[..end], &keys);
        }
        // And with a byte changed here and there.
        for at in (0..raw.len()).step_by(29) {
            let mut changed = raw.clone();
            changed[at] ^= 0x20;
            let _ = open(&changed, &keys);
        }
    }
}

#[test]
fn deep_nesting_and_huge_armor_do_not_panic() {
    let me = keys::generate("Me <me@example.com>");
    let mut entity = b"Content-Type: text/plain\r\n\r\nInnermost.\r\n".to_vec();
    for _ in 0..6 {
        let signature = keys::sign(&me, &entity, "sha256");
        let message = signed_message("me@example.com", &entity, &signature);
        // The next layer is the whole message's body under its Content-Type.
        let body = crate::protection::layers::body_offset(&message).unwrap();
        entity = b"Content-Type: multipart/signed; micalg=pgp-sha256;\r\n \
             protocol=\"application/pgp-signature\"; boundary=\"sig\"\r\n\r\n"
            .to_vec();
        entity.extend_from_slice(&message[body..]);
    }
    let _ = open(&entity, &Keys::none());
    // Garbage, much of it.
    let garbage = format!(
        "Content-Type: text/plain\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\n{}\r\n-----END PGP MESSAGE-----\r\n",
        "A".repeat(2_000_000)
    );
    assert_eq!(
        open(garbage.as_bytes(), &bob()).security.encryption,
        Encryption::Locked
    );
}

/// The armored `PGP <kind>` block in `raw`.
fn armored_block(raw: &[u8], kind: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let begin = format!("-----BEGIN PGP {kind}-----");
    let end = format!("-----END PGP {kind}-----");
    let start = text.find(&begin).expect("its start");
    let stop = text.find(&end).expect("its end") + end.len();
    text[start..stop].as_bytes().to_vec()
}

fn dearmored(armored: &str) -> Vec<u8> {
    use base64::Engine as _;
    let body: String = armored
        .lines()
        .skip_while(|line| !line.trim().is_empty())
        .filter(|line| !line.starts_with('=') && !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .expect("base64")
}

#[test]
fn alices_own_key_decrypts_mail_to_her_too() {
    let keys = Keys::holding_openpgp(alice_secret(), "alice@example.org");
    let read = read(fixture!("messages/pgpmime-encrypted.eml"), &keys);
    assert_eq!(read.security.encryption, Encryption::Decrypted);
}

// Ordinary mail, which `protection::open` now sends here too: untouched, unparsed.

/// Ordinary messages of every common shape, one of them quoting a PGP block mid-text.
fn ordinary_mail() -> Vec<(&'static str, Vec<u8>)> {
    let head = "From: Ana <ana@example.com>\r\nTo: <bob@example.net>\r\nSubject: Hi\r\n\
                Date: Tue, 22 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n";
    let armored = String::from_utf8(armored_block(
        fixture!("messages/inline-encrypted.eml"),
        "MESSAGE",
    ))
    .unwrap();
    vec![
        (
            "plain",
            format!("{head}Content-Type: text/plain; charset=utf-8\r\n\r\nHello, Bob.\r\n"),
        ),
        ("no content type", format!("{head}\r\nHello, Bob.\r\n")),
        (
            "html",
            format!(
                "{head}Content-Type: text/html; charset=utf-8\r\n\r\n<p>Hello, <b>Bob</b>.</p>\r\n"
            ),
        ),
        (
            "alternative",
            format!(
                "{head}Content-Type: multipart/alternative; boundary=alt\r\n\r\n\
                 --alt\r\nContent-Type: text/plain\r\n\r\nHello, Bob.\r\n\
                 --alt\r\nContent-Type: text/html\r\n\r\n<p>Hello, Bob.</p>\r\n--alt--\r\n"
            ),
        ),
        (
            "attachment",
            format!(
                "{head}Content-Type: multipart/mixed; boundary=mix\r\n\r\n\
                 --mix\r\nContent-Type: text/plain\r\n\r\nThe file.\r\n\
                 --mix\r\nContent-Type: application/pdf; name=a.pdf\r\n\
                 Content-Disposition: attachment; filename=a.pdf\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--mix--\r\n"
            ),
        ),
        (
            "quotes a PGP block",
            format!(
                "{head}Content-Type: text/plain; charset=utf-8\r\n\r\n\
                 Can you read this?\r\n\r\n{armored}\r\n\r\nThanks.\r\n"
            ),
        ),
    ]
    .into_iter()
    .map(|(name, raw)| (name, raw.into_bytes()))
    .collect()
}

#[test]
fn ordinary_mail_comes_back_byte_for_byte_with_nothing_said() {
    let keys = bob();
    for (name, raw) in ordinary_mail() {
        assert!(!may_be_openpgp(&raw), "{name}: would be parsed");
        for opened in [open(&raw, &keys), crate::protection::open(&raw, &keys)] {
            assert!(
                matches!(&opened.raw, std::borrow::Cow::Borrowed(bytes) if *bytes == raw.as_slice()),
                "{name}: changed"
            );
            assert!(opened.security.is_none(), "{name}: {:?}", opened.security);
            assert_eq!(opened.security.scheme, Scheme::Smime, "{name}");
        }
    }
}

#[test]
fn a_message_quoting_a_pgp_block_reads_as_written() {
    let (_, raw) = ordinary_mail()
        .into_iter()
        .find(|(name, _)| *name == "quotes a PGP block")
        .unwrap();
    let read = read(&raw, &bob());
    assert!(read.security.is_none());
    let text = text(&read);
    assert!(text.starts_with("Can you read this?"), "{text}");
    assert!(text.contains("BEGIN PGP MESSAGE"), "{text}");
    assert!(text.ends_with("Thanks."), "{text}");
    assert!(!text.contains("4711"), "{text}");
}

#[test]
fn only_openpgp_shapes_pass_the_prefilter() {
    for raw in [
        fixture!("messages/pgpmime-signed.eml"),
        fixture!("messages/pgpmime-encrypted.eml"),
        fixture!("messages/inline-cleartext-signed.eml"),
        fixture!("messages/inline-encrypted.eml"),
        fixture!("messages/exchange-mixed-up.eml"),
    ] {
        assert!(may_be_openpgp(raw));
    }
}

// The Subject protected headers hid, in the list and in search.

#[test]
fn a_protected_subject_is_listed_and_found() {
    use crate::mail::View;
    use crate::mailstore::{MailStore, page};
    use crate::testing::Fake;

    for (raw, protected, word) in [
        (
            fixture!("messages/pgpmime-encrypted-protected-headers.eml"),
            "Acquisition talks with Initech",
            "Initech",
        ),
        (
            fixture!("messages/pgpmime-encrypted-rfc9788.eml"),
            "Board meeting moved to the 30th",
            "board",
        ),
    ] {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let db = MailStore::temp();
        let fake = Fake::new("bob@example.net");
        let mut summary = Fake::thread("t", &["INBOX"], now - 60_000);
        // As the server lists it: the outer Subject.
        summary.subject = subject(raw, &Keys::none());
        fake.add(summary);
        page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
        let search = |text: &str| {
            let query = crate::query::Query::parse(text).unwrap();
            db.search(&query, 10, |_| None)
                .unwrap()
                .into_iter()
                .map(|row| row.subject)
                .collect::<Vec<_>>()
        };
        assert!(search(word).is_empty(), "{word}: found before it was read");

        let message = crate::mime::message(raw, "m", &Receiver::Nobody, &bob()).unwrap();
        assert_eq!(message.protected_subject.as_deref(), Some(protected));
        assert!(db.keep_thread("t", vec![message]).unwrap());

        let listed = db.page(View::Inbox, None, None, 10).unwrap().rows;
        assert_eq!(listed[0].subject, protected);
        assert!(
            listed[0].preview().contains("Hi Bob"),
            "{}",
            listed[0].preview()
        );
        // The list's snippet stays the server's: it is how a changed thread is told.
        assert_eq!(listed[0].snippet, "Snippet t");
        assert_eq!(search(word), [protected]);
        assert_eq!(search(&format!("subject:{word}")), [protected]);

        // Listed again by the server, unchanged: still shown and found so.
        page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
        crate::mailstore::sync(&*fake, &db, &[]).unwrap();
        assert_eq!(
            db.page(View::Inbox, None, None, 10).unwrap().rows[0].subject,
            protected
        );
        assert_eq!(search(word), [protected]);
        // And an app's own list, opened and merged with the server's again.
        let fresh = vec![crate::listing::Row::from_summary(
            fake.threads.lock().unwrap()[0].clone(),
        )];
        let opened = db.thread_listed(&listed[0]).unwrap().unwrap();
        assert!(opened.loaded && opened.preview() == listed[0].preview());
        let merged = crate::listing::merge(&[opened], fresh);
        assert_eq!(merged[0].subject, protected);

        // A reply came: what the row said of the messages before it goes.
        fake.threads.lock().unwrap()[0].snippet = "A reply".into();
        page(&*fake, &db, View::AllMail, None, None, 10).unwrap();
        let listed = db.page(View::Inbox, None, None, 10).unwrap().rows;
        assert_eq!(listed[0].subject, subject(raw, &Keys::none()));
        assert_eq!(listed[0].preview(), "A reply");
        db.close();
        if let Some(dir) = db.path().parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[test]
fn a_message_without_protected_headers_has_no_protected_subject() {
    for (raw, keys) in [
        (fixture!("messages/pgpmime-encrypted.eml"), bob()),
        (
            fixture!("messages/pgpmime-encrypted-protected-headers.eml"),
            Keys::none(),
        ),
        (fixture!("messages/pgpmime-signed.eml"), Keys::none()),
    ] {
        let message = crate::mime::message(raw, "m", &Receiver::Nobody, &keys).unwrap();
        assert!(message.protected_subject.is_none());
    }
}

#[test]
fn a_header_without_a_protected_subject_is_kept_as_before() {
    let plain = crate::listing::Header::default();
    let json = serde_json::to_string(&plain).unwrap();
    assert!(!json.contains("protected_subject"), "{json}");
    let protected = crate::listing::Header {
        protected_subject: Some("Hidden".into()),
        ..Default::default()
    };
    let again: crate::listing::Header =
        serde_json::from_str(&serde_json::to_string(&protected).unwrap()).unwrap();
    assert_eq!(again.protected_subject.as_deref(), Some("Hidden"));
}

// How the signer's key stood when it signed.

const DAY_SECS: u32 = 24 * 60 * 60;

/// The verdict on a message from ana signed by `key` at `at`, with `public` in the book
/// as verified.
fn verdict_at(key: &SecretKey, public: &SecretKey, at: u32) -> Verdict {
    super::testing::BOOK.with(|book| book.borrow_mut().clear());
    know(public.public(), Trust::Verified);
    let entity = b"Content-Type: text/plain\r\n\r\nSigned then.\r\n";
    let raw = signed_message("ana@example.com", entity, &keys::sign_at(key, entity, at));
    read(&raw, &Keys::none())
        .security
        .signature
        .expect("a signature")
        .verdict
}

fn ana_at(created: u32, lifetime: Option<u32>) -> SecretKey {
    super::super::engine_keys::generate_at("Ana", "ana@example.com", created, lifetime).unwrap()
}

#[test]
fn a_key_revoked_as_compromised_takes_back_every_signature() {
    let now = super::super::engine_keys::now_secs();
    let ana = ana_at(now - 10 * DAY_SECS, None);
    assert_eq!(verdict_at(&ana, &ana, now - 9 * DAY_SECS), Verdict::Trusted);
    let revoked = super::super::engine_keys::revoked_on(&ana, now - 5 * DAY_SECS, false).unwrap();
    assert_eq!(
        verdict_at(&ana, &revoked, now - 9 * DAY_SECS),
        Verdict::Invalid
    );
    // As with no reason given at all.
    let revoked = super::super::engine_keys::revoked(&ana).unwrap();
    assert_eq!(
        verdict_at(&ana, &revoked, now - 9 * DAY_SECS),
        Verdict::Invalid
    );
}

#[test]
fn a_superseded_key_keeps_what_it_signed_before() {
    let now = super::super::engine_keys::now_secs();
    let ana = ana_at(now - 10 * DAY_SECS, None);
    let superseded = super::super::engine_keys::revoked_on(&ana, now - 5 * DAY_SECS, true).unwrap();
    assert_eq!(
        verdict_at(&ana, &superseded, now - 9 * DAY_SECS),
        Verdict::Trusted
    );
    assert_eq!(
        verdict_at(&ana, &superseded, now - 4 * DAY_SECS),
        Verdict::Invalid
    );
}

#[test]
fn a_key_that_expired_since_keeps_what_it_signed_but_signs_nothing_after() {
    let now = super::super::engine_keys::now_secs();
    let ana = ana_at(now - 10 * DAY_SECS, Some(3 * DAY_SECS));
    assert_eq!(verdict_at(&ana, &ana, now - 9 * DAY_SECS), Verdict::Trusted);
    assert_eq!(verdict_at(&ana, &ana, now - 5 * DAY_SECS), Verdict::Invalid);
}

#[test]
fn a_signature_dated_before_its_key_is_invalid() {
    let now = super::super::engine_keys::now_secs();
    let ana = ana_at(now - 10 * DAY_SECS, None);
    assert_eq!(
        verdict_at(&ana, &ana, now - 11 * DAY_SECS),
        Verdict::Invalid
    );
}

#[test]
fn a_signature_dated_ahead_is_untrusted_past_a_clocks_skew() {
    let now = super::super::engine_keys::now_secs();
    let ana = ana_at(now - 10 * DAY_SECS, None);
    assert_eq!(verdict_at(&ana, &ana, now + 60), Verdict::Trusted);
    assert_eq!(verdict_at(&ana, &ana, now + DAY_SECS), Verdict::Untrusted);
}

// Which keys can sign.

#[test]
fn only_a_subkey_bound_to_sign_with_its_back_signature_signs() {
    let data = b"signed by a subkey";
    let (ana, signature) = keys::signed_by_subkey("Ana <ana@example.com>", data);
    let good = |key: super::super::PublicKey| {
        matches!(
            engine_read::verify_detached(data, signature.as_bytes(), &[key])
                .first()
                .map(|check| &check.outcome),
            Some(Outcome::Good(_))
        )
    };
    // As made, and as the book reads it: its subkey signs.
    assert!(good(ana.public()));
    assert!(good(keys::rebound(&ana, true, true)));
    // Bound as encrypt-only (no back signature needed for that): no signer.
    assert!(!good(keys::rebound(&ana, false, false)));
    assert!(!good(keys::rebound(&ana, false, true)));
    // Bound to sign, but without the subkey's back signature: no signer either.
    assert!(!good(keys::rebound(&ana, true, false)));
}

#[test]
fn a_primary_key_bound_not_to_sign_is_no_signer() {
    let me = keys::generate("Me <me@example.com>");
    let data = b"data";
    let signature = keys::sign(&me, data, "sha256");
    assert!(matches!(
        engine_read::verify_detached(data, signature.as_bytes(), &[me.public()])[0].outcome,
        Outcome::Good(_)
    ));
    let certify_only = keys::certify_only("Cert <cert@example.com>");
    let signature = keys::sign(&certify_only, data, "sha256");
    assert_eq!(
        engine_read::verify_detached(data, signature.as_bytes(), &[certify_only.public()])[0]
            .outcome,
        Outcome::UnknownKey
    );
}

// Rule zero: reading signed mail makes nothing for someone without a key.

#[test]
fn reading_never_makes_the_key_book_or_its_keychain_item() {
    use crate::store::Store;
    crate::testing::keychain_in_memory();
    let dir = std::env::temp_dir().join(format!(
        "nimbra-openpgp-read-{}",
        crate::mail::random_hex(8).unwrap()
    ));
    let user = format!(
        "store-key-shared-read-{}",
        crate::mail::random_hex(4).unwrap()
    );
    let in_keychain = || {
        crate::secret_store::entry("nimbra", &user)
            .unwrap()
            .get_password()
            .is_ok()
    };
    // A profile that never had the book: none, and nothing made by asking.
    assert!(Store::open_if_made(dir.clone(), &user).unwrap().is_none());
    assert!(!dir.exists());
    assert!(!in_keychain());
    // Its folder alone (a key never kept): none either, and still no key.
    std::fs::create_dir_all(&dir).unwrap();
    assert!(Store::open_if_made(dir.clone(), &user).unwrap().is_none());
    assert!(!in_keychain());
    // Both: opened.
    crate::secret_store::entry("nimbra", &user)
        .unwrap()
        .set_password(&base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            [7u8; 32],
        ))
        .unwrap();
    assert!(Store::open_if_made(dir.clone(), &user).unwrap().is_some());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = crate::secret_store::entry("nimbra", &user)
        .unwrap()
        .delete_credential();
}

#[test]
fn a_signed_message_reads_the_book_once() {
    know(keys::public(ALICE), Trust::Verified);
    know(keys::public(MALLORY), Trust::Unverified);
    let before = super::SNAPSHOTS.with(std::cell::Cell::get);
    let read = read(
        fixture!("messages/pgpmime-signed-mismatch.eml"),
        &Keys::none(),
    );
    assert_eq!(read.security.signature.unwrap().verdict, Verdict::Mismatch);
    assert_eq!(super::SNAPSHOTS.with(std::cell::Cell::get) - before, 1);
    // Plain mail never reads it.
    let before = super::SNAPSHOTS.with(std::cell::Cell::get);
    let _ = open(
        b"From: <a@example.com>\r\nContent-Type: text/plain\r\n\r\nHi\r\n",
        &bob(),
    );
    assert_eq!(super::SNAPSHOTS.with(std::cell::Cell::get), before);
}

// Nimbra's own encrypted mail, read back.

#[test]
fn nimbras_own_encrypted_mail_reads_back_without_its_legacy_display() {
    use crate::mail::{Outgoing, OutgoingFile, Person};
    use crate::protection::Protection;

    let alice = alice_secret();
    super::super::seal::test_book::hold(&[("bob@example.net", bob_secret().public())]);
    let keys = Keys::holding_openpgp(alice.clone(), "alice@example.org");
    let both = Protection {
        sign: true,
        encrypt: true,
        scheme: Scheme::OpenPgp,
    };
    let plain = Outgoing {
        to: "bob@example.net".into(),
        subject: "Plans for Thursday".into(),
        body: "Meet at noon.\nBring the map.".into(),
        from: Some(Person {
            name: "Alice".into(),
            address: "alice@example.org".into(),
        }),
        protection: both,
        ..Outgoing::default()
    };
    let rich = Outgoing {
        html: Some("<html><body><p>Meet at <b>noon</b>.</p></body></html>".into()),
        files: vec![OutgoingFile {
            name: "map.txt".into(),
            mime: "text/plain".into(),
            bytes: b"North, then left.".to_vec(),
        }],
        ..plain.clone()
    };
    for (name, mail) in [("text", plain), ("html and a file", rich)] {
        let from = mail.from.clone().unwrap();
        let raw = mail
            .to_rfc822_from(&from, "<plans@example.org>", false, &[], &keys)
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&raw).contains("Plans for Thursday"),
            "{name}: the Subject is outside"
        );
        // Read by bob, and by alice from her Sent copy.
        for reader in [bob(), keys.clone()] {
            let read = read(&raw, &reader);
            assert_eq!(read.security.encryption, Encryption::Decrypted, "{name}");
            assert_eq!(
                read.protected_subject.as_deref(),
                Some("Plans for Thursday"),
                "{name}"
            );
            let text = text(&read);
            assert!(!text.contains("Subject:"), "{name}: {text}");
            assert!(text.contains("noon"), "{name}: {text}");
            assert!(
                !read.snippet.contains("Subject:"),
                "{name}: {}",
                read.snippet
            );
            assert_eq!(read.html.is_some(), name != "text", "{name}");
            if let Some(html) = &read.html {
                assert!(!html.contains("Subject:"), "{name}: {html}");
                assert!(!html.contains("header-protection-legacy-display"), "{name}");
                assert!(html.contains("noon"), "{name}: {html}");
            }
        }
    }
}

#[test]
fn a_legacy_display_is_taken_only_from_marked_parts_of_marked_mail() {
    // Marked, quoted-printable, inside a multipart: taken off.
    let entity = b"Content-Type: multipart/alternative; boundary=b; hp=\"cipher\"\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=utf-8; hp-legacy-display=\"1\"\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\r\nSubject: Caf=C3=A9\r\n\r\nHello.\r\n\
--b\r\nContent-Type: text/html; charset=utf-8; hp-legacy-display=\"1\"\r\n\r\n\
<body><div class=\"header-protection-legacy-display\"><pre>Subject: Caf\xc3\xa9</pre></div><p>Hello.</p></body>\r\n\
--b--\r\n";
    let stripped = String::from_utf8(without_legacy_displays(entity, 0).unwrap()).unwrap();
    assert!(!stripped.contains("Subject:"), "{stripped}");
    assert!(stripped.contains("Hello."));
    assert!(
        stripped.contains("<body><p>Hello.</p></body>"),
        "{stripped}"
    );
    // Unmarked parts keep a first line that looks like a header.
    let unmarked = b"Content-Type: text/plain\r\n\r\nSubject: kept\r\n\r\nHello.\r\n";
    assert!(without_legacy_displays(unmarked, 0).is_none());
    // A marked part whose first line is no header keeps it.
    let prose = b"Content-Type: text/plain; hp-legacy-display=\"1\"\r\n\r\nHello there.\r\n";
    assert!(without_legacy_displays(prose, 0).is_none());
}

/// One pass over the message, however many tags a sender puts in it: a search to its end
/// from each one held the reader for minutes.
#[test]
fn a_legacy_display_of_many_tags_is_taken_off_in_one_pass() {
    let many = 60_000;
    let html = format!(
        "<div class=\"header-protection-legacy-display\">{}{}</div><p>body</p>",
        "<div>".repeat(many),
        "</div>".repeat(many)
    );
    let stripped = without_legacy_display_html(html.as_bytes()).unwrap();
    assert_eq!(stripped, b"<p>body</p>");
    let unclosed = format!(
        "<div class=\"header-protection-legacy-display\">{}",
        "<div></div>".repeat(many)
    );
    assert!(without_legacy_display_html(unclosed.as_bytes()).is_none());
    let nested = b"<b>x</b><DIV class=\"header-protection-legacy-display\"><div>a</div>\
        b<div><div>c</div></div ></div\n><div>kept</div>";
    assert_eq!(
        without_legacy_display_html(nested).unwrap(),
        b"<b>x</b><div>kept</div>"
    );
}

#[test]
fn a_panic_inside_the_reader_is_an_unreadable_answer_not_a_crash() {
    let answer = super::super::guarded(|| "unreadable", || panic!("rPGP fell over"));
    assert_eq!(answer, "unreadable");
    // The thread goes on, and a read that doesn't panic keeps its own answer.
    assert_eq!(super::super::guarded(|| 0, || 42), 42);
}

/// Bytes from a stranger, many times over: real messages and keys with bytes flipped,
/// cut short and run together. Every entry point that reads such bytes answers, whatever
/// they hold; none takes the app down.
#[test]
fn damaged_messages_and_keys_never_end_the_app() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let messages: [&[u8]; 6] = [
        fixture!("messages/pgpmime-signed.eml"),
        fixture!("messages/pgpmime-encrypted.eml"),
        fixture!("messages/pgpmime-signed-encrypted.eml"),
        fixture!("messages/inline-cleartext-signed.eml"),
        fixture!("messages/inline-encrypted.eml"),
        fixture!("messages/attached-key.eml"),
    ];
    let samples: Vec<&[u8]> = messages
        .iter()
        .copied()
        .chain([ALICE, ALICE_BINARY, CAROL])
        .collect();
    let alice = alice_secret();
    let public = engine_keys::parse_public(ALICE).unwrap();
    let keys = Keys::holding_openpgp(alice.clone(), "alice@example.com");
    for round in 0..400 {
        let sample = samples[round % samples.len()];
        let mut bytes = sample.to_vec();
        match next() % 3 {
            0 => {
                for _ in 0..1 + next() % 8 {
                    let at = (next() as usize) % bytes.len();
                    bytes[at] ^= 1 << (next() % 8);
                }
            }
            1 => bytes.truncate((next() as usize) % bytes.len()),
            _ => {
                let other = samples[(next() as usize) % samples.len()];
                let cut = (next() as usize) % other.len();
                bytes.extend_from_slice(&other[cut..]);
            }
        }
        let _ = engine_read::verify_detached(sample, &bytes, &public);
        let _ = engine_read::decrypt(&bytes, &alice, &public);
        let _ = engine_read::verify_cleartext(&bytes, &public);
        let _ = engine_read::attached_keys(&bytes);
        let _ = engine_keys::parse_public(&bytes);
        let _ = engine_keys::parse_secret(&bytes, None);
        let _ = engine_keys::from_binary(&bytes);
        let _ = crate::protection::open(&bytes, &keys);
    }
}
