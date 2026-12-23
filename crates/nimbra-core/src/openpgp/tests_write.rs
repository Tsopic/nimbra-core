//! Writing PGP/MIME: signed and encrypted messages read back with rPGP (and, in the
//! ignored `gnupg_*` tests, with GnuPG 2.4), the keys each needs, and drafts.

use mail_parser::MessageParser;

use super::engine_write::testing;
use super::test_book;
use super::*;
use crate::mail::{Outgoing, Person};
use crate::openpgp::{MissingKeys, NoKey, SecretKey};
use crate::protection::layers::{body_offset, parts};
use crate::protection::{Keys, Protection, Scheme};

/// `seal` with no Bcc recipients.
fn seal(
    entity: Vec<u8>,
    protection: Protection,
    keys: &Keys,
    sender: &str,
    recipients: &[String],
    draft: bool,
) -> anyhow::Result<Vec<u8>> {
    super::seal(entity, protection, keys, sender, recipients, &[], draft)
}

const KEYS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/openpgp/keys");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{KEYS}/{name}")).unwrap()
}

fn alice() -> SecretKey {
    testing::secret(&fixture("alice.secret.TEST-ONLY.asc"), None)
}

fn bob() -> SecretKey {
    testing::secret(
        &fixture("bob.secret.TEST-ONLY.asc"),
        Some("test-passphrase-bob"),
    )
}

fn carol() -> SecretKey {
    testing::secret(&fixture("carol.secret.TEST-ONLY.asc"), None)
}

const ALICE: &str = "alice@example.org";
const BOB: &str = "bob@example.net";
const CAROL: &str = "carol@example.org";

const SIGN: Protection = Protection {
    sign: true,
    encrypt: false,
    scheme: Scheme::OpenPgp,
};
const ENCRYPT: Protection = Protection {
    sign: false,
    encrypt: true,
    scheme: Scheme::OpenPgp,
};
const BOTH: Protection = Protection {
    sign: true,
    encrypt: true,
    scheme: Scheme::OpenPgp,
};

const ENTITY: &[u8] = b"Content-Type: text/plain; charset=UTF-8\r\n\
Content-Transfer-Encoding: base64\r\n\r\nTWVldCBhdCBub29uLg0KQnJpbmcgdGhlIG1hcC4=\r\n";

/// The book: bob's and carol's public keys.
fn book() {
    test_book::hold(&[(BOB, bob().public()), (CAROL, carol().public())]);
}

/// A sealed entity's boundary and parts, by its own Content-Type.
fn split(sealed: &[u8]) -> (String, Vec<Vec<u8>>) {
    let head = MessageParser::default().parse_headers(sealed).unwrap();
    let kind = head.content_type().unwrap();
    let full = format!("{}/{}", kind.ctype(), kind.subtype().unwrap_or_default());
    let boundary = kind.attribute("boundary").unwrap();
    let body = body_offset(sealed).unwrap();
    let found = parts(&sealed[body..], boundary)
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect();
    (full, found)
}

/// The body of a part, after its blank line.
fn body_of(part: &[u8]) -> &[u8] {
    &part[body_offset(part).unwrap()..]
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn nothing_asked_or_a_draft_asking_only_to_sign_goes_byte_for_byte() {
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let none = Protection {
        scheme: Scheme::OpenPgp,
        ..Protection::default()
    };
    assert_eq!(
        seal(ENTITY.to_vec(), none, &keys, ALICE, &[], false).unwrap(),
        ENTITY
    );
    assert_eq!(
        seal(ENTITY.to_vec(), SIGN, &Keys::none(), ALICE, &[], true).unwrap(),
        ENTITY
    );
}

#[test]
fn a_signed_message_is_rfc_3156_with_the_entity_byte_for_byte() {
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let sealed = seal(ENTITY.to_vec(), SIGN, &keys, ALICE, &[], false).unwrap();
    let head = text(&sealed[..body_offset(&sealed).unwrap()]);
    assert!(
        head.contains("protocol=\"application/pgp-signature\""),
        "{head}"
    );
    // Alice's key prefers SHA-512, as GnuPG made it.
    assert!(head.contains("micalg=pgp-sha512"), "{head}");
    let (kind, found) = split(&sealed);
    assert_eq!(kind, "multipart/signed");
    assert_eq!(found.len(), 2);
    assert_eq!(found[0], ENTITY, "what was signed is the entity itself");
    let signature = text(&found[1]);
    assert!(signature.contains("Content-Type: application/pgp-signature; name=\"signature.asc\""));
    let armored = text(body_of(&found[1]));
    assert!(armored.starts_with("-----BEGIN PGP SIGNATURE-----\r\n"));
    assert!(
        !armored.replace("\r\n", "").contains('\n'),
        "CRLF throughout"
    );
    assert!(sealed.iter().all(u8::is_ascii), "7-bit");
    assert!(testing::verify_detached(
        &armored,
        ENTITY,
        &alice().public()
    ));
    assert!(!testing::verify_detached(
        &armored,
        b"something else",
        &alice().public()
    ));
    assert_eq!(
        testing::detached_hash(&armored),
        Some(pgp::crypto::hash::HashAlgorithm::Sha512)
    );
}

#[test]
fn a_key_with_no_hash_preference_signs_with_sha_256() {
    let key = testing::generated("gen-sign@example.org", false);
    let signed = engine_write::sign_detached(ENTITY, &key).unwrap();
    assert_eq!(signed.micalg, "pgp-sha256");
    assert!(testing::verify_detached(
        &signed.armored,
        ENTITY,
        &key.public()
    ));
}

#[test]
fn an_rsa_key_signs_too() {
    let keys = Keys::holding_openpgp(carol(), CAROL);
    let sealed = seal(ENTITY.to_vec(), SIGN, &keys, CAROL, &[], false).unwrap();
    let (_, found) = split(&sealed);
    assert!(testing::verify_detached(
        &text(body_of(&found[1])),
        ENTITY,
        &carol().public()
    ));
}

#[test]
fn an_encrypted_message_reaches_every_recipient_and_the_sender() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let recipients = [BOB.to_string(), CAROL.to_string()];
    let sealed = seal(ENTITY.to_vec(), ENCRYPT, &keys, ALICE, &recipients, false).unwrap();
    let (kind, found) = split(&sealed);
    assert_eq!(kind, "multipart/encrypted");
    let head = text(&sealed[..body_offset(&sealed).unwrap()]);
    assert!(head.contains("protocol=\"application/pgp-encrypted\""));
    assert_eq!(found.len(), 2);
    assert!(text(&found[0]).starts_with("Content-Type: application/pgp-encrypted\r\n"));
    assert_eq!(body_of(&found[0]), b"Version: 1\r\n");
    let part = text(&found[1]);
    assert!(part.contains("Content-Type: application/octet-stream; name=\"encrypted.asc\""));
    assert!(part.contains("Content-Disposition: inline; filename=\"encrypted.asc\""));
    let armored = text(body_of(&found[1]));
    assert!(armored.starts_with("-----BEGIN PGP MESSAGE-----"));
    assert!(
        !sealed.windows(9).any(|w| w == b"Meet at n"),
        "nothing in the clear"
    );
    for reader in [alice(), bob(), carol()] {
        let (version, plain, signed) = testing::decrypt(&armored, &reader, Some(&alice().public()));
        // GnuPG's keys advertise SEIPDv1 alone.
        assert_eq!(version, 1);
        assert_eq!(plain, ENTITY);
        assert!(!signed, "not asked to sign");
    }
}

#[test]
fn signed_and_encrypted_is_one_openpgp_message_signed_inside() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let sealed = seal(ENTITY.to_vec(), BOTH, &keys, ALICE, &[BOB.into()], false).unwrap();
    let (kind, found) = split(&sealed);
    assert_eq!(
        kind, "multipart/encrypted",
        "not signed in the clear as well"
    );
    let armored = text(body_of(&found[1]));
    let (_, plain, signed) = testing::decrypt(&armored, &bob(), Some(&alice().public()));
    assert_eq!(plain, ENTITY);
    assert!(signed);
    let (_, _, by_bob) = testing::decrypt(&armored, &bob(), Some(&bob().public()));
    assert!(!by_bob);
}

#[test]
fn seipd_v2_only_when_every_key_advertises_it() {
    let me = testing::generated("v2-me@example.org", true);
    let modern = testing::generated("v2-them@example.org", true);
    let keys = Keys::holding_openpgp(me.clone(), "v2-me@example.org");
    test_book::hold(&[
        ("v2-them@example.org", modern.public()),
        (BOB, bob().public()),
    ]);
    let all_v2 = seal(
        ENTITY.to_vec(),
        BOTH,
        &keys,
        "v2-me@example.org",
        &["v2-them@example.org".into()],
        false,
    )
    .unwrap();
    let armored = text(body_of(&split(&all_v2).1[1]));
    let (version, plain, signed) = testing::decrypt(&armored, &modern, Some(&me.public()));
    assert_eq!((version, plain.as_slice(), signed), (2, ENTITY, true));

    let mixed = seal(
        ENTITY.to_vec(),
        ENCRYPT,
        &keys,
        "v2-me@example.org",
        &["v2-them@example.org".into(), BOB.into()],
        false,
    )
    .unwrap();
    let armored = text(body_of(&split(&mixed).1[1]));
    assert_eq!(testing::decrypt(&armored, &bob(), None).0, 1);
    assert_eq!(testing::decrypt(&armored, &modern, None).0, 1);
    assert_eq!(testing::decrypt(&armored, &me, None).1, ENTITY);
}

#[test]
fn a_recipient_without_a_key_stops_the_message() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let recipients = [
        BOB.to_string(),
        "Nobody@Example.net".to_string(),
        "dave@example.net".to_string(),
    ];
    let error = seal(ENTITY.to_vec(), BOTH, &keys, ALICE, &recipients, false).unwrap_err();
    assert_eq!(
        error.downcast_ref::<MissingKeys>(),
        Some(&MissingKeys(vec![
            "nobody@example.net".into(),
            "dave@example.net".into()
        ]))
    );
    // Signing alone needs no one's key.
    assert!(seal(ENTITY.to_vec(), SIGN, &keys, ALICE, &recipients, false).is_ok());
}

#[test]
fn the_sender_among_the_recipients_needs_no_key_in_the_book() {
    test_book::hold(&[(BOB, bob().public())]);
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let recipients = [BOB.to_string(), "Alice@Example.org".to_string()];
    let sealed = seal(ENTITY.to_vec(), ENCRYPT, &keys, ALICE, &recipients, false).unwrap();
    let armored = text(body_of(&split(&sealed).1[1]));
    assert_eq!(testing::decrypt(&armored, &alice(), None).1, ENTITY);
}

#[test]
fn without_a_usable_key_for_the_sender_nothing_is_written() {
    book();
    let no_key = seal(ENTITY.to_vec(), SIGN, &Keys::none(), ALICE, &[], false).unwrap_err();
    assert_eq!(no_key.downcast_ref::<NoKey>(), Some(&NoKey::Missing));
    let draft = seal(ENTITY.to_vec(), ENCRYPT, &Keys::none(), ALICE, &[], true).unwrap_err();
    assert_eq!(draft.downcast_ref::<NoKey>(), Some(&NoKey::Missing));

    let keys = Keys::holding_openpgp(alice(), ALICE);
    for protection in [SIGN, ENCRYPT, BOTH] {
        let alias = seal(
            ENTITY.to_vec(),
            protection,
            &keys,
            "alias@example.org",
            &[BOB.into()],
            false,
        )
        .unwrap_err();
        assert_eq!(
            alias.downcast_ref::<NoKey>(),
            Some(&NoKey::NotFor("alias@example.org".into()))
        );
    }
    // Any case of the address is the key's.
    assert!(
        seal(
            ENTITY.to_vec(),
            SIGN,
            &keys,
            "Alice@EXAMPLE.org",
            &[],
            false
        )
        .is_ok()
    );

    let revoked = Keys::holding_openpgp(testing::revoked(alice()), ALICE);
    for protection in [SIGN, ENCRYPT, BOTH] {
        let error = seal(
            ENTITY.to_vec(),
            protection,
            &revoked,
            ALICE,
            &[BOB.into()],
            false,
        )
        .unwrap_err();
        assert_eq!(error.downcast_ref::<NoKey>(), Some(&NoKey::Expired));
    }
    let draft = seal(ENTITY.to_vec(), ENCRYPT, &revoked, ALICE, &[], true).unwrap_err();
    assert_eq!(draft.downcast_ref::<NoKey>(), Some(&NoKey::Expired));
}

#[test]
fn a_revoked_recipient_key_is_not_encrypted_to() {
    test_book::hold(&[(BOB, testing::revoked(bob()).public())]);
    let keys = Keys::holding_openpgp(alice(), ALICE);
    assert!(seal(ENTITY.to_vec(), ENCRYPT, &keys, ALICE, &[BOB.into()], false).is_err());
}

#[test]
fn a_draft_is_encrypted_to_its_writer_alone_and_never_signed() {
    // No key for the recipient: a draft is saved all the same.
    test_book::hold(&[]);
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let sealed = seal(
        ENTITY.to_vec(),
        BOTH,
        &keys,
        ALICE,
        &["nobody@example.net".into()],
        true,
    )
    .unwrap();
    let armored = text(body_of(&split(&sealed).1[1]));
    let (_, plain, signed) = testing::decrypt(&armored, &alice(), Some(&alice().public()));
    assert_eq!(plain, ENTITY);
    assert!(!signed);
    assert!(testing::decrypt_fails(&armored, &bob()));
}

fn outgoing(protection: Protection) -> Outgoing {
    Outgoing {
        to: BOB.to_string(),
        subject: "Plans".to_string(),
        body: "Meet at noon.\nBring the map.".to_string(),
        from: Some(Person {
            name: "Alice".into(),
            address: ALICE.into(),
        }),
        protection,
        ..Outgoing::default()
    }
}

fn sent(mail: &Outgoing, keys: &Keys, draft: bool) -> anyhow::Result<Vec<u8>> {
    let from = mail.from.clone().unwrap();
    mail.to_rfc822_from(&from, "<plans@example.org>", draft, &[], keys)
}

#[test]
fn a_draft_notes_what_it_asks_and_is_sealed_for_real_when_rebuilt() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    // Signing alone: the draft is plain, with the note, and reads back as asking for it.
    let draft = sent(&outgoing(SIGN), &keys, true).unwrap();
    let raw = text(&draft);
    assert!(
        raw.contains("X-Nimbra-Protection: openpgp, sign\r\n"),
        "{raw}"
    );
    assert!(!raw.contains("multipart/signed"));
    let read = crate::mime::draft(&draft, "d", "d", "", &keys).unwrap();
    assert_eq!(read.protection, SIGN);
    let again = sent(&Outgoing::from(&read), &keys, false).unwrap();
    let again_text = text(&again);
    assert!(!again_text.contains("X-Nimbra-Protection"));
    assert!(again_text.contains("multipart/signed; protocol=\"application/pgp-signature\""));

    // Encrypting: the draft is encrypted to Alice alone, with the note outside.
    let draft = sent(&outgoing(BOTH), &keys, true).unwrap();
    let raw = text(&draft);
    assert!(raw.contains("X-Nimbra-Protection: openpgp, sign, encrypt\r\n"));
    assert!(raw.contains("multipart/encrypted"));
}

/// The whole rebuild of an encrypted OpenPGP draft: opened with the writer's key, turned
/// back into an `Outgoing`, sealed for its recipients.
#[test]
fn an_encrypted_draft_is_opened_and_sealed_for_its_recipients_when_sent() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let draft = sent(&outgoing(BOTH), &keys, true).unwrap();
    let read = crate::mime::draft(&draft, "d", "d", "", &keys).expect("R opens the draft");
    assert_eq!(read.protection, BOTH);
    assert_eq!(read.body, "Meet at noon.\nBring the map.");
    let again = sent(&Outgoing::from(&read), &keys, false).unwrap();
    assert!(!text(&again).contains("X-Nimbra-Protection"));
    let bob_keys = Keys::holding_openpgp(bob(), BOB);
    let opened = crate::protection::open(&again, &bob_keys);
    assert_eq!(
        opened.security.encryption,
        crate::protection::Encryption::Decrypted
    );
}

/// GnuPG 2.4 reads what Nimbra writes: run with `cargo test -- --ignored gnupg`, with `gpg`
/// on PATH. Its home is a fresh directory under the system temp folder, never `~/.gnupg`.
mod gnupg {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use super::*;

    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = Command::new("gpgconf")
                .env("GNUPGHOME", &self.0)
                .args(["--kill", "all"])
                .output();
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn home(keys: &[&str]) -> Home {
        let dir = std::env::temp_dir().join(format!(
            "nimbra-gnupg-{}",
            crate::mail::random_hex(8).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let home = Home(dir);
        for key in keys {
            let done = gpg(&home.0, &["--import", &format!("{KEYS}/{key}")]);
            assert!(done.status.success(), "{}", text(&done.stderr));
        }
        home
    }

    fn gpg(home: &Path, args: &[&str]) -> Output {
        Command::new("gpg")
            .env("GNUPGHOME", home)
            .args([
                "--batch",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "test-passphrase-bob",
                "--trust-model",
                "always",
                "--status-fd",
                "2",
            ])
            .args(args)
            .output()
            .unwrap()
    }

    fn write(home: &Path, name: &str, bytes: &[u8]) -> String {
        let path = home.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    #[ignore = "runs GnuPG"]
    fn gnupg_verifies_a_signed_message() {
        let home = home(&["alice.public.asc"]);
        let keys = Keys::holding_openpgp(alice(), ALICE);
        let sealed = sent(&outgoing(SIGN), &keys, false).unwrap();
        let (kind, found) = split(&sealed);
        assert_eq!(kind, "multipart/signed");
        let content = write(&home.0, "content", &found[0]);
        let signature = write(&home.0, "signature.asc", body_of(&found[1]));
        let done = gpg(&home.0, &["--verify", &signature, &content]);
        let status = text(&done.stderr);
        assert!(done.status.success(), "{status}");
        assert!(status.contains("[GNUPG:] GOODSIG"), "{status}");
        assert!(status.contains("[GNUPG:] VALIDSIG"), "{status}");
        assert!(
            status.contains("Alice Example <alice@example.org>"),
            "{status}"
        );
    }

    #[test]
    #[ignore = "runs GnuPG"]
    fn gnupg_decrypts_and_verifies_a_signed_encrypted_message() {
        book();
        let home = home(&["alice.public.asc", "bob.secret.TEST-ONLY.asc"]);
        let keys = Keys::holding_openpgp(alice(), ALICE);
        let entity = ENTITY.to_vec();
        let sealed = seal(entity.clone(), BOTH, &keys, ALICE, &[BOB.into()], false).unwrap();
        let (_, found) = split(&sealed);
        let message = write(&home.0, "encrypted.asc", body_of(&found[1]));
        let done = gpg(&home.0, &["--decrypt", &message]);
        let status = text(&done.stderr);
        assert!(done.status.success(), "{status}");
        assert_eq!(done.stdout, entity);
        assert!(status.contains("[GNUPG:] DECRYPTION_OKAY"), "{status}");
        assert!(status.contains("[GNUPG:] GOODSIG"), "{status}");
        assert!(!status.contains("DECRYPTION_FAILED"), "{status}");
    }

    #[test]
    #[ignore = "runs GnuPG"]
    fn gnupg_decrypts_as_a_hidden_bcc_recipient() {
        book();
        // Bob's secret key only: GnuPG tries it on the anonymous PKESK.
        for (to, bcc, reader) in [
            (CAROL, BOB, "bob.secret.TEST-ONLY.asc"),
            (BOB, CAROL, "carol.secret.TEST-ONLY.asc"),
        ] {
            let home = home(&["alice.public.asc", reader]);
            let keys = Keys::holding_openpgp(alice(), ALICE);
            let sealed = super::super::seal(
                ENTITY.to_vec(),
                BOTH,
                &keys,
                ALICE,
                &[to.into()],
                &[bcc.into()],
                false,
            )
            .unwrap();
            let (_, found) = split(&sealed);
            let message = write(&home.0, "encrypted.asc", body_of(&found[1]));
            let listed = gpg(&home.0, &["--list-packets", &message]);
            let packets = text(&listed.stdout);
            assert!(packets.contains("keyid 0000000000000000"), "{packets}");
            let done = gpg(&home.0, &["--decrypt", &message]);
            let status = text(&done.stderr);
            assert!(done.status.success(), "{bcc}: {status}");
            assert_eq!(done.stdout, ENTITY);
            assert!(status.contains("[GNUPG:] GOODSIG"), "{status}");
        }
    }

    #[test]
    #[ignore = "runs GnuPG"]
    fn gnupg_decrypts_for_an_rsa_recipient() {
        book();
        let home = home(&["carol.secret.TEST-ONLY.asc"]);
        let keys = Keys::holding_openpgp(alice(), ALICE);
        let sealed = seal(
            ENTITY.to_vec(),
            ENCRYPT,
            &keys,
            ALICE,
            &[CAROL.into()],
            false,
        )
        .unwrap();
        let (_, found) = split(&sealed);
        let message = write(&home.0, "encrypted.asc", body_of(&found[1]));
        let done = gpg(&home.0, &["--decrypt", &message]);
        assert!(done.status.success(), "{}", text(&done.stderr));
        assert_eq!(done.stdout, ENTITY);
    }
}

/// What `Outgoing` writes, its random boundaries and date made fixed.
fn normalized(raw: &[u8]) -> String {
    let raw = text(raw);
    let raw = regex::Regex::new(r"[0-9a-f]{24}")
        .unwrap()
        .replace_all(&raw, "B");
    regex::Regex::new(r"(?m)^(HP-Outer: )?Date: .*\r$")
        .unwrap()
        .replace_all(&raw, "${1}Date: D\r")
        .into_owned()
}

fn rich(protection: Protection) -> Outgoing {
    Outgoing {
        cc: CAROL.to_string(),
        bcc: "hidden@example.net".to_string(),
        html: Some("<html><body><p>Meet at noon.</p></body></html>".into()),
        reply: Some(crate::mail::ReplyTo {
            thread_id: "t".into(),
            message_id: "<first@example.org>".into(),
            references: vec!["<zero@example.org>".into(), "<first@example.org>".into()],
        }),
        files: vec![crate::mail::OutgoingFile {
            name: "notes.txt".into(),
            mime: "text/plain".into(),
            bytes: b"notes".to_vec(),
        }],
        ..outgoing(protection)
    }
}

/// Before header protection, as sent over SMTP (no Bcc) and as Gmail takes it.
const GOLDEN_SMTP: &str = "From: Alice <alice@example.org>\r\nDate: D\r\nMessage-ID: <plans@example.org>\r\nTo: bob@example.net\r\nCc: carol@example.org\r\nSubject: Plans\r\nIn-Reply-To: <first@example.org>\r\nReferences: <zero@example.org>\r\n <first@example.org>\r\nMIME-Version: 1.0\r\n";
const GOLDEN_GMAIL: &str = "From: Alice <alice@example.org>\r\nTo: bob@example.net\r\nCc: carol@example.org\r\nBcc: hidden@example.net\r\nSubject: Plans\r\nIn-Reply-To: <first@example.org>\r\nReferences: <zero@example.org>\r\n <first@example.org>\r\nMIME-Version: 1.0\r\n";
const GOLDEN_ENTITY: &str = "Content-Type: multipart/mixed; boundary=\"mixed-B\"\r\n\r\n--mixed-B\r\nContent-Type: multipart/alternative; boundary=\"alt-B\"\r\n\r\n--alt-B\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nMeet at noon.\r\nBring the map.\r\n--alt-B\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<html><body><p>Meet at noon.</p></body></html>\r\n--alt-B--\r\n--mixed-B\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nbm90ZXM=\r\n--mixed-B--\r\n";

/// The message's own headers (up to `MIME-Version`) and its entity.
fn head_and_entity(raw: &str) -> (&str, &str) {
    let at = raw.find("MIME-Version: 1.0\r\n").unwrap() + "MIME-Version: 1.0\r\n".len();
    raw.split_at(at)
}

/// A header block without its `Autocrypt` fields (each with its folded lines), and how
/// many there were.
fn without_autocrypt(head: &str) -> (String, usize) {
    let mut kept = String::with_capacity(head.len());
    let mut found = 0;
    let mut skipping = false;
    for line in head.split_inclusive("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            if !skipping {
                kept.push_str(line);
            }
            continue;
        }
        skipping = line.to_ascii_lowercase().starts_with("autocrypt:");
        if skipping {
            found += 1;
        } else {
            kept.push_str(line);
        }
    }
    (kept, found)
}

#[test]
fn unprotected_and_signed_mail_is_written_as_before() {
    let plain = normalized(&sent(&rich(Protection::default()), &Keys::none(), false).unwrap());
    assert_eq!(plain, format!("{GOLDEN_SMTP}{GOLDEN_ENTITY}"));
    assert!(!plain.contains("Autocrypt:"));
    let gmail = rich(Protection::default())
        .to_rfc822(false, &[], &Keys::none())
        .unwrap();
    assert_eq!(normalized(&gmail), format!("{GOLDEN_GMAIL}{GOLDEN_ENTITY}"));

    // Signed, with either standard: the same headers (and one Autocrypt header for
    // OpenPGP, none for S/MIME), and the same entity signed as it is.
    crate::smime::tests::imported("golden-smime", ALICE);
    for (keys, scheme, autocrypt) in [
        (Keys::holding_openpgp(alice(), ALICE), Scheme::OpenPgp, 1),
        (Keys::of("golden-smime", ALICE), Scheme::Smime, 0),
    ] {
        let sign = Protection { scheme, ..SIGN };
        let signed = normalized(&sent(&rich(sign), &keys, false).unwrap());
        let (head, entity) = head_and_entity(&signed);
        let (head, found) = without_autocrypt(head);
        assert_eq!(found, autocrypt, "{scheme:?}");
        assert_eq!(head, GOLDEN_SMTP, "{scheme:?}");
        let (_, found) = split(entity.as_bytes());
        assert_eq!(text(&found[0]), GOLDEN_ENTITY, "{scheme:?}");
    }
}

/// The payload of an encrypted message `raw` (whole, with its headers), opened by Bob.
fn payload(raw: &[u8]) -> String {
    let (_, found) = split(raw);
    let armored = text(body_of(&found[1]));
    text(&testing::decrypt(&armored, &bob(), Some(&alice().public())).1)
}

/// A part's text, decoded from its quoted-printable or base64.
fn decoded(part: &[u8]) -> String {
    use base64::Engine;
    if text(part).contains("Content-Transfer-Encoding: quoted-printable\r\n") {
        let body = text(body_of(part)).replace("=\r\n", "");
        let mut bytes = Vec::new();
        let mut rest = body.as_bytes();
        while let Some((&byte, tail)) = rest.split_first() {
            if byte == b'=' && tail.len() >= 2 {
                let hex = std::str::from_utf8(&tail[..2]).unwrap();
                bytes.push(u8::from_str_radix(hex, 16).unwrap());
                rest = &tail[2..];
            } else {
                bytes.push(byte);
                rest = tail;
            }
        }
        return text(&bytes).trim_end_matches("\r\n").to_string();
    }
    let body: Vec<u8> = body_of(part)
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    text(
        &base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap(),
    )
}

#[test]
fn encrypted_mail_hides_its_subject_inside_as_rfc_9788_has_it() {
    test_book::hold(&[
        (BOB, bob().public()),
        (CAROL, carol().public()),
        (
            "hidden@example.net",
            testing::generated("hidden@example.net", false).public(),
        ),
    ]);
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let raw = sent(&rich(BOTH), &keys, false).unwrap();
    let whole = text(&raw);
    let (head, _) = head_and_entity(&whole);
    // Outside: the same headers, Subject obscured (hcp_baseline), and the sender's
    // Autocrypt header, outside only.
    let (head, autocrypt) = without_autocrypt(head);
    assert_eq!(autocrypt, 1);
    assert_eq!(
        normalized(head.as_bytes()),
        GOLDEN_SMTP.replace("Subject: Plans", "Subject: [...]")
    );
    assert!(!whole.contains("Plans") && !whole.contains("UGxhbnM"));

    let inner = payload(&raw);
    let (inner_head, rest) = inner.split_at(inner.find("Content-Type:").unwrap());
    // Inside: every header but Bcc as written, then an HP-Outer for each one outside.
    let expected = "From: Alice <alice@example.org>\r\nDate: D\r\nMessage-ID: <plans@example.org>\r\nTo: bob@example.net\r\nCc: carol@example.org\r\nSubject: Plans\r\nIn-Reply-To: <first@example.org>\r\nReferences: <zero@example.org>\r\n <first@example.org>\r\nHP-Outer: From: Alice <alice@example.org>\r\nHP-Outer: Date: D\r\nHP-Outer: Message-ID: <plans@example.org>\r\nHP-Outer: To: bob@example.net\r\nHP-Outer: Cc: carol@example.org\r\nHP-Outer: Subject: [...]\r\nHP-Outer: In-Reply-To: <first@example.org>\r\nHP-Outer: References: <zero@example.org>\r\n <first@example.org>\r\n";
    assert_eq!(normalized(inner_head.as_bytes()), expected);
    assert!(!inner.to_ascii_lowercase().contains("hidden@"), "never Bcc");
    assert!(
        !inner.to_ascii_lowercase().contains("autocrypt"),
        "outside only"
    );
    assert!(rest.starts_with("Content-Type: multipart/mixed; boundary=\""));
    assert!(
        rest.split("\r\n")
            .next()
            .unwrap()
            .ends_with("; hp=\"cipher\"")
    );

    // The main text and HTML parts show the Subject to programs that know none of this.
    let (_, mixed) = split(rest.as_bytes());
    let (_, alternative) = split(&mixed[0]);
    assert!(
        text(&alternative[0])
            .starts_with("Content-Type: text/plain; charset=UTF-8; hp-legacy-display=\"1\"\r\n")
    );
    assert_eq!(
        decoded(&alternative[0]),
        "Subject: Plans\r\n\r\nMeet at noon.\r\nBring the map."
    );
    assert!(
        text(&alternative[1])
            .starts_with("Content-Type: text/html; charset=UTF-8; hp-legacy-display=\"1\"\r\n")
    );
    assert_eq!(
        decoded(&alternative[1]),
        "<html><body><div class=\"header-protection-legacy-display\"><pre>Subject: Plans</pre></div><p>Meet at noon.</p></body></html>"
    );
    // A file is not a main body part.
    assert!(text(&mixed[1]).starts_with("Content-Type: text/plain; name="));
    assert_eq!(decoded(&mixed[1]), "notes");

    // As Gmail takes it: Bcc stays outside for Gmail to deliver, never inside.
    let gmail = rich(BOTH).to_rfc822(false, &[], &keys).unwrap();
    let gmail_text = text(&gmail);
    assert!(gmail_text.contains("Bcc: hidden@example.net\r\nSubject: [...]\r\n"));
    let inner = payload(&gmail);
    assert!(!inner.to_ascii_lowercase().contains("hidden@"));
    assert!(inner.contains("HP-Outer: Subject: [...]\r\n"));
}

#[test]
fn a_plain_text_message_gets_the_element_on_its_only_part() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let raw = sent(&outgoing(ENCRYPT), &keys, false).unwrap();
    let inner = payload(&raw);
    let at = inner.find("Content-Type:").unwrap();
    assert!(inner[at..].starts_with(
        "Content-Type: text/plain; charset=UTF-8; hp-legacy-display=\"1\"; hp=\"cipher\"\r\n"
    ));
    assert_eq!(
        decoded(&inner.as_bytes()[at..]),
        "Subject: Plans\r\n\r\nMeet at noon.\r\nBring the map."
    );
}

#[test]
fn drafts_signed_mail_and_s_mime_keep_their_subject_outside() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let draft = text(&sent(&rich(BOTH), &keys, true).unwrap());
    assert!(draft.contains("Subject: Plans\r\n"));
    assert!(!draft.contains("[...]"));
    let signed = text(&sent(&rich(SIGN), &keys, false).unwrap());
    assert!(!signed.contains("[...]") && !signed.contains("hp-legacy-display"));

    crate::smime::tests::imported("hp-smime", ALICE);
    let ben = crate::smime::tests::correspondent("ben-hp@example.net");
    let smime = Protection {
        scheme: Scheme::Smime,
        ..BOTH
    };
    let mail = Outgoing {
        to: "ben-hp@example.net".into(),
        ..outgoing(smime)
    };
    let raw = sent(&mail, &Keys::of("hp-smime", ALICE), false).unwrap();
    assert_eq!(crate::mime::headers(&raw).unwrap().subject, "Plans");
    let message = crate::mime::message(&raw, "k", &crate::mail::Receiver::Nobody, &ben).unwrap();
    assert_eq!(
        crate::mime::blocks_text(&message.blocks),
        "Meet at noon.\nBring the map."
    );
}

#[test]
fn the_legacy_display_element_goes_at_the_start_of_the_body() {
    use crate::mail::header_protection as hp;
    assert_eq!(
        hp::legacy_html("a < b & \"c\"", "<p>Hi</p>"),
        "<div class=\"header-protection-legacy-display\"><pre>Subject: a &lt; b &amp; &quot;c&quot;</pre></div><p>Hi</p>"
    );
    assert_eq!(
        hp::legacy_html("S", "<HTML><BODY class=\"x\">Hi</BODY></HTML>"),
        "<HTML><BODY class=\"x\"><div class=\"header-protection-legacy-display\"><pre>Subject: S</pre></div>Hi</BODY></HTML>"
    );
    // The payload's headers, for either standard: folded ones whole, Bcc only outside.
    let (outer, inner) = hp::protect(
        "To: a@x.test\r\nBcc: b@x.test\r\nSubject: =?UTF-8?B?UGxhbnM=?=\r\nReferences: <1@x>\r\n <2@x>\r\n",
        "Content-Type: application/pkcs7-mime\r\n\r\nbody",
    );
    assert_eq!(
        outer,
        "To: a@x.test\r\nBcc: b@x.test\r\nSubject: [...]\r\nReferences: <1@x>\r\n <2@x>\r\n"
    );
    assert_eq!(
        inner,
        "To: a@x.test\r\nSubject: =?UTF-8?B?UGxhbnM=?=\r\nReferences: <1@x>\r\n <2@x>\r\nHP-Outer: To: a@x.test\r\nHP-Outer: Subject: [...]\r\nHP-Outer: References: <1@x>\r\n <2@x>\r\nContent-Type: application/pkcs7-mime; hp=\"cipher\"\r\n\r\nbody"
    );
}

#[test]
#[ignore = "runs GnuPG"]
fn gnupg_reads_a_whole_header_protected_message() {
    use std::process::Command;
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let raw = sent(&outgoing(BOTH), &keys, false).unwrap();
    let (_, found) = split(&raw);
    let dir = std::env::temp_dir().join(format!(
        "nimbra-gnupg-{}",
        crate::mail::random_hex(8).unwrap()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let gpg = |args: &[&str]| {
        Command::new("gpg")
            .env("GNUPGHOME", &dir)
            .args(["--batch", "--no-tty", "--pinentry-mode", "loopback"])
            .args(["--passphrase", "test-passphrase-bob", "--status-fd", "2"])
            .args(args)
            .output()
            .unwrap()
    };
    for key in ["alice.public.asc", "bob.secret.TEST-ONLY.asc"] {
        assert!(
            gpg(&["--import", &format!("{KEYS}/{key}")])
                .status
                .success()
        );
    }
    let message = dir.join("encrypted.asc");
    std::fs::write(&message, body_of(&found[1])).unwrap();
    let done = gpg(&["--decrypt", &message.to_string_lossy()]);
    let _ = Command::new("gpgconf")
        .env("GNUPGHOME", &dir)
        .args(["--kill", "all"])
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    let status = text(&done.stderr);
    assert!(done.status.success(), "{status}");
    assert!(status.contains("[GNUPG:] GOODSIG"), "{status}");
    let inner = text(&done.stdout);
    assert!(inner.contains("HP-Outer: Subject: [...]\r\n"));
    assert!(inner.contains("hp-legacy-display=\"1\"; hp=\"cipher\""));
}

#[test]
fn drafts_and_s_mime_carry_no_autocrypt_header() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    for protection in [SIGN, ENCRYPT, BOTH] {
        let draft = text(&sent(&rich(protection), &keys, true).unwrap());
        assert!(!draft.contains("Autocrypt:"), "{protection:?}");
    }
    crate::smime::tests::imported("autocrypt-smime", ALICE);
    let smime = Protection {
        scheme: Scheme::Smime,
        ..SIGN
    };
    let raw = text(&sent(&rich(smime), &Keys::of("autocrypt-smime", ALICE), false).unwrap());
    assert!(!raw.contains("Autocrypt:"));
}

/// The book's own `keys_for` (not the test's) gives `seal` the same answer: the key for
/// each address in any case, or every address without one.
#[test]
fn the_real_book_answers_seal_as_the_test_book_does() {
    test_book::clear();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    super::super::book::add(
        &fixture("carol.public.asc"),
        crate::openpgp::KeyOrigin::Imported,
    )
    .unwrap();
    let sealed = seal(
        ENTITY.to_vec(),
        ENCRYPT,
        &keys,
        ALICE,
        &["Carol@Example.org".into()],
        false,
    )
    .unwrap();
    let armored = text(body_of(&split(&sealed).1[1]));
    assert_eq!(testing::decrypt(&armored, &carol(), None).1, ENTITY);
    let error = seal(
        ENTITY.to_vec(),
        ENCRYPT,
        &keys,
        ALICE,
        &[
            "carol@example.org".into(),
            "Nobody-Real@Example.net".into(),
            "dave-real@example.net".into(),
        ],
        false,
    )
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<MissingKeys>(),
        Some(&MissingKeys(vec![
            "nobody-real@example.net".into(),
            "dave-real@example.net".into()
        ]))
    );
}

#[test]
fn bcc_recipients_are_encrypted_to_anonymously() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let sealed = super::seal(
        ENTITY.to_vec(),
        BOTH,
        &keys,
        ALICE,
        &[BOB.into()],
        &[CAROL.into()],
        false,
    )
    .unwrap();
    let armored = text(body_of(&split(&sealed).1[1]));
    let named = testing::named_recipients(&armored);
    // Bob and Alice by key ID, Carol by none.
    assert_eq!(named.len(), 3, "{named:?}");
    assert_eq!(named.iter().filter(|n| n.is_none()).count(), 1, "{named:?}");
    let carol_ids = testing::identifiers(&carol().public());
    assert!(
        named.iter().flatten().all(|id| !carol_ids.contains(id)),
        "Carol's key is named: {named:?}"
    );
    let bob_ids = testing::identifiers(&bob().public());
    assert!(named.iter().flatten().any(|id| bob_ids.contains(id)));
    // Everyone still reads it, the hidden recipient too.
    for reader in [bob(), carol(), alice()] {
        let (_, plain, signed) = testing::decrypt(&armored, &reader, Some(&alice().public()));
        assert_eq!(plain, ENTITY);
        assert!(signed);
    }
    // A key for a Bcc recipient is still required; one also in To is named, once.
    let missing = super::seal(
        ENTITY.to_vec(),
        ENCRYPT,
        &keys,
        ALICE,
        &[BOB.into()],
        &["dave@example.net".into()],
        false,
    )
    .unwrap_err();
    assert_eq!(
        missing.downcast_ref::<MissingKeys>(),
        Some(&MissingKeys(vec!["dave@example.net".into()]))
    );
    let both = super::seal(
        ENTITY.to_vec(),
        ENCRYPT,
        &keys,
        ALICE,
        &[BOB.into()],
        &["Bob@Example.net".into(), ALICE.into()],
        false,
    )
    .unwrap();
    let named = testing::named_recipients(&text(body_of(&split(&both).1[1])));
    assert_eq!(named.len(), 2, "{named:?}");
    assert!(named.iter().all(Option::is_some));
}

#[test]
fn a_bcc_recipient_of_a_seipd_v2_message_is_anonymous_too() {
    let me = testing::generated("v2-bcc-me@example.org", true);
    let them = testing::generated("v2-bcc-them@example.org", true);
    let hidden = testing::generated("v2-bcc-hidden@example.org", true);
    test_book::hold(&[
        ("v2-bcc-them@example.org", them.public()),
        ("v2-bcc-hidden@example.org", hidden.public()),
    ]);
    let keys = Keys::holding_openpgp(me.clone(), "v2-bcc-me@example.org");
    let sealed = super::seal(
        ENTITY.to_vec(),
        ENCRYPT,
        &keys,
        "v2-bcc-me@example.org",
        &["v2-bcc-them@example.org".into()],
        &["v2-bcc-hidden@example.org".into()],
        false,
    )
    .unwrap();
    let armored = text(body_of(&split(&sealed).1[1]));
    let named = testing::named_recipients(&armored);
    assert_eq!(named.iter().filter(|n| n.is_none()).count(), 1, "{named:?}");
    let hidden_ids = testing::identifiers(&hidden.public());
    assert!(named.iter().flatten().all(|id| !hidden_ids.contains(id)));
    let (version, plain, _) = testing::decrypt(&armored, &hidden, None);
    assert_eq!((version, plain.as_slice()), (2, ENTITY));
    assert_eq!(testing::decrypt(&armored, &them, None).1, ENTITY);
}

#[test]
fn a_bcc_recipient_stays_out_of_the_payload_and_its_packets() {
    test_book::hold(&[
        (BOB, bob().public()),
        (CAROL, carol().public()),
        (
            "hidden@example.net",
            testing::generated("hidden@example.net", false).public(),
        ),
    ]);
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let raw = sent(&rich(ENCRYPT), &keys, false).unwrap();
    let (_, found) = split(&raw);
    let named = testing::named_recipients(&text(body_of(&found[1])));
    // Bob, Carol and Alice named; the Bcc anonymous.
    assert_eq!(named.len(), 4, "{named:?}");
    assert_eq!(named.iter().filter(|n| n.is_none()).count(), 1, "{named:?}");
}

/// Nimbra's own reader opens a message for a Bcc recipient, whose key is not named.
#[test]
fn nimbra_opens_a_message_it_was_bcc_on() {
    book();
    let keys = Keys::holding_openpgp(alice(), ALICE);
    let mail = Outgoing {
        bcc: CAROL.into(),
        ..outgoing(BOTH)
    };
    let raw = sent(&mail, &keys, false).unwrap();
    let opened = crate::protection::open(&raw, &Keys::holding_openpgp(carol(), CAROL));
    assert_eq!(
        opened.security.encryption,
        crate::protection::Encryption::Decrypted
    );
}
