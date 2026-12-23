//! S/MIME end to end: messages built by `Outgoing`, read by `mime`, with certificates made
//! here. `authority()` is the one authority tests trust (`trust::store`); `stranger()`'s
//! are trusted by no one. Each test uses addresses of its own: the certificate book is
//! shared by the whole run.

use std::sync::LazyLock;

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509, X509NameBuilder};

use super::identity::{Identity, ImportError};
use super::*;
use crate::mail::{Outgoing, Person, Receiver};

/// A key and its certificate.
pub(super) struct Party {
    pub key: PKey<Private>,
    pub cert: X509,
}

/// The authority tests trust.
pub(super) fn authority() -> &'static Party {
    static AUTHORITY: LazyLock<Party> = LazyLock::new(|| issue(None, "Test Authority", None));
    &AUTHORITY
}

/// An authority no one trusts.
fn stranger() -> &'static Party {
    static STRANGER: LazyLock<Party> = LazyLock::new(|| issue(None, "Stranger", None));
    &STRANGER
}

/// A person's certificate for `address`, issued by `by` (RSA).
fn person(by: &Party, address: &str) -> Party {
    issue(Some(by), address, Some(rsa()))
}

fn rsa() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

/// An authority (no issuer) or a person's certificate for mail.
fn issue(by: Option<&Party>, name: &str, key: Option<PKey<Private>>) -> Party {
    let key = key.unwrap_or_else(rsa);
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
    let subject = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    cert.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert.set_issuer_name(by.map_or(&subject, |by| by.cert.subject_name()))
        .unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    match by {
        None => {
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            cert.append_extension(
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        }
        Some(_) => {
            cert.append_extension(BasicConstraints::new().build().unwrap())
                .unwrap();
            cert.append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .key_encipherment()
                    .key_agreement()
                    .build()
                    .unwrap(),
            )
            .unwrap();
            cert.append_extension(ExtendedKeyUsage::new().email_protection().build().unwrap())
                .unwrap();
            let san = SubjectAlternativeName::new()
                .email(name)
                .build(&cert.x509v3_context(by.map(|by| by.cert.as_ref()), None))
                .unwrap();
            cert.append_extension(san).unwrap();
        }
    }
    let signer = by.map_or(&key, |by| &by.key);
    cert.sign(signer, MessageDigest::sha256()).unwrap();
    Party {
        key,
        cert: cert.build(),
    }
}

fn identity(party: &Party) -> Identity {
    Identity {
        key: party.key.clone(),
        cert: party.cert.clone(),
        chain: Vec::new(),
    }
}

/// `party`'s keys, as the account of `address` would hold them.
fn keys(party: &Party, address: &str) -> Keys {
    Keys::holding(identity(party), address)
}

/// Gives `account` a certificate for `address` from the authority tests trust, as importing
/// its file would. For providers' tests.
pub(crate) fn imported(account: &str, address: &str) {
    crate::testing::keychain_in_memory();
    let party = person(authority(), address);
    import(account, &[address], &p12(&party, "pw"), "pw").unwrap();
}

/// Someone at `address` mail can be encrypted to (their certificate came in a trusted
/// signature), and their keys, to read it. For providers' tests.
pub(crate) fn correspondent(address: &str) -> Keys {
    let party = person(authority(), address);
    book::learn(&party.cert, address);
    keys(&party, address)
}

fn outgoing(from: &str, to: &str, protection: Protection) -> Outgoing {
    Outgoing {
        to: to.to_string(),
        subject: "Plans".to_string(),
        body: "Meet at noon.\nBring the map.".to_string(),
        from: Some(Person {
            name: String::new(),
            address: from.to_string(),
        }),
        protection,
        ..Outgoing::default()
    }
}

const SIGN: Protection = Protection {
    sign: true,
    encrypt: false,
    scheme: Scheme::Smime,
};
const ENCRYPT: Protection = Protection {
    sign: false,
    encrypt: true,
    scheme: Scheme::Smime,
};
const BOTH: Protection = Protection {
    sign: true,
    encrypt: true,
    scheme: Scheme::Smime,
};

/// `mail` as sent from `from` with `keys`.
fn sent(mail: &Outgoing, keys: &Keys) -> anyhow::Result<Vec<u8>> {
    let from = mail.from.clone().unwrap();
    mail.to_rfc822_from(&from, "<plans@example.com>", false, &[], keys)
}

fn read(raw: &[u8], keys: &Keys) -> crate::mail::Message {
    crate::mime::message(raw, "k", &Receiver::Nobody, keys).unwrap()
}

fn text(message: &crate::mail::Message) -> String {
    crate::mime::blocks_text(&message.blocks)
}

fn verdict(message: &crate::mail::Message) -> Option<Verdict> {
    message.security.signature.as_ref().map(|s| s.verdict)
}

#[test]
fn a_signed_message_reads_as_it_was_written_with_a_trusted_signature() {
    let ana = person(authority(), "ana-signs@example.com");
    let mail = outgoing("ana-signs@example.com", "ben@example.com", SIGN);
    let raw = sent(&mail, &keys(&ana, "ana-signs@example.com")).unwrap();
    let text_raw = String::from_utf8_lossy(&raw);
    assert!(text_raw.contains("multipart/signed"));
    assert!(text_raw.contains("smime.p7s"));
    assert!(!text_raw.contains(PROTECTION_HEADER));

    let message = read(&raw, &Keys::none());
    assert_eq!(verdict(&message), Some(Verdict::Trusted));
    assert!(text(&message).contains("Bring the map."));
    assert!(
        message.attachments.is_empty(),
        "the signature is not a file"
    );
    assert_eq!(message.security.encryption, Encryption::None);
    let signer = message.security.signature.unwrap().signer.unwrap();
    assert_eq!(signer.addresses, ["ana-signs@example.com"]);
    assert_eq!(signer.issuer, "Test Authority");
    assert!(signer.expires_ms > 0);
    assert_eq!(signer.fingerprint.len(), 32 * 3 - 1);
}

#[test]
fn a_signature_by_an_unknown_authority_is_untrusted_and_not_collected() {
    let address = "ana-unknown@example.com";
    let ana = person(stranger(), address);
    let raw = sent(
        &outgoing(address, "ben@example.com", SIGN),
        &keys(&ana, address),
    )
    .unwrap();
    let message = read(&raw, &Keys::none());
    assert_eq!(verdict(&message), Some(Verdict::Untrusted));
    assert!(text(&message).contains("Meet at noon."));
    assert_eq!(missing_certificates(&[address.to_string()]), [address]);
}

#[test]
fn a_trusted_signature_brings_a_certificate_to_encrypt_to() {
    let address = "ana-collected@example.com";
    assert_eq!(missing_certificates(&[address.to_string()]), [address]);
    let ana = person(authority(), address);
    let raw = sent(
        &outgoing(address, "ben@example.com", SIGN),
        &keys(&ana, address),
    )
    .unwrap();
    read(&raw, &Keys::none());
    assert!(missing_certificates(&[address.to_uppercase()]).is_empty());
}

#[test]
fn a_signature_changed_on_the_way_is_invalid_but_the_message_still_shows() {
    let address = "ana-changed@example.com";
    let ana = person(authority(), address);
    let raw = sent(
        &outgoing(address, "ben@example.com", SIGN),
        &keys(&ana, address),
    )
    .unwrap();
    // Change what the text part says.
    let original = String::from_utf8(raw).unwrap();
    let changed = original.replace("Meet at noon.", "Meet at three.");
    assert_ne!(changed, original);
    let message = read(changed.as_bytes(), &Keys::none());
    assert_eq!(verdict(&message), Some(Verdict::Invalid));
    assert!(text(&message).contains("Meet at three."));
}

fn base64_of(text: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(text)
}

#[test]
fn a_signature_by_someone_else_than_the_sender_is_a_mismatch() {
    let mallory = person(authority(), "mallory-signs@example.com");
    let mail = outgoing("ana-mismatch@example.com", "ben@example.com", SIGN);
    // Signed by Mallory's certificate, sent as Ana: refused when sending...
    let keys = keys(&mallory, "ana-mismatch@example.com");
    let refused = sent(&mail, &keys).unwrap_err();
    assert_eq!(
        refused.downcast_ref::<NoCertificate>(),
        Some(&NoCertificate::NotFor("ana-mismatch@example.com".into()))
    );
    // ...and a message made that way elsewhere is never trusted.
    let raw = sent(
        &outgoing("mallory-signs@example.com", "ben@example.com", SIGN),
        &Keys::holding(identity(&mallory), "mallory-signs@example.com"),
    )
    .unwrap();
    let forged = String::from_utf8(raw).unwrap().replace(
        "From: mallory-signs@example.com",
        "From: ana-mismatch@example.com",
    );
    let message = read(forged.as_bytes(), &Keys::none());
    assert_eq!(verdict(&message), Some(Verdict::Mismatch));
    assert_eq!(
        missing_certificates(&["ana-mismatch@example.com".into()]).len(),
        1
    );
}

#[test]
fn a_message_with_bare_line_feeds_still_verifies() {
    let address = "ana-lf@example.com";
    let ana = person(authority(), address);
    let raw = sent(
        &outgoing(address, "ben@example.com", SIGN),
        &keys(&ana, address),
    )
    .unwrap();
    let bare = String::from_utf8(raw).unwrap().replace("\r\n", "\n");
    let message = read(bare.as_bytes(), &Keys::none());
    assert_eq!(verdict(&message), Some(Verdict::Trusted));
}

#[test]
fn an_encrypted_message_opens_for_its_recipient_and_its_sender_only() {
    let ana = person(authority(), "ana-enc@example.com");
    let ben = person(authority(), "ben-enc@example.com");
    book::learn(&ben.cert, "ben-enc@example.com");
    let mail = outgoing("ana-enc@example.com", "ben-enc@example.com", ENCRYPT);
    let raw = sent(&mail, &keys(&ana, "ana-enc@example.com")).unwrap();
    let text_raw = String::from_utf8_lossy(&raw);
    assert!(text_raw.contains("application/pkcs7-mime; smime-type=enveloped-data"));
    assert!(!text_raw.contains(&base64_of("Meet at noon.\r\nBring the map.")));
    // The headers stay readable for the servers on the way.
    assert!(text_raw.contains("To: ben-enc@example.com"));

    for reader in [
        keys(&ben, "ben-enc@example.com"),
        keys(&ana, "ana-enc@example.com"),
    ] {
        let message = read(&raw, &reader);
        assert_eq!(message.security.encryption, Encryption::Decrypted);
        assert_eq!(message.security.signature, None);
        assert!(text(&message).contains("Bring the map."));
    }

    let carl = person(authority(), "carl-enc@example.com");
    for outsider in [Keys::none(), keys(&carl, "carl-enc@example.com")] {
        let message = read(&raw, &outsider);
        assert_eq!(message.security.encryption, Encryption::Locked);
        // As before S/MIME was read: the encrypted message is its one file.
        assert_eq!(message.attachments.len(), 1);
        assert_eq!(message.attachments[0].name, "smime.p7m");
        assert!(!text(&message).contains("Bring the map."));
    }
}

#[test]
fn signed_and_encrypted_opens_to_both() {
    let ana = person(authority(), "ana-both@example.com");
    let ben = person(authority(), "ben-both@example.com");
    book::learn(&ben.cert, "ben-both@example.com");
    let mut mail = outgoing("ana-both@example.com", "ben-both@example.com", BOTH);
    mail.files.push(crate::mail::OutgoingFile {
        name: "map.txt".into(),
        mime: "text/plain".into(),
        bytes: b"north".to_vec(),
    });
    let raw = sent(&mail, &keys(&ana, "ana-both@example.com")).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("multipart/signed"));
    let reader = keys(&ben, "ben-both@example.com");
    let message = read(&raw, &reader);
    assert_eq!(message.security.encryption, Encryption::Decrypted);
    assert_eq!(verdict(&message), Some(Verdict::Trusted));
    // The file inside opens by the id it was given.
    assert_eq!(message.attachments.len(), 1);
    let id = &message.attachments[0].attachment_id;
    assert_eq!(
        crate::mime::attachment(&raw, id, &reader).as_deref(),
        Some(&b"north"[..])
    );
    assert_eq!(crate::mime::attachment(&raw, id, &Keys::none()), None);
}

#[test]
fn encrypting_to_someone_without_a_certificate_sends_nothing() {
    let ana = person(authority(), "ana-missing@example.com");
    let mail = outgoing(
        "ana-missing@example.com",
        "nobody-cert@example.com, ana-missing@example.com",
        ENCRYPT,
    );
    book::learn_own(&ana.cert);
    let error = sent(&mail, &keys(&ana, "ana-missing@example.com")).unwrap_err();
    assert_eq!(
        error.downcast_ref::<MissingCertificates>(),
        Some(&MissingCertificates(vec!["nobody-cert@example.com".into()]))
    );
}

#[test]
fn an_elliptic_curve_certificate_is_encrypted_to_too() {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let ben = issue(Some(authority()), "ben-ec@example.com", Some(ec));
    book::learn(&ben.cert, "ben-ec@example.com");
    let ana = person(authority(), "ana-ec@example.com");
    let raw = sent(
        &outgoing("ana-ec@example.com", "ben-ec@example.com", BOTH),
        &keys(&ana, "ana-ec@example.com"),
    )
    .unwrap();
    let message = read(&raw, &keys(&ben, "ben-ec@example.com"));
    assert_eq!(message.security.encryption, Encryption::Decrypted);
    assert_eq!(verdict(&message), Some(Verdict::Trusted));
}

#[test]
fn signing_needs_a_certificate() {
    let mail = outgoing("ana-none@example.com", "ben@example.com", SIGN);
    let error = sent(&mail, &Keys::none()).unwrap_err();
    assert_eq!(
        error.downcast_ref::<NoCertificate>(),
        Some(&NoCertificate::Missing)
    );
}

#[test]
fn a_draft_is_encrypted_to_its_writer_alone_and_reads_back_what_it_asks() {
    let ana = person(authority(), "ana-draft@example.com");
    let keys = keys(&ana, "ana-draft@example.com");
    let from = Person {
        name: String::new(),
        address: "ana-draft@example.com".into(),
    };
    // No certificate for the recipient yet: a draft is saved all the same.
    let mail = outgoing("ana-draft@example.com", "nobody-draft@example.com", BOTH);
    let raw = mail
        .to_rfc822_from(&from, "<draft@example.com>", true, &[], &keys)
        .unwrap();
    let text_raw = String::from_utf8_lossy(&raw);
    assert!(text_raw.contains("X-Nimbra-Protection: sign, encrypt\r\n"));
    assert!(text_raw.contains("enveloped-data"));
    assert!(!text_raw.contains("multipart/signed"));

    let draft = crate::mime::draft(&raw, "d", "d", "", &keys).unwrap();
    assert_eq!(draft.protection, BOTH);
    // Where the key is not, it does not open (empty, a save would replace it).
    assert!(crate::mime::draft(&raw, "d", "d", "", &Keys::none()).is_none());
    assert_eq!(draft.body, "Meet at noon.\nBring the map.");
    let again = Outgoing::from(&draft);
    assert_eq!(again.protection, BOTH);

    // Signing alone changes nothing in a draft but the note.
    let signed = outgoing("ana-draft@example.com", "ben@example.com", SIGN)
        .to_rfc822_from(&from, "<draft2@example.com>", true, &[], &Keys::none())
        .unwrap();
    let draft = crate::mime::draft(&signed, "d", "d", "", &Keys::none()).unwrap();
    assert_eq!(draft.protection, SIGN);
    assert!(!String::from_utf8_lossy(&signed).contains("pkcs7"));
}

#[test]
fn nothing_asked_builds_the_message_as_before() {
    let plain = outgoing(
        "ana-plain@example.com",
        "ben@example.com",
        Protection::default(),
    );
    let raw = String::from_utf8(sent(&plain, &Keys::none()).unwrap()).unwrap();
    assert!(!raw.contains(PROTECTION_HEADER));
    assert!(!raw.contains("pkcs7"));
    assert!(raw.contains("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n"));
    let message = read(raw.as_bytes(), &Keys::none());
    assert!(message.security.is_none());
}

#[test]
fn protection_header_round_trips() {
    for protection in [SIGN, ENCRYPT, BOTH, Protection::default()] {
        assert_eq!(protection_of(&protection.header_value()), protection);
    }
    assert_eq!(protection_of(" Encrypt , other"), ENCRYPT);
}

#[test]
fn parts_are_cut_at_their_own_boundary_only() {
    let body = b"preamble\r\n--b\r\nfirst\r\n--bb\r\n--b-x\r\nstill first\r\n--b \r\nsecond\n--b--\r\nafter";
    let parts = open::parts(body, "b");
    assert_eq!(
        parts,
        [
            &b"first\r\n--bb\r\n--b-x\r\nstill first"[..],
            &b"second"[..]
        ]
    );
}

#[test]
fn the_content_type_says_what_a_structure_holds() {
    let ana = person(authority(), "ana-kind@example.com");
    let signed = cms::sign(&identity(&ana), b"x").unwrap();
    assert_eq!(cms::kind(&signed), cms::Kind::Signed);
    let enveloped = cms::encrypt(std::slice::from_ref(&ana.cert), b"x").unwrap();
    assert_eq!(cms::kind(&enveloped), cms::Kind::Enveloped);
    assert_eq!(cms::kind(b"\x30\x03\x06\x01\x00"), cms::Kind::Other);
    assert_eq!(cms::kind(b""), cms::Kind::Other);
}

#[test]
fn an_opaque_signature_that_does_not_hold_keeps_the_message_as_it_came() {
    use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
    let address = "ana-broken@example.com";
    let ana = person(authority(), address);
    let entity = b"Content-Type: text/plain\r\n\r\nInside the signature.\r\n";
    let chain = openssl::stack::Stack::new().unwrap();
    let p7 = Pkcs7::sign(&ana.cert, &ana.key, &chain, entity, Pkcs7Flags::BINARY).unwrap();
    let mut der = p7.to_der().unwrap();
    let at = der
        .windows(6)
        .position(|w| w == b"Inside")
        .expect("the content is in the signature");
    der[at] = b'O';
    let mut raw = format!(
        "From: {address}\r\nSubject: Opaque\r\nMIME-Version: 1.0\r\n\
         Content-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n"
    );
    crate::mail::push_base64(&mut raw, &der);
    let message = read(raw.as_bytes(), &Keys::none());
    assert_eq!(verdict(&message), Some(Verdict::Invalid));
    assert_eq!(message.attachments.len(), 1);
    assert_eq!(message.attachments[0].name, "smime.p7m");
}

#[test]
fn an_opaque_signature_reads_what_it_holds() {
    use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
    let address = "ana-opaque@example.com";
    let ana = person(authority(), address);
    let entity = b"Content-Type: text/plain\r\n\r\nInside the signature.\r\n";
    let chain = openssl::stack::Stack::new().unwrap();
    let p7 = Pkcs7::sign(&ana.cert, &ana.key, &chain, entity, Pkcs7Flags::BINARY).unwrap();
    let mut raw = format!(
        "From: {address}\r\nSubject: Opaque\r\nMIME-Version: 1.0\r\n\
         Content-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n"
    );
    crate::mail::push_base64(&mut raw, &p7.to_der().unwrap());
    let message = read(raw.as_bytes(), &Keys::none());
    assert_eq!(verdict(&message), Some(Verdict::Trusted));
    assert!(text(&message).contains("Inside the signature."));
    assert!(message.attachments.is_empty());
}

fn p12(party: &Party, password: &str) -> Vec<u8> {
    Pkcs12::builder()
        .name("mine")
        .pkey(&party.key)
        .cert(&party.cert)
        .build2(password)
        .unwrap()
        .to_der()
        .unwrap()
}

#[test]
fn importing_checks_the_file_and_keeps_the_key_in_the_keychain() {
    crate::testing::keychain_in_memory();
    let account = "smime-import-test";
    let ana = person(authority(), "ana-import@example.com");
    let file = p12(&ana, "secret");
    let addresses = ["ana-import@example.com"];

    assert_eq!(
        import(account, &addresses, &file, "wrong"),
        Err(ImportError::WrongPassword)
    );
    assert_eq!(
        import(account, &addresses, &file, "sec\0ret"),
        Err(ImportError::WrongPassword)
    );
    assert_eq!(
        import(account, &["ben@example.com"], &file, "secret"),
        Err(ImportError::NotForAddress)
    );
    let authority_file = p12(stranger(), "secret");
    assert_eq!(
        import(
            account,
            &["stranger@example.com"],
            &authority_file,
            "secret"
        ),
        Err(ImportError::NotForAddress)
    );
    assert_eq!(certificate(account).unwrap(), None);

    let imported = import(account, &addresses, &file, "secret").unwrap();
    assert!(imported.is_for("ana-import@example.com"));
    assert_eq!(certificate(account).unwrap(), Some(imported.clone()));
    // Read back from the keychain, as on the next run.
    super::identity::forget_loaded(account);
    let keys = Keys::of(account, "ana-import@example.com");
    let signed = sent(
        &outgoing("ana-import@example.com", "ben@example.com", SIGN),
        &keys,
    )
    .unwrap();
    assert_eq!(
        verdict(&read(&signed, &Keys::none())),
        Some(Verdict::Trusted)
    );
    // Its own certificate is one to encrypt to.
    assert!(missing_certificates(&["ana-import@example.com".into()]).is_empty());

    remove(account);
    assert_eq!(certificate(account).unwrap(), None);
    super::identity::forget_loaded(account);
    assert_eq!(certificate(account).unwrap(), None);
}

#[test]
fn a_file_from_an_older_tool_opens_too() {
    // RC2 and 3DES, as older Keychain and Windows exports protect a file: OpenSSL keeps
    // them in its legacy provider, which `parse` loads when it needs it.
    let _legacy = openssl::provider::Provider::try_load(None, "legacy", true).unwrap();
    let ana = person(authority(), "ana-legacy@example.com");
    let file = Pkcs12::builder()
        .name("legacy")
        .pkey(&ana.key)
        .cert(&ana.cert)
        .key_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
        .cert_algorithm(Nid::PBE_WITHSHA1AND40BITRC2_CBC)
        .mac_md(MessageDigest::sha1())
        .build2("pw")
        .unwrap()
        .to_der()
        .unwrap();
    let identity = super::identity::parse(&file, "pw").unwrap();
    assert!(identity.certificate().is_for("ana-legacy@example.com"));
}

#[test]
fn a_file_without_a_key_is_refused() {
    let ana = person(authority(), "ana-key@example.com");
    let file = Pkcs12::builder()
        .name("certificate only")
        .cert(&ana.cert)
        .build2("pw")
        .unwrap()
        .to_der()
        .unwrap();
    assert!(matches!(
        super::identity::parse(&file, "pw"),
        Err(ImportError::NoKey)
    ));
}

#[test]
fn security_is_not_written_for_mail_without_any() {
    let header = crate::listing::Header::default();
    let json = serde_json::to_string(&header).unwrap();
    assert!(!json.contains("security"));
    let signed = crate::listing::Header {
        security: Security {
            signature: Some(Signature {
                verdict: Verdict::Trusted,
                signer: None,
            }),
            encryption: Encryption::None,
            scheme: Scheme::Smime,
        },
        ..Default::default()
    };
    let json = serde_json::to_string(&signed).unwrap();
    assert!(json.contains("\"verdict\":\"trusted\""));
    let back: crate::listing::Header = serde_json::from_str(&json).unwrap();
    assert_eq!(back, signed);
}

/// The certified message inside an Italian PEC envelope (`postacert.eml`): a signed
/// invoice (`.xml.p7m`) and two small files.
const POSTACERT: &str = "Date: Mon, 21 Dec 2026 10:15:00 +0100\n\
     From: Mario Rossi <mario.rossi@pec.example.it>\n\
     To: anna.bianchi@pec.example.it\n\
     Subject: Fattura 42\n\
     Message-ID: <fattura-42@pec.example.it>\n\
     MIME-Version: 1.0\n\
     Content-Type: multipart/mixed; boundary=\"----=_Part_7_1.1700000000000\"\n\
     \n\
     ------=_Part_7_1.1700000000000\n\
     Content-Type: text/plain; charset=UTF-8\n\
     \n\
     In allegato la fattura.\n\
     ------=_Part_7_1.1700000000000\n\
     Content-Type: application/pkcs7-mime; name=\"IT01234567890_00042.xml.p7m\"\n\
     Content-Transfer-Encoding: base64\n\
     Content-Disposition: attachment; filename=\"IT01234567890_00042.xml.p7m\"\n\
     \n\
     MIIBAAYJKoZIhvcNAQcCoA==\n\
     ------=_Part_7_1.1700000000000\n\
     Content-Type: text/xml; name=\"metadati.xml\"\n\
     Content-Disposition: attachment; filename=\"metadati.xml\"\n\
     \n\
     <metadati/>\n\
     ------=_Part_7_1.1700000000000\n\
     Content-Type: text/plain; name=\"note.txt\"\n\
     Content-Disposition: attachment; filename=\"note.txt\"\n\
     \n\
     note\n\
     ------=_Part_7_1.1700000000000--\n";

/// A PEC envelope as Legalmail and other providers send it: the provider's detached
/// signature over a notice, the certified message (`postacert.eml`) and its data
/// (`daticert.xml`). `outer` is the signature's boundary, `inner` the envelope's; the
/// message has CRLF line breaks, or bare LFs as a file saved on Linux or macOS may. With
/// it, the certified message as a download gives it.
fn pec(from: &Party, outer: &str, inner: &str, crlf: bool) -> (Vec<u8>, Vec<u8>) {
    use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
    let content = format!(
        "Content-Type: multipart/mixed; boundary=\"{inner}\"\n\
         \n\
         This is a multi-part message in MIME format.\n\
         --{inner}\n\
         Content-Type: multipart/alternative; boundary=\"{inner}-alt\"\n\
         \n\
         --{inner}-alt\n\
         Content-Type: text/plain; charset=iso-8859-1\n\
         \n\
         Messaggio di posta certificata\n\
         --{inner}-alt\n\
         Content-Type: text/html; charset=iso-8859-1\n\
         \n\
         <html><body>Messaggio di posta certificata</body></html>\n\
         --{inner}-alt--\n\
         --{inner}\n\
         Content-Type: message/rfc822; name=\"postacert.eml\"\n\
         Content-Disposition: inline; filename=\"postacert.eml\"\n\
         \n\
         {POSTACERT}\
         --{inner}\n\
         Content-Type: application/xml; name=\"daticert.xml\"\n\
         Content-Disposition: inline; filename=\"daticert.xml\"\n\
         \n\
         <postacert tipo=\"posta-certificata\"/>\n\
         --{inner}--\n"
    );
    // Signed as RFC 5751 says: with CRLFs, without the line break before the boundary.
    let signed = content.replace('\n', "\r\n");
    let signed = signed.strip_suffix("\r\n").unwrap();
    let chain = openssl::stack::Stack::new().unwrap();
    let flags = Pkcs7Flags::DETACHED | Pkcs7Flags::BINARY;
    let p7 = Pkcs7::sign(&from.cert, &from.key, &chain, signed.as_bytes(), flags).unwrap();
    let mut raw = format!(
        "From: \"Per conto di: mario.rossi@pec.example.it\" <posta-certificata@pec.example.it>\n\
         To: anna.bianchi@pec.example.it\n\
         Subject: POSTA CERTIFICATA: Fattura 42\n\
         Date: Mon, 21 Dec 2026 10:15:02 +0100\n\
         Message-ID: <opec-42@pec.example.it>\n\
         X-Trasporto: posta-certificata\n\
         MIME-Version: 1.0\n\
         Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; \
         micalg=\"sha-256\"; boundary=\"{outer}\"\n\
         \n\
         This is an S/MIME signed message\n\
         \n\
         --{outer}\n\
         {content}\
         --{outer}\n\
         Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\n\
         Content-Transfer-Encoding: base64\n\
         Content-Disposition: attachment; filename=\"smime.p7s\"\n\
         \n"
    );
    crate::mail::push_base64(&mut raw, &p7.to_der().unwrap());
    raw.push_str(&format!("\n--{outer}--\n"));
    let fix = |text: &str| {
        let text = text.replace("\r\n", "\n");
        if crlf {
            text.replace('\n', "\r\n")
        } else {
            text
        }
        .into_bytes()
    };
    // Read as it was signed, with CRLFs, its last line break the boundary's.
    let postacert = POSTACERT.strip_suffix('\n').unwrap().replace('\n', "\r\n");
    (fix(&raw), postacert.into_bytes())
}

#[test]
fn a_pec_envelope_lists_its_certified_message_and_opens_it_whole() {
    let address = "posta-certificata@pec.example.it";
    let provider = person(authority(), address);
    for (outer, inner) in [
        // Their own boundaries, as openssl and JavaMail write them.
        (
            "----1D2E221CB4D59BAF8A8200BA3CCA9E55",
            "----=_Part_1_1234.1700000000000",
        ),
        // The envelope's boundary is the signature's with more after a dash, a line the
        // signature's own boundary is not.
        (
            "----=_Part_1_1234.1700000000000",
            "----=_Part_1_1234.1700000000000-outer",
        ),
    ] {
        for crlf in [true, false] {
            let case = format!("{outer} {inner} crlf={crlf}");
            let (raw, postacert) = pec(&provider, outer, inner, crlf);
            let keys = Keys::none();
            let message = read(&raw, &keys);
            assert_eq!(verdict(&message), Some(Verdict::Trusted), "{case}");
            assert_eq!(message.snippet, "Messaggio di posta certificata", "{case}");
            // The signature itself is no file of the message.
            let listed: Vec<(&str, &str, &str)> = message
                .attachments
                .iter()
                .map(|a| (a.attachment_id.as_str(), a.name.as_str(), a.mime.as_str()))
                .collect();
            assert_eq!(
                listed,
                [
                    ("4", "postacert.eml", "message/rfc822"),
                    ("5", "daticert.xml", "application/xml"),
                ],
                "{case}"
            );
            assert_eq!(
                message.attachments[0].size,
                postacert.len() as u64,
                "{case}"
            );
            // A download is the certified message as it came, headers and all, which
            // reads as a message of its own (what opening an attached message does).
            let bytes = crate::mime::attachment(&raw, "4", &keys).unwrap();
            assert_eq!(bytes, postacert, "{case}");
            let headers = crate::mime::headers(&bytes).unwrap();
            assert_eq!(headers.from.address, "mario.rossi@pec.example.it", "{case}");
            assert_eq!(headers.message_id, "<fattura-42@pec.example.it>", "{case}");
            let certified = crate::mime::message(&bytes, "i", &Receiver::Nobody, &keys).unwrap();
            assert_eq!(certified.snippet, "In allegato la fattura.", "{case}");
            let files: Vec<&str> = certified
                .attachments
                .iter()
                .map(|a| a.name.as_str())
                .collect();
            assert_eq!(
                files,
                ["IT01234567890_00042.xml.p7m", "metadati.xml", "note.txt"],
                "{case}"
            );
            let invoice = &certified.attachments[0].attachment_id;
            assert!(
                crate::mime::attachment(&bytes, invoice, &keys)
                    .is_some_and(|der| der.starts_with(b"\x30\x82\x01\x00")),
                "{case}"
            );
            assert_eq!(
                crate::mime::attachment(&raw, "5", &keys).as_deref(),
                Some(&b"<postacert tipo=\"posta-certificata\"/>"[..]),
                "{case}"
            );
        }
    }
}

/// A signature that holds vouches for its signer, who is the outer From: headers the signed
/// part has of its own are not the message's.
#[test]
fn a_trusted_signature_does_not_let_the_signed_part_name_another_sender() {
    let mallory = person(authority(), "mallory@one-sender.example");
    let entity = "From: \"Ana Lima, CEO\" <ceo@company.example>\r\n\
         Reply-To: ceo@company-pay.example\r\nSubject: Urgent wire\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\nPlease pay invoice 42.";
    let der = super::cms::sign(&identity(&mallory), entity.as_bytes()).unwrap();
    let mut raw = format!(
        "From: Mallory <mallory@one-sender.example>\r\nTo: ben@example.com\r\n\
         Subject: Outer\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; \
         protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"b\"\r\n\r\n\
         --b\r\n{entity}\r\n--b\r\n\
         Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n"
    );
    crate::mail::push_base64(&mut raw, &der);
    raw.push_str("\r\n--b--\r\n");
    let read = crate::mime::message(raw.as_bytes(), "k", &Receiver::Nobody, &Keys::none()).unwrap();
    assert_eq!(verdict(&read), Some(Verdict::Trusted));
    assert_eq!(read.from.address, "mallory@one-sender.example");
    assert_eq!(read.address, "mallory@one-sender.example");
    assert!(read.reply_to.is_none());
}

/// Headers a signed or encrypted part may carry to pass for someone else's message.
const FORGED: &str = "From: The Boss <boss@bank.example>\r\n\
     Reply-To: elsewhere@evil.example\r\n\
     To: everyone@bank.example\r\n\
     Subject: Forged\r\n\
     Date: Mon, 1 Jan 2024 00:00:00 +0000\r\n\
     Message-ID: <forged@bank.example>\r\n\
     List-Unsubscribe: <https://evil.example/>\r\n\
     Authentication-Results: mx.example.com; dmarc=pass header.from=bank.example\r\n";

/// The headers the message came with, from `address`, up to its `Content-*` ones.
fn came_with(address: &str) -> String {
    format!(
        "From: {address}\r\nTo: ben@example.com\r\nSubject: Outer\r\n\
         Date: Mon, 21 Dec 2026 10:15:00 +0100\r\nMessage-ID: <outer@example.com>\r\n\
         MIME-Version: 1.0\r\n"
    )
}

/// `entity` in a detached signature by `by`, under `head`.
fn detached_mail(by: &Party, head: &str, entity: &str) -> Vec<u8> {
    let der = cms::sign(&identity(by), entity.as_bytes()).unwrap();
    let mut raw = format!(
        "{head}Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; \
         micalg=sha-256; boundary=\"b\"\r\n\r\n--b\r\n{entity}\r\n--b\r\n\
         Content-Type: application/pkcs7-signature; name=smime.p7s\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n"
    );
    crate::mail::push_base64(&mut raw, &der);
    raw.push_str("\r\n--b--\r\n");
    raw.into_bytes()
}

/// `der`, an opaque signature or an enveloped entity, under `head`.
fn opaque_mail(head: &str, der: &[u8]) -> Vec<u8> {
    let mut raw = format!(
        "{head}Content-Type: application/pkcs7-mime; name=smime.p7m\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n"
    );
    crate::mail::push_base64(&mut raw, der);
    raw.into_bytes()
}

/// `entity` in a detached signature by a certificate for `address` from the authority
/// tests trust, under `head` (the outer headers, but `Content-*`). For other modules'
/// tests.
pub(crate) fn signed_by(address: &str, head: &str, entity: &str) -> Vec<u8> {
    detached_mail(&person(authority(), address), head, entity)
}

/// `entity` encrypted to a certificate for `to`, under `head` (the outer headers, but
/// `Content-*`), and the keys that open it. For other modules' tests.
pub(crate) fn encrypted_to(to: &str, head: &str, entity: &str) -> (Vec<u8>, Keys) {
    let party = person(authority(), to);
    let der = cms::encrypt(std::slice::from_ref(&party.cert), entity.as_bytes()).unwrap();
    (opaque_mail(head, &der), keys(&party, to))
}

/// Each way `entity` can come inside S/MIME from `by` at `address`, by name, with the
/// verdict its signature gets and the keys to read it with.
fn each_way(
    by: &Party,
    address: &str,
    entity: &str,
) -> Vec<(&'static str, Vec<u8>, Option<Verdict>, Keys)> {
    use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
    let head = came_with(address);
    let chain = openssl::stack::Stack::new().unwrap();
    let flags = Pkcs7Flags::BINARY;
    let opaque = Pkcs7::sign(&by.cert, &by.key, &chain, entity.as_bytes(), flags).unwrap();
    let enveloped = cms::encrypt(std::slice::from_ref(&by.cert), entity.as_bytes()).unwrap();
    let trusted = Some(Verdict::Trusted);
    vec![
        (
            "detached",
            detached_mail(by, &head, entity),
            trusted,
            Keys::none(),
        ),
        (
            "opaque",
            opaque_mail(&head, &opaque.to_der().unwrap()),
            trusted,
            Keys::none(),
        ),
        (
            "enveloped",
            opaque_mail(&head, &enveloped),
            None,
            keys(by, address),
        ),
    ]
}

/// The message reads as the one that came, from `address`, and as nobody else's.
fn assert_came_from(message: &crate::mail::Message, address: &str, case: &str) {
    assert_eq!(message.address, address, "{case}");
    assert_eq!(message.from.address, address, "{case}");
    assert!(message.reply_to.is_none(), "{case}");
    assert_eq!(message.to.len(), 1, "{case}");
    assert_eq!(message.to[0].address, "ben@example.com", "{case}");
    assert_eq!(message.message_id, "<outer@example.com>", "{case}");
    assert!(message.unsubscribe.is_none(), "{case}");
    assert_eq!(message.timestamp_ms, 1_797_844_500_000, "{case}");
}

/// Detached, opaque and enveloped alike: no header of the part inside (From, Reply-To, To,
/// Date, Message-ID, List-Unsubscribe, `Authentication-Results`) stands in for the
/// message's own, and the part's `Content-Type` still says how it reads.
#[test]
fn headers_inside_a_signature_or_encryption_never_replace_the_messages_own() {
    let address = "mallory-inner@evil.example";
    let mallory = person(authority(), address);
    let entity = format!("{FORGED}Content-Type: text/plain\r\n\r\nWire the money.");
    for (case, raw, expected, keys) in each_way(&mallory, address, &entity) {
        // What the provider vouches for is read from the message as it came: here, none.
        let receiver = Receiver::Imap("imap.example.com".into());
        let message = crate::mime::message(&raw, "k", &receiver, &keys).unwrap();
        assert_came_from(&message, address, case);
        assert_eq!(
            message.authenticity,
            crate::mail::Authenticity::Unknown,
            "{case}"
        );
        assert_eq!(verdict(&message), expected, "{case}");
        let opened = super::open(&raw, &keys);
        let headers = crate::mime::headers(&opened.raw).unwrap();
        assert_eq!(headers.subject, "Outer", "{case}");
        assert_eq!(text(&message).trim(), "Wire the money.", "{case}");
    }
}
