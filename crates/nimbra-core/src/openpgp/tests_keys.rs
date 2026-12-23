//! Keys (agent K): import, generation, the book's trust rules, Autocrypt and WKD. The book
//! is one store for the whole test run, so each test uses addresses of its own (or the
//! fixtures' keys, which never change their fingerprint).

use super::super::engine_keys::{
    self, certified_by, generate_at, now_secs, parse_public, parse_secret, revoked, shape,
    user_signature_count, with_user_id,
};
use super::super::{
    ImportError, KeyOrigin, MissingKeys, Trust, autocrypt, book, export_backup, export_public,
    generate, import, info, remove, wkd,
};
use super::{forget_loaded, hold_refused, refresh};
use crate::fetching::serve::{Reply, Server};
use crate::protection::{Keys, Protection, Scheme};

const ALICE_SECRET: &[u8] =
    include_bytes!("../../testdata/openpgp/keys/alice.secret.TEST-ONLY.asc");
const ALICE_PUBLIC: &[u8] = include_bytes!("../../testdata/openpgp/keys/alice.public.asc");
const ALICE_BINARY: &[u8] = include_bytes!("../../testdata/openpgp/keys/alice.public.gpg");
const BOB_SECRET: &[u8] = include_bytes!("../../testdata/openpgp/keys/bob.secret.TEST-ONLY.asc");
const BOB_PUBLIC: &[u8] = include_bytes!("../../testdata/openpgp/keys/bob.public.asc");
const BOB_BINARY: &[u8] = include_bytes!("../../testdata/openpgp/keys/bob.public.gpg");
const CAROL_SECRET: &[u8] =
    include_bytes!("../../testdata/openpgp/keys/carol.secret.TEST-ONLY.asc");
const CAROL_PUBLIC: &[u8] = include_bytes!("../../testdata/openpgp/keys/carol.public.asc");
const CAROL_BINARY: &[u8] = include_bytes!("../../testdata/openpgp/keys/carol.public.gpg");
const MALLORY_SECRET: &[u8] =
    include_bytes!("../../testdata/openpgp/keys/mallory.secret.TEST-ONLY.asc");
const AUTOCRYPT_EML: &[u8] = include_bytes!("../../testdata/openpgp/messages/autocrypt.eml");
const ATTACHED_EML: &[u8] = include_bytes!("../../testdata/openpgp/messages/attached-key.eml");

const DAY: u32 = 24 * 60 * 60;

/// A fresh key for `address`, made `days_ago`, never expiring.
fn key_for(address: &str, days_ago: u32) -> engine_keys::SecretKey {
    generate_at("Test", address, now_secs() - days_ago * DAY, None).unwrap()
}

fn armored(key: &engine_keys::SecretKey) -> Vec<u8> {
    engine_keys::export_public(&key.public())
        .unwrap()
        .into_bytes()
}

fn trust_of(key: &engine_keys::SecretKey) -> Option<Trust> {
    book::list()
        .into_iter()
        .find(|known| known.info.fingerprint == key.fingerprint())
        .map(|known| known.trust)
}

/// The `Autocrypt` header's value in a message, unfolded.
fn autocrypt_value(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let start = text.find("Autocrypt:").unwrap() + "Autocrypt:".len();
    let mut value = String::new();
    for (at, line) in text[start..].split("\r\n").enumerate() {
        if at > 0 && !line.starts_with([' ', '\t']) {
            break;
        }
        value.push_str(line.trim());
    }
    value
}

// --- Reading keys.

#[test]
fn a_secret_key_without_a_passphrase_imports_as_it_is() {
    let alice = parse_secret(ALICE_SECRET, None).unwrap();
    let info = engine_keys::secret_info(&alice);
    assert_eq!(info.user_ids, vec!["Alice Example <alice@example.org>"]);
    assert_eq!(info.addresses, vec!["alice@example.org"]);
    assert_eq!(info.algorithm, "Ed25519");
    assert!(info.can_sign && info.can_encrypt && info.has_secret);
    assert_eq!(info.expires_ms, None);
    assert!(info.created_ms > 1_700_000_000_000);
    // A passphrase given for a key without one changes nothing.
    let again = parse_secret(ALICE_SECRET, Some("unused")).unwrap();
    assert_eq!(again.fingerprint(), alice.fingerprint());
    // Its public half is the published key.
    let public = &parse_public(ALICE_PUBLIC).unwrap()[0];
    assert_eq!(public.fingerprint(), alice.fingerprint());
    assert!(!engine_keys::public_info(public).has_secret);
    // Debug shows the fingerprint alone.
    assert_eq!(
        format!("{alice:?}"),
        format!("SecretKey({:?})", alice.fingerprint().hex())
    );
}

#[test]
fn a_passphrase_is_asked_for_once_and_must_unlock_the_key() {
    assert_eq!(
        parse_secret(BOB_SECRET, None).err(),
        Some(ImportError::NeedsPassphrase)
    );
    assert_eq!(
        parse_secret(BOB_SECRET, Some("")).err(),
        Some(ImportError::NeedsPassphrase)
    );
    assert_eq!(
        parse_secret(BOB_SECRET, Some("wrong")).err(),
        Some(ImportError::WrongPassphrase)
    );
    let bob = parse_secret(BOB_SECRET, Some("test-passphrase-bob")).unwrap();
    assert!(engine_keys::secret_info(&bob).is_for("bob@example.net"));
    // Unlocked for good: kept and read back without the passphrase.
    let kept = engine_keys::to_keychain(&bob).unwrap();
    assert!(kept.contains("PGP PRIVATE KEY BLOCK"));
    let back = engine_keys::from_keychain(&kept).unwrap();
    assert_eq!(back.fingerprint(), bob.fingerprint());
    assert_eq!(
        parse_secret(kept.as_bytes(), None).unwrap().fingerprint(),
        bob.fingerprint()
    );
}

#[test]
fn an_rsa_key_reads_with_its_size() {
    let carol = parse_secret(CAROL_SECRET, None).unwrap();
    let info = engine_keys::secret_info(&carol);
    assert_eq!(info.algorithm, "RSA 3072");
    assert!(info.can_sign && info.can_encrypt);
    assert!(info.is_for("Carol@Example.org"));
}

#[test]
fn what_is_not_a_secret_key_says_why() {
    assert_eq!(
        parse_secret(ALICE_PUBLIC, None).err(),
        Some(ImportError::NoSecretKey)
    );
    assert_eq!(
        parse_secret(b"hello", None).err(),
        Some(ImportError::Unreadable)
    );
    assert_eq!(parse_secret(b"", None).err(), Some(ImportError::Unreadable));
    let mut huge = ALICE_SECRET.to_vec();
    huge.resize(super::super::MAX_KEY_BYTES + 1, b'\n');
    assert_eq!(
        parse_secret(&huge, None).err(),
        Some(ImportError::Unreadable)
    );
    assert_eq!(
        parse_public(b"garbage").err(),
        Some(ImportError::Unreadable)
    );
}

#[test]
fn public_keys_read_one_or_many_armored_or_binary() {
    let alice = parse_public(ALICE_PUBLIC).unwrap();
    assert_eq!(alice.len(), 1);
    let binary = parse_public(ALICE_BINARY).unwrap();
    assert_eq!(binary[0].fingerprint(), alice[0].fingerprint());
    // Several armored blocks pasted together, with text around them.
    let mut pasted = b"Here are our keys:\n\n".to_vec();
    for key in [ALICE_PUBLIC, BOB_PUBLIC, CAROL_PUBLIC] {
        pasted.extend_from_slice(key);
        pasted.extend_from_slice(b"\n");
    }
    assert_eq!(parse_public(&pasted).unwrap().len(), 3);
    // Binary keys one after the other, as `gpg --export` writes them.
    let concatenated = [ALICE_BINARY, BOB_BINARY, CAROL_BINARY].concat();
    let keys = parse_public(&concatenated).unwrap();
    let addresses: Vec<String> = keys
        .iter()
        .flat_map(|key| engine_keys::public_info(key).addresses)
        .collect();
    assert_eq!(
        addresses,
        vec!["alice@example.org", "bob@example.net", "carol@example.org"]
    );
    // A secret key's public half counts.
    assert_eq!(
        parse_public(ALICE_SECRET).unwrap()[0].fingerprint(),
        alice[0].fingerprint()
    );
}

#[test]
fn third_party_certifications_are_left_out_not_refused() {
    let mallory = parse_secret(MALLORY_SECRET, None).unwrap();
    let alice = &parse_public(ALICE_PUBLIC).unwrap()[0];
    let certified = certified_by(alice, &mallory).unwrap();
    assert_eq!(user_signature_count(&certified), 2);
    let read =
        &parse_public(engine_keys::export_public(&certified).unwrap().as_bytes()).unwrap()[0];
    assert_eq!(read.fingerprint(), alice.fingerprint());
    assert_eq!(user_signature_count(read), 1);
}

#[test]
fn expired_and_revoked_keys_can_do_nothing() {
    let expired = generate_at(
        "Old",
        "old-k@example.test",
        now_secs() - 400 * DAY,
        Some(DAY),
    )
    .unwrap();
    let info = engine_keys::secret_info(&expired);
    assert!(!info.can_sign && !info.can_encrypt);
    assert!(info.expires_ms.unwrap() < i64::from(now_secs()) * 1000);
    let backup = engine_keys::export_secret(&expired, None).unwrap();
    assert_eq!(
        import(
            "openpgp-expired",
            &["old-k@example.test"],
            backup.as_bytes(),
            None
        ),
        Err(ImportError::Unusable)
    );

    let fresh = key_for("revoked-k@example.test", 1);
    let revoked = revoked(&fresh).unwrap();
    let info = engine_keys::secret_info(&revoked);
    assert!(!info.can_sign && !info.can_encrypt);
    let backup = engine_keys::export_secret(&revoked, None).unwrap();
    assert_eq!(
        import(
            "openpgp-revoked",
            &["revoked-k@example.test"],
            backup.as_bytes(),
            None
        ),
        Err(ImportError::Unusable)
    );
    // Not taken into the book as a new key either.
    assert_eq!(
        book::add(&armored(&revoked), KeyOrigin::Imported).err(),
        Some(ImportError::Unusable)
    );
}

// --- The account's own key.

#[test]
fn an_imported_key_is_kept_in_the_keychain_and_read_back() {
    let account = "openpgp-import-alice";
    assert_eq!(
        import(account, &["someone@example.org"], ALICE_SECRET, None),
        Err(ImportError::NotForAddress)
    );
    assert_eq!(info(account).unwrap(), None);
    let imported = import(
        account,
        &["me@other.test", "ALICE@example.org"],
        ALICE_SECRET,
        None,
    )
    .unwrap();
    assert!(imported.has_secret);
    assert_eq!(info(account).unwrap(), Some(imported.clone()));
    // Read back from the keychain, as on the next run.
    forget_loaded(account);
    assert_eq!(info(account).unwrap(), Some(imported.clone()));
    // Its public half is in the book, verified.
    let own = book::get("alice@example.org").unwrap();
    assert_eq!(own.info.fingerprint, imported.fingerprint);
    assert_eq!(own.trust, Trust::Verified);
    let public = export_public(account).unwrap().unwrap();
    assert!(public.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    assert_eq!(
        parse_public(public.as_bytes()).unwrap()[0].fingerprint(),
        imported.fingerprint
    );

    remove(account);
    assert_eq!(info(account).unwrap(), None);
    forget_loaded(account);
    assert_eq!(info(account).unwrap(), None);
    assert_eq!(export_public(account).unwrap(), None);
    assert_eq!(export_backup(account, None).unwrap(), None);
}

#[test]
fn a_key_made_here_exports_and_imports_again() {
    let account = "openpgp-generate";
    let made = generate(account, "Ana <Lima>\n", "ana-gen@example.test").unwrap();
    assert_eq!(made.user_ids, vec!["Ana Lima <ana-gen@example.test>"]);
    assert_eq!(made.algorithm, "Ed25519");
    assert!(made.can_sign && made.can_encrypt && made.has_secret);
    // It never expires: nothing renews it.
    assert_eq!(made.expires_ms, None);

    let public = export_public(account).unwrap().unwrap();
    let read = &parse_public(public.as_bytes()).unwrap()[0];
    assert_eq!(engine_keys::public_info(read).expires_ms, made.expires_ms);
    assert_eq!(shape(read), (1, 1));

    // A backup locked with a passphrase asks for it, like any other key.
    let locked = export_backup(account, Some("backup words"))
        .unwrap()
        .unwrap();
    assert_eq!(
        parse_secret(locked.as_bytes(), None).err(),
        Some(ImportError::NeedsPassphrase)
    );
    let other = "openpgp-generate-restored";
    assert_eq!(
        import(
            other,
            &["ana-gen@example.test"],
            locked.as_bytes(),
            Some("backup words")
        )
        .unwrap()
        .fingerprint,
        made.fingerprint
    );
    // One without a passphrase imports as it is.
    let open = export_backup(account, None).unwrap().unwrap();
    assert_eq!(
        parse_secret(open.as_bytes(), None).unwrap().fingerprint(),
        made.fingerprint
    );
    assert!(generate(account, "Ana", "not an address").is_err());
    remove(account);
    remove(other);
}

// --- The book.

#[test]
fn the_first_key_seen_is_used_and_a_newer_autocrypt_key_replaces_it() {
    let address = "tofu@book.test";
    let first = key_for(address, 3);
    autocrypt::learn(address, &header(&first, address), 1_000);
    assert_eq!(trust_of(&first), Some(Trust::Unverified));
    assert_eq!(
        book::get(address).unwrap().info.fingerprint,
        first.fingerprint()
    );
    assert_eq!(book::get(address).unwrap().origin, KeyOrigin::Autocrypt);

    // A newer header with another key: key rollover, nothing pinned the first one.
    let second = key_for(address, 2);
    autocrypt::learn(address, &header(&second, address), 2_000);
    assert_eq!(trust_of(&second), Some(Trust::Unverified));
    assert_eq!(
        book::get(address).unwrap().info.fingerprint,
        second.fingerprint()
    );

    // An older header is ignored.
    let stale = key_for(address, 1);
    autocrypt::learn(address, &header(&stale, address), 1_500);
    assert_eq!(trust_of(&stale), None);

    // Verified, it holds: a different key now comes in as a change, kept but not used.
    book::mark_verified(&second.fingerprint()).unwrap();
    let other = key_for(address, 0);
    book::add(&armored(&other), KeyOrigin::Wkd).unwrap();
    assert_eq!(trust_of(&other), Some(Trust::Changed));
    assert_eq!(
        book::get(address).unwrap().info.fingerprint,
        second.fingerprint()
    );
    let keys = book::keys_for(&[address.to_string()]).unwrap();
    assert_eq!(keys[0].fingerprint(), second.fingerprint());
    assert!(book::missing_keys(&[address.to_string()]).is_empty());
    // Every key still checks signatures.
    assert_eq!(book::snapshot().keys_of(address).len(), 3);
    // Autocrypt never overrides it either, however new the header.
    let later = key_for(address, 0);
    autocrypt::learn(address, &header(&later, address), i64::MAX);
    assert_eq!(trust_of(&later), Some(Trust::Changed));
    assert_eq!(
        book::get(address).unwrap().info.fingerprint,
        second.fingerprint()
    );

    // The user's word: the changed key verified wins (newer), or removed goes.
    book::mark_verified(&other.fingerprint()).unwrap();
    assert_eq!(
        book::get(address).unwrap().info.fingerprint,
        other.fingerprint()
    );
    book::remove(&other.fingerprint());
    assert_eq!(trust_of(&other), None);
    assert_eq!(
        book::get(address).unwrap().info.fingerprint,
        second.fingerprint()
    );
    assert!(book::mark_verified(&other.fingerprint()).is_err());
}

#[test]
fn a_key_once_encrypted_to_is_not_swapped_for_another() {
    let address = "used@book.test";
    let first = key_for(address, 2);
    book::add(&armored(&first), KeyOrigin::Attached).unwrap();
    assert_eq!(trust_of(&first), Some(Trust::Unverified));
    book::keys_for(&[address.into()]).unwrap();
    let second = key_for(address, 1);
    autocrypt::learn(address, &header(&second, address), i64::MAX);
    assert_eq!(trust_of(&second), Some(Trust::Changed));
    assert_eq!(
        book::get(address).unwrap().info.fingerprint,
        first.fingerprint()
    );
}

#[test]
fn a_key_the_user_imports_is_verified_and_used() {
    let address = "imported@book.test";
    let old = key_for(address, 2);
    book::add(&armored(&old), KeyOrigin::Imported).unwrap();
    assert_eq!(trust_of(&old), Some(Trust::Verified));
    let new = key_for(address, 1);
    let added = book::add(&armored(&new), KeyOrigin::Imported).unwrap();
    assert_eq!(added[0].fingerprint, new.fingerprint());
    assert_eq!(trust_of(&new), Some(Trust::Verified));
    assert_eq!(
        book::get(address).unwrap().info.fingerprint,
        new.fingerprint()
    );
}

#[test]
fn a_revoked_key_does_not_hold_a_new_one_back() {
    let address = "revoked@book.test";
    let old = key_for(address, 2);
    book::add(&armored(&old), KeyOrigin::Imported).unwrap();
    // The revocation reaches the book (the same key, merged with what it had).
    let revocation = engine_keys::export_public(&revoked(&old).unwrap().public()).unwrap();
    book::add(revocation.as_bytes(), KeyOrigin::Wkd).unwrap();
    assert_eq!(
        book::missing_keys(&[address.into()]),
        vec![address.to_string()]
    );
    let stale = engine_keys::export_public(&old.public()).unwrap();
    book::add(stale.as_bytes(), KeyOrigin::Autocrypt).unwrap();
    assert!(!book::get(address).is_some_and(|k| k.info.fingerprint == old.fingerprint()));
    let new = key_for(address, 1);
    autocrypt::learn(address, &header(&new, address), 5_000);
    assert_eq!(trust_of(&new), Some(Trust::Unverified));
    assert_eq!(
        book::get(address).unwrap().info.fingerprint,
        new.fingerprint()
    );
}

#[test]
fn recipients_without_a_key_are_named() {
    let known = "known@book.test".to_string();
    book::add(&armored(&key_for(&known, 1)), KeyOrigin::Manual).unwrap();
    let unknown = "Nobody@Book.test".to_string();
    assert_eq!(
        book::missing_keys(&[known.clone(), unknown.clone()]),
        vec!["nobody@book.test"]
    );
    assert_eq!(
        book::keys_for(&[known, unknown]).err(),
        Some(MissingKeys(vec!["nobody@book.test".into()]))
    );
    assert!(book::get("nobody@book.test").is_none());
    // A key without the address in a User ID is not taken.
    assert_eq!(
        book::add(b"not a key", KeyOrigin::Manual).err(),
        Some(ImportError::Unreadable)
    );
}

#[test]
fn a_key_attached_to_a_message_is_added_only_when_asked() {
    let text = String::from_utf8_lossy(ATTACHED_EML);
    let start = text.find("-----BEGIN PGP PUBLIC KEY BLOCK-----").unwrap();
    let end = text.find("-----END PGP PUBLIC KEY BLOCK-----").unwrap() + 34;
    let added = autocrypt::add_attached(text[start..end].as_bytes()).unwrap();
    assert_eq!(added[0].addresses, vec!["carol@example.org"]);
    assert_eq!(added[0].algorithm, "RSA 3072");
    let known = book::get("carol@example.org").unwrap();
    assert_eq!(known.info.fingerprint, added[0].fingerprint);
}

// --- Autocrypt.

/// An `Autocrypt` header value for `key`, as another client would send it.
fn header(key: &engine_keys::SecretKey, address: &str) -> String {
    use base64::Engine as _;
    let keydata = engine_keys::minimal(&key.public(), address).unwrap();
    format!(
        "addr={address}; keydata={}",
        base64::engine::general_purpose::STANDARD.encode(keydata)
    )
}

#[test]
fn the_fixtures_autocrypt_header_reads_and_teaches_alices_key() {
    let value = autocrypt_value(AUTOCRYPT_EML);
    let parsed = autocrypt::parse(&value).unwrap();
    assert_eq!(parsed.addr, "alice@example.org");
    assert!(parsed.prefer_mutual);
    assert_eq!(parsed.keydata.len(), 414);
    let key = &parse_public(&parsed.keydata).unwrap()[0];
    assert_eq!(shape(key), (1, 1));
    let alice = &parse_public(ALICE_PUBLIC).unwrap()[0];
    assert_eq!(key.fingerprint(), alice.fingerprint());
    // Our own minimal form of alice's key is the same size.
    assert_eq!(
        engine_keys::minimal(alice, "alice@example.org")
            .unwrap()
            .len(),
        414
    );

    // Learned for an account with a key; never for one without.
    let account_key = key_for("reader@autocrypt.test", 1);
    autocrypt::learn_from(
        AUTOCRYPT_EML,
        &Keys::holding_openpgp(account_key, "reader@autocrypt.test"),
    );
    let known = book::get("alice@example.org").unwrap();
    assert_eq!(known.info.fingerprint, alice.fingerprint());
}

#[test]
fn autocrypt_is_learned_only_by_accounts_with_a_key_and_from_its_sender() {
    let address = "sender@autocrypt.test";
    let key = key_for(address, 1);
    let message = format!(
        "From: Sender <{address}>\r\nTo: me@autocrypt.test\r\nDate: Tue, 22 Dec 2026 13:05:00 +0100\r\nAutocrypt: {}\r\nSubject: hi\r\n\r\nbody\r\n",
        header(&key, address)
    );
    autocrypt::learn_from(message.as_bytes(), &Keys::none());
    assert_eq!(trust_of(&key), None);
    // Two From headers, or two Autocrypt headers: none.
    let reader = Keys::holding_openpgp(key_for("me@autocrypt.test", 1), "me@autocrypt.test");
    let doubled = message.replacen("To:", &format!("From: {address}\r\nTo:"), 1);
    autocrypt::learn_from(doubled.as_bytes(), &reader);
    let twice = message.replacen(
        "Subject:",
        &format!("Autocrypt: {}\r\nSubject:", header(&key, address)),
        1,
    );
    autocrypt::learn_from(twice.as_bytes(), &reader);
    assert_eq!(trust_of(&key), None);
    // A header for someone else than the sender: none.
    autocrypt::learn("other@autocrypt.test", &header(&key, address), 1);
    assert_eq!(trust_of(&key), None);
    autocrypt::learn_from(message.as_bytes(), &reader);
    assert_eq!(trust_of(&key), Some(Trust::Unverified));
}

#[test]
fn autocrypt_headers_with_unknown_critical_attributes_are_ignored() {
    let value = autocrypt_value(AUTOCRYPT_EML);
    assert!(autocrypt::parse(&format!("{value}; _extra=1")).is_some());
    assert!(autocrypt::parse(&format!("{value}; extra=1")).is_none());
    assert!(autocrypt::parse(&format!("addr=a@b.test; {value}")).is_none());
    assert!(autocrypt::parse("addr=a@b.test").is_none());
    assert!(autocrypt::parse("addr=a@b.test; keydata=!!!").is_none());
    assert!(
        !autocrypt::parse(&value.replace("prefer-encrypt=mutual; ", ""))
            .unwrap()
            .prefer_mutual
    );
}

#[test]
fn the_header_goes_only_on_protected_mail_from_an_account_with_a_key() {
    let address = "writer@autocrypt.test";
    let key = key_for(address, 1);
    let keys = Keys::holding_openpgp(key.clone(), address);
    let pgp = |sign, encrypt| Protection {
        sign,
        encrypt,
        scheme: Scheme::OpenPgp,
    };
    assert_eq!(
        autocrypt::outgoing(Protection::default(), &keys, address, false),
        None
    );
    assert_eq!(
        autocrypt::outgoing(pgp(false, false), &keys, address, false),
        None
    );
    assert_eq!(
        autocrypt::outgoing(pgp(true, false), &keys, address, true),
        None
    );
    let smime = Protection {
        sign: true,
        ..Protection::default()
    };
    assert_eq!(autocrypt::outgoing(smime, &keys, address, false), None);
    assert_eq!(
        autocrypt::outgoing(pgp(true, false), &Keys::none(), address, false),
        None
    );
    // Not for an address the key is not for.
    assert_eq!(
        autocrypt::outgoing(pgp(true, false), &keys, "alias@autocrypt.test", false),
        None
    );

    let value =
        autocrypt::outgoing(pgp(true, true), &keys, "Writer@Autocrypt.test", false).unwrap();
    assert!(value.starts_with("addr=writer@autocrypt.test; keydata=\r\n "));
    assert!(!value.contains("prefer-encrypt"));
    let line = format!("Autocrypt: {value}");
    assert!(line.split("\r\n").all(|l| l.len() <= 78));
    let parsed = autocrypt::parse(&value.replace("\r\n", "")).unwrap();
    let sent = &parse_public(&parsed.keydata).unwrap()[0];
    assert_eq!(sent.fingerprint(), key.fingerprint());
    assert_eq!(shape(sent), (1, 1));
    assert!(engine_keys::public_info(sent).can_encrypt);
}

#[test]
fn an_accounts_header_names_its_key() {
    let account = "openpgp-autocrypt-header";
    assert_eq!(autocrypt::header_for(account), None);
    generate(account, "Header", "header@autocrypt.test").unwrap();
    let value = autocrypt::header_for(account).unwrap();
    assert!(value.starts_with("addr=header@autocrypt.test; keydata="));
    remove(account);
    assert_eq!(autocrypt::header_for(account), None);
}

// --- WKD.

#[test]
fn wkd_hashes_the_lowercase_local_part() {
    // draft-koch-openpgp-webkey-service, section 3.1.
    assert_eq!(wkd::hashed("Joe.Doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
    assert_eq!(wkd::hashed("joe.doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
}

#[test]
fn wkd_asks_the_advanced_then_the_direct_method_and_keeps_only_the_addresss_keys() {
    let server = Server::start(&["openpgpkey.example.org", "example.net"]);
    let alice_hash = wkd::hashed("alice");
    server.reply(
        &format!(
            "openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/{alice_hash}?l=Alice"
        ),
        Reply::ok(ALICE_BINARY),
    );
    let found = wkd::lookup("Alice@Example.ORG").unwrap().unwrap();
    let keys = parse_public(&found).unwrap();
    assert_eq!(keys.len(), 1);
    assert!(engine_keys::public_info(&keys[0]).is_for("alice@example.org"));
    assert_eq!(server.asked().len(), 1);

    // No openpgpkey subdomain: the domain itself.
    let bob_hash = wkd::hashed("bob");
    server.reply(
        &format!("example.net/.well-known/openpgpkey/hu/{bob_hash}?l=bob"),
        Reply::ok(BOB_BINARY),
    );
    let found = wkd::lookup("bob@example.net").unwrap().unwrap();
    assert!(engine_keys::public_info(&parse_public(&found).unwrap()[0]).is_for("bob@example.net"));

    // Someone else's key at an address's place is not taken.
    let carol_hash = wkd::hashed("carol");
    server.reply(
        &format!("example.net/.well-known/openpgpkey/hu/{carol_hash}?l=carol"),
        Reply::ok(ALICE_BINARY),
    );
    assert_eq!(wkd::lookup("carol@example.net").unwrap(), None);
    // Nothing published.
    assert_eq!(wkd::lookup("dave@example.net").unwrap(), None);
    // Too large is nothing.
    let erin_hash = wkd::hashed("erin");
    server.reply(
        &format!("example.net/.well-known/openpgpkey/hu/{erin_hash}?l=erin"),
        Reply::ok(vec![0u8; super::super::MAX_KEY_BYTES + 1]),
    );
    assert_eq!(wkd::lookup("erin@example.net").unwrap(), None);
    // Not an address WKD can ask for: nothing asked.
    let asked = server.requests();
    assert_eq!(wkd::lookup("no-at-sign").unwrap(), None);
    assert_eq!(wkd::lookup("x@local host.test").unwrap(), None);
    assert_eq!(server.requests(), asked);
}

#[test]
fn wkd_runs_only_for_an_account_with_a_key_and_a_recipient_without_one() {
    let server = Server::start(&["openpgpkey.wkd-discover.test"]);
    let hash = wkd::hashed("friend");
    let friend = key_for("friend@wkd-discover.test", 1);
    server.reply(
        &format!("openpgpkey.wkd-discover.test/.well-known/openpgpkey/wkd-discover.test/hu/{hash}?l=friend"),
        Reply::ok(engine_keys::to_binary(&friend.public()).unwrap()),
    );
    let account = "openpgp-wkd-discover";
    remove(account);
    assert_eq!(
        wkd::discover(account, "friend@wkd-discover.test").unwrap(),
        None
    );
    assert_eq!(server.requests(), 0);

    generate(account, "Me", "me@wkd-discover.test").unwrap();
    let found = wkd::discover(account, "friend@wkd-discover.test")
        .unwrap()
        .unwrap();
    assert_eq!(found.fingerprint, friend.fingerprint());
    let known = book::get("friend@wkd-discover.test").unwrap();
    assert_eq!(
        (known.origin, known.trust),
        (KeyOrigin::Wkd, Trust::Unverified)
    );
    // Known now: not asked again.
    assert_eq!(
        wkd::discover(account, "friend@wkd-discover.test").unwrap(),
        None
    );
    assert_eq!(server.requests(), 1);
    remove(account);
}

#[test]
fn the_key_server_is_asked_by_address() {
    let server = Server::start(&["keys.openpgp.org"]);
    server.reply(
        "/vks/v1/by-email/carol%40example.org",
        Reply::ok(CAROL_PUBLIC),
    );
    let found = wkd::search_keyserver("carol@example.org").unwrap().unwrap();
    assert!(found.is_for("carol@example.org"));
    assert_eq!(
        server.asked(),
        vec!["keys.openpgp.org/vks/v1/by-email/carol%40example.org"]
    );
    assert_eq!(wkd::search_keyserver("nobody@example.org").unwrap(), None);
}

// --- Review fixes: key substitution, quiet Autocrypt, the keychain refusing.

/// An `Autocrypt` header value carrying all of `key` (every User ID), as a forger sends it.
fn full_header(key: &engine_keys::SecretKey, address: &str) -> String {
    use base64::Engine as _;
    let keydata = engine_keys::to_binary(&key.public()).unwrap();
    format!(
        "addr={address}; keydata={}",
        base64::engine::general_purpose::STANDARD.encode(keydata)
    )
}

#[test]
fn a_key_learned_for_one_address_is_never_filed_under_another() {
    let mallory = with_user_id(&key_for("mallory@evil.test", 1), "Boss <boss@corp.test>").unwrap();
    assert_eq!(engine_keys::secret_info(&mallory).addresses.len(), 2);
    // Autocrypt from mallory (From matches addr): filed under mallory alone.
    autocrypt::learn(
        "mallory@evil.test",
        &full_header(&mallory, "mallory@evil.test"),
        1_000,
    );
    let known = book::get("mallory@evil.test").unwrap();
    assert_eq!(known.info.fingerprint, mallory.fingerprint());
    assert_eq!(known.info.addresses, vec!["mallory@evil.test"]);
    assert!(book::get("boss@corp.test").is_none());
    assert!(book::snapshot().keys_of("boss@corp.test").is_empty());
    assert_eq!(
        book::missing_keys(&["boss@corp.test".into()]),
        vec!["boss@corp.test"]
    );
    // Nor when the same key comes again from WKD or a key server for mallory.
    let bytes = engine_keys::to_binary(&mallory.public()).unwrap();
    book::add_for(&bytes, KeyOrigin::Wkd, "mallory@evil.test").unwrap();
    assert!(book::snapshot().keys_of("boss@corp.test").is_empty());
    // A header for boss's address from mallory's mail is not taken at all.
    autocrypt::learn(
        "mallory@evil.test",
        &full_header(&mallory, "boss@corp.test"),
        2_000,
    );
    assert!(book::get("boss@corp.test").is_none());

    // A key the user imports is filed under every address it has.
    let both = with_user_id(&key_for("ana@two.test", 1), "Ana <ana@other.test>").unwrap();
    book::add(&armored(&both), KeyOrigin::Imported).unwrap();
    assert_eq!(
        book::get("ana@other.test").unwrap().info.fingerprint,
        both.fingerprint()
    );
    assert_eq!(book::get("ana@two.test").unwrap().info.addresses.len(), 2);
}

#[test]
fn the_same_autocrypt_header_again_writes_nothing() {
    let address = "repeat@autocrypt.test";
    let key = key_for(address, 1);
    let value = header(&key, address);
    autocrypt::learn(address, &value, 1_000);
    let first = book::last_seen_ms(&key.fingerprint()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    for _ in 0..3 {
        autocrypt::learn(address, &value, 1_000);
        autocrypt::learn(address, &value, 1_000 + 60_000);
    }
    assert_eq!(book::last_seen_ms(&key.fingerprint()), Some(first));
    // Another `prefer-encrypt` is a change, and is written.
    autocrypt::learn(address, &format!("{value}; prefer-encrypt=mutual"), 1_000);
    assert!(book::last_seen_ms(&key.fingerprint()).unwrap() > first);
}

#[test]
fn a_keychain_that_refused_is_not_asked_again_until_told() {
    let account = "openpgp-refused";
    hold_refused(account);
    assert!(info(account).is_err());
    assert_eq!(autocrypt::header_for(account), None);
    // Told to try again: the (in-memory) keychain answers, with no key.
    refresh(account);
    assert_eq!(info(account).unwrap(), None);
    // An import replaces a refusal at once.
    hold_refused(account);
    import(account, &["alice@example.org"], ALICE_SECRET, None).unwrap();
    assert!(info(account).unwrap().is_some());
    remove(account);
}
