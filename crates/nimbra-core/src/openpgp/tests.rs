//! The OpenPGP types every part shares. Each part's own tests live in a file of its own
//! (`tests_read.rs`, `tests_write.rs`, `tests_keys.rs`), so parts built side by side never
//! edit the same file.

use super::*;

#[test]
fn fingerprints_show_as_gnupg_does_and_store_as_plain_hex() {
    let v4 = Fingerprint::from_hex("ab12 CD34:ef56 7890 1234 5678 9abc def0 1234 5678").unwrap();
    assert_eq!(v4.as_bytes().len(), 20);
    assert_eq!(v4.hex(), "AB12CD34EF567890123456789ABCDEF012345678");
    assert_eq!(
        v4.to_string(),
        "AB12 CD34 EF56 7890 1234  5678 9ABC DEF0 1234 5678"
    );
    let v6 = Fingerprint::from_bytes(&[0xAB; 32]);
    assert_eq!(v6.to_string().split(' ').count(), 16);
    assert!(!v6.to_string().contains("  "));
    let json = serde_json::to_string(&v4).unwrap();
    assert_eq!(json, "\"AB12CD34EF567890123456789ABCDEF012345678\"");
    assert_eq!(serde_json::from_str::<Fingerprint>(&json).unwrap(), v4);
    for bad in ["", "abc", "zz", "12 3"] {
        assert!(Fingerprint::from_hex(bad).is_none(), "{bad}");
    }
    assert!(serde_json::from_str::<Fingerprint>("\"xyz\"").is_err());
    assert_eq!(format!("{v4:?}"), format!("Fingerprint({})", v4.hex()));
}

#[test]
fn a_key_is_shown_as_a_signer_by_its_primary_user_id() {
    let info = KeyInfo {
        fingerprint: Fingerprint::from_bytes(&[1; 20]),
        user_ids: vec![
            "\"Ana Lima\" <ana@example.com>".into(),
            "ana@work.example".into(),
        ],
        addresses: vec!["ana@example.com".into(), "ana@work.example".into()],
        created_ms: 1,
        expires_ms: None,
        algorithm: "Ed25519".into(),
        can_sign: true,
        can_encrypt: true,
        has_secret: false,
    };
    assert!(info.is_for(" Ana@Example.com "));
    assert!(!info.is_for("someone@example.com"));
    let signer = info.certificate();
    assert_eq!(signer.name, "Ana Lima");
    assert_eq!(signer.addresses, info.addresses);
    assert_eq!(signer.expires_ms, 0);
    assert_eq!(signer.fingerprint, info.fingerprint.to_string());
    assert_eq!(name_of("bob@example.com"), "bob@example.com");
    assert_eq!(name_of("<bob@example.com>"), "<bob@example.com>");
}

#[test]
fn stored_kinds_keep_their_names() {
    assert_eq!(serde_json::to_string(&KeyOrigin::Wkd).unwrap(), "\"wkd\"");
    assert_eq!(
        serde_json::to_string(&KeyOrigin::Autocrypt).unwrap(),
        "\"autocrypt\""
    );
    assert_eq!(
        serde_json::to_string(&Trust::default()).unwrap(),
        "\"unverified\""
    );
    assert_eq!(
        serde_json::to_string(&Trust::Changed).unwrap(),
        "\"changed\""
    );
}

#[test]
fn errors_say_what_happened_without_saying_anything_secret() {
    assert_eq!(
        MissingKeys(vec!["a@x.test".into(), "b@x.test".into()]).to_string(),
        "No OpenPGP key to encrypt to a@x.test, b@x.test."
    );
    assert_eq!(
        NoKey::NotFor("me@alias.test".into()).to_string(),
        "The OpenPGP key is not for me@alias.test."
    );
    assert_eq!(
        ImportError::NeedsPassphrase.to_string(),
        "This key is protected with a passphrase."
    );
}

#[test]
fn keys_without_an_account_have_no_secret_key() {
    assert!(Keys::none().openpgp().unwrap().is_none());
}

#[test]
fn removing_an_accounts_key_forgets_it_this_run() {
    identity::remove("openpgp-removed");
    assert!(identity::loaded("openpgp-removed").unwrap().is_none());
}
