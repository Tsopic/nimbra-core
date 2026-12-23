//! `Engine`: OpenPGP, as the Mac does it (`nimbra_core::openpgp`): the account's own key,
//! made here or imported, and the key book of other people's public keys, by address,
//! which mail is encrypted to and signatures are checked against.
//!
//! - The account's secret key is kept in the app's Keychain (`SecretStore`, service
//!   `nimbra`, item `openpgp-{account}`, armored and unlocked, a few KB), never in a file;
//!   the passphrase it was imported with is never kept. It leaves the engine only through
//!   `export_openpgp_backup`, which the user asks for.
//! - The key book is one encrypted store for every account (its key in the Keychain too),
//!   made the first time a key is kept. Keys come from the user, Autocrypt headers (only
//!   for accounts with a key), the recipient's own domain (WKD) while composing, a key
//!   server on request, or a key attached to a message the user adds.
//! - Nothing here goes to the network but `discover_openpgp_key` (the address's own
//!   domain), `search_openpgp_keyserver` (keys.openpgp.org, only when the user asks: the
//!   server learns whom they are writing to) and `add_attached_openpgp_key` (the
//!   attachment, from the account's server).

use nimbra_core::openpgp::{self, Fingerprint};

use crate::engine::Engine;
use crate::error::{NimbraError, Result};
use crate::types::OutgoingFile;

/// A key, as the user is shown it: the account's own, or one in the key book.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct OpenPgpKey {
    /// The primary key's fingerprint, uppercase hex in groups of four, as GnuPG and
    /// Thunderbird show it. Pass it back as it is to the methods that take one.
    pub fingerprint: String,
    /// The User IDs, as written ("Ana Lima <ana@example.com>"), primary first.
    pub user_ids: Vec<String>,
    /// The addresses in them, lowercase (in the key book: the ones it is filed under).
    pub addresses: Vec<String>,
    /// When it was made, in ms since 1970.
    pub created_ms: i64,
    /// When it expires, in ms since 1970; `None` when it never does.
    pub expires_ms: Option<i64>,
    /// Its primary key's algorithm, as shown ("Ed25519", "RSA 4096").
    pub algorithm: String,
    /// It (or a subkey) can sign now.
    pub can_sign: bool,
    /// It (or a subkey) can be encrypted to now.
    pub can_encrypt: bool,
    /// The secret key is on this device (only the account's own).
    pub has_secret: bool,
}

impl From<&openpgp::KeyInfo> for OpenPgpKey {
    fn from(info: &openpgp::KeyInfo) -> Self {
        OpenPgpKey {
            fingerprint: info.fingerprint.to_string(),
            user_ids: info.user_ids.clone(),
            addresses: info.addresses.clone(),
            created_ms: info.created_ms,
            expires_ms: info.expires_ms,
            algorithm: info.algorithm.clone(),
            can_sign: info.can_sign,
            can_encrypt: info.can_encrypt,
            has_secret: info.has_secret,
        }
    }
}

/// Where a key in the book came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OpenPgpKeyOrigin {
    /// A file or paste the user imported (`import_openpgp_public_keys`), or their own key.
    Imported,
    /// An Autocrypt header in mail.
    Autocrypt,
    /// The address's own domain (Web Key Directory).
    Wkd,
    /// A key server, on the user's request.
    Keyserver,
    /// Attached to a message (`application/pgp-keys`), added by the user.
    Attached,
    /// Chosen by hand some other way.
    Manual,
}

impl From<openpgp::KeyOrigin> for OpenPgpKeyOrigin {
    fn from(origin: openpgp::KeyOrigin) -> Self {
        use openpgp::KeyOrigin as O;
        match origin {
            O::Imported => OpenPgpKeyOrigin::Imported,
            O::Autocrypt => OpenPgpKeyOrigin::Autocrypt,
            O::Wkd => OpenPgpKeyOrigin::Wkd,
            O::Keyserver => OpenPgpKeyOrigin::Keyserver,
            O::Attached => OpenPgpKeyOrigin::Attached,
            O::Manual => OpenPgpKeyOrigin::Manual,
        }
    }
}

/// How far a key in the book is trusted for its addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OpenPgpKeyTrust {
    /// Trusted on first use: the first key seen for the address, not checked by the user.
    /// Mail is encrypted to it; its signatures show as `untrusted`.
    Unverified,
    /// The user compared its fingerprint (`verify_openpgp_key`), or imported it.
    Verified,
    /// Another key came for an address whose key the user verified or encrypted to: kept
    /// beside the old one (`openpgp_key_before`), never encrypted to, until the user
    /// accepts it (`verify_openpgp_key`) or removes one of them.
    Changed,
}

impl From<openpgp::Trust> for OpenPgpKeyTrust {
    fn from(trust: openpgp::Trust) -> Self {
        match trust {
            openpgp::Trust::Unverified => OpenPgpKeyTrust::Unverified,
            openpgp::Trust::Verified => OpenPgpKeyTrust::Verified,
            openpgp::Trust::Changed => OpenPgpKeyTrust::Changed,
        }
    }
}

/// A public key in the key book.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct KnownOpenPgpKey {
    pub key: OpenPgpKey,
    pub origin: OpenPgpKeyOrigin,
    pub trust: OpenPgpKeyTrust,
    /// When it was first and last seen, in ms since 1970.
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

impl From<&openpgp::KnownKey> for KnownOpenPgpKey {
    fn from(known: &openpgp::KnownKey) -> Self {
        KnownOpenPgpKey {
            key: (&known.info).into(),
            origin: known.origin.into(),
            trust: known.trust.into(),
            first_seen_ms: known.first_seen_ms,
            last_seen_ms: known.last_seen_ms,
        }
    }
}

/// The fingerprint in `hex` (any case, spaces or colons), or `invalid`.
fn parse_fingerprint(hex: &str) -> Result<Fingerprint> {
    Fingerprint::from_hex(hex).ok_or_else(|| NimbraError::invalid("This is not a fingerprint."))
}

/// The file Attach my public key adds: `OpenPGP_0x` and the key's long key id (its last 16
/// hex digits), `.asc`, as the Mac and Thunderbird name it.
fn public_key_file(info: &openpgp::KeyInfo, armored: String) -> OutgoingFile {
    let hex = info.fingerprint.hex();
    let id = &hex[hex.len().saturating_sub(16)..];
    OutgoingFile {
        name: format!("OpenPGP_0x{id}.asc"),
        mime: "application/pgp-keys".into(),
        bytes: armored.into_bytes(),
    }
}

/// Whether an attachment's type is an OpenPGP key someone sent (`application/pgp-keys`):
/// offer Add key under its message (`add_attached_openpgp_key`) for an account with a key
/// of its own. Memory only.
#[uniffi::export]
pub fn is_openpgp_key_file(mime: String) -> bool {
    mime.trim().eq_ignore_ascii_case("application/pgp-keys")
}

#[uniffi::export]
impl Engine {
    // ---------------------------------------------------------- the account's own key

    /// The account's OpenPGP key, if it has one on this device. Keychain (the first time
    /// a run; a Keychain that refused is not asked again until `refresh_openpgp_key`).
    pub fn openpgp_key(&self, account_id: String) -> Result<Option<OpenPgpKey>> {
        self.known_account(&account_id)?;
        Ok(openpgp::info(&account_id)?.as_ref().map(OpenPgpKey::from))
    }

    /// Makes a new key (Ed25519, with an encryption subkey) for the account's name and
    /// address, in place of any it had, and puts its public half in the key book as
    /// verified. Keychain and disk.
    pub fn generate_openpgp_key(&self, account_id: String) -> Result<OpenPgpKey> {
        let account = self.known_account(&account_id)?;
        let info = openpgp::generate(&account.id, &account.name, &account.email)?;
        Ok((&info).into())
    }

    /// Imports a secret key (a `.asc` or `.gpg` file, armored or binary, a few at most) as
    /// the account's, in place of any it had, once it is checked: a secret key, for the
    /// account's address or one of its aliases, that can sign or be encrypted to. Its
    /// passphrase unlocks it once and is never kept: `KeyImport` with `needsPassphrase`
    /// asks for it (then call again with it), `wrongPassphrase` says it did not unlock it.
    /// Its public half goes in the key book as verified. Keychain and disk.
    pub fn import_openpgp_key(
        &self,
        account_id: String,
        bytes: Vec<u8>,
        passphrase: Option<String>,
    ) -> Result<OpenPgpKey> {
        let account = self.known_account(&account_id)?;
        let passphrase = passphrase.filter(|p| !p.is_empty());
        let info = openpgp::import(
            &account.id,
            &account.addresses(),
            &bytes,
            passphrase.as_deref(),
        )?;
        Ok((&info).into())
    }

    /// The account's public key, armored, to hand out or save as a file; `None` without a
    /// key. Keychain.
    pub fn export_openpgp_public_key(&self, account_id: String) -> Result<Option<String>> {
        self.known_account(&account_id)?;
        Ok(openpgp::export_public(&account_id)?)
    }

    /// The account's secret key, armored, for a backup the user saves, locked with
    /// `passphrase` when one is given (strongly advised: without one, the file is the key).
    /// The only call that hands out a secret: never log or cache what it returns. `None`
    /// without a key. Keychain.
    pub fn export_openpgp_backup(
        &self,
        account_id: String,
        passphrase: Option<String>,
    ) -> Result<Option<String>> {
        self.known_account(&account_id)?;
        let passphrase = passphrase.filter(|p| !p.is_empty());
        Ok(openpgp::export_backup(&account_id, passphrase.as_deref())?)
    }

    /// Forgets the account's key on this device, with its OpenPGP defaults and its choice
    /// between OpenPGP and S/MIME. Its public half stays in the key book. Keychain and disk.
    pub fn remove_openpgp_key(&self, account_id: String) -> Result<()> {
        self.known_account(&account_id)?;
        openpgp::remove(&account_id);
        self.forget_defaults(&account_id, nimbra_core::protection::Scheme::OpenPgp)
    }

    /// Asks the Keychain for the account's key again on next use (after it refused, say,
    /// before the device was first unlocked). Memory only.
    pub fn refresh_openpgp_key(&self, account_id: String) {
        openpgp::refresh(&account_id);
    }

    /// Attach my public key: the account's public key as a file for
    /// `OutgoingMessage::files` (`OpenPGP_0x….asc`, `application/pgp-keys`), so the
    /// recipient can add it and write back encrypted. Signed or encrypted OpenPGP mail
    /// carries it in its Autocrypt header already. `None` without a key. Keychain.
    pub fn openpgp_public_key_file(&self, account_id: String) -> Result<Option<OutgoingFile>> {
        self.known_account(&account_id)?;
        let Some(info) = openpgp::info(&account_id)? else {
            return Ok(None);
        };
        Ok(openpgp::export_public(&account_id)?.map(|armored| public_key_file(&info, armored)))
    }

    // ---------------------------------------------------------- the key book

    /// Every key in the book, by address, oldest first. Disk (the first time a run, and
    /// after a change; the book is never made by reading it).
    pub fn openpgp_book(&self) -> Vec<KnownOpenPgpKey> {
        openpgp::book::list()
            .iter()
            .map(KnownOpenPgpKey::from)
            .collect()
    }

    /// The key mail to `address` is encrypted to, if the book has one; else a `changed`
    /// one waiting for the user's word, to show. Disk.
    pub fn openpgp_book_key(&self, address: String) -> Option<KnownOpenPgpKey> {
        openpgp::book::get(&address).as_ref().map(Into::into)
    }

    /// The book's entry for the key with this fingerprint (a message's signer,
    /// `SecurityCertificate::fingerprint`), if it is there. Disk.
    pub fn openpgp_known_key(&self, fingerprint: String) -> Option<KnownOpenPgpKey> {
        let wanted = Fingerprint::from_hex(&fingerprint)?;
        openpgp::book::list()
            .iter()
            .find(|known| known.info.fingerprint == wanted)
            .map(Into::into)
    }

    /// For a key the book marks `changed`: the key it had before for the same address, the
    /// one the user verified or wrote to, to show both for comparing. Disk.
    pub fn openpgp_key_before(&self, fingerprint: String) -> Option<KnownOpenPgpKey> {
        let wanted = Fingerprint::from_hex(&fingerprint)?;
        let book = openpgp::book::list();
        let changed = book.iter().find(|known| known.info.fingerprint == wanted)?;
        book.iter()
            .find(|known| {
                known.info.fingerprint != changed.info.fingerprint
                    && known.trust != openpgp::Trust::Changed
                    && changed.info.addresses.iter().any(|a| known.info.is_for(a))
            })
            .map(Into::into)
    }

    /// Imports other people's public keys (a file or paste, armored or binary, one or
    /// many) into the book, under all their addresses, as verified: the user chose them. A
    /// different key for an address that had a verified one comes in `changed`. What was
    /// added; `KeyImport` with `unreadable` when there is no key in it. Disk.
    pub fn import_openpgp_public_keys(&self, bytes: Vec<u8>) -> Result<Vec<OpenPgpKey>> {
        let added = openpgp::book::add(&bytes, openpgp::KeyOrigin::Imported)?;
        Ok(added.iter().map(OpenPgpKey::from).collect())
    }

    /// Add key, under a message with a key attached (`is_openpgp_key_file`): downloads the
    /// attachment and adds its keys to the book, trusted on first use (`attached`). What
    /// was added. Network (the attachment) and disk.
    pub fn add_attached_openpgp_key(
        &self,
        account_id: String,
        message_id: String,
        attachment_id: String,
    ) -> Result<Vec<OpenPgpKey>> {
        let bytes = self.download_attachment(account_id, message_id, attachment_id)?;
        let added = openpgp::autocrypt::add_attached(&bytes)?;
        Ok(added.iter().map(OpenPgpKey::from).collect())
    }

    /// The user compared this key's fingerprint with its owner's: it is verified for its
    /// addresses, and its signatures show as trusted. On a `changed` key this accepts it:
    /// mail to its addresses is encrypted to it from now on. Disk.
    pub fn verify_openpgp_key(&self, fingerprint: String) -> Result<()> {
        Ok(openpgp::book::mark_verified(&parse_fingerprint(
            &fingerprint,
        )?)?)
    }

    /// Takes the key with this fingerprint out of the book. Disk.
    pub fn remove_openpgp_book_key(&self, fingerprint: String) -> Result<()> {
        openpgp::book::remove(&parse_fingerprint(&fingerprint)?);
        Ok(())
    }

    // ---------------------------------------------------------- composing

    /// Which of `addresses` (the recipients, as typed or bare) mail cannot be encrypted to
    /// with OpenPGP yet: the book has no usable key for them. Disk.
    pub fn missing_openpgp_keys(&self, addresses: Vec<String>) -> Vec<String> {
        openpgp::missing_keys(&addresses)
    }

    /// Find key: looks `address` up in its own domain's Web Key Directory and keeps what it
    /// finds in the book (`wkd`, trusted on first use). Only when the account has a key of
    /// its own and the book has no usable key for `address`; `None` when it did not look
    /// or found nothing (offer `search_openpgp_keyserver` then). Keychain, network
    /// (`openpgpkey.<domain>` and `<domain>`, HTTPS only) and disk.
    pub fn discover_openpgp_key(
        &self,
        account_id: String,
        address: String,
    ) -> Result<Option<OpenPgpKey>> {
        self.known_account(&account_id)?;
        Ok(openpgp::wkd::discover(&account_id, &address)?
            .as_ref()
            .map(OpenPgpKey::from))
    }

    /// Looks `address` up on keys.openpgp.org (which lists only addresses their owners
    /// confirmed) and keeps what it finds (`keyserver`, trusted on first use). Only when
    /// the user asks: the server learns whom they are about to write to. `None` when it
    /// has none. Network and disk.
    pub fn search_openpgp_keyserver(&self, address: String) -> Result<Option<OpenPgpKey>> {
        Ok(openpgp::wkd::search_keyserver(&address)?
            .as_ref()
            .map(OpenPgpKey::from))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{engine, engine_over, imap_account};
    use crate::security::{ProtectionProblem, SecurityScheme};
    use crate::types::OutgoingMessage;

    fn message(to: &str, encrypt: bool) -> OutgoingMessage {
        OutgoingMessage {
            to: to.into(),
            cc: String::new(),
            bcc: String::new(),
            subject: "Hi".into(),
            body: "Hello".into(),
            html: None,
            files: Vec::new(),
            kept: Vec::new(),
            reply: None,
            from: None,
            reply_to: None,
            protection: Some(crate::security::MessageProtection {
                sign: true,
                encrypt,
                scheme: SecurityScheme::OpenPgp,
            }),
        }
    }

    #[test]
    fn a_key_made_here_is_kept_in_the_apps_keychain_shown_exported_and_removed() {
        // The shared engine routes the Keychain to the tests' memory store.
        engine();
        let id = format!("pgp-{}", nimbra_core::mail::random_hex(6).unwrap());
        let mut account = imap_account(&id, "ana@pgp.example");
        account.name = "Ana Lima".into();
        let mut settings = nimbra_core::settings::Settings::default();
        settings.accounts.push(account);
        let engine = engine_over(settings);

        assert_eq!(engine.openpgp_key(id.clone()).unwrap(), None);
        assert_eq!(
            engine
                .protection_problem(id.clone(), message("ben@pgp.example", false))
                .unwrap(),
            Some(ProtectionProblem::NoKey {
                scheme: SecurityScheme::OpenPgp
            })
        );

        let key = engine.generate_openpgp_key(id.clone()).unwrap();
        assert!(key.has_secret && key.can_sign && key.can_encrypt);
        assert_eq!(key.addresses, vec!["ana@pgp.example".to_string()]);
        assert_eq!(engine.openpgp_key(id.clone()).unwrap(), Some(key.clone()));
        let security = engine.account_security(id.clone()).unwrap();
        assert!(security.has_openpgp_key && !security.has_smime_certificate);
        assert_eq!(security.scheme, Some(SecurityScheme::OpenPgp));
        // With OpenPGP alone there is no choice: S/MIME is refused, the defaults kept.
        assert!(matches!(
            engine.choose_security_scheme(id.clone(), SecurityScheme::Smime),
            Err(NimbraError::Invalid { .. })
        ));
        assert_eq!(
            engine.account_security(id.clone()).unwrap().scheme,
            Some(SecurityScheme::OpenPgp)
        );

        // Its public half is in the book, verified; the recipient's is not.
        let own = engine.openpgp_known_key(key.fingerprint.clone()).unwrap();
        assert_eq!(own.trust, OpenPgpKeyTrust::Verified);
        assert_eq!(
            engine.missing_openpgp_keys(vec!["ana@pgp.example".into(), "ben@pgp.example".into()]),
            vec!["ben@pgp.example".to_string()]
        );
        assert_eq!(
            engine
                .protection_problem(id.clone(), message("ben@pgp.example", false))
                .unwrap(),
            None
        );
        assert_eq!(
            engine
                .protection_problem(id.clone(), message("Ben <ben@pgp.example>", true))
                .unwrap(),
            Some(ProtectionProblem::MissingKeys {
                scheme: SecurityScheme::OpenPgp,
                addresses: vec!["ben@pgp.example".into()],
            })
        );

        let public = engine
            .export_openpgp_public_key(id.clone())
            .unwrap()
            .unwrap();
        assert!(public.contains("BEGIN PGP PUBLIC KEY BLOCK"));
        assert!(!public.contains("PRIVATE"));
        let file = engine.openpgp_public_key_file(id.clone()).unwrap().unwrap();
        assert!(file.name.starts_with("OpenPGP_0x") && file.name.ends_with(".asc"));
        assert_eq!(file.mime, "application/pgp-keys");
        assert!(is_openpgp_key_file(file.mime.clone()));
        let backup = engine
            .export_openpgp_backup(id.clone(), Some("correct horse".into()))
            .unwrap()
            .unwrap();
        assert!(backup.contains("BEGIN PGP PRIVATE KEY BLOCK"));

        // A public key is not a secret key.
        assert!(matches!(
            engine.import_openpgp_key(id.clone(), public.into_bytes(), None),
            Err(NimbraError::KeyImport {
                problem: crate::security::KeyImportProblem::NoSecretKey
            })
        ));
        // The backup needs its passphrase, and takes it.
        assert!(matches!(
            engine.import_openpgp_key(id.clone(), backup.clone().into_bytes(), None),
            Err(NimbraError::KeyImport {
                problem: crate::security::KeyImportProblem::NeedsPassphrase
            })
        ));
        let imported = engine
            .import_openpgp_key(
                id.clone(),
                backup.into_bytes(),
                Some("correct horse".into()),
            )
            .unwrap();
        assert_eq!(imported.fingerprint, key.fingerprint);

        engine.remove_openpgp_key(id.clone()).unwrap();
        assert_eq!(engine.openpgp_key(id.clone()).unwrap(), None);
        assert_eq!(engine.export_openpgp_public_key(id.clone()).unwrap(), None);
        assert_eq!(engine.account_security(id).unwrap().scheme, None);
    }

    #[test]
    fn fingerprints_are_checked_and_unknown_accounts_refused_without_the_keychain() {
        let engine = engine_over(nimbra_core::settings::Settings::default());
        assert!(matches!(
            engine.verify_openpgp_key("not hex".into()),
            Err(NimbraError::Invalid { .. })
        ));
        assert_eq!(engine.openpgp_known_key("zz".into()), None);
        assert!(matches!(
            engine.openpgp_key("nobody".into()),
            Err(NimbraError::Invalid { .. })
        ));
        assert!(!is_openpgp_key_file("application/pdf".into()));
        assert!(is_openpgp_key_file("Application/PGP-Keys".into()));
    }
}
