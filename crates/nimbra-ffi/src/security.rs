//! Signed and encrypted mail, as the Mac does it (`nimbra_core::protection`): what a
//! message read was protected with, what a message written asks for, each account's
//! standard and defaults, and why a message cannot go as it asks. The keys themselves are
//! in `openpgp.rs` (OpenPGP) and `smime.rs` (S/MIME).
//!
//! An account may have an OpenPGP key, an S/MIME certificate, both or neither, each in the
//! app's Keychain (`SecretStore`, service `nimbra`, items `openpgp-{account}` and
//! `smime-{account}`, a few kilobytes each), never in a file. With both, the account picks
//! which standard new mail uses (`choose_security_scheme`).

use nimbra_core::protection::{self, Encryption, Scheme, Verdict};
use nimbra_core::settings::{AccountRef, Settings};
use nimbra_core::{mail, openpgp, smime};

use crate::engine::{Engine, locked, now_ms};
use crate::error::{NimbraError, Result};
use crate::types::OutgoingMessage;

/// The standard a message is signed or encrypted with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum SecurityScheme {
    /// S/MIME: a certificate from an authority (`.p12`).
    Smime,
    /// OpenPGP (PGP/MIME): a key the user made or imported.
    OpenPgp,
}

impl From<Scheme> for SecurityScheme {
    fn from(scheme: Scheme) -> Self {
        match scheme {
            Scheme::Smime => SecurityScheme::Smime,
            Scheme::OpenPgp => SecurityScheme::OpenPgp,
        }
    }
}

impl From<SecurityScheme> for Scheme {
    fn from(scheme: SecurityScheme) -> Self {
        match scheme {
            SecurityScheme::Smime => Scheme::Smime,
            SecurityScheme::OpenPgp => Scheme::OpenPgp,
        }
    }
}

/// What a message written asks for (`OutgoingMessage::protection`), and an account's
/// default for new mail (`AccountSecurity::protection`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MessageProtection {
    /// Signed with the sender's key or certificate.
    pub sign: bool,
    /// Encrypted to every recipient's key or certificate and the sender's own. A draft
    /// that asks for it is saved encrypted to the sender alone (and never signed).
    pub encrypt: bool,
    pub scheme: SecurityScheme,
}

impl From<protection::Protection> for MessageProtection {
    fn from(protection: protection::Protection) -> Self {
        MessageProtection {
            sign: protection.sign,
            encrypt: protection.encrypt,
            scheme: protection.scheme.into(),
        }
    }
}

impl From<MessageProtection> for protection::Protection {
    fn from(protection: MessageProtection) -> Self {
        protection::Protection {
            sign: protection.sign,
            encrypt: protection.encrypt,
            scheme: protection.scheme.into(),
        }
    }
}

/// What a message's signature says, the same four for both standards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SignatureVerdict {
    /// Intact, by a certificate for the sender's address that an authority the device
    /// trusts vouches for (S/MIME), or by a key the user verified or imported (OpenPGP).
    Trusted,
    /// Intact, but no trusted authority vouches for the certificate (self-signed, unknown,
    /// expired), or the key was learned on its own (Autocrypt, WKD, a key server, an
    /// attached key) or is not known.
    Untrusted,
    /// Intact, but the certificate or key is for another address than the sender's.
    Mismatch,
    /// Changed since it was signed, or not a signature that can be checked.
    Invalid,
}

impl From<Verdict> for SignatureVerdict {
    fn from(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Trusted => SignatureVerdict::Trusted,
            Verdict::Untrusted => SignatureVerdict::Untrusted,
            Verdict::Mismatch => SignatureVerdict::Mismatch,
            Verdict::Invalid => SignatureVerdict::Invalid,
        }
    }
}

/// Whether a message read was encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum EncryptionState {
    None,
    /// It was encrypted, and was opened with the account's key or certificate.
    Decrypted,
    /// It is encrypted to a key or certificate this device does not have.
    Locked,
}

impl From<Encryption> for EncryptionState {
    fn from(encryption: Encryption) -> Self {
        match encryption {
            Encryption::None => EncryptionState::None,
            Encryption::Decrypted => EncryptionState::Decrypted,
            Encryption::Locked => EncryptionState::Locked,
        }
    }
}

/// A certificate (S/MIME) or key (OpenPGP), as the user is shown it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SecurityCertificate {
    /// Its subject's common name (S/MIME), or its primary User ID's name (OpenPGP).
    pub name: String,
    /// The addresses it is for, lowercase.
    pub addresses: Vec<String>,
    /// Who issued it: the issuer's organisation, else its common name. Empty for OpenPGP.
    pub issuer: String,
    /// When it expires, in ms since 1970; 0 for an OpenPGP key that never does.
    pub expires_ms: i64,
    /// S/MIME: its SHA-256 fingerprint, uppercase hex pairs joined by colons. OpenPGP: the
    /// key's fingerprint in groups of four (`OpenPgpKey::fingerprint`), to look it up in
    /// the key book (`openpgp_known_key`).
    pub fingerprint: String,
}

impl From<&protection::Certificate> for SecurityCertificate {
    fn from(certificate: &protection::Certificate) -> Self {
        SecurityCertificate {
            name: certificate.name.clone(),
            addresses: certificate.addresses.clone(),
            issuer: certificate.issuer.clone(),
            expires_ms: certificate.expires_ms,
            fingerprint: certificate.fingerprint.clone(),
        }
    }
}

/// A message's signature, as checked.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MessageSignature {
    pub verdict: SignatureVerdict,
    /// The certificate or key it was signed with, when known.
    pub signer: Option<SecurityCertificate>,
}

/// What a message read was protected with (`MailMessage::security`). Only the whole
/// message's signature is shown: a signed part inside an unsigned message says nothing.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MessageSecurity {
    pub scheme: SecurityScheme,
    /// `None` when it is not signed.
    pub signature: Option<MessageSignature>,
    pub encryption: EncryptionState,
    /// OpenPGP: the key it was signed with is one the key book marks `changed` (another
    /// key came for an address whose key the user verified or wrote to). Show the calm
    /// warning the Mac shows, with the key before (`openpgp_key_before`).
    pub signer_key_changed: bool,
}

/// `security` as the app is shown it; `None` for mail neither signed nor encrypted. Looks
/// the signer up in the key book for an OpenPGP signature (disk, the first time a run).
pub(crate) fn message_security(security: &protection::Security) -> Option<MessageSecurity> {
    if security.is_none() {
        return None;
    }
    let signer_key_changed = security.scheme == Scheme::OpenPgp
        && security
            .signature
            .as_ref()
            .and_then(|signature| signature.signer.as_ref())
            .and_then(|signer| openpgp::Fingerprint::from_hex(&signer.fingerprint))
            .is_some_and(|fingerprint| {
                openpgp::book::list().iter().any(|known| {
                    known.info.fingerprint == fingerprint && known.trust == openpgp::Trust::Changed
                })
            });
    Some(MessageSecurity {
        scheme: security.scheme.into(),
        signature: security
            .signature
            .as_ref()
            .map(|signature| MessageSignature {
                verdict: signature.verdict.into(),
                signer: signature.signer.as_ref().map(SecurityCertificate::from),
            }),
        encryption: security.encryption.into(),
        signer_key_changed,
    })
}

/// An account's keys and what its new mail asks for (`Engine::account_security`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AccountSecurity {
    /// It has an OpenPGP key on this device.
    pub has_openpgp_key: bool,
    /// It has an S/MIME certificate on this device.
    pub has_smime_certificate: bool,
    /// The standard new mail is signed and encrypted with: the only one it has, or with
    /// both the one chosen (`choose_security_scheme`), else the one whose defaults ask for
    /// something (OpenPGP's first), else S/MIME. `None` with neither: show no Sign or
    /// Encrypt in the composer.
    pub scheme: Option<SecurityScheme>,
    /// What new mail asks for by default, in `scheme` (nothing with neither).
    pub protection: MessageProtection,
}

/// Why a message cannot be signed or encrypted as it asks (`NimbraError::Protection`,
/// `Engine::protection_problem`). Nothing was sent or saved.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ProtectionProblem {
    /// These recipients have no key (OpenPGP) or certificate (S/MIME) to encrypt to yet.
    /// OpenPGP: offer Find key (`discover_openpgp_key`, their own domain), then, if that
    /// found none, keys.openpgp.org (`search_openpgp_keyserver`). S/MIME: a certificate
    /// comes with a trusted signed message from them.
    MissingKeys {
        scheme: SecurityScheme,
        addresses: Vec<String>,
    },
    /// The account has no key or certificate for it on this device.
    NoKey { scheme: SecurityScheme },
    /// The account's key or certificate is not for `address`, the one it is sent from (an
    /// alias, say).
    NotForAddress {
        scheme: SecurityScheme,
        address: String,
    },
    /// The account's key or certificate has expired, or was revoked.
    Expired { scheme: SecurityScheme },
}

impl std::fmt::Display for ProtectionProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use SecurityScheme::{OpenPgp, Smime};
        match self {
            ProtectionProblem::MissingKeys {
                scheme: OpenPgp,
                addresses,
            } => write!(f, "{}", openpgp::MissingKeys(addresses.clone())),
            ProtectionProblem::MissingKeys {
                scheme: Smime,
                addresses,
            } => write!(f, "{}", smime::MissingCertificates(addresses.clone())),
            ProtectionProblem::NoKey { scheme: OpenPgp } => {
                write!(f, "{}", openpgp::NoKey::Missing)
            }
            ProtectionProblem::NoKey { scheme: Smime } => {
                write!(f, "{}", smime::NoCertificate::Missing)
            }
            ProtectionProblem::NotForAddress {
                scheme: OpenPgp,
                address,
            } => write!(f, "{}", openpgp::NoKey::NotFor(address.clone())),
            ProtectionProblem::NotForAddress {
                scheme: Smime,
                address,
            } => write!(f, "{}", smime::NoCertificate::NotFor(address.clone())),
            ProtectionProblem::Expired { scheme: OpenPgp } => {
                write!(f, "{}", openpgp::NoKey::Expired)
            }
            ProtectionProblem::Expired { scheme: Smime } => {
                write!(f, "{}", smime::NoCertificate::Expired)
            }
        }
    }
}

/// The protection problem in `error` (anywhere in its chain), if it is one: what sealing a
/// message failed with (`NimbraError::Protection`).
pub(crate) fn problem_in(error: &anyhow::Error) -> Option<ProtectionProblem> {
    use SecurityScheme::{OpenPgp, Smime};
    error.chain().find_map(|cause| {
        if let Some(missing) = cause.downcast_ref::<openpgp::MissingKeys>() {
            return Some(ProtectionProblem::MissingKeys {
                scheme: OpenPgp,
                addresses: missing.0.clone(),
            });
        }
        if let Some(missing) = cause.downcast_ref::<smime::MissingCertificates>() {
            return Some(ProtectionProblem::MissingKeys {
                scheme: Smime,
                addresses: missing.0.clone(),
            });
        }
        if let Some(no) = cause.downcast_ref::<openpgp::NoKey>() {
            return Some(match no {
                openpgp::NoKey::Missing => ProtectionProblem::NoKey { scheme: OpenPgp },
                openpgp::NoKey::NotFor(address) => ProtectionProblem::NotForAddress {
                    scheme: OpenPgp,
                    address: address.clone(),
                },
                openpgp::NoKey::Expired => ProtectionProblem::Expired { scheme: OpenPgp },
            });
        }
        cause
            .downcast_ref::<smime::NoCertificate>()
            .map(|no| match no {
                smime::NoCertificate::Missing => ProtectionProblem::NoKey { scheme: Smime },
                smime::NoCertificate::NotFor(address) => ProtectionProblem::NotForAddress {
                    scheme: Smime,
                    address: address.clone(),
                },
                smime::NoCertificate::Expired => ProtectionProblem::Expired { scheme: Smime },
            })
    })
}

/// Why a key or certificate was not imported (`NimbraError::KeyImport`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum KeyImportProblem {
    /// OpenPGP: the key is protected with a passphrase and none was given: ask for it,
    /// once, and import again with it.
    NeedsPassphrase,
    /// The passphrase does not unlock the key, or the password does not open the `.p12`
    /// (or it is not a PKCS#12 file).
    WrongPassphrase,
    /// OpenPGP: it is not an OpenPGP key (or it is damaged, or too large).
    Unreadable,
    /// It is a public key (OpenPGP), or a file without the certificate's private key
    /// (S/MIME), where a secret key was asked for.
    NoSecretKey,
    /// It is not for the account's address or any of its aliases.
    NotForAddress,
    /// OpenPGP: it can neither sign nor be encrypted to (expired, revoked, or an
    /// algorithm that is not supported).
    Unusable,
    /// S/MIME: the certificate is not for signing or encrypting mail.
    NotForMail,
    /// S/MIME: the certificate has expired.
    Expired,
}

impl std::fmt::Display for KeyImportProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use openpgp::ImportError as Pgp;
        use smime::ImportError as Smime;
        match self {
            KeyImportProblem::NeedsPassphrase => write!(f, "{}", Pgp::NeedsPassphrase),
            KeyImportProblem::WrongPassphrase => write!(f, "{}", Pgp::WrongPassphrase),
            KeyImportProblem::Unreadable => write!(f, "{}", Pgp::Unreadable),
            KeyImportProblem::NoSecretKey => write!(f, "{}", Pgp::NoSecretKey),
            KeyImportProblem::NotForAddress => write!(f, "{}", Pgp::NotForAddress),
            KeyImportProblem::Unusable => write!(f, "{}", Pgp::Unusable),
            KeyImportProblem::NotForMail => write!(f, "{}", Smime::NotForMail),
            KeyImportProblem::Expired => write!(f, "{}", Smime::Expired),
        }
    }
}

impl From<openpgp::ImportError> for NimbraError {
    fn from(error: openpgp::ImportError) -> Self {
        use openpgp::ImportError as E;
        let problem = match error {
            E::NeedsPassphrase => KeyImportProblem::NeedsPassphrase,
            E::WrongPassphrase => KeyImportProblem::WrongPassphrase,
            E::Unreadable => KeyImportProblem::Unreadable,
            E::NoSecretKey => KeyImportProblem::NoSecretKey,
            E::NotForAddress => KeyImportProblem::NotForAddress,
            E::Unusable => KeyImportProblem::Unusable,
            E::Keychain => {
                return NimbraError::Keychain {
                    message: error.to_string(),
                };
            }
        };
        NimbraError::KeyImport { problem }
    }
}

impl From<smime::ImportError> for NimbraError {
    fn from(error: smime::ImportError) -> Self {
        use smime::ImportError as E;
        let problem = match error {
            E::WrongPassword => KeyImportProblem::WrongPassphrase,
            E::NoKey => KeyImportProblem::NoSecretKey,
            E::NotForMail => KeyImportProblem::NotForMail,
            E::NotForAddress => KeyImportProblem::NotForAddress,
            E::Expired => KeyImportProblem::Expired,
            E::Keychain => {
                return NimbraError::Keychain {
                    message: error.to_string(),
                };
            }
        };
        NimbraError::KeyImport { problem }
    }
}

/// Which standards `account` can sign and decrypt with on this device. Keychain.
fn held(account: &str) -> Result<(bool, bool)> {
    Ok((
        openpgp::info(account)?.is_some(),
        smime::certificate(account)?.is_some(),
    ))
}

/// The standard new mail from `account` uses, as `AccountSecurity::scheme` says, given
/// which it has (`held`). Memory only.
fn scheme_for(settings: &Settings, account: &str, (pgp, smime): (bool, bool)) -> Option<Scheme> {
    match (pgp, smime) {
        (false, false) => None,
        (true, false) => Some(Scheme::OpenPgp),
        (false, true) => Some(Scheme::Smime),
        (true, true) => Some(settings.scheme_of(account).unwrap_or(
            if settings.openpgp_of(account).any() {
                Scheme::OpenPgp
            } else {
                Scheme::Smime
            },
        )),
    }
}

/// What new mail from `account` asks for by default, in `scheme`.
fn defaults_in(
    settings: &Settings,
    account: &str,
    scheme: Option<Scheme>,
) -> protection::Protection {
    match scheme {
        Some(Scheme::OpenPgp) => settings.openpgp_of(account),
        Some(Scheme::Smime) => settings.smime_of(account),
        None => protection::Protection::default(),
    }
}

/// Sets `account`'s defaults in `scheme` to `protection` (its scheme made `scheme`).
/// Returns whether anything changed.
fn set_defaults_in(
    settings: &mut Settings,
    account: &str,
    scheme: Scheme,
    protection: protection::Protection,
) -> bool {
    let protection = protection::Protection {
        scheme,
        ..protection
    };
    match scheme {
        Scheme::OpenPgp => settings.set_openpgp_of(account, protection),
        Scheme::Smime => settings.set_smime_of(account, protection),
    }
}

/// Why `outgoing`, from `account`, cannot be sealed as it asks, checked as sending would
/// (`protection::seal`), without sealing it: `None` when it asks for nothing or can go.
/// Disk and Keychain.
fn problem_of(
    account: &AccountRef,
    outgoing: &mail::Outgoing,
) -> Result<Option<ProtectionProblem>> {
    let asked = outgoing.protection;
    if !asked.any() {
        return Ok(None);
    }
    let scheme: SecurityScheme = asked.scheme.into();
    let sender = outgoing
        .from
        .as_ref()
        .map(|from| from.address.trim().to_lowercase())
        .filter(|address| !address.is_empty())
        .unwrap_or_else(|| account.email.trim().to_lowercase());
    let now = now_ms();
    match asked.scheme {
        Scheme::OpenPgp => {
            let Some(key) = openpgp::info(&account.id)? else {
                return Ok(Some(ProtectionProblem::NoKey { scheme }));
            };
            if !key.is_for(&sender) {
                return Ok(Some(ProtectionProblem::NotForAddress {
                    scheme,
                    address: sender,
                }));
            }
            let expired = key.expires_ms.is_some_and(|at| at <= now);
            if expired || (asked.sign && !key.can_sign) || (asked.encrypt && !key.can_encrypt) {
                return Ok(Some(ProtectionProblem::Expired { scheme }));
            }
        }
        Scheme::Smime => {
            let Some(certificate) = smime::certificate(&account.id)? else {
                return Ok(Some(ProtectionProblem::NoKey { scheme }));
            };
            if !certificate.is_for(&sender) {
                return Ok(Some(ProtectionProblem::NotForAddress {
                    scheme,
                    address: sender,
                }));
            }
            if certificate.expires_ms > 0 && certificate.expires_ms <= now {
                return Ok(Some(ProtectionProblem::Expired { scheme }));
            }
        }
    }
    if !asked.encrypt {
        return Ok(None);
    }
    let (to, cc, bcc) = outgoing.recipients()?;
    let recipients: Vec<String> = to.into_iter().chain(cc).chain(bcc).collect();
    let missing = match asked.scheme {
        Scheme::OpenPgp => openpgp::missing_keys(&recipients),
        Scheme::Smime => smime::missing_certificates(&recipients),
    };
    Ok(
        (!missing.is_empty()).then_some(ProtectionProblem::MissingKeys {
            scheme,
            addresses: missing,
        }),
    )
}

impl Engine {
    /// The account `account_id` names, or `invalid`.
    pub(crate) fn known_account(&self, account_id: &str) -> Result<AccountRef> {
        self.account(account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))
    }

    /// Fails with `NimbraError::Protection` when `outgoing` cannot be sealed as it asks,
    /// before anything is kept or sent (`queue_send`, `schedule_send`). Disk and Keychain,
    /// only for a message that asks for protection.
    pub(crate) fn check_protection(
        &self,
        account_id: &str,
        outgoing: &mail::Outgoing,
    ) -> Result<()> {
        if !outgoing.protection.any() {
            return Ok(());
        }
        let account = self.known_account(account_id)?;
        match problem_of(&account, outgoing)? {
            Some(problem) => Err(NimbraError::Protection { problem }),
            None => Ok(()),
        }
    }

    /// Forgets `account_id`'s defaults in `scheme`, and its choice between the two, once
    /// its key or certificate is gone (as the Mac does). Disk, only when they change.
    pub(crate) fn forget_defaults(&self, account_id: &str, scheme: Scheme) -> Result<()> {
        let mut settings = locked(&self.settings);
        let forgot = settings.set_scheme_of(account_id, None);
        let cleared = set_defaults_in(
            &mut settings,
            account_id,
            scheme,
            protection::Protection::default(),
        );
        if forgot || cleared {
            nimbra_core::settings::save(&settings)?;
        }
        Ok(())
    }
}

#[uniffi::export]
impl Engine {
    /// Whether the account has an OpenPGP key and an S/MIME certificate here, the standard
    /// its new mail uses and what that asks for by default: for the composer's Sign and
    /// Encrypt, and the account's Security settings. Keychain (the first time a run).
    pub fn account_security(&self, account_id: String) -> Result<AccountSecurity> {
        self.known_account(&account_id)?;
        let has = held(&account_id)?;
        let settings = locked(&self.settings);
        let scheme = scheme_for(&settings, &account_id, has);
        let defaults = defaults_in(&settings, &account_id, scheme);
        Ok(AccountSecurity {
            has_openpgp_key: has.0,
            has_smime_certificate: has.1,
            scheme: scheme.map(Into::into),
            protection: MessageProtection {
                sign: defaults.sign,
                encrypt: defaults.encrypt,
                scheme: scheme.unwrap_or_default().into(),
            },
        })
    }

    /// Sets what new mail from the account asks for by default (Sign, Encrypt), in the
    /// standard it uses (`AccountSecurity::scheme`). `invalid` for an account with neither
    /// a key nor a certificate. Keychain and disk.
    pub fn set_default_protection(
        &self,
        account_id: String,
        sign: bool,
        encrypt: bool,
    ) -> Result<()> {
        self.known_account(&account_id)?;
        let has = held(&account_id)?;
        let mut settings = locked(&self.settings);
        let Some(scheme) = scheme_for(&settings, &account_id, has) else {
            return Err(NimbraError::invalid(
                "This account has no OpenPGP key or S/MIME certificate.",
            ));
        };
        let asked = protection::Protection {
            sign,
            encrypt,
            scheme,
        };
        if set_defaults_in(&mut settings, &account_id, scheme, asked) {
            nimbra_core::settings::save(&settings)?;
        }
        Ok(())
    }

    /// Picks the standard new mail from the account uses when it has both an OpenPGP key
    /// and an S/MIME certificate: its defaults (Sign, Encrypt) move with it, so it asks
    /// for the same in the other one. `invalid` unless the account has both (only then
    /// is there a choice to show). Keychain and disk.
    pub fn choose_security_scheme(&self, account_id: String, scheme: SecurityScheme) -> Result<()> {
        self.known_account(&account_id)?;
        let has = held(&account_id)?;
        if has != (true, true) {
            return Err(NimbraError::invalid(
                "This account needs both an OpenPGP key and an S/MIME certificate to choose between them.",
            ));
        }
        let mut settings = locked(&self.settings);
        let asked = defaults_in(
            &settings,
            &account_id,
            scheme_for(&settings, &account_id, has),
        );
        let scheme: Scheme = scheme.into();
        let other = match scheme {
            Scheme::OpenPgp => Scheme::Smime,
            Scheme::Smime => Scheme::OpenPgp,
        };
        let picked = settings.set_scheme_of(&account_id, Some(scheme));
        let to = set_defaults_in(&mut settings, &account_id, scheme, asked);
        let from = set_defaults_in(
            &mut settings,
            &account_id,
            other,
            protection::Protection::default(),
        );
        if picked || to || from {
            nimbra_core::settings::save(&settings)?;
        }
        Ok(())
    }

    /// Why `message` cannot go as its `protection` asks, checked as Send checks it: no key
    /// or certificate for the account or the address it is from, an expired one, or
    /// recipients without one (`missingKeys`, for the composer's error with Find key under
    /// it). `None` when it asks for nothing or can go. `queue_send` and `schedule_send`
    /// refuse such a message with `NimbraError::Protection`. Disk and Keychain.
    pub fn protection_problem(
        &self,
        account_id: String,
        message: OutgoingMessage,
    ) -> Result<Option<ProtectionProblem>> {
        let outgoing = self.outgoing(&account_id, &message);
        if !outgoing.protection.any() {
            return Ok(None);
        }
        let account = self.known_account(&account_id)?;
        problem_of(&account, &outgoing)
    }

    /// Parses one raw RFC 5322 message (a `.eml`) as `parse_message` does, with the
    /// account's keys: an encrypted one is decrypted with its OpenPGP key or S/MIME
    /// certificate, and its `security` says so. `None` when it is not a message. Keychain.
    pub fn parse_message_for_account(
        &self,
        account_id: String,
        raw: Vec<u8>,
    ) -> Result<Option<crate::types::MailMessage>> {
        let account = self.known_account(&account_id)?;
        let keys = protection::Keys::of(&account.id, &account.email);
        Ok(
            nimbra_core::mime::message(&raw, "local", &mail::Receiver::Nobody, &keys)
                .map(|message| crate::types::MailMessage::from(&message)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealing_errors_become_problems_the_app_can_show_also_with_context() {
        let missing = anyhow::Error::from(openpgp::MissingKeys(vec!["ana@example.com".into()]))
            .context("sending");
        assert_eq!(
            problem_in(&missing),
            Some(ProtectionProblem::MissingKeys {
                scheme: SecurityScheme::OpenPgp,
                addresses: vec!["ana@example.com".into()],
            })
        );
        let error = NimbraError::from(missing);
        assert!(matches!(error, NimbraError::Protection { .. }));
        assert_eq!(
            error.to_string(),
            "No OpenPGP key to encrypt to ana@example.com."
        );

        let certificates =
            anyhow::Error::from(smime::MissingCertificates(vec!["ben@example.com".into()]));
        assert_eq!(
            problem_in(&certificates),
            Some(ProtectionProblem::MissingKeys {
                scheme: SecurityScheme::Smime,
                addresses: vec!["ben@example.com".into()],
            })
        );
        for (error, problem) in [
            (
                anyhow::Error::from(openpgp::NoKey::Missing),
                ProtectionProblem::NoKey {
                    scheme: SecurityScheme::OpenPgp,
                },
            ),
            (
                anyhow::Error::from(openpgp::NoKey::NotFor("me@alias.example".into())),
                ProtectionProblem::NotForAddress {
                    scheme: SecurityScheme::OpenPgp,
                    address: "me@alias.example".into(),
                },
            ),
            (
                anyhow::Error::from(smime::NoCertificate::Expired),
                ProtectionProblem::Expired {
                    scheme: SecurityScheme::Smime,
                },
            ),
        ] {
            let said = error.to_string();
            assert_eq!(problem_in(&error).as_ref(), Some(&problem));
            assert_eq!(problem.to_string(), said);
        }
        assert_eq!(problem_in(&anyhow::anyhow!("something else")), None);
    }

    #[test]
    fn import_errors_say_why_and_a_keychain_refusal_is_a_keychain_error() {
        assert!(matches!(
            NimbraError::from(openpgp::ImportError::NeedsPassphrase),
            NimbraError::KeyImport {
                problem: KeyImportProblem::NeedsPassphrase
            }
        ));
        assert!(matches!(
            NimbraError::from(smime::ImportError::WrongPassword),
            NimbraError::KeyImport {
                problem: KeyImportProblem::WrongPassphrase
            }
        ));
        assert!(matches!(
            NimbraError::from(smime::ImportError::NoKey),
            NimbraError::KeyImport {
                problem: KeyImportProblem::NoSecretKey
            }
        ));
        assert!(matches!(
            NimbraError::from(openpgp::ImportError::Keychain),
            NimbraError::Keychain { .. }
        ));
        assert_eq!(
            NimbraError::from(smime::ImportError::Expired).to_string(),
            smime::ImportError::Expired.to_string()
        );
    }

    #[test]
    fn a_messages_security_is_shown_as_checked_and_plain_mail_has_none() {
        assert_eq!(message_security(&protection::Security::default()), None);
        let signer = protection::Certificate {
            name: "Ana Lima".into(),
            addresses: vec!["ana@example.com".into()],
            issuer: "Example CA".into(),
            expires_ms: 1_900_000_000_000,
            fingerprint: "AB:CD".into(),
        };
        let shown = message_security(&protection::Security {
            signature: Some(protection::Signature {
                verdict: Verdict::Trusted,
                signer: Some(signer.clone()),
            }),
            encryption: Encryption::Decrypted,
            scheme: Scheme::Smime,
        })
        .unwrap();
        assert_eq!(shown.scheme, SecurityScheme::Smime);
        assert_eq!(shown.encryption, EncryptionState::Decrypted);
        assert!(!shown.signer_key_changed);
        let signature = shown.signature.unwrap();
        assert_eq!(signature.verdict, SignatureVerdict::Trusted);
        assert_eq!(signature.signer, Some(SecurityCertificate::from(&signer)));

        let locked = message_security(&protection::Security {
            signature: None,
            encryption: Encryption::Locked,
            scheme: Scheme::OpenPgp,
        })
        .unwrap();
        assert_eq!(locked.scheme, SecurityScheme::OpenPgp);
        assert_eq!(locked.encryption, EncryptionState::Locked);
        assert_eq!(locked.signature, None);
    }

    #[test]
    fn protection_goes_both_ways_and_a_message_without_any_asks_for_nothing() {
        let asked = MessageProtection {
            sign: true,
            encrypt: true,
            scheme: SecurityScheme::OpenPgp,
        };
        let core: protection::Protection = asked.into();
        assert!(core.sign && core.encrypt && core.scheme == Scheme::OpenPgp);
        assert_eq!(MessageProtection::from(core), asked);
    }

    #[test]
    fn the_scheme_is_the_one_held_or_the_one_chosen_with_both() {
        let mut settings = Settings::default();
        assert_eq!(scheme_for(&settings, "a", (false, false)), None);
        assert_eq!(
            scheme_for(&settings, "a", (true, false)),
            Some(Scheme::OpenPgp)
        );
        assert_eq!(
            scheme_for(&settings, "a", (false, true)),
            Some(Scheme::Smime)
        );
        // With both and no choice: S/MIME, unless OpenPGP's defaults ask for something.
        assert_eq!(
            scheme_for(&settings, "a", (true, true)),
            Some(Scheme::Smime)
        );
        let sign = protection::Protection {
            sign: true,
            ..Default::default()
        };
        assert!(set_defaults_in(&mut settings, "a", Scheme::OpenPgp, sign));
        assert_eq!(
            scheme_for(&settings, "a", (true, true)),
            Some(Scheme::OpenPgp)
        );
        settings.set_scheme_of("a", Some(Scheme::Smime));
        assert_eq!(
            scheme_for(&settings, "a", (true, true)),
            Some(Scheme::Smime)
        );
        assert!(!defaults_in(&settings, "a", Some(Scheme::Smime)).any());
        assert!(defaults_in(&settings, "a", Some(Scheme::OpenPgp)).sign);
    }
}
