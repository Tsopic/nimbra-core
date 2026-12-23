//! Writing, on rPGP (owned by agent W): detached signatures and encrypted messages, and
//! which of a key's parts may sign or be encrypted to now. One of the three files that
//! use `pgp`.
//!
//! - Signatures are binary (type 0x00) over the entity exactly as it goes out, with
//!   SHA-512 when the key asks for it (or needs it: ECDSA on P-384 or P-521), else
//!   SHA-256. Never SHA-1 or MD5.
//! - Messages are SEIPDv1 (with its MDC) in AES-256, which every OpenPGP program reads,
//!   unless every recipient key advertises SEIPDv2 (RFC 9580 features), then SEIPDv2
//!   AES-256/OCB. GnuPG's own OCB packet (LibrePGP, tag 20) is never written. Not
//!   compressed.
//! - A key part is usable when it is not revoked, not expired, and its newest
//!   self-signature gives it the flag for the use (sign, or encrypt communications or
//!   storage). A key whose primary is revoked or expired has no usable part.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use pgp::composed::{
    ArmorOptions, DetachedSignature, MessageBuilder, SignedPublicKey, SignedSecretKey,
};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{Signature, SignatureType};
use pgp::types::{
    ExpirationDuration, KeyDetails, Password, PublicParams, SignedUser, SigningKey, Timestamp,
};

use super::{PublicKey, SecretKey};

/// A detached signature, armored, and the hash it used as PGP/MIME's `micalg` names it
/// (`pgp-sha256`, `pgp-sha512`).
pub(crate) struct Detached {
    pub armored: String,
    pub micalg: String,
}

/// Why the account's own key cannot be used for a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unusable {
    /// It has no User ID for the sender's address.
    NotFor,
    /// It is revoked or expired, or has no part that may do what is asked.
    Expired,
}

/// Signs `data` (the entity exactly as it goes out, CRLF) with `secret`'s signing key, a
/// binary signature with its preferred hash, never SHA-1.
pub(crate) fn sign_detached(data: &[u8], secret: &SecretKey) -> Result<Detached> {
    let signer = signing_part(&secret.0).context("The OpenPGP key cannot sign.")?;
    let hash = hash_for(signer.key, signer.preferred);
    let signature = DetachedSignature::sign_binary_data(
        &mut rand::rng(),
        &Box::new(signer.key),
        &Password::empty(),
        hash,
        data,
    )
    .context("Could not sign with the OpenPGP key.")?;
    Ok(Detached {
        armored: signature
            .to_armored_string(ArmorOptions::default())
            .context("Could not write the OpenPGP signature.")?,
        micalg: micalg(hash).to_string(),
    })
}

/// Encrypts `data` to every one of `recipients`' encryption keys (the sender's own
/// included by the caller) and, anonymously (a wildcard key ID in their PKESK, as GnuPG's
/// `--hidden-recipient` writes), to `hidden`'s, signed inside by `signer` when given:
/// SEIPDv1 (AES-256) unless every key advertises SEIPDv2. Armored.
pub(crate) fn encrypt(
    data: &[u8],
    recipients: &[PublicKey],
    hidden: &[PublicKey],
    signer: Option<&SecretKey>,
) -> Result<String> {
    if recipients.is_empty() && hidden.is_empty() {
        bail!("No OpenPGP key to encrypt to.");
    }
    let mut targets = Vec::new();
    for (recipient, anonymous) in recipients
        .iter()
        .map(|key| (key, false))
        .chain(hidden.iter().map(|key| (key, true)))
    {
        let keys = encryption_keys(&recipient.0);
        if keys.is_empty() {
            bail!(
                "The OpenPGP key {} cannot be encrypted to.",
                recipient.fingerprint()
            );
        }
        targets.extend(keys.into_iter().map(|key| (key, anonymous)));
    }
    let signing = match signer {
        Some(secret) => Some(signing_part(&secret.0).context("The OpenPGP key cannot sign.")?),
        None => None,
    };
    let mut rng = rand::rng();
    let builder = MessageBuilder::from_bytes("", data.to_vec());
    let armored = if recipients
        .iter()
        .chain(hidden)
        .all(|key| advertises_seipd_v2(&key.0))
    {
        let mut builder = builder.seipd_v2(
            &mut rng,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            ChunkSize::default(),
        );
        for (target, anonymous) in &targets {
            target.encrypt_v2(&mut builder, *anonymous)?;
        }
        if let Some(signing) = &signing {
            let hash = hash_for(signing.key, signing.preferred);
            builder.sign(signing.key, Password::empty(), hash);
        }
        builder.to_armored_string(&mut rng, ArmorOptions::default())
    } else {
        let mut builder = builder.seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        for (target, anonymous) in &targets {
            target.encrypt_v1(&mut builder, *anonymous)?;
        }
        if let Some(signing) = &signing {
            let hash = hash_for(signing.key, signing.preferred);
            builder.sign(signing.key, Password::empty(), hash);
        }
        builder.to_armored_string(&mut rng, ArmorOptions::default())
    };
    armored.context("Could not encrypt with OpenPGP.")
}

/// Whether `secret` may be used for mail from `sender`: a User ID for the address, and
/// not revoked or expired; with a part that can sign when `sign`, and one that can be
/// encrypted to when `encrypt`.
pub(crate) fn check_own(
    secret: &SecretKey,
    sender: &str,
    sign: bool,
    encrypt: bool,
) -> Result<(), Unusable> {
    let key = &secret.0;
    let sender = sender.trim().to_lowercase();
    if !key
        .details
        .users
        .iter()
        .any(|user| address_of(user).is_some_and(|address| address == sender))
    {
        return Err(Unusable::NotFor);
    }
    if (sign && signing_part(key).is_none())
        || (encrypt && encryption_keys(&key.to_public_key()).is_empty())
    {
        return Err(Unusable::Expired);
    }
    Ok(())
}

/// Whether `secret` has a part that can be encrypted to now (a draft's own copy).
pub(crate) fn can_encrypt_to(secret: &SecretKey) -> bool {
    !encryption_keys(&secret.0.to_public_key()).is_empty()
}

/// The lowercase address in a User ID (`Name <a@b>` or a bare `a@b`).
fn address_of(user: &SignedUser) -> Option<String> {
    let id = String::from_utf8_lossy(user.id.id()).into_owned();
    let address = match (id.rfind('<'), id.rfind('>')) {
        (Some(open), Some(close)) if open < close => &id[open + 1..close],
        _ => id.as_str(),
    };
    let address = address.trim().to_lowercase();
    (address.contains('@') && !address.contains(char::is_whitespace)).then_some(address)
}

/// The micalg name of a hash (RFC 3156 §5, RFC 4880 §9.4 names).
fn micalg(hash: HashAlgorithm) -> &'static str {
    match hash {
        HashAlgorithm::Sha512 => "pgp-sha512",
        _ => "pgp-sha256",
    }
}

/// SHA-512 when the key needs at least that much (ECDSA on P-384 or P-521) or lists it
/// before SHA-256 among its preferences; else SHA-256.
fn hash_for(key: &dyn SigningKey, preferred: &[HashAlgorithm]) -> HashAlgorithm {
    if let PublicParams::ECDSA(params) = key.public_params()
        && matches!(params.curve(), ECCCurve::P384 | ECCCurve::P521)
    {
        return HashAlgorithm::Sha512;
    }
    let sha512 = preferred.iter().position(|h| *h == HashAlgorithm::Sha512);
    let sha256 = preferred.iter().position(|h| *h == HashAlgorithm::Sha256);
    match (sha512, sha256) {
        (Some(a), Some(b)) if a < b => HashAlgorithm::Sha512,
        (Some(_), None) => HashAlgorithm::Sha512,
        _ => HashAlgorithm::Sha256,
    }
}

/// The part of a secret key that signs, and the key's preferred hashes.
struct Signer<'a> {
    key: &'a dyn SigningKey,
    preferred: &'a [HashAlgorithm],
}

/// The newest usable signing subkey, else the primary when it may sign.
fn signing_part(key: &SignedSecretKey) -> Option<Signer<'_>> {
    let now = now();
    let primary = primary_binding(
        &key.primary_key,
        &key.details.direct_signatures,
        &key.details.users,
        &key.details.revocation_signatures,
        now,
    )?;
    let preferred = primary.preferred_hash_algs();
    let subkey = key
        .secret_subkeys
        .iter()
        .filter_map(|sub| {
            let binding = subkey_binding(sub.key.created_at(), &sub.signatures, now)?;
            binding
                .key_flags()
                .sign()
                .then_some((sub.key.created_at(), &sub.key))
        })
        .max_by_key(|(created, _)| *created)
        .map(|(_, key)| key as &dyn SigningKey);
    let chosen = match subkey {
        Some(sub) => sub,
        None if primary.key_flags().sign() => &key.primary_key as &dyn SigningKey,
        None => return None,
    };
    Some(Signer {
        key: chosen,
        preferred,
    })
}

/// A part of a recipient's key to encrypt the session key to.
enum Target<'a> {
    Primary(&'a pgp::packet::PublicKey),
    Subkey(&'a pgp::packet::PublicSubkey),
}

impl Target<'_> {
    fn encrypt_v1<R: std::io::Read>(
        &self,
        builder: &mut pgp::composed::MessageBuilder<'_, R, pgp::composed::EncryptionSeipdV1>,
        anonymous: bool,
    ) -> Result<()> {
        let mut rng = rand::rng();
        match (self, anonymous) {
            (Target::Primary(key), false) => builder.encrypt_to_key(&mut rng, *key),
            (Target::Subkey(key), false) => builder.encrypt_to_key(&mut rng, *key),
            (Target::Primary(key), true) => builder.encrypt_to_key_anonymous(&mut rng, *key),
            (Target::Subkey(key), true) => builder.encrypt_to_key_anonymous(&mut rng, *key),
        }
        .map(|_| ())
        .context("Could not encrypt to an OpenPGP key.")
    }

    fn encrypt_v2<R: std::io::Read>(
        &self,
        builder: &mut pgp::composed::MessageBuilder<'_, R, pgp::composed::EncryptionSeipdV2>,
        anonymous: bool,
    ) -> Result<()> {
        let mut rng = rand::rng();
        match (self, anonymous) {
            (Target::Primary(key), false) => builder.encrypt_to_key(&mut rng, *key),
            (Target::Subkey(key), false) => builder.encrypt_to_key(&mut rng, *key),
            (Target::Primary(key), true) => builder.encrypt_to_key_anonymous(&mut rng, *key),
            (Target::Subkey(key), true) => builder.encrypt_to_key_anonymous(&mut rng, *key),
        }
        .map(|_| ())
        .context("Could not encrypt to an OpenPGP key.")
    }
}

/// Every usable encryption subkey of `key`, else its primary when it may be encrypted to;
/// none when the key is revoked or expired.
fn encryption_keys(key: &SignedPublicKey) -> Vec<Target<'_>> {
    let now = now();
    let Some(primary) = primary_binding(
        &key.primary_key,
        &key.details.direct_signatures,
        &key.details.users,
        &key.details.revocation_signatures,
        now,
    ) else {
        return Vec::new();
    };
    let subkeys: Vec<Target<'_>> = key
        .public_subkeys
        .iter()
        .filter(|sub| {
            sub.verify_bindings(&key.primary_key).is_ok()
                && subkey_binding(sub.key.created_at(), &sub.signatures, now)
                    .is_some_and(can_encrypt)
        })
        .map(|sub| Target::Subkey(&sub.key))
        .collect();
    if !subkeys.is_empty() {
        return subkeys;
    }
    if can_encrypt(primary) {
        vec![Target::Primary(&key.primary_key)]
    } else {
        Vec::new()
    }
}

fn can_encrypt(binding: &Signature) -> bool {
    let flags = binding.key_flags();
    flags.encrypt_comms() || flags.encrypt_storage()
}

/// Whether the key's newest self-signature advertises SEIPDv2 (RFC 9580 features).
fn advertises_seipd_v2(key: &SignedPublicKey) -> bool {
    primary_binding(
        &key.primary_key,
        &key.details.direct_signatures,
        &key.details.users,
        &key.details.revocation_signatures,
        now(),
    )
    .and_then(Signature::features)
    .is_some_and(|features| features.seipd_v2())
}

/// The newest self-signature on the primary key (a direct-key one, or a User ID's), when
/// the key is neither revoked nor expired: the one whose flags, features and preferences
/// count.
fn primary_binding<'a, K: KeyDetails>(
    primary: &K,
    direct: &'a [Signature],
    users: &'a [SignedUser],
    revocations: &[Signature],
    now: u64,
) -> Option<&'a Signature> {
    if !revocations.is_empty() {
        return None;
    }
    let own = |sig: &&Signature| is_own(sig, primary);
    let newest = direct
        .iter()
        .filter(own)
        .chain(
            users
                .iter()
                .flat_map(|user| user.signatures.iter())
                .filter(|sig| sig.is_certification())
                .filter(own),
        )
        .filter(|sig| sig.created().is_some_and(|at| seconds(at) <= now))
        .max_by_key(|sig| sig.created().map(seconds).unwrap_or(0))?;
    alive(primary.created_at(), newest, now).then_some(newest)
}

/// The newest binding of a subkey, when it is neither revoked nor expired.
fn subkey_binding(created: Timestamp, signatures: &[Signature], now: u64) -> Option<&Signature> {
    if signatures
        .iter()
        .any(|sig| sig.typ() == Some(SignatureType::SubkeyRevocation))
    {
        return None;
    }
    let newest = signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
        .filter(|sig| sig.created().is_some_and(|at| seconds(at) <= now))
        .max_by_key(|sig| sig.created().map(seconds).unwrap_or(0))?;
    alive(created, newest, now).then_some(newest)
}

/// Whether a signature was made by `primary` itself (by its issuer fingerprint or key id;
/// one naming no issuer counts, as GnuPG takes it).
fn is_own<K: KeyDetails>(sig: &Signature, primary: &K) -> bool {
    let fingerprints = sig.issuer_fingerprint();
    let ids = sig.issuer_key_id();
    if fingerprints.is_empty() && ids.is_empty() {
        return true;
    }
    fingerprints.iter().any(|fp| **fp == primary.fingerprint())
        || ids.iter().any(|id| **id == primary.legacy_key_id())
}

/// Whether a key made at `created` is still valid by `binding`'s expiration.
fn alive(created: Timestamp, binding: &Signature, now: u64) -> bool {
    match binding.key_expiration_time() {
        None | Some(ExpirationDuration::NoExpiration) => true,
        Some(ExpirationDuration::Expiring { duration }) => {
            seconds(created).saturating_add(u64::from(duration.get())) > now
        }
    }
}

fn seconds(at: Timestamp) -> u64 {
    SystemTime::from(at)
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Tests' helpers: keys read straight from the fixtures, and a message decrypted and its
/// signature checked, without `engine_keys` or `engine_read` (other parts' files).
#[cfg(test)]
pub(crate) mod testing {
    use pgp::composed::{Deserializable, Message};

    use super::*;

    /// A secret key from armored bytes, unlocked with `passphrase` if it has one.
    pub(crate) fn secret(armored: &[u8], passphrase: Option<&str>) -> SecretKey {
        let (mut key, _) = SignedSecretKey::from_armor_single(armored).unwrap();
        key.verify_bindings().unwrap();
        if let Some(passphrase) = passphrase {
            let password = Password::from(passphrase);
            key.primary_key.remove_password(&password).unwrap();
            for sub in &mut key.secret_subkeys {
                sub.key.remove_password(&password).unwrap();
            }
        }
        SecretKey(key)
    }

    /// A fresh v4 key (Ed25519 + Cv25519) for `address`, advertising SEIPDv2 when `v2`,
    /// and expiring after a second when `short`.
    pub(crate) fn generated(address: &str, v2: bool) -> SecretKey {
        use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
        let mut rng = rand::rng();
        let sub = SubkeyParamsBuilder::default()
            .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
            .can_encrypt(EncryptionCaps::All)
            .build()
            .unwrap();
        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id(format!("Test <{address}>"))
            .feature_seipd_v2(v2)
            .subkeys(vec![sub]);
        let key = params.build().unwrap().generate(&mut rng).unwrap();
        SecretKey(key)
    }

    /// What `encrypt` wrote, opened with `secret`: the packet version of the encrypted
    /// data, the plaintext, and whether a signature in it verifies with `signer`.
    pub(crate) fn decrypt(
        armored: &str,
        secret: &SecretKey,
        signer: Option<&PublicKey>,
    ) -> (u8, Vec<u8>, bool) {
        let (message, _) = Message::from_armor(armored.as_bytes()).unwrap();
        let version = match &message {
            Message::Encrypted {
                edata: pgp::composed::Edata::SymEncryptedProtectedData { reader },
                ..
            } => match reader.config() {
                pgp::packet::ProtectedDataConfig::Seipd(
                    pgp::packet::SymEncryptedProtectedDataConfig::V1,
                ) => 1,
                pgp::packet::ProtectedDataConfig::Seipd(
                    pgp::packet::SymEncryptedProtectedDataConfig::V2 { aead, .. },
                ) => {
                    assert_eq!(*aead, AeadAlgorithm::Ocb);
                    2
                }
                _ => panic!("GnuPG's OCB packet"),
            },
            _ => panic!("not encrypted"),
        };
        let mut message = message.decrypt(&Password::empty(), &secret.0).unwrap();
        if message.is_compressed() {
            message = message.decompress().unwrap();
        }
        let data = message.as_data_vec().unwrap();
        let verified = signer.is_some_and(|signer| message.verify(&signer.0.primary_key).is_ok());
        (version, data, verified)
    }

    /// Whom each PKESK of what `encrypt` wrote names: its key ID (v3) or fingerprint (v6)
    /// in hex, `None` for an anonymous recipient.
    pub(crate) fn named_recipients(armored: &str) -> Vec<Option<String>> {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
        let (message, _) = Message::from_armor(armored.as_bytes()).unwrap();
        let Message::Encrypted { esk, .. } = &message else {
            panic!("not encrypted")
        };
        esk.iter()
            .filter_map(|esk| match esk {
                pgp::composed::Esk::PublicKeyEncryptedSessionKey(pkesk) => Some(pkesk),
                _ => None,
            })
            .map(|pkesk| match pkesk.id() {
                Ok(id) => (!id.is_wildcard()).then(|| hex(id.as_ref())),
                Err(_) => pkesk
                    .fingerprint()
                    .ok()
                    .flatten()
                    .map(|fp| hex(fp.as_bytes())),
            })
            .collect()
    }

    /// Every key ID and fingerprint of a key and its subkeys, in hex.
    pub(crate) fn identifiers(key: &PublicKey) -> Vec<String> {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
        let mut out = vec![
            hex(key.0.primary_key.legacy_key_id().as_ref()),
            hex(key.0.primary_key.fingerprint().as_bytes()),
        ];
        for sub in &key.0.public_subkeys {
            out.push(hex(sub.key.legacy_key_id().as_ref()));
            out.push(hex(sub.key.fingerprint().as_bytes()));
        }
        out
    }

    /// Whether `secret` cannot open what `encrypt` wrote.
    pub(crate) fn decrypt_fails(armored: &str, secret: &SecretKey) -> bool {
        let (message, _) = Message::from_armor(armored.as_bytes()).unwrap();
        message.decrypt(&Password::empty(), &secret.0).is_err()
    }

    /// `secret` as if revoked: a revocation on its primary (its own self-signature stands
    /// in for one; only its presence counts here).
    pub(crate) fn revoked(secret: SecretKey) -> SecretKey {
        let mut key = secret.0;
        let any = key.details.users[0].signatures[0].clone();
        key.details.revocation_signatures.push(any);
        SecretKey(key)
    }

    /// A detached signature checked over `data` with `signer`'s primary key.
    pub(crate) fn verify_detached(armored: &str, data: &[u8], signer: &PublicKey) -> bool {
        let (signature, _) = DetachedSignature::from_armor_single(armored.as_bytes()).unwrap();
        signature.verify(&signer.0.primary_key, data).is_ok()
    }

    /// The hash a detached signature names.
    pub(crate) fn detached_hash(armored: &str) -> Option<HashAlgorithm> {
        let (signature, _) = DetachedSignature::from_armor_single(armored.as_bytes()).unwrap();
        signature.signature.hash_alg()
    }
}
