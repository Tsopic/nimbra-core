//! Keys, on rPGP (owned by agent K): reading a secret key (unlocking it once with its
//! passphrase) or public keys, making one, writing them out, and what the user is shown
//! of them. One of the three files that use `pgp`.
//!
//! Every key read is cleaned first (`clean`): only self-signatures that verify, with a hash
//! still trusted for them, are kept, so third-party certifications (which rPGP's own
//! `verify_bindings` would refuse), forged or broken signatures and photos never reach the
//! book. What is left is then judged as of now (`judge`): revoked or expired keys and
//! subkeys, and revoked User IDs, count for nothing.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use pgp::composed::{
    ArmorOptions, Deserializable, EncryptionCaps, KeyType, PublicOrSecret, SecretKeyParamsBuilder,
    SignedKeyDetails, SignedPublicKey, SignedPublicSubKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    PublicKey as PublicKeyPacket, PublicSubkey, RevocationCode, Signature, SignatureType,
    Subpacket, SubpacketData,
};
use pgp::ser::Serialize as _;
use pgp::types::{
    EcdsaPublicParams, ExpirationDuration, KeyDetails, Password, PublicParams, SignedUser, Tag,
    Timestamp,
};

use super::{Fingerprint, ImportError, KeyInfo, MAX_KEY_BYTES};

/// SHA-1 self-signatures made from this day on are not trusted (2023-02-01, as Sequoia's
/// standard policy): older keys keep working, a forged new binding does not.
const SHA1_CUTOFF_SECS: u32 = 1_675_209_600;

/// A secret key (TSK), unlocked: its secret parts carry no passphrase any more, so it can
/// sign and decrypt in the background. Only ever in memory and in the keychain.
#[derive(Clone)]
pub(crate) struct SecretKey(pub(super) SignedSecretKey);

/// A public key (certificate), someone's or the account's own.
#[derive(Clone)]
pub(crate) struct PublicKey(pub(super) SignedPublicKey);

impl SecretKey {
    pub(crate) fn fingerprint(&self) -> Fingerprint {
        Fingerprint::from_bytes(self.0.fingerprint().as_bytes())
    }

    /// Its public half, to encrypt to oneself and to hand out.
    pub(crate) fn public(&self) -> PublicKey {
        PublicKey(self.0.to_public_key())
    }
}

impl PublicKey {
    pub(crate) fn fingerprint(&self) -> Fingerprint {
        Fingerprint::from_bytes(self.0.fingerprint().as_bytes())
    }
}

/// The fingerprint alone: the key is never written anywhere but the keychain.
impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SecretKey")
            .field(&self.fingerprint().hex())
            .finish()
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&self.fingerprint().hex())
            .finish()
    }
}

/// Reads one secret key, armored or binary, at most `MAX_KEY_BYTES`, and unlocks it with
/// `passphrase` (`NeedsPassphrase` when it has one and none was given, `WrongPassphrase`
/// when it does not unlock it). Its bindings are checked. The key comes back with the
/// passphrase taken off (`remove_password`).
pub(crate) fn parse_secret(
    bytes: &[u8],
    passphrase: Option<&str>,
) -> Result<SecretKey, ImportError> {
    super::guarded(
        || Err(ImportError::Unreadable),
        || parse_secret_unguarded(bytes, passphrase),
    )
}

/// `parse_secret` without the guard.
fn parse_secret_unguarded(
    bytes: &[u8],
    passphrase: Option<&str>,
) -> Result<SecretKey, ImportError> {
    if bytes.len() > MAX_KEY_BYTES {
        return Err(ImportError::Unreadable);
    }
    let mut found_public = false;
    let mut secret = None;
    for block in blocks(bytes) {
        let Ok((keys, _)) = PublicOrSecret::from_reader_many(block) else {
            continue;
        };
        for key in keys.flatten() {
            match key {
                PublicOrSecret::Secret(key) if secret.is_none() => secret = Some(key),
                PublicOrSecret::Secret(_) => {}
                PublicOrSecret::Public(_) => found_public = true,
            }
        }
    }
    let Some(mut key) = secret else {
        return Err(if found_public {
            ImportError::NoSecretKey
        } else {
            ImportError::Unreadable
        });
    };
    let locked = key.primary_key.secret_params().is_encrypted()
        || key
            .secret_subkeys
            .iter()
            .any(|sub| sub.key.secret_params().is_encrypted());
    if locked {
        let Some(passphrase) = passphrase.filter(|p| !p.is_empty()) else {
            return Err(ImportError::NeedsPassphrase);
        };
        let password = Password::from(passphrase);
        key.primary_key
            .remove_password(&password)
            .map_err(|_| ImportError::WrongPassphrase)?;
        for sub in &mut key.secret_subkeys {
            sub.key
                .remove_password(&password)
                .map_err(|_| ImportError::WrongPassphrase)?;
        }
    }
    let key = clean_secret(key).ok_or(ImportError::Unusable)?;
    Ok(SecretKey(key))
}

/// Reads every public key in `bytes` (one or many, armored or binary, at most
/// `MAX_KEY_BYTES`; a secret key's public half counts), each with its bindings checked.
/// Keys that do not read are left out; none at all is `Unreadable`.
pub(crate) fn parse_public(bytes: &[u8]) -> Result<Vec<PublicKey>, ImportError> {
    super::guarded(
        || Err(ImportError::Unreadable),
        || parse_public_unguarded(bytes),
    )
}

/// `parse_public` without the guard.
fn parse_public_unguarded(bytes: &[u8]) -> Result<Vec<PublicKey>, ImportError> {
    if bytes.len() > MAX_KEY_BYTES {
        return Err(ImportError::Unreadable);
    }
    let mut found = Vec::new();
    for block in blocks(bytes) {
        let Ok((keys, _)) = PublicOrSecret::from_reader_many(block) else {
            continue;
        };
        for key in keys.flatten() {
            let public = match key {
                PublicOrSecret::Public(key) => key,
                PublicOrSecret::Secret(key) => key.to_public_key(),
            };
            if let Some(public) = clean_public(public) {
                found.push(PublicKey(public));
            }
        }
    }
    if found.is_empty() {
        Err(ImportError::Unreadable)
    } else {
        Ok(found)
    }
}

/// Each armored block in `bytes` (text around them left out), or all of it when it is
/// binary: rPGP reads one armored block at a time, and a paste may hold several.
fn blocks(bytes: &[u8]) -> Vec<&[u8]> {
    const BEGIN: &[u8] = b"-----BEGIN PGP ";
    let starts: Vec<usize> = bytes
        .windows(BEGIN.len())
        .enumerate()
        .filter(|(_, window)| *window == BEGIN)
        .map(|(at, _)| at)
        .collect();
    if starts.is_empty() {
        return vec![bytes];
    }
    starts
        .iter()
        .enumerate()
        .filter_map(|(i, &start)| {
            let end = starts.get(i + 1).copied().unwrap_or(bytes.len());
            bytes.get(start..end)
        })
        .collect()
}

/// Makes a new v4 key for `name <address>`: Ed25519 to sign (primary, certify and sign),
/// a Cv25519 subkey to encrypt, advertising SEIPDv1, no passphrase, never expiring: no
/// renewal is offered, and a key that ran out would stop working without the user being
/// asked anything.
pub(crate) fn generate(name: &str, address: &str) -> Result<SecretKey> {
    generate_at(name, address, now_secs(), None)
}

/// `generate`, made at `created` (seconds since the epoch) and lasting `lifetime` seconds
/// (`None`: never expiring; an expiry is only made for tests).
pub(crate) fn generate_at(
    name: &str,
    address: &str,
    created: u32,
    lifetime: Option<u32>,
) -> Result<SecretKey> {
    let address = address.trim();
    if address_of(address).is_none() {
        bail!("not an email address");
    }
    // A name cannot break out of the User ID's form.
    let name: String = name
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>'))
        .collect();
    let name = name.trim();
    let user_id = if name.is_empty() {
        format!("<{address}>")
    } else {
        format!("{name} <{address}>")
    };
    let mut rng = rand::rng();
    let created = Timestamp::from_secs(created);
    let subkey = SubkeyParamsBuilder::default()
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_encrypt(EncryptionCaps::All)
        .created_at(created)
        .build()?;
    let key = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .created_at(created)
        .primary_user_id(user_id)
        .preferred_symmetric_algorithms(
            vec![SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128].into(),
        )
        .preferred_hash_algorithms(vec![HashAlgorithm::Sha512, HashAlgorithm::Sha256].into())
        .subkeys(vec![subkey])
        .build()?
        .generate(&mut rng)?;
    let key = match lifetime {
        Some(lifetime) => expiring(key, lifetime)?,
        None => key,
    };
    key.verify_bindings()?;
    Ok(SecretKey(key))
}

/// `key` with its User ID and subkey bindings signed again, saying it expires `lifetime`
/// seconds after it was made (rPGP's builder has no key expiry).
fn expiring(mut key: SignedSecretKey, lifetime: u32) -> Result<SignedSecretKey> {
    let duration =
        ExpirationDuration::from_secs(std::num::NonZero::new(lifetime).context("no lifetime")?);
    let with_expiry = |signature: &Signature| -> Result<pgp::packet::SignatureConfig> {
        let mut config = signature.config().context("unknown signature")?.clone();
        config
            .hashed_subpackets
            .retain(|p| !matches!(p.data, SubpacketData::KeyExpirationTime(_)));
        config
            .hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyExpirationTime(
                duration,
            ))?);
        Ok(config)
    };
    let SignedSecretKey {
        primary_key,
        details,
        secret_subkeys,
        ..
    } = &mut key;
    for user in &mut details.users {
        let signature = user.signatures.first().context("unsigned User ID")?;
        let signed = with_expiry(signature)?.sign_certification(
            &*primary_key,
            primary_key.public_key(),
            &Password::empty(),
            Tag::UserId,
            &user.id,
        )?;
        user.signatures = vec![signed];
    }
    for sub in secret_subkeys.iter_mut() {
        let signature = sub.signatures.first().context("unbound subkey")?;
        let signed = with_expiry(signature)?.sign_subkey_binding(
            &*primary_key,
            primary_key.public_key(),
            &Password::empty(),
            sub.key.public_key(),
        )?;
        sub.signatures = vec![signed];
    }
    Ok(key)
}

/// The public key, armored (`-----BEGIN PGP PUBLIC KEY BLOCK-----`), to hand out.
pub(crate) fn export_public(key: &PublicKey) -> Result<String> {
    Ok(key.0.to_armored_string(ArmorOptions::default())?)
}

/// The public key in binary, as the book keeps it and WKD serves it.
pub(crate) fn to_binary(key: &PublicKey) -> Result<Vec<u8>> {
    Ok(key.0.to_bytes()?)
}

/// A key the book kept (`to_binary`): it was cleaned before it was kept, so it is only
/// read back.
pub(crate) fn from_binary(bytes: &[u8]) -> Option<PublicKey> {
    super::guarded(|| None, || from_binary_unguarded(bytes))
}

/// `from_binary` without the guard.
fn from_binary_unguarded(bytes: &[u8]) -> Option<PublicKey> {
    SignedPublicKey::from_bytes(bytes).ok().map(PublicKey)
}

/// The secret key, armored, for a backup: locked with `passphrase` when one is given
/// (rPGP's default S2K for v4 keys: iterated and salted, AES-256 with SHA-256).
pub(crate) fn export_secret(key: &SecretKey, passphrase: Option<&str>) -> Result<String> {
    let mut key = key.0.clone();
    if let Some(passphrase) = passphrase.filter(|p| !p.is_empty()) {
        let mut rng = rand::rng();
        let password = Password::from(passphrase);
        key.primary_key.set_password(&mut rng, &password)?;
        for sub in &mut key.secret_subkeys {
            sub.key.set_password(&mut rng, &password)?;
        }
    }
    Ok(key.to_armored_string(ArmorOptions::default())?)
}

/// The secret key as the keychain keeps it (armored, unlocked), and back.
pub(crate) fn to_keychain(key: &SecretKey) -> Result<String> {
    Ok(key.0.to_armored_string(ArmorOptions::default())?)
}

pub(crate) fn from_keychain(stored: &str) -> Result<SecretKey> {
    let (key, _) = SignedSecretKey::from_armor_single(stored.as_bytes())?;
    if key.primary_key.secret_params().is_encrypted() {
        bail!("the kept key is locked");
    }
    Ok(SecretKey(key))
}

/// What the user is shown of a secret key (`has_secret` set).
pub(crate) fn secret_info(key: &SecretKey) -> KeyInfo {
    KeyInfo {
        has_secret: true,
        ..info_of(&key.0.to_public_key(), now_secs())
    }
}

/// What the user is shown of a public key.
pub(crate) fn public_info(key: &PublicKey) -> KeyInfo {
    info_of(&key.0, now_secs())
}

/// `old` and `new` (the same key) as one: every signature either has, so a copy without a
/// revocation or a new subkey never hides what the other brought.
pub(crate) fn merge(old: &PublicKey, new: &PublicKey) -> PublicKey {
    super::guarded(|| old.clone(), || merge_unguarded(old, new))
}

/// `merge` without the guard.
fn merge_unguarded(old: &PublicKey, new: &PublicKey) -> PublicKey {
    let mut merged = old.0.clone();
    if merged.primary_key != new.0.primary_key {
        return old.clone();
    }
    let details = &mut merged.details;
    union(
        &mut details.revocation_signatures,
        &new.0.details.revocation_signatures,
    );
    union(
        &mut details.direct_signatures,
        &new.0.details.direct_signatures,
    );
    for user in &new.0.details.users {
        match details.users.iter_mut().find(|kept| kept.id == user.id) {
            Some(kept) => union(&mut kept.signatures, &user.signatures),
            None => details.users.push(user.clone()),
        }
    }
    for sub in &new.0.public_subkeys {
        match merged
            .public_subkeys
            .iter_mut()
            .find(|kept| kept.key == sub.key)
        {
            Some(kept) => union(&mut kept.signatures, &sub.signatures),
            None => merged.public_subkeys.push(sub.clone()),
        }
    }
    PublicKey(merged)
}

fn union(kept: &mut Vec<Signature>, more: &[Signature]) {
    for signature in more {
        if !kept.contains(signature) {
            kept.push(signature.clone());
        }
    }
}

/// The smallest form of `key` for `address` (Autocrypt's `keydata`): the primary key, the
/// User ID for `address` with its newest self-signature, and the newest usable encryption
/// subkey with its binding. `None` when it has no User ID for `address` or cannot be
/// encrypted to.
pub(crate) fn minimal(key: &PublicKey, address: &str) -> Option<Vec<u8>> {
    let now = now_secs();
    let key = &key.0;
    let address = address.trim().to_lowercase();
    let user = key
        .details
        .users
        .iter()
        .filter(|user| !user_revoked(user))
        .find(|user| address_of(&user_id_text(user)).as_deref() == Some(address.as_str()))?;
    let user = SignedUser {
        id: user.id.clone(),
        signatures: vec![newest(&user.signatures)?.clone()],
    };
    let facts = judge(key, now);
    if facts.revoked || facts.expired {
        return None;
    }
    let subkey = key
        .public_subkeys
        .iter()
        .filter(|sub| subkey_usable(sub, now).is_some_and(|(_, encrypt)| encrypt))
        .max_by_key(|sub| sub.key.created_at().as_secs())
        .and_then(|sub| {
            Some(SignedPublicSubKey {
                key: sub.key.clone(),
                signatures: vec![newest(&sub.signatures)?.clone()],
            })
        });
    if subkey.is_none() && !facts.primary_encrypts {
        return None;
    }
    let minimal = SignedPublicKey::new(
        key.primary_key.clone(),
        SignedKeyDetails::new(
            Vec::new(),
            newest(&key.details.direct_signatures)
                .cloned()
                .into_iter()
                .collect(),
            vec![user],
            Vec::new(),
        ),
        subkey.into_iter().collect(),
    );
    minimal.to_bytes().ok()
}

/// SHA-1 of `bytes`, for WKD's hashed local part (not for anything that needs to resist
/// collisions).
pub(crate) fn sha1(bytes: &[u8]) -> Vec<u8> {
    HashAlgorithm::Sha1.digest(bytes).unwrap_or_default()
}

/// Seconds since the epoch, now.
pub(crate) fn now_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX))
        .unwrap_or(0)
}

// --- Cleaning: only valid self-signatures stay.

fn clean_public(key: SignedPublicKey) -> Option<SignedPublicKey> {
    let primary = &key.primary_key;
    let details = clean_details(&key.details, primary);
    let subkeys = key
        .public_subkeys
        .iter()
        .filter_map(|sub| {
            let signatures = good_bindings(&sub.signatures, primary, &sub.key);
            (!signatures.is_empty()).then(|| SignedPublicSubKey {
                key: sub.key.clone(),
                signatures,
            })
        })
        .collect();
    let cleaned = SignedPublicKey {
        primary_key: key.primary_key.clone(),
        details: details?,
        public_subkeys: subkeys,
    };
    cleaned.verify_bindings().ok()?;
    Some(cleaned)
}

fn clean_secret(key: SignedSecretKey) -> Option<SignedSecretKey> {
    let primary = key.primary_key.public_key().clone();
    let details = clean_details(&key.details, &primary)?;
    let public_subkeys = key
        .public_subkeys
        .iter()
        .filter_map(|sub| {
            let signatures = good_bindings(&sub.signatures, &primary, &sub.key);
            (!signatures.is_empty()).then(|| SignedPublicSubKey {
                key: sub.key.clone(),
                signatures,
            })
        })
        .collect();
    let secret_subkeys = key
        .secret_subkeys
        .into_iter()
        .filter_map(|mut sub| {
            sub.signatures = good_bindings(&sub.signatures, &primary, sub.key.public_key());
            (!sub.signatures.is_empty()).then_some(sub)
        })
        .collect();
    let cleaned = SignedSecretKey {
        primary_key: key.primary_key,
        details,
        public_subkeys,
        secret_subkeys,
    };
    cleaned.verify_bindings().ok()?;
    Some(cleaned)
}

/// The primary key's and User IDs' valid self-signatures; `None` when no User ID (and no
/// direct signature) is left to bind the key. User attributes (photos) are left out.
fn clean_details(
    details: &SignedKeyDetails,
    primary: &PublicKeyPacket,
) -> Option<SignedKeyDetails> {
    let keep_key = |signatures: &[Signature]| -> Vec<Signature> {
        signatures
            .iter()
            .filter(|sig| trusted_hash(sig) && sig.verify_key(primary).is_ok())
            .cloned()
            .collect()
    };
    let users: Vec<SignedUser> = details
        .users
        .iter()
        .filter_map(|user| {
            let signatures: Vec<Signature> = user
                .signatures
                .iter()
                .filter(|sig| {
                    trusted_hash(sig)
                        && sig
                            .verify_certification(primary, Tag::UserId, &user.id)
                            .is_ok()
                })
                .cloned()
                .collect();
            (!signatures.is_empty()).then(|| SignedUser {
                id: user.id.clone(),
                signatures,
            })
        })
        .collect();
    let direct_signatures = keep_key(&details.direct_signatures);
    if users.is_empty() && direct_signatures.is_empty() {
        return None;
    }
    Some(SignedKeyDetails {
        revocation_signatures: keep_key(&details.revocation_signatures),
        direct_signatures,
        users,
        user_attributes: Vec::new(),
    })
}

/// A subkey's bindings and revocations that verify (a signing subkey's binding with its
/// back signature).
fn good_bindings(
    signatures: &[Signature],
    primary: &PublicKeyPacket,
    subkey: &PublicSubkey,
) -> Vec<Signature> {
    signatures
        .iter()
        .filter(|sig| {
            trusted_hash(sig)
                && sig.verify_subkey_binding(primary, subkey).is_ok()
                && (sig.typ() != Some(SignatureType::SubkeyBinding)
                    || !sig.key_flags().sign()
                    || sig.embedded_signature().is_some_and(|back| {
                        back.verify_primary_key_binding(subkey, primary).is_ok()
                    }))
        })
        .cloned()
        .collect()
}

/// MD5 never; SHA-1 and RIPEMD-160 only on signatures made before `SHA1_CUTOFF_SECS`.
fn trusted_hash(signature: &Signature) -> bool {
    let made = signature.created().map(Timestamp::as_secs).unwrap_or(0);
    match signature.hash_alg() {
        None | Some(HashAlgorithm::None | HashAlgorithm::Md5) => false,
        Some(HashAlgorithm::Sha1 | HashAlgorithm::Ripemd160) => made < SHA1_CUTOFF_SECS,
        Some(_) => true,
    }
}

// --- Judging a cleaned key as of now.

struct Facts {
    revoked: bool,
    expired: bool,
    expires: Option<u32>,
    primary_signs: bool,
    primary_encrypts: bool,
}

fn newest(signatures: &[Signature]) -> Option<&Signature> {
    signatures
        .iter()
        .max_by_key(|sig| sig.created().map(Timestamp::as_secs).unwrap_or(0))
}

fn user_revoked(user: &SignedUser) -> bool {
    newest(&user.signatures).is_some_and(|sig| sig.typ() == Some(SignatureType::CertRevocation))
}

fn user_id_text(user: &SignedUser) -> String {
    String::from_utf8_lossy(user.id.id()).into_owned()
}

fn has_key_flags(signature: &Signature) -> bool {
    signature.config().is_some_and(|config| {
        config
            .hashed_subpackets()
            .any(|p| matches!(p.data, SubpacketData::KeyFlags(_)))
    })
}

fn signs(algorithm: PublicKeyAlgorithm) -> bool {
    matches!(
        algorithm,
        PublicKeyAlgorithm::RSA
            | PublicKeyAlgorithm::RSASign
            | PublicKeyAlgorithm::DSA
            | PublicKeyAlgorithm::ECDSA
            | PublicKeyAlgorithm::EdDSALegacy
            | PublicKeyAlgorithm::Ed25519
            | PublicKeyAlgorithm::Ed448
    )
}

fn encrypts(algorithm: PublicKeyAlgorithm) -> bool {
    matches!(
        algorithm,
        PublicKeyAlgorithm::RSA
            | PublicKeyAlgorithm::RSAEncrypt
            | PublicKeyAlgorithm::ECDH
            | PublicKeyAlgorithm::X25519
            | PublicKeyAlgorithm::X448
    )
}

/// What a signature's key flags (or, without any, its algorithm) let the key do:
/// (sign, encrypt).
fn uses(signature: Option<&Signature>, algorithm: PublicKeyAlgorithm) -> (bool, bool) {
    match signature.filter(|sig| has_key_flags(sig)) {
        Some(sig) => {
            let flags = sig.key_flags();
            (
                flags.sign() && signs(algorithm),
                (flags.encrypt_comms() || flags.encrypt_storage()) && encrypts(algorithm),
            )
        }
        None => (signs(algorithm), encrypts(algorithm)),
    }
}

fn expiry_of(created: Timestamp, signature: Option<&Signature>) -> Option<u32> {
    let lifetime = signature?.key_expiration_time()?.as_secs()?;
    Some(created.as_secs().saturating_add(lifetime))
}

fn judge(key: &SignedPublicKey, now: u32) -> Facts {
    let users: Vec<&SignedUser> = key
        .details
        .users
        .iter()
        .filter(|user| !user_revoked(user))
        .collect();
    let primary_user = users
        .iter()
        .find(|user| user.is_primary())
        .or(users.first());
    let binding = primary_user.and_then(|user| newest(&user.signatures));
    let direct = newest(&key.details.direct_signatures);
    let self_signature = binding.or(direct);
    let created = key.primary_key.created_at();
    let expires = expiry_of(created, binding).or_else(|| expiry_of(created, direct));
    let (primary_signs, primary_encrypts) = uses(self_signature, key.primary_key.algorithm());
    Facts {
        revoked: !key.details.revocation_signatures.is_empty() || users.is_empty(),
        expired: expires.is_some_and(|at| at <= now),
        expires,
        primary_signs,
        primary_encrypts,
    }
}

/// What a live subkey can do (sign, encrypt); `None` when it is revoked or expired.
fn subkey_usable(sub: &SignedPublicSubKey, now: u32) -> Option<(bool, bool)> {
    if sub
        .signatures
        .iter()
        .any(|sig| sig.typ() == Some(SignatureType::SubkeyRevocation))
    {
        return None;
    }
    let binding = newest(&sub.signatures)?;
    if expiry_of(sub.key.created_at(), Some(binding)).is_some_and(|at| at <= now) {
        return None;
    }
    Some(uses(Some(binding), sub.key.algorithm()))
}

/// How a key stood when it made a signature (`engine_read`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Valid then (perhaps expired or retired since, which does not undo what it signed).
    Valid,
    /// Revoked: compromised, for no reason given, or retired or superseded before it.
    Revoked,
    /// Expired already.
    Expired,
    /// Not made yet: dated before the key (or its signing subkey) was.
    Unborn,
}

/// How `key` stood at `made` (seconds since the epoch) for a signature made with its
/// primary key or with `subkey`. A revocation for a superseded or retired key leaves
/// what it signed before it standing; any other revocation, whenever made, does not.
pub(crate) fn standing(
    key: &SignedPublicKey,
    subkey: Option<&SignedPublicSubKey>,
    made: u32,
) -> Standing {
    if made < key.primary_key.created_at().as_secs()
        || subkey.is_some_and(|sub| made < sub.key.created_at().as_secs())
    {
        return Standing::Unborn;
    }
    let subkey_signatures = subkey.map_or(&[][..], |sub| &sub.signatures[..]);
    if revoked_at(&key.details.revocation_signatures, made) || revoked_at(subkey_signatures, made) {
        return Standing::Revoked;
    }
    if judge(key, made).expires.is_some_and(|at| at <= made) {
        return Standing::Expired;
    }
    if let Some(sub) = subkey {
        let bindings: Vec<Signature> = sub
            .signatures
            .iter()
            .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
            .cloned()
            .collect();
        if expiry_of(sub.key.created_at(), newest(&bindings)).is_some_and(|at| at <= made) {
            return Standing::Expired;
        }
    }
    Standing::Valid
}

/// Whether `key`'s primary key (`subkey` `None`) or `subkey` may make data signatures, as
/// its self-signatures say at `made`: the primary key by its self-signature's flags (or,
/// without any, its algorithm); a subkey only by its newest binding's sign flag with a back
/// signature that holds, so that nobody can claim another's signing subkey as their own.
pub(crate) fn may_sign(
    key: &SignedPublicKey,
    subkey: Option<&SignedPublicSubKey>,
    made: u32,
) -> bool {
    let Some(sub) = subkey else {
        return judge(key, made).primary_signs;
    };
    let bindings: Vec<Signature> = sub
        .signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
        .cloned()
        .collect();
    newest(&bindings).is_some_and(|binding| {
        has_key_flags(binding)
            && binding.key_flags().sign()
            && signs(sub.key.algorithm())
            && binding.embedded_signature().is_some_and(|back| {
                back.verify_primary_key_binding(&sub.key, &key.primary_key)
                    .is_ok()
            })
    })
}

/// Whether a revocation among `signatures` counts against a signature made at `made`.
fn revoked_at(signatures: &[Signature], made: u32) -> bool {
    signatures
        .iter()
        .filter(|sig| {
            matches!(
                sig.typ(),
                Some(SignatureType::KeyRevocation | SignatureType::SubkeyRevocation)
            )
        })
        .any(|sig| {
            let soft = matches!(
                sig.revocation_reason_code(),
                Some(RevocationCode::KeySuperseded | RevocationCode::KeyRetired)
            );
            let at = sig.created().map(Timestamp::as_secs).unwrap_or(0);
            !soft || made >= at
        })
}

fn info_of(key: &SignedPublicKey, now: u32) -> KeyInfo {
    let facts = judge(key, now);
    let live = !facts.revoked && !facts.expired;
    let (mut can_sign, mut can_encrypt) = (facts.primary_signs, facts.primary_encrypts);
    for sub in &key.public_subkeys {
        if let Some((sign, encrypt)) = subkey_usable(sub, now) {
            can_sign |= sign;
            can_encrypt |= encrypt;
        }
    }
    let mut users: Vec<&SignedUser> = key
        .details
        .users
        .iter()
        .filter(|user| !user_revoked(user))
        .collect();
    // The primary User ID first.
    users.sort_by_key(|user| !user.is_primary());
    let user_ids: Vec<String> = users.iter().map(|user| user_id_text(user)).collect();
    let mut addresses: Vec<String> = Vec::new();
    for address in user_ids.iter().filter_map(|id| address_of(id)) {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    KeyInfo {
        fingerprint: Fingerprint::from_bytes(key.fingerprint().as_bytes()),
        user_ids,
        addresses,
        created_ms: i64::from(key.primary_key.created_at().as_secs()) * 1000,
        expires_ms: facts.expires.map(|at| i64::from(at) * 1000),
        algorithm: algorithm_name(&key.primary_key),
        can_sign: live && can_sign,
        can_encrypt: live && can_encrypt,
        has_secret: false,
    }
}

/// The primary key's algorithm, as GnuPG and Thunderbird name it.
fn algorithm_name(key: &PublicKeyPacket) -> String {
    match key.public_params() {
        PublicParams::RSA(_) => {
            // An MPI starts with its length in bits.
            let bits = key
                .public_params()
                .to_bytes()
                .ok()
                .and_then(|bytes| Some(u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?])));
            match bits {
                Some(bits) => format!("RSA {bits}"),
                None => "RSA".into(),
            }
        }
        PublicParams::EdDSALegacy(_) | PublicParams::Ed25519(_) => "Ed25519".into(),
        PublicParams::Ed448(_) => "Ed448".into(),
        PublicParams::ECDSA(EcdsaPublicParams::P256 { .. }) => "ECDSA P-256".into(),
        PublicParams::ECDSA(EcdsaPublicParams::P384 { .. }) => "ECDSA P-384".into(),
        PublicParams::ECDSA(_) => "ECDSA".into(),
        PublicParams::DSA(_) => "DSA".into(),
        PublicParams::ECDH(_) | PublicParams::X25519(_) => "Cv25519".into(),
        PublicParams::X448(_) => "X448".into(),
        PublicParams::Elgamal(_) => "ElGamal".into(),
        _ => format!("{:?}", key.algorithm()),
    }
}

/// The address in a User ID ("Ana <ana@example.com>" or a bare address), lowercase.
pub(crate) fn address_of(user_id: &str) -> Option<String> {
    let inner = match (user_id.rfind('<'), user_id.rfind('>')) {
        (Some(open), Some(close)) if open < close => user_id.get(open + 1..close)?,
        _ => user_id,
    };
    let inner = inner.trim();
    let (local, domain) = inner.rsplit_once('@')?;
    let fine = !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && inner.len() <= 254
        && !inner.chars().any(|c| c.is_whitespace() || c.is_control());
    fine.then(|| inner.to_lowercase())
}

// --- Test helpers: keys in states the fixtures do not have.

/// `key` with a key revocation added (tests).
#[cfg(test)]
pub(crate) fn revoked(key: &SecretKey) -> Result<SecretKey> {
    use pgp::packet::SignatureConfig;
    let mut key = key.0.clone();
    let mut rng = rand::rng();
    let mut config =
        SignatureConfig::from_key(&mut rng, &key.primary_key, SignatureType::KeyRevocation)?;
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))?,
    ];
    let signature = config.sign_key(
        &key.primary_key,
        &Password::empty(),
        key.primary_key.public_key(),
    )?;
    key.details.revocation_signatures.push(signature);
    Ok(SecretKey(key))
}

/// `key` with a key revocation made at `at` (seconds since the epoch), saying it was
/// superseded (`superseded`) or compromised (tests).
#[cfg(test)]
pub(crate) fn revoked_on(key: &SecretKey, at: u32, superseded: bool) -> Result<SecretKey> {
    use pgp::packet::SignatureConfig;
    let mut key = key.0.clone();
    let mut rng = rand::rng();
    let mut config =
        SignatureConfig::from_key(&mut rng, &key.primary_key, SignatureType::KeyRevocation)?;
    let code = if superseded {
        RevocationCode::KeySuperseded
    } else {
        RevocationCode::KeyCompromised
    };
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            at,
        )))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))?,
        Subpacket::regular(SubpacketData::RevocationReason(code, "test".into()))?,
    ];
    let signature = config.sign_key(
        &key.primary_key,
        &Password::empty(),
        key.primary_key.public_key(),
    )?;
    key.details.revocation_signatures.push(signature);
    Ok(SecretKey(key))
}

/// How many signatures `key`'s User IDs carry (tests).
#[cfg(test)]
pub(crate) fn user_signature_count(key: &PublicKey) -> usize {
    key.0
        .details
        .users
        .iter()
        .map(|user| user.signatures.len())
        .sum()
}

/// How many User IDs and subkeys `key` has (tests).
#[cfg(test)]
pub(crate) fn shape(key: &PublicKey) -> (usize, usize) {
    (key.0.details.users.len(), key.0.public_subkeys.len())
}

/// `key` with a User ID certified by `certifier` (a third party) added (tests).
#[cfg(test)]
pub(crate) fn certified_by(key: &PublicKey, certifier: &SecretKey) -> Result<PublicKey> {
    use pgp::packet::SignatureConfig;
    let mut key = key.0.clone();
    let mut rng = rand::rng();
    let signer = &certifier.0.primary_key;
    let user = key.details.users.first_mut().context("no User ID")?;
    let mut config = SignatureConfig::from_key(&mut rng, signer, SignatureType::CertGeneric)?;
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
    ];
    let signature = config.sign_certification_third_party(
        signer,
        &Password::empty(),
        &key.primary_key,
        Tag::UserId,
        &user.id,
    )?;
    user.signatures.push(signature);
    Ok(PublicKey(key))
}

/// `key` with another User ID, self-signed (tests).
#[cfg(test)]
pub(crate) fn with_user_id(key: &SecretKey, user_id: &str) -> Result<SecretKey> {
    use pgp::packet::{SignatureConfig, UserId};
    let mut key = key.0.clone();
    let mut rng = rand::rng();
    let id = UserId::from_str(Default::default(), user_id)?;
    let mut config =
        SignatureConfig::from_key(&mut rng, &key.primary_key, SignatureType::CertPositive)?;
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))?,
    ];
    let signature = config.sign_certification(
        &key.primary_key,
        key.primary_key.public_key(),
        &Password::empty(),
        Tag::UserId,
        &id,
    )?;
    key.details.users.push(SignedUser {
        id,
        signatures: vec![signature],
    });
    Ok(SecretKey(key))
}
