//! The account's own secret key (owned by agent K), one an account: imported (armored or
//! binary, its passphrase asked once and taken off) or generated, and kept in the system
//! keychain, armored and unlocked (service `nimbra`, user `openpgp-{account}`). The file
//! and the passphrase are never kept. Read once a run, then held in memory.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use anyhow::{Context, Result, anyhow};

use super::engine_keys;
use super::{ImportError, KeyInfo, SecretKey};

const KEYCHAIN_SERVICE: &str = "nimbra";

/// Imports `bytes` (armored or binary, at most `MAX_KEY_BYTES`) as `account`'s secret key,
/// in place of any it had, once it is checked: it is a secret key, unlocks with
/// `passphrase` when it has one (`NeedsPassphrase` when none was given), has a User ID for
/// one of `addresses`, and can sign or be encrypted to. Its public half goes in the book
/// as `Verified`. Blocking (keychain).
pub fn import(
    account: &str,
    addresses: &[&str],
    bytes: &[u8],
    passphrase: Option<&str>,
) -> Result<KeyInfo, ImportError> {
    let key = engine_keys::parse_secret(bytes, passphrase)?;
    let info = engine_keys::secret_info(&key);
    if !addresses.iter().any(|address| info.is_for(address)) {
        return Err(ImportError::NotForAddress);
    }
    if !info.can_sign && !info.can_encrypt {
        return Err(ImportError::Unusable);
    }
    keep(account, key).map_err(|_| ImportError::Keychain)?;
    Ok(info)
}

/// Makes a new key for `name <address>` as `account`'s (`engine_keys::generate`), in place
/// of any it had. Blocking (keychain).
pub fn generate(account: &str, name: &str, address: &str) -> Result<KeyInfo> {
    let key = engine_keys::generate(name, address)?;
    let info = engine_keys::secret_info(&key);
    keep(account, key)?;
    Ok(info)
}

/// Puts `key` in the keychain as `account`'s, its public half in the book, and holds it for
/// the rest of the run.
fn keep(account: &str, key: SecretKey) -> Result<()> {
    let armored = engine_keys::to_keychain(&key)?;
    #[cfg(test)]
    crate::testing::keychain_in_memory();
    crate::secret_store::save(KEYCHAIN_SERVICE, &user(account), &armored)
        .context("saving the OpenPGP key")?;
    super::book::learn_own(&key.public());
    loaded_keys().insert(account.to_string(), Held::Key(Some(Arc::new(key))));
    Ok(())
}

/// `account`'s key, as the user is shown it, if it has one on this device. Blocking: may
/// wait on the keychain the first time.
pub fn info(account: &str) -> Result<Option<KeyInfo>> {
    Ok(loaded(account)?.map(|key| engine_keys::secret_info(&key)))
}

/// `account`'s public key, armored, to hand out; `None` without one. Blocking (keychain).
pub fn export_public(account: &str) -> Result<Option<String>> {
    loaded(account)?
        .map(|key| engine_keys::export_public(&key.public()))
        .transpose()
}

/// `account`'s secret key, armored, for a backup, locked with `passphrase` when given;
/// `None` without one. Blocking (keychain).
pub fn export_backup(account: &str, passphrase: Option<&str>) -> Result<Option<String>> {
    loaded(account)?
        .map(|key| engine_keys::export_secret(&key, passphrase))
        .transpose()
}

/// Forgets `account`'s key. Blocking (keychain).
pub fn remove(account: &str) {
    #[cfg(test)]
    crate::testing::keychain_in_memory();
    crate::secret_store::forget(KEYCHAIN_SERVICE, &user(account));
    loaded_keys().insert(account.to_string(), Held::Key(None));
}

/// `account`'s key, read from the keychain once a run. A keychain that refused (locked,
/// or access denied) is not asked again this run until the key is imported, made or
/// removed, or `refresh` is called: macOS would put up its question for every message.
pub(super) fn loaded(account: &str) -> Result<Option<Arc<SecretKey>>> {
    if let Some(held) = loaded_keys().get(account) {
        return held.key();
    }
    // No test ever reaches the system's keychain through here.
    #[cfg(test)]
    crate::testing::keychain_in_memory();
    let read = match crate::secret_store::load(KEYCHAIN_SERVICE, &user(account)) {
        Ok(armored) => match engine_keys::from_keychain(&armored) {
            Ok(key) => Held::Key(Some(Arc::new(key))),
            Err(_) => Held::Refused,
        },
        Err(keyring_core::Error::NoEntry) => Held::Key(None),
        Err(_) => Held::Refused,
    };
    // An import, a new key or a removal that landed while the keychain was read wins
    // over what was read before it.
    loaded_keys()
        .entry(account.to_string())
        .or_insert(read)
        .key()
}

/// Asks the keychain for `account`'s key again on next use (after the user unlocked it,
/// say). Blocking: no.
pub fn refresh(account: &str) {
    loaded_keys().remove(account);
}

/// What was read of an account's key this run.
#[derive(Clone)]
enum Held {
    /// Its key, or `None`: it has none.
    Key(Option<Arc<SecretKey>>),
    /// The keychain refused, or what it gave could not be read.
    Refused,
}

impl Held {
    fn key(&self) -> Result<Option<Arc<SecretKey>>> {
        match self {
            Held::Key(key) => Ok(key.clone()),
            Held::Refused => Err(anyhow!("The keychain did not give the OpenPGP key.")),
        }
    }
}

type Loaded = HashMap<String, Held>;

fn loaded_keys() -> std::sync::MutexGuard<'static, Loaded> {
    static LOADED: LazyLock<Mutex<Loaded>> = LazyLock::new(Mutex::default);
    LOADED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lets go of what was read of `account`, as a new run would start.
#[cfg(test)]
pub(super) fn forget_loaded(account: &str) {
    refresh(account);
}

/// What was read of `account` is a refusal (tests).
#[cfg(test)]
pub(super) fn hold_refused(account: &str) {
    loaded_keys().insert(account.to_string(), Held::Refused);
}

fn user(account: &str) -> String {
    format!("openpgp-{account}")
}

#[cfg(test)]
#[path = "tests_keys.rs"]
mod tests_keys;
