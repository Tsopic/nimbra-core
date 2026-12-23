//! Other people's public keys (owned by agent K), by address, kept in an app-wide
//! encrypted store (`Store::open_shared("openpgp")`), so every account's mail adds to it
//! and can use it. Each key keeps where it came from (`KeyOrigin`), how far it is trusted
//! (`Trust`), and when it was first and last seen. Nothing is learned from a signature
//! alone: keys come from the user, Autocrypt (accounts with a key only), WKD, a key server
//! on request, or a key attached to a message that the user adds.
//!
//! Which addresses a key is filed under:
//! - A key found for an address (Autocrypt's `addr` that matched From, the address WKD or
//!   the key server was asked for) is filed under that address alone, never under its
//!   other User IDs: anyone can put anyone's address in a User ID of their own key.
//! - A key the user imports or adds (and their own) is filed under all its addresses.
//!
//! Trust, per key:
//! - A key the user imports (or their own) is `Verified`; any other is trusted on first use
//!   (`Unverified`).
//! - A different key for an address whose key the user verified or already encrypted to
//!   comes in `Changed`: kept beside the old one, never used to encrypt, until the user
//!   verifies it (`mark_verified`) or removes one of them. An expired or revoked old key
//!   does not hold a new one back.
//! - Among unpinned Autocrypt keys the newest header wins; an older one is ignored.
//!
//! Which key mail to an address is encrypted to: of its usable keys that are not
//! `Changed`, a verified one first, then one already encrypted to, then the newest.
//!
//! Reading never makes anything: until a key is first kept, there is no store, no folder
//! and no keychain item, and reading finds an empty book. What is read is held in memory
//! (`snapshot`) until the next write; a store that could not be opened is tried again on
//! the next write, or a minute later for reading.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
#[cfg(not(test))]
use std::time::Duration;
use std::time::Instant;

use anyhow::{Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use super::engine_keys;
use super::{Fingerprint, ImportError, KeyInfo, KeyOrigin, MissingKeys, PublicKey, Trust};
use crate::store::Store;

const RECORD: &str = "keys";

/// How often a key seen again (the same Autocrypt header on every message) is written.
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// How long reading waits before asking a keychain that refused again.
#[cfg(not(test))]
const READ_RETRY: Duration = Duration::from_secs(60);

/// A public key in the book, as the user is shown it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownKey {
    /// Its `addresses` are the ones it is filed under (see the module's docs).
    pub info: KeyInfo,
    pub origin: KeyOrigin,
    pub trust: Trust,
    /// When it was first and last seen, in milliseconds since the epoch.
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

/// Every key, by fingerprint (uppercase hex).
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Book {
    keys: BTreeMap<String, Entry>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    /// The key in binary, cleaned (`engine_keys::parse_public`), base64.
    key: String,
    /// The addresses it is filed under, lowercase (see the module's docs).
    addresses: Vec<String>,
    origin: KeyOrigin,
    trust: Trust,
    first_seen_ms: i64,
    last_seen_ms: i64,
    /// The date of the newest Autocrypt header that brought it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    autocrypt_ms: Option<i64>,
    /// Its last Autocrypt header said `prefer-encrypt=mutual`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    prefer_mutual: bool,
    /// When the user verified (or imported) it: the latest word wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_ms: Option<i64>,
    /// Mail was encrypted to it: from then on a different key for its addresses is a
    /// change, not a first use.
    #[serde(default)]
    encrypted_to: bool,
}

impl Entry {
    fn bytes(&self) -> Option<Vec<u8>> {
        STANDARD.decode(&self.key).ok()
    }

    fn key(&self) -> Option<PublicKey> {
        engine_keys::from_binary(&self.bytes()?)
    }

    /// The user stands by it: a different key for its addresses is a change.
    fn pinned(&self) -> bool {
        self.trust == Trust::Verified || self.encrypted_to
    }

    /// Which of two candidates wins for an address (`info` is this entry's): a verified
    /// one, the one verified last; else one encrypted to, then the newest seen; then the
    /// newest made.
    fn rank(&self, info: &KeyInfo) -> (bool, bool, i64, i64) {
        let verified = self.trust == Trust::Verified;
        let when = if verified {
            self.verified_ms.unwrap_or(self.first_seen_ms)
        } else {
            self.autocrypt_ms.unwrap_or(self.first_seen_ms)
        };
        (
            verified,
            !verified && self.encrypted_to,
            when,
            info.created_ms,
        )
    }
}

// --- The store, opened for reading without making it, and for writing.

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

static STORE: Mutex<Option<Arc<Store>>> = Mutex::new(None);
static READ_REFUSED: Mutex<Option<Instant>> = Mutex::new(None);

/// The store, made on first use: only for writing. Not remembered when it fails, so a
/// keychain locked at the first write is asked again at the next.
fn writable() -> Option<Arc<Store>> {
    let mut held = lock(&STORE);
    if let Some(store) = held.as_ref() {
        return Some(store.clone());
    }
    #[cfg(test)]
    let opened = Some(Store::temp());
    #[cfg(not(test))]
    let opened = Store::open_shared("openpgp").ok();
    let store = Arc::new(opened?);
    *held = Some(store.clone());
    *lock(&READ_REFUSED) = None;
    Some(store)
}

/// The store if it was made, for reading: `None` (an empty book) when it was not, without
/// making it. A keychain that refused is asked again a minute later at the earliest.
fn readable() -> Option<Arc<Store>> {
    #[cfg(test)]
    return writable();
    #[cfg(not(test))]
    {
        let mut held = lock(&STORE);
        if let Some(store) = held.as_ref() {
            return Some(store.clone());
        }
        if lock(&READ_REFUSED).is_some_and(|at| at.elapsed() < READ_RETRY) {
            return None;
        }
        match Store::open_shared_if_made("openpgp") {
            Ok(Some(store)) => {
                let store = Arc::new(store);
                *held = Some(store.clone());
                Some(store)
            }
            Ok(None) => None,
            Err(_) => {
                *lock(&READ_REFUSED) = Some(Instant::now());
                None
            }
        }
    }
}

/// Changes the book on disk and holds the result as the new snapshot.
fn write(change: impl FnOnce(&mut Book)) -> Result<()> {
    let Some(store) = writable() else {
        bail!("The key book is not available.");
    };
    let book = store.update(RECORD, change)?;
    WRITES.fetch_add(1, Ordering::SeqCst);
    *lock(&SNAPSHOT) = Some(Arc::new(Snapshot::of(&book)));
    Ok(())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

// --- The book as read, held until the next write.

static SNAPSHOT: Mutex<Option<Arc<Snapshot>>> = Mutex::new(None);
/// Counts writes, so a snapshot read while one landed is not held over it.
static WRITES: AtomicU64 = AtomicU64::new(0);

/// The book as read, each key parsed once. For reading mail: cheap after the first call,
/// never makes the store. Blocking (disk, keychain) the first time.
#[derive(Default)]
pub(crate) struct Snapshot {
    items: Vec<Item>,
}

struct Item {
    fingerprint: Fingerprint,
    entry: Entry,
    key: PublicKey,
}

impl Snapshot {
    fn of(book: &Book) -> Self {
        let items = book
            .keys
            .iter()
            .filter_map(|(fingerprint, entry)| {
                Some(Item {
                    fingerprint: Fingerprint::from_hex(fingerprint)?,
                    entry: entry.clone(),
                    key: entry.key()?,
                })
            })
            .collect();
        Self { items }
    }

    fn item(&self, fingerprint: &Fingerprint) -> Option<&Item> {
        self.items
            .iter()
            .find(|item| item.fingerprint == *fingerprint)
    }

    /// Every key filed under `address` (any trust), to check its signatures with.
    pub(crate) fn keys_of(&self, address: &str) -> Vec<PublicKey> {
        let address = address.trim().to_lowercase();
        self.items
            .iter()
            .filter(|item| item.entry.addresses.contains(&address))
            .map(|item| item.key.clone())
            .collect()
    }

    /// How far the key with this fingerprint is trusted, if the book has it.
    pub(crate) fn trust(&self, fingerprint: &Fingerprint) -> Option<Trust> {
        self.item(fingerprint).map(|item| item.entry.trust)
    }

    /// Every key, with its trust and the addresses it is filed under (to find an issuer).
    pub(crate) fn keys(&self) -> impl Iterator<Item = (&PublicKey, Trust, &[String])> {
        self.items
            .iter()
            .map(|item| (&item.key, item.entry.trust, item.entry.addresses.as_slice()))
    }

    /// A book holding these keys, each under its own addresses, trusted as given (tests
    /// that read mail with a book of their own).
    #[cfg(test)]
    pub(crate) fn holding(keys: &[(PublicKey, Trust)]) -> Self {
        let items = keys
            .iter()
            .filter_map(|(key, trust)| {
                Some(Item {
                    fingerprint: key.fingerprint(),
                    entry: Entry {
                        key: STANDARD.encode(engine_keys::to_binary(key).ok()?),
                        addresses: engine_keys::public_info(key).addresses,
                        origin: KeyOrigin::Imported,
                        trust: *trust,
                        first_seen_ms: 0,
                        last_seen_ms: 0,
                        autocrypt_ms: None,
                        prefer_mutual: false,
                        verified_ms: None,
                        encrypted_to: false,
                    },
                    key: key.clone(),
                })
            })
            .collect();
        Self { items }
    }

    fn known(item: &Item) -> KnownKey {
        let mut info = engine_keys::public_info(&item.key);
        info.addresses.retain(|a| item.entry.addresses.contains(a));
        KnownKey {
            info,
            origin: item.entry.origin,
            trust: item.entry.trust,
            first_seen_ms: item.entry.first_seen_ms,
            last_seen_ms: item.entry.last_seen_ms,
        }
    }

    /// The key mail to `address` is encrypted to (module docs), with `changed` keys
    /// allowed when no other can.
    fn chosen(&self, address: &str, changed: bool) -> Option<&Item> {
        self.items
            .iter()
            .filter(|item| item.entry.addresses.iter().any(|a| a == address))
            .filter(|item| changed || item.entry.trust != Trust::Changed)
            .map(|item| (item, engine_keys::public_info(&item.key)))
            .filter(|(_, info)| info.can_encrypt)
            .max_by_key(|(item, info)| item.entry.rank(info))
            .map(|(item, _)| item)
    }
}

/// The book as read (see `Snapshot`).
pub(crate) fn snapshot() -> Arc<Snapshot> {
    if let Some(held) = lock(&SNAPSHOT).clone() {
        return held;
    }
    let writes = WRITES.load(Ordering::SeqCst);
    let Some(store) = readable() else {
        return Arc::default();
    };
    let book: Book = store.load(RECORD).unwrap_or_default();
    let read = Arc::new(Snapshot::of(&book));
    let mut held = lock(&SNAPSHOT);
    if held.is_none() && WRITES.load(Ordering::SeqCst) == writes {
        *held = Some(read.clone());
    }
    read
}

// --- Writing.

/// How strongly an origin speaks for a key: a key seen again keeps the strongest.
fn weight(origin: KeyOrigin) -> u8 {
    match origin {
        KeyOrigin::Imported => 4,
        KeyOrigin::Manual | KeyOrigin::Attached => 3,
        KeyOrigin::Keyserver | KeyOrigin::Wkd => 2,
        KeyOrigin::Autocrypt => 1,
    }
}

/// Adds every public key in `bytes` (one or many, armored or binary) as from `origin`,
/// under all their addresses (the user's own choice); `Imported` ones are `Verified`,
/// others trusted on first use, and a different key for an address that had a verified
/// one is `Changed`, not swapped in. Blocking (disk).
pub fn add(bytes: &[u8], origin: KeyOrigin) -> Result<Vec<KeyInfo>, ImportError> {
    add_keys(bytes, origin, None)
}

/// As `add`, for keys found for `address` (WKD, a key server): only those with a User ID
/// for it, filed under it alone. Blocking (disk).
pub(super) fn add_for(
    bytes: &[u8],
    origin: KeyOrigin,
    address: &str,
) -> Result<Vec<KeyInfo>, ImportError> {
    add_keys(bytes, origin, Some(&address.trim().to_lowercase()))
}

fn add_keys(
    bytes: &[u8],
    origin: KeyOrigin,
    scope: Option<&str>,
) -> Result<Vec<KeyInfo>, ImportError> {
    let keys = engine_keys::parse_public(bytes)?;
    let mut added = Vec::new();
    write(|book| {
        for key in &keys {
            if let Some(info) = keep(book, key, origin, scope, None, now_ms()) {
                added.push(info);
            }
        }
    })
    .map_err(|_| ImportError::Keychain)?;
    if added.is_empty() {
        return Err(ImportError::Unusable);
    }
    Ok(added)
}

/// Keeps the account's own public key, `Verified` (`identity`).
pub(super) fn learn_own(key: &PublicKey) {
    let _ = write(|book| {
        keep(book, key, KeyOrigin::Imported, None, None, now_ms());
    });
}

/// Keeps a key an Autocrypt header from `address`, dated `date_ms`, brought (`autocrypt`),
/// under `address` alone, unless that address has a newer one from Autocrypt. Writes only
/// when something changed: a key new for the address, new parts of a known one, a newer
/// header or another `prefer-encrypt`; a key seen again is written once a day at most.
/// Blocking (disk).
pub(super) fn learn_autocrypt(key: &PublicKey, address: &str, date_ms: i64, prefer_mutual: bool) {
    let address = address.trim().to_lowercase();
    if !engine_keys::public_info(key).is_for(&address) {
        return;
    }
    let now = now_ms();
    let fingerprint = key.fingerprint().hex();
    let newer_elsewhere = |kept: &str, entry: &Entry| {
        kept != fingerprint
            && entry.addresses.contains(&address)
            && entry.autocrypt_ms.is_some_and(|at| at > date_ms)
            && !entry.pinned()
    };
    let book = snapshot();
    if book
        .items
        .iter()
        .any(|item| newer_elsewhere(&item.fingerprint.hex(), &item.entry))
    {
        return;
    }
    if let Some(item) = book.item(&key.fingerprint())
        && item.entry.addresses.contains(&address)
    {
        let entry = &item.entry;
        let new_parts =
            engine_keys::to_binary(&engine_keys::merge(&item.key, key)).ok() != entry.bytes();
        let newer_header = entry
            .autocrypt_ms
            .is_none_or(|at| date_ms > at.saturating_add(DAY_MS));
        let stale = now.saturating_sub(entry.last_seen_ms) >= DAY_MS;
        if !new_parts && !newer_header && !stale && entry.prefer_mutual == prefer_mutual {
            return;
        }
    }
    let _ = write(|book| {
        let newer = book
            .keys
            .iter()
            .any(|(kept, entry)| newer_elsewhere(kept, entry));
        if !newer {
            keep(
                book,
                key,
                KeyOrigin::Autocrypt,
                Some(&address),
                Some((date_ms, prefer_mutual)),
                now,
            );
        }
    });
}

/// Keeps `key` in `book` as from `origin`, under `scope` alone when given (else all its
/// addresses), following the trust rules (module docs); what the user is shown of it,
/// `None` when it was not kept (no address, or nothing it can do).
fn keep(
    book: &mut Book,
    key: &PublicKey,
    origin: KeyOrigin,
    scope: Option<&str>,
    autocrypt: Option<(i64, bool)>,
    now: i64,
) -> Option<KeyInfo> {
    let fingerprint = key.fingerprint().hex();
    if let Some(entry) = book.keys.get_mut(&fingerprint) {
        let merged = entry
            .key()
            .map(|kept| engine_keys::merge(&kept, key))
            .unwrap_or_else(|| key.clone());
        let bytes = engine_keys::to_binary(&merged).ok()?;
        let mut info = engine_keys::public_info(&merged);
        // A User ID revoked since is no longer filed; new ones only as `scope` allows.
        entry.addresses.retain(|a| info.addresses.contains(a));
        for address in filed(&info, scope) {
            if !entry.addresses.contains(&address) {
                entry.addresses.push(address);
            }
        }
        entry.key = STANDARD.encode(bytes);
        entry.last_seen_ms = entry.last_seen_ms.max(now);
        if weight(origin) > weight(entry.origin) {
            entry.origin = origin;
        }
        if origin == KeyOrigin::Imported {
            entry.trust = Trust::Verified;
            entry.verified_ms = Some(now);
        }
        if let Some((date, prefer_mutual)) = autocrypt {
            entry.autocrypt_ms = Some(entry.autocrypt_ms.map_or(date, |kept| kept.max(date)));
            entry.prefer_mutual = prefer_mutual;
        }
        info.addresses.retain(|a| entry.addresses.contains(a));
        return Some(info);
    }
    let mut info = engine_keys::public_info(key);
    let addresses = filed(&info, scope);
    if addresses.is_empty() || !(info.can_sign || info.can_encrypt) {
        return None;
    }
    let held_back = book.keys.values().any(|entry| {
        entry.pinned()
            && entry.addresses.iter().any(|a| addresses.contains(a))
            && entry
                .key()
                .map(|kept| engine_keys::public_info(&kept))
                .is_some_and(|kept| kept.can_encrypt || kept.can_sign)
    });
    let trust = match origin {
        KeyOrigin::Imported => Trust::Verified,
        _ if held_back => Trust::Changed,
        _ => Trust::Unverified,
    };
    book.keys.insert(
        fingerprint,
        Entry {
            key: STANDARD.encode(engine_keys::to_binary(key).ok()?),
            addresses: addresses.clone(),
            origin,
            trust,
            first_seen_ms: now,
            last_seen_ms: now,
            autocrypt_ms: autocrypt.map(|(date, _)| date),
            prefer_mutual: autocrypt.is_some_and(|(_, mutual)| mutual),
            verified_ms: (trust == Trust::Verified).then_some(now),
            encrypted_to: false,
        },
    );
    info.addresses = addresses;
    Some(info)
}

/// The addresses a key is filed under: `scope` alone when given and one of its addresses,
/// else all of them.
fn filed(info: &KeyInfo, scope: Option<&str>) -> Vec<String> {
    match scope {
        Some(address) => info
            .addresses
            .iter()
            .filter(|a| *a == address)
            .cloned()
            .collect(),
        None => info.addresses.clone(),
    }
}

// --- What the app asks.

/// The key mail to `address` is encrypted to, if the book has one; else a `Changed` one
/// waiting for the user's word, to show. Blocking (disk).
pub fn get(address: &str) -> Option<KnownKey> {
    let address = address.trim().to_lowercase();
    let book = snapshot();
    let item = book
        .chosen(&address, false)
        .or_else(|| book.chosen(&address, true))?;
    Some(Snapshot::known(item))
}

/// Every key in the book. Blocking (disk).
pub fn list() -> Vec<KnownKey> {
    let mut keys: Vec<KnownKey> = snapshot().items.iter().map(Snapshot::known).collect();
    keys.sort_by(|a, b| {
        (a.info.addresses.first(), a.first_seen_ms)
            .cmp(&(b.info.addresses.first(), b.first_seen_ms))
    });
    keys
}

/// Takes the key with this fingerprint out of the book. Blocking (disk).
pub fn remove(fingerprint: &Fingerprint) {
    if snapshot().item(fingerprint).is_none() {
        return;
    }
    let _ = write(|book| {
        book.keys.remove(&fingerprint.hex());
    });
}

/// The user compared this key's fingerprint: it is `Verified` for its addresses.
/// Blocking (disk).
pub fn mark_verified(fingerprint: &Fingerprint) -> Result<()> {
    if snapshot().item(fingerprint).is_none() {
        bail!("This key is not in the key book.");
    }
    let mut found = false;
    write(|book| {
        if let Some(entry) = book.keys.get_mut(&fingerprint.hex()) {
            entry.trust = Trust::Verified;
            entry.verified_ms = Some(now_ms());
            found = true;
        }
    })?;
    if !found {
        bail!("This key is not in the key book.");
    }
    Ok(())
}

/// Which of `addresses` mail cannot be encrypted to yet: the book has no usable key for
/// them. Blocking (disk).
pub fn missing_keys(addresses: &[String]) -> Vec<String> {
    let book = snapshot();
    addresses
        .iter()
        .map(|address| address.trim().to_lowercase())
        .filter(|address| book.chosen(address, false).is_none())
        .collect()
}

/// The key to encrypt to for each of `addresses` (`seal`), or which have none. The keys
/// chosen count as encrypted to from now on.
pub(crate) fn keys_for(addresses: &[String]) -> Result<Vec<PublicKey>, MissingKeys> {
    let book = snapshot();
    let mut chosen = Vec::new();
    let mut missing = Vec::new();
    for address in addresses {
        let address = address.trim().to_lowercase();
        match book.chosen(&address, false) {
            Some(item) => chosen.push(item),
            None => missing.push(address),
        }
    }
    if !missing.is_empty() {
        return Err(MissingKeys(missing));
    }
    let used: Vec<String> = chosen
        .iter()
        .filter(|item| !item.entry.encrypted_to)
        .map(|item| item.fingerprint.hex())
        .collect();
    if !used.is_empty() {
        let _ = write(|book| {
            for fingerprint in &used {
                if let Some(entry) = book.keys.get_mut(fingerprint) {
                    entry.encrypted_to = true;
                }
            }
        });
    }
    Ok(chosen.into_iter().map(|item| item.key.clone()).collect())
}

/// The `last_seen_ms` the book holds for a key (tests: a write shows as a new one).
#[cfg(test)]
pub(super) fn last_seen_ms(fingerprint: &Fingerprint) -> Option<i64> {
    snapshot()
        .item(fingerprint)
        .map(|item| item.entry.last_seen_ms)
}
