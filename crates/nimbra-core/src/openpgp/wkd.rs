//! Web Key Directory (owned by agent K): an address's key from its own domain
//! (draft-koch-openpgp-webkey-service), the advanced method first
//! (`openpgpkey.<domain>`), then the direct one, through the hardened HTTPS fetch
//! (`fetching`: https on public hosts only, timeouts, a size cap). Only keys with a User ID
//! for the address are kept from an answer.
//!
//! Neither WKD nor the key server runs by itself for an account without a key: `discover`
//! looks only when the account composing has a key and the book has none for the address;
//! `search_keyserver` (keys.openpgp.org) only when the user asks.

use anyhow::{Result, bail};

use super::engine_keys;
use super::{KeyInfo, KeyOrigin, MAX_KEY_BYTES};
use crate::fetching::{self, Fetched, Oversize};

/// keys.openpgp.org's look-up by address (VKS API).
const KEYSERVER: &str = "https://keys.openpgp.org/vks/v1/by-email/";

/// The key `address`'s domain publishes for it (binary, at most `MAX_KEY_BYTES`), `None`
/// when it publishes none. Blocking (network).
pub fn lookup(address: &str) -> Result<Option<Vec<u8>>> {
    let Some((local, domain)) = split(address) else {
        return Ok(None);
    };
    let hash = hashed(&local);
    let query = encoded(&local);
    let advanced =
        format!("https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={query}");
    let direct = format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={query}");
    // A domain without the advanced method's host is common: only the direct method's
    // failure counts.
    if let Ok(Some(found)) = fetch(&advanced, address) {
        return Ok(Some(found));
    }
    fetch(&direct, address)
}

/// The keys at `url` that are for `address`, in binary.
fn fetch(url: &str, address: &str) -> Result<Option<Vec<u8>>> {
    match fetching::get(
        url,
        "application/octet-stream",
        MAX_KEY_BYTES,
        Oversize::Refuse,
    )? {
        Fetched::Body { bytes, .. } => Ok(for_address(&bytes, address)),
        Fetched::Missing => Ok(None),
    }
}

/// The keys in `bytes` with a User ID for `address`, in binary; `None` without any.
fn for_address(bytes: &[u8], address: &str) -> Option<Vec<u8>> {
    let keys = engine_keys::parse_public(bytes).ok()?;
    let mut found = Vec::new();
    for key in keys
        .iter()
        .filter(|key| engine_keys::public_info(key).is_for(address))
    {
        found.extend(engine_keys::to_binary(key).ok()?);
    }
    (!found.is_empty()).then_some(found)
}

/// Looks `address` up in its domain's Web Key Directory and keeps what it finds in the
/// book (`KeyOrigin::Wkd`, trusted on first use), when `account` has a key of its own and
/// the book has no usable key for `address`. `None` when it did not look or found nothing.
/// For the composer, when the account turns encryption on for a recipient without a key.
/// Blocking (keychain, network, disk).
pub fn discover(account: &str, address: &str) -> Result<Option<KeyInfo>> {
    if super::identity::loaded(account)?.is_none()
        || super::book::missing_keys(&[address.to_string()]).is_empty()
    {
        return Ok(None);
    }
    let Some(bytes) = lookup(address)? else {
        return Ok(None);
    };
    keep(&bytes, address, KeyOrigin::Wkd)
}

/// Looks `address` up on keys.openpgp.org, which publishes only addresses their owners
/// confirmed, and keeps what it finds (`KeyOrigin::Keyserver`, trusted on first use). Only
/// on the user's request: the server learns who they are about to write to.
/// Blocking (network, disk).
pub fn search_keyserver(address: &str) -> Result<Option<KeyInfo>> {
    if split(address).is_none() {
        return Ok(None);
    }
    let url = format!("{KEYSERVER}{}", encoded(address.trim()));
    let bytes = match fetching::get(
        &url,
        "application/pgp-keys",
        MAX_KEY_BYTES,
        Oversize::Refuse,
    )? {
        Fetched::Body { bytes, .. } => bytes,
        Fetched::Missing => return Ok(None),
    };
    let Some(bytes) = for_address(&bytes, address) else {
        return Ok(None);
    };
    keep(&bytes, address, KeyOrigin::Keyserver)
}

fn keep(bytes: &[u8], address: &str, origin: KeyOrigin) -> Result<Option<KeyInfo>> {
    match super::book::add_for(bytes, origin, address) {
        Ok(added) => Ok(added.into_iter().find(|info| info.is_for(address))),
        Err(super::ImportError::Keychain) => bail!("The key book is not available."),
        Err(_) => Ok(None),
    }
}

/// The local part and the lowercase domain of an address; `None` for one that is not an
/// ASCII address WKD can ask for.
fn split(address: &str) -> Option<(String, String)> {
    let (local, domain) = address.trim().rsplit_once('@')?;
    let domain = domain.to_ascii_lowercase();
    let fine = !local.is_empty()
        && local.len() <= 64
        && !local.chars().any(|c| c.is_whitespace() || c.is_control())
        && domain.contains('.')
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    fine.then(|| (local.to_string(), domain))
}

/// The WKD hash of a local part: z-base-32 of the SHA-1 of it in ASCII lowercase.
pub(crate) fn hashed(local: &str) -> String {
    z_base_32(&engine_keys::sha1(local.to_ascii_lowercase().as_bytes()))
}

/// z-base-32 (RFC 6189's alphabet), 5 bits a character, the last padded with zero bits.
fn z_base_32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Percent-encodes everything but RFC 3986's unreserved characters.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
