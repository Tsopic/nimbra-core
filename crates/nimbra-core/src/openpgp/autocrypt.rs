//! Autocrypt (owned by agent K), Level 1 (https://autocrypt.org/level1.html): an account
//! with a key sends its public key in the `Autocrypt` header of signed or encrypted mail
//! only (an account without a key never sends one), and the keys in other people's headers
//! are learned only for accounts that have a key (`book`, `KeyOrigin::Autocrypt`, trusted
//! on first use). A key the user imported or verified is never overridden: a different
//! one comes in as `Changed` (`book`). `Autocrypt-Gossip` is not read.
//!
//! A key attached to a message (`application/pgp-keys`) is never taken by itself: the
//! reader offers it, and `add_attached` keeps it when the user says so.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mail_parser::MessageParser;

use super::engine_keys;
use super::{ImportError, KeyInfo, KeyOrigin, MAX_KEY_BYTES};
use crate::protection::{Keys, Protection, Scheme};

/// The longest a header line gets (RFC 5322's 78, less the room `keydata` folds with).
const LINE: usize = 76;

/// The `Autocrypt` header's value for mail from `account` (`addr=…; keydata=…`), `None`
/// when the account has no key. `addr` is the key's first address. Folded: every line but
/// the first starts with a space, lines end in CRLF. Blocking (keychain).
pub fn header_for(account: &str) -> Option<String> {
    let key = super::identity::loaded(account).ok()??;
    let info = engine_keys::secret_info(&key);
    value(&key.public(), info.addresses.first()?)
}

/// The `Autocrypt` header's value for a message `sender` writes with `protection`: only
/// when it is signed or encrypted with OpenPGP, is not a draft, and the account's key is
/// for `sender`. Blocking (keychain).
pub(crate) fn outgoing(
    protection: Protection,
    keys: &Keys,
    sender: &str,
    draft: bool,
) -> Option<String> {
    if draft || !protection.any() || protection.scheme != Scheme::OpenPgp {
        return None;
    }
    let key = keys.openpgp().ok()??;
    value(&key.public(), &sender.trim().to_lowercase())
}

/// `addr=<address>; keydata=<minimal key>`, folded.
fn value(key: &super::PublicKey, address: &str) -> Option<String> {
    let keydata = STANDARD.encode(engine_keys::minimal(key, address)?);
    let mut value = format!("addr={address}; keydata=");
    for chunk in keydata.as_bytes().chunks(LINE) {
        value.push_str("\r\n ");
        value.push_str(std::str::from_utf8(chunk).ok()?);
    }
    Some(value)
}

/// What an `Autocrypt` header says.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Header {
    /// Lowercase.
    pub addr: String,
    pub keydata: Vec<u8>,
    pub prefer_mutual: bool,
}

/// Reads an `Autocrypt` header's value. `None` when it lacks `addr` or `keydata`, repeats
/// one, or has an attribute it does not know that does not start with `_` (Level 1).
pub(crate) fn parse(value: &str) -> Option<Header> {
    if value.len() > MAX_KEY_BYTES * 2 {
        return None;
    }
    let (mut addr, mut keydata, mut prefer) = (None, None, None);
    for attribute in value.split(';') {
        let attribute = attribute.trim();
        if attribute.is_empty() {
            continue;
        }
        let (name, content) = attribute.split_once('=')?;
        let slot = match name.trim().to_ascii_lowercase().as_str() {
            "addr" => &mut addr,
            "keydata" => &mut keydata,
            "prefer-encrypt" => &mut prefer,
            other if other.starts_with('_') => continue,
            _ => return None,
        };
        if slot.replace(content.trim()).is_some() {
            return None;
        }
    }
    let addr = addr?.trim_matches(['<', '>']).trim().to_lowercase();
    let keydata: String = keydata?
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let keydata = STANDARD.decode(keydata).ok()?;
    if addr.is_empty() || keydata.is_empty() || keydata.len() > MAX_KEY_BYTES {
        return None;
    }
    Some(Header {
        addr,
        keydata,
        prefer_mutual: prefer.is_some_and(|p| p.eq_ignore_ascii_case("mutual")),
    })
}

/// Learns the key in an `Autocrypt` header of mail from `from`, sent at `date_ms`, unless
/// the book has a newer one from Autocrypt for that address. Only for a header whose
/// `addr` is `from` and whose key has a User ID for it. The caller makes sure the account
/// the mail came to has a key (`learn_from`). Blocking (disk).
pub fn learn(from: &str, header_value: &str, date_ms: i64) {
    let Some(header) = parse(header_value) else {
        return;
    };
    if header.addr != from.trim().to_lowercase() {
        return;
    }
    // A date in the future counts as now (Level 1's effective date).
    let now_ms = i64::from(engine_keys::now_secs()) * 1000;
    let date_ms = date_ms.min(now_ms);
    let Ok(keys) = engine_keys::parse_public(&header.keydata) else {
        return;
    };
    let [key] = keys.as_slice() else {
        return;
    };
    super::book::learn_autocrypt(key, &header.addr, date_ms, header.prefer_mutual);
}

/// Learns from a message `keys`' account received (its raw bytes, the headers are
/// enough): only when the account has an OpenPGP key, the message has one From address and
/// exactly one `Autocrypt` header. Cheap for every other message: the account's key is
/// only looked up once a header is there. Blocking (keychain, disk).
pub(crate) fn learn_from(raw: &[u8], keys: &Keys) {
    let Some(head) = MessageParser::default().parse_headers(raw) else {
        return;
    };
    let headers = head.headers();
    let values: Vec<&[u8]> = headers
        .iter()
        .filter(|header| header.raw_name().eq_ignore_ascii_case("autocrypt"))
        .map(|header| header.raw_value())
        .collect();
    let [value] = values.as_slice() else {
        return;
    };
    let froms = headers
        .iter()
        .filter(|header| header.raw_name().eq_ignore_ascii_case("from"))
        .count();
    let Some(from) = head
        .from()
        .filter(|list| froms == 1 && list.mailboxes().count() == 1)
        .and_then(|list| list.first())
        .and_then(|mailbox| mailbox.address().map(str::to_string))
    else {
        return;
    };
    if !keys.openpgp().is_ok_and(|key| key.is_some()) {
        return;
    }
    let Ok(value) = std::str::from_utf8(value) else {
        return;
    };
    let date_ms = head
        .date()
        .filter(|date| date.is_valid())
        .map(|date| date.to_timestamp().saturating_mul(1000))
        .unwrap_or(0);
    learn(&from, value, date_ms);
}

/// Keeps the keys of an attached `application/pgp-keys` part the user chose to add, trusted
/// on first use (`KeyOrigin::Attached`). Blocking (disk).
pub fn add_attached(bytes: &[u8]) -> Result<Vec<KeyInfo>, ImportError> {
    super::book::add(bytes, KeyOrigin::Attached)
}
