//! Contacts over JMAP (RFC 9610), with JSContact cards (RFC 9553).
//!
//! All client methods here block on the network. Unknown JSContact properties are
//! retained, including groups, structured names, phone numbers and media references.

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use super::{Client, checked};

pub const CAPABILITY: &str = "urn:ietf:params:jmap:contacts";
/// A hard upper bound per list operation, independent of server pagination.
pub const MAX_RECORDS: usize = 10_000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressBookRights {
    #[serde(default)]
    pub may_read: bool,
    #[serde(default)]
    pub may_write: bool,
    #[serde(default)]
    pub may_share: bool,
    #[serde(default)]
    pub may_delete: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressBook {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub sort_order: u32,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub is_subscribed: bool,
    pub my_rights: AddressBookRights,
}

/// A complete JSContact Card. The JSON form is the Card itself, without a wrapper.
/// The server validates additional properties against RFC 9553.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JsContact(pub Value);

impl JsContact {
    /// Builds a person card. `uid` must be stable and unique within the account.
    pub fn new(uid: &str, name: &str, email: &str) -> Self {
        Self(json!({"@type":"Card", "version":"1.0", "uid":uid,
            "name":{"full":name}, "emails":{"email":{"address":email}}}))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactCard {
    pub id: String,
    pub address_book_ids: BTreeMap<String, bool>,
    /// The flat JSContact properties, without JMAP's id and addressBookIds.
    #[serde(flatten)]
    pub card: Map<String, Value>,
}

impl ContactCard {
    pub fn display_name(&self) -> String {
        let name = self.card.get("name").unwrap_or(&Value::Null);
        if let Some(full) = name.get("full").and_then(Value::as_str) {
            return full.to_owned();
        }
        let components = name.get("components").and_then(Value::as_array);
        components
            .into_iter()
            .flatten()
            .filter_map(|part| part.get("value").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn email_addresses(&self) -> Vec<String> {
        self.card
            .get("emails")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter_map(|(_, email)| email.get("address").and_then(Value::as_str))
            .map(str::to_owned)
            .collect()
    }

    pub fn js_contact(&self) -> JsContact {
        JsContact(Value::Object(self.card.clone()))
    }
}

impl Client {
    /// Lists address books with the current user's rights. Blocking (network).
    pub fn address_books(&self) -> Result<Vec<AddressBook>> {
        let reply = self.extension_call(CAPABILITY, "AddressBook/get", json!({"ids":null}))?;
        let mut books: Vec<AddressBook> = decode_list(&reply, MAX_RECORDS)?;
        books.sort_by(|a, b| a.sort_order.cmp(&b.sort_order).then(a.name.cmp(&b.name)));
        Ok(books)
    }

    /// Reads at most `max_records` cards, optionally in one address book.
    /// An empty page ends the read; malformed or unstable pagination is an error.
    /// Blocking (network). A bounded result may be a prefix of a larger collection.
    pub fn contact_cards(
        &self,
        address_book_id: Option<&str>,
        max_records: usize,
    ) -> Result<Vec<ContactCard>> {
        if let Some(id) = address_book_id {
            checked(id, "address book")?;
        }
        check_bound(max_records)?;
        if max_records == 0 {
            return Ok(Vec::new());
        }
        let page_size = self.session()?.limits.get.clamp(1, 256);
        let filter = address_book_id.map(|id| json!({"inAddressBook":id}));
        paged(
            max_records,
            page_size,
            json!({"filter":filter}),
            json!({}),
            "ContactCard",
            |method, args| self.extension_call(CAPABILITY, method, args),
        )
    }

    /// Creates a JSContact card in a writable address book. Blocking (network).
    pub fn create_contact_card(&self, address_book_id: &str, card: &JsContact) -> Result<String> {
        checked(address_book_id, "address book")?;
        let mut spec = document(&card.0, "Card")?;
        if spec.get("version").and_then(Value::as_str) != Some("1.0") {
            bail!("A JSContact card must have version 1.0.");
        }
        let books = self.extension_call(
            CAPABILITY,
            "AddressBook/get",
            json!({"ids":[address_book_id]}),
        )?;
        let books: Vec<AddressBook> = decode_list(&books, 1)?;
        if !books
            .iter()
            .any(|b| b.id == address_book_id && b.my_rights.may_write)
        {
            bail!("The address book is missing or does not allow creating contacts (forbidden).");
        }
        spec.insert("addressBookIds".into(), json!({address_book_id:true}));
        let reply = self.extension_call(
            CAPABILITY,
            "ContactCard/set",
            json!({"create":{"new":spec}}),
        )?;
        created_id(&reply)
    }

    /// Applies an RFC 8620 PatchObject to a card. Unmentioned fields are retained.
    /// The server authoritatively checks rights in every affected address book.
    /// Blocking (network).
    pub fn update_contact_card(&self, id: &str, patch: Value) -> Result<()> {
        checked(id, "contact")?;
        check_patch(&patch)?;
        let reply =
            self.extension_call(CAPABILITY, "ContactCard/set", json!({"update":{id:patch}}))?;
        set_result(&reply, "updated", "notUpdated", id)
    }

    /// Deletes a card. The server checks rights; forbidden/notFound is an error.
    /// Blocking (network).
    pub fn delete_contact_card(&self, id: &str) -> Result<()> {
        checked(id, "contact")?;
        let reply = self.extension_call(CAPABILITY, "ContactCard/set", json!({"destroy":[id]}))?;
        set_result(&reply, "destroyed", "notDestroyed", id)
    }
}

pub(super) fn check_bound(max: usize) -> Result<()> {
    if max > MAX_RECORDS {
        bail!("At most {MAX_RECORDS} records may be read at once.");
    }
    Ok(())
}

pub(super) fn decode_list<T: DeserializeOwned>(reply: &Value, max: usize) -> Result<Vec<T>> {
    let list = reply
        .get("list")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("The server did not return a record list."))?;
    if list.len() > max {
        bail!("The server returned too many records.");
    }
    list.iter()
        .cloned()
        .map(|value| serde_json::from_value(value).context("reading a JMAP record"))
        .collect()
}

/// Shared bounded query/get implementation. A stable queryState prevents a mixed
/// snapshot silently skipping records when another client edits during pagination.
pub(super) fn paged<T: DeserializeOwned>(
    max: usize,
    page_size: usize,
    mut query: Value,
    get: Value,
    kind: &str,
    mut call: impl FnMut(&str, Value) -> Result<Value>,
) -> Result<Vec<T>> {
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    let mut position = 0;
    let mut state = None;
    while position < max {
        let count = page_size.min(max - position);
        query["position"] = json!(position);
        query["limit"] = json!(count);
        let reply = call(&format!("{kind}/query"), query.clone())?;
        if reply.get("position").and_then(Value::as_u64) != Some(position as u64) {
            bail!("The server returned an unexpected query position.");
        }
        let next_state = reply
            .get("queryState")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("The server did not return a query state."))?
            .to_owned();
        if state.as_ref().is_some_and(|s| s != &next_state) {
            bail!("The collection changed while reading it. Please refresh.");
        }
        state = Some(next_state);
        let ids = reply
            .get("ids")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("The server did not return query ids."))?;
        if ids.len() > count {
            bail!("The server exceeded the query limit.");
        }
        if ids.is_empty() {
            break;
        }
        let total = reply.get("total").and_then(Value::as_u64);
        for id in ids {
            let id = id
                .as_str()
                .ok_or_else(|| anyhow!("The server returned an invalid record id."))?;
            checked(id, "record")?;
            if !seen.insert(id.to_owned()) {
                bail!("The server repeated a record during pagination.");
            }
        }
        let mut args = get.clone();
        args["ids"] = json!(ids);
        let reply = call(&format!("{kind}/get"), args)?;
        let list = reply
            .get("list")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("The server did not return a record list."))?;
        let mut returned = HashSet::new();
        for item in list {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("The server returned a record without an id."))?;
            if !ids.iter().any(|requested| requested.as_str() == Some(id)) || !returned.insert(id) {
                bail!("The server returned an unexpected record.");
            }
        }
        // A disappearing record must not silently produce a misleading complete list.
        if list.len() != ids.len() {
            bail!("A record disappeared while reading. Please refresh.");
        }
        for id in ids {
            let item = list.iter().find(|item| item.get("id") == Some(id)).unwrap();
            records.push(serde_json::from_value(item.clone()).context("reading a JMAP record")?);
        }
        position += ids.len();
        // Servers may choose a smaller page than requested, so only an empty page
        // or a declared total ends pagination early.
        if total.is_some_and(|total| position as u64 >= total) {
            break;
        }
    }
    Ok(records)
}

pub(super) fn document(value: &Value, kind: &str) -> Result<Map<String, Value>> {
    let mut spec = value
        .as_object()
        .cloned()
        .ok_or_else(|| anyhow!("Expected a JSON object."))?;
    if spec.get("@type").and_then(Value::as_str) != Some(kind)
        || spec
            .get("uid")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        bail!("Expected a {kind} object with a nonempty uid.");
    }
    for field in [
        "id",
        "baseEventId",
        "isOrigin",
        "mayInviteSelf",
        "mayInviteOthers",
    ] {
        spec.remove(field);
    }
    Ok(spec)
}

pub(super) fn check_patch(patch: &Value) -> Result<()> {
    let map = patch
        .as_object()
        .ok_or_else(|| anyhow!("Expected a JMAP PatchObject."))?;
    if map.is_empty() {
        bail!("The update is empty.");
    }
    for path in map.keys() {
        if matches!(
            path.split('/').next(),
            Some("id" | "baseEventId" | "isOrigin" | "mayInviteSelf" | "mayInviteOthers")
        ) {
            bail!("Cannot update a server-set property.");
        }
    }
    Ok(())
}

pub(super) fn created_id(reply: &Value) -> Result<String> {
    set_result(reply, "created", "notCreated", "new")?;
    let id = reply["created"]["new"]["id"]
        .as_str()
        .ok_or_else(|| anyhow!("The server did not return the created record id."))?;
    checked(id, "created record")?;
    Ok(id.to_owned())
}

pub(super) fn set_result(reply: &Value, success: &str, failure: &str, id: &str) -> Result<()> {
    if let Some(error) = reply.get(failure).and_then(|v| v.get(id)) {
        // Only the protocol error type is exposed, never arbitrary server text.
        let kind = error
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let safe: String = kind
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(80)
            .collect();
        bail!("The server rejected the change ({safe}).");
    }
    let succeeded = reply.get(success).is_some_and(|value| {
        if success == "destroyed" {
            value
                .as_array()
                .is_some_and(|ids| ids.iter().any(|v| v.as_str() == Some(id)))
        } else {
            value
                .as_object()
                .is_some_and(|objects| objects.contains_key(id))
        }
    });
    if !succeeded {
        bail!("The server did not confirm the change.");
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests;
