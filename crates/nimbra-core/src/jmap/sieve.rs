//! Sieve script management (RFC 9661). Every client method blocks on the network.

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Client, checked};

pub const CAPABILITY: &str = "urn:ietf:params:jmap:sieve";
const MAX_SOURCE: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SieveScript {
    pub id: String,
    pub name: String,
    pub blob_id: String,
    pub is_active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SieveScriptContent {
    pub script: SieveScript,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SieveValidation {
    /// A server SetError, normally `invalidSieve`, or null for a valid script.
    pub error: Option<Value>,
}

impl SieveValidation {
    pub fn is_valid(&self) -> bool {
        self.error.is_none()
    }
}

/// Do not expose server descriptions: they may echo script contents or secrets.
pub(super) fn set_ok(answer: &Value, success: &str, failure: &str, id: &str) -> Result<()> {
    if let Some(error) = answer.get(failure).and_then(|v| v.get(id)) {
        let kind = error
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let kind: String = kind
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(64)
            .collect();
        bail!("The server refused the change ({kind}).");
    }
    let succeeded = match answer.get(success) {
        Some(Value::Object(map)) => map.contains_key(id),
        Some(Value::Array(ids)) => ids.iter().any(|value| value.as_str() == Some(id)),
        _ => false,
    };
    if !succeeded {
        bail!("The server did not confirm the change.");
    }
    Ok(())
}

pub(super) fn list<T: serde::de::DeserializeOwned>(answer: &Value) -> Result<Vec<T>> {
    serde_json::from_value(
        answer
            .get("list")
            .cloned()
            .ok_or_else(|| anyhow!("The server omitted its list."))?,
    )
    .map_err(|_| anyhow!("The server returned an invalid settings object."))
}

fn script(value: &Value) -> Result<SieveScript> {
    let script: SieveScript = serde_json::from_value(value.clone())
        .map_err(|_| anyhow!("The server returned an invalid Sieve script."))?;
    checked(&script.id, "script")?;
    checked(&script.blob_id, "blob")?;
    Ok(script)
}

fn name_ok(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 512 || name.chars().any(char::is_control) {
        bail!("Use a script name of 1 to 512 bytes without control characters.");
    }
    Ok(())
}

impl Client {
    /// Lists metadata for all scripts. Blocking (network).
    pub fn sieve_scripts(&self) -> Result<Vec<SieveScript>> {
        let answer = self.extension_call(CAPABILITY, "SieveScript/get", json!({"ids": null}))?;
        let values: Vec<Value> = list(&answer)?;
        values.iter().map(script).collect()
    }

    /// Reads a script and its UTF-8 source. Blocking (network).
    pub fn sieve_script(&self, id: &str) -> Result<SieveScriptContent> {
        checked(id, "script")?;
        let answer = self.extension_call(CAPABILITY, "SieveScript/get", json!({"ids": [id]}))?;
        let values: Vec<Value> = list(&answer)?;
        let metadata = values
            .iter()
            .find(|value| value["id"].as_str() == Some(id))
            .ok_or_else(|| super::gone("script"))?;
        let script = script(metadata)?;
        let bytes = self.download_blob_for(
            CAPABILITY,
            &script.blob_id,
            "script.siv",
            "application/sieve",
        )?;
        if bytes.len() > MAX_SOURCE {
            bail!("The script is too large to edit.");
        }
        let source = String::from_utf8(bytes).map_err(|_| anyhow!("The script is not UTF-8."))?;
        Ok(SieveScriptContent { script, source })
    }

    fn sieve_blob(&self, source: &str) -> Result<String> {
        if source.is_empty() {
            bail!("The script is empty.");
        }
        if source.len() > MAX_SOURCE {
            bail!("The script is too large to upload.");
        }
        self.upload_blob_for(CAPABILITY, source.as_bytes(), "application/sieve")
    }

    /// Checks syntax on the server without creating a script. Blocking (network).
    pub fn validate_sieve(&self, source: &str) -> Result<SieveValidation> {
        let blob = self.sieve_blob(source)?;
        let answer =
            self.extension_call(CAPABILITY, "SieveScript/validate", json!({"blobId": blob}))?;
        if !answer
            .get("error")
            .is_some_and(|v| v.is_null() || v.is_object())
        {
            bail!("The server did not return a validation result.");
        }
        serde_json::from_value(answer).map_err(Into::into)
    }

    /// Creates an inactive script. Blocking (network).
    pub fn create_sieve(&self, name: &str, source: &str) -> Result<SieveScript> {
        name_ok(name)?;
        let blob = self.sieve_blob(source)?;
        let answer = self.extension_call(
            CAPABILITY,
            "SieveScript/set",
            json!({"create": {"script": {"name": name, "blobId": blob}}}),
        )?;
        set_ok(&answer, "created", "notCreated", "script")?;
        let created = &answer["created"]["script"];
        let id = created["id"]
            .as_str()
            .ok_or_else(|| anyhow!("The server omitted the script id."))?;
        checked(id, "script")?;
        // Stalwart returns a linked blob id that differs from the temporary upload.
        let blob = created
            .get("blobId")
            .and_then(Value::as_str)
            .unwrap_or(&blob);
        checked(blob, "blob")?;
        self.wrote();
        Ok(SieveScript {
            id: id.into(),
            name: name.into(),
            blob_id: blob.into(),
            is_active: false,
        })
    }

    /// Updates name and content, preserving activation. Blocking (network).
    pub fn update_sieve(&self, id: &str, name: &str, source: &str) -> Result<()> {
        checked(id, "script")?;
        name_ok(name)?;
        let blob = self.sieve_blob(source)?;
        let answer = self.extension_call(
            CAPABILITY,
            "SieveScript/set",
            json!({"update": {(id): {"name": name, "blobId": blob}}}),
        )?;
        set_ok(&answer, "updated", "notUpdated", id)?;
        self.wrote();
        Ok(())
    }

    /// Activates this script, replacing the currently active script. Blocking (network).
    pub fn activate_sieve(&self, id: &str) -> Result<()> {
        checked(id, "script")?;
        let answer = self.extension_call(
            CAPABILITY,
            "SieveScript/set",
            json!({"onSuccessActivateScript": id}),
        )?;
        set_ok(&answer, "updated", "notUpdated", id)?;
        if answer["updated"][id]["isActive"] != true {
            bail!("The server did not activate the script.");
        }
        self.wrote();
        Ok(())
    }

    /// Deactivates the currently active script. Blocking (network).
    pub fn deactivate_sieve(&self) -> Result<()> {
        let answer = self.extension_call(
            CAPABILITY,
            "SieveScript/set",
            json!({"onSuccessDeactivateScript": true}),
        )?;
        for field in ["notCreated", "notUpdated", "notDestroyed"] {
            if answer
                .get(field)
                .and_then(Value::as_object)
                .is_some_and(|v| !v.is_empty())
            {
                bail!("The server refused to deactivate the script.");
            }
        }
        if answer.get("newState").and_then(Value::as_str).is_none() {
            bail!("The server did not confirm deactivation.");
        }
        self.wrote();
        Ok(())
    }

    /// Deletes a script. An active script is never implicitly deactivated. Blocking (network).
    pub fn delete_sieve(&self, id: &str) -> Result<()> {
        checked(id, "script")?;
        let answer =
            self.extension_call(CAPABILITY, "SieveScript/set", json!({"destroy": [id]}))?;
        set_ok(&answer, "destroyed", "notDestroyed", id)?;
        self.wrote();
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests;
