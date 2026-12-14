//! Vacation responses (RFC 8621) and quotas (RFC 9425).

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    Client,
    sieve::{list, set_ok},
};

pub const VACATION_CAPABILITY: &str = "urn:ietf:params:jmap:vacationresponse";
pub const QUOTA_CAPABILITY: &str = "urn:ietf:params:jmap:quota";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VacationResponse {
    pub is_enabled: bool,
    pub from_date: Option<String>,
    pub to_date: Option<String>,
    pub subject: Option<String>,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Quota {
    pub id: String,
    pub resource_type: String,
    pub used: u64,
    pub hard_limit: u64,
    pub scope: String,
    pub name: String,
    pub types: Vec<String>,
    pub warn_limit: Option<u64>,
    pub soft_limit: Option<u64>,
    pub description: Option<String>,
}

impl Client {
    /// Reads the singleton vacation response. Blocking (network).
    pub fn vacation_response(&self) -> Result<VacationResponse> {
        let answer = self.extension_call(
            VACATION_CAPABILITY,
            "VacationResponse/get",
            json!({"ids": ["singleton"]}),
        )?;
        let values: Vec<serde_json::Value> = list(&answer)?;
        let value = values
            .into_iter()
            .find(|v| v["id"] == "singleton")
            .ok_or_else(|| super::gone("vacation response"))?;
        serde_json::from_value(value).map_err(Into::into)
    }

    /// Replaces all writable vacation fields; null clears an optional field. Blocking (network).
    pub fn set_vacation_response(&self, response: &VacationResponse) -> Result<()> {
        let date =
            |value: &Option<String>| -> Result<Option<chrono::DateTime<chrono::FixedOffset>>> {
                value
                    .as_deref()
                    .map(|value| {
                        if !value.ends_with('Z') {
                            bail!("Vacation dates must be UTC timestamps.");
                        }
                        chrono::DateTime::parse_from_rfc3339(value)
                            .map_err(|_| anyhow::anyhow!("Invalid vacation date."))
                    })
                    .transpose()
            };
        let (from, to) = (date(&response.from_date)?, date(&response.to_date)?);
        if matches!((from, to), (Some(from), Some(to)) if from >= to) {
            bail!("Vacation end must be after its start.");
        }
        let size = [&response.subject, &response.text_body, &response.html_body]
            .iter()
            .filter_map(|value| value.as_ref())
            .map(|value| value.len())
            .sum::<usize>();
        if size > 1024 * 1024 {
            bail!("The vacation response is too large.");
        }
        let answer = self.extension_call(
            VACATION_CAPABILITY,
            "VacationResponse/set",
            json!({"update": {"singleton": response}}),
        )?;
        set_ok(&answer, "updated", "notUpdated", "singleton")?;
        self.wrote();
        Ok(())
    }

    /// Retrieves quotas with their server-specified units and limits. Blocking (network).
    pub fn quotas(&self) -> Result<Vec<Quota>> {
        list(&self.extension_call(QUOTA_CAPABILITY, "Quota/get", json!({"ids": null}))?)
    }
}
