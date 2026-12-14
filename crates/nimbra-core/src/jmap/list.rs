//! Lists: a mailbox a page at a time (`Email/query` collapsed to threads, RFC 8621 4.4),
//! each thread's row from all of its messages (`Thread/get`, then `Email/get`), a
//! search's count, and the people of recent mail.
//!
//! A page is one request: the query, then by back-references (RFC 8620 3.7) the threads of
//! what it found and every message of those threads. When those are more messages than
//! the server takes in one `Email/get`, they are asked for again in parts.

use std::collections::HashMap;

mod query;
pub(super) use query::QueryPages;

use anyhow::{Context as _, Result, anyhow};
use serde_json::{Value, json};

use super::mapping::Mailboxes;
use super::{Batch, Client, Email, ROW, back, checked, emails_in, ids_in, refused_for};
use crate::mail::{Met, Person, SearchCount, Summary, View};

/// Messages of a page of people (`people_page`).
const PEOPLE_PAGE: usize = 200;

/// The newest first.
fn newest_first() -> Value {
    json!([{ "property": "receivedAt", "isAscending": false }])
}

impl Client {
    /// Messages by id, as many requests as the server's limits need (none for none).
    /// Blocking (network).
    pub(super) fn emails(&self, ids: &[String], properties: &[&str]) -> Result<Vec<Email>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let session = self.session()?;
        let account = session.account_id.clone();
        let mut emails = Vec::new();
        let chunks: Vec<&[String]> = ids.chunks(session.limits.get.max(1)).collect();
        for calls in chunks.chunks(session.limits.calls.max(1)) {
            let mut batch = Batch::new();
            let asked: Vec<String> = calls
                .iter()
                .map(|chunk| {
                    batch.add(
                        "Email/get",
                        json!({ "accountId": account, "ids": chunk, "properties": properties }),
                    )
                })
                .collect();
            let answers = self.call(&batch)?;
            for id in asked {
                emails.extend(emails_in(answers.of(&id, "Email/get")?));
            }
        }
        Ok(emails)
    }

    /// Each thread's messages by thread id (ids already `checked`), as the thread lists
    /// them; a thread the server no longer has is not there, or has none. Learns their
    /// threads. Blocking (network: a request per part the server's limits allow, two when
    /// the threads have more messages than one `Email/get` takes).
    pub(super) fn threads_emails(
        &self,
        ids: &[String],
        properties: &[&str],
    ) -> Result<HashMap<String, Vec<Email>>> {
        let mut found: HashMap<String, Vec<Email>> = HashMap::new();
        if ids.is_empty() {
            return Ok(found);
        }
        let session = self.session()?;
        for part in ids.chunks(session.limits.get.max(1)) {
            let mut batch = Batch::new();
            let threads = batch.add(
                "Thread/get",
                json!({ "accountId": session.account_id, "ids": part }),
            );
            let emails = batch.add(
                "Email/get",
                json!({ "accountId": session.account_id,
                    "#ids": back(&threads, "Thread/get", "/list/*/emailIds"),
                    "properties": properties }),
            );
            let answers = self.call(&batch)?;
            let listed = answers.of(&threads, "Thread/get")?;
            let emails = match answers.of(&emails, "Email/get") {
                Ok(answer) => emails_in(answer),
                Err(error) if refused_for(&error, "requestTooLarge") => {
                    self.emails(&thread_emails(listed), properties)?
                }
                Err(error) => return Err(error),
            };
            self.learn(&emails);
            // Each message goes with the thread that lists it.
            let mut owner: HashMap<String, String> = HashMap::new();
            for thread in listed
                .get("list")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(id) = thread.get("id").and_then(Value::as_str) {
                    found.entry(id.to_string()).or_default();
                    for email in ids_in(thread, "emailIds") {
                        owner.insert(email, id.to_string());
                    }
                }
            }
            for email in emails {
                if let Some(list) = owner.get(&email.id).and_then(|t| found.get_mut(t)) {
                    list.push(email);
                }
            }
        }
        Ok(found)
    }

    /// Each thread's row, in the order given: `None` for a thread the server no longer
    /// has. Blocking (network: a request per part the server's limits allow).
    pub(super) fn rows_of(&self, ids: &[String], recipient: bool) -> Result<Vec<Option<Summary>>> {
        for id in ids {
            checked(id, "thread")?;
        }
        let mailboxes = self.mailboxes()?;
        let found = self.threads_emails(ids, ROW)?;
        let receiver = self.receiver();
        Ok(ids
            .iter()
            .map(|id| {
                let emails = found.get(id)?;
                (!emails.is_empty()).then(|| row(id, emails, recipient, &mailboxes, &receiver))
            })
            .collect())
    }

    /// A page of a mailbox (`Provider::threads_page`). The token for the next page anchors
    /// it on this one's last message (`a1:<position>:<id>`); should the server no longer
    /// have that message, its position is used. A bare position is still accepted.
    /// The first page is kept and, asked for again, brought up to date by a delta
    /// (`query::page_delta`). Blocking (network: one request, two when the threads have
    /// more messages than the server gives at once or a delta found a changed thread).
    pub(super) fn page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        let (offset, anchor) = query::cursor(page)?;
        let mailboxes = self.mailboxes()?;
        let Some(filter) = mailboxes.filter(view, label_id)? else {
            return Ok((Vec::new(), None));
        };
        let limit = self.page_limit(limit)?;
        if page.is_none()
            && let Some(found) = self.page_delta(view, &filter, limit, &mailboxes)?
        {
            return Ok(found);
        }
        let account = self.account_id()?;
        let mut batch = Batch::new();
        // The page and the one past it, which says whether there is more, are read at once.
        let mut args = json!({ "accountId": account, "filter": filter, "sort": newest_first(),
            "collapseThreads": true, "position": offset, "limit": limit + 1 });
        if page.is_none() {
            // Only a first page is kept (`remember_query`), and keeping it needs the total.
            args["calculateTotal"] = json!(true);
        }
        if let Some(anchor) = anchor {
            args.as_object_mut().unwrap().remove("position");
            args["anchor"] = json!(anchor);
            args["anchorOffset"] = json!(1);
        }
        let query = batch.add("Email/query", args);
        let found = batch.add(
            "Email/get",
            json!({ "accountId": account, "#ids": back(&query, "Email/query", "/ids"),
                "properties": ["id", "threadId"] }),
        );
        let threads = batch.add(
            "Thread/get",
            json!({ "accountId": account,
                "#ids": back(&found, "Email/get", "/list/*/threadId") }),
        );
        let emails = batch.add(
            "Email/get",
            json!({ "accountId": account,
                "#ids": back(&threads, "Thread/get", "/list/*/emailIds"),
                "properties": ROW }),
        );
        // A search's highlighted previews, in the same request.
        let snippets = (view.base() == View::Search).then(|| {
            batch.add(
                "SearchSnippet/get",
                json!({ "accountId": account, "filter": filter,
                    "#emailIds": back(&query, "Email/query", "/ids") }),
            )
        });
        let answers = self.call(&batch)?;
        let answer = match answers.of(&query, "Email/query") {
            Err(error) if anchor.is_some() && refused_for(&error, "anchorNotFound") => {
                // Read again from the position, once: that page is not anchored.
                return self.page(view, label_id, limit, Some(&offset.to_string()));
            }
            answer => answer?,
        };
        let matched = query::strict_ids(&answer["ids"]).context("invalid query ids")?;
        if matched.len() > limit + 1 {
            return Err(anyhow!("too many query ids"));
        }
        let position = query::number(&answer["position"]).unwrap_or(offset);
        let found = answers.of(&found, "Email/get")?;
        let mut thread_of: HashMap<String, String> = emails_in(found)
            .into_iter()
            .map(|email| (email.id, email.thread_id))
            .collect();
        let mut order: Vec<String> = Vec::new();
        for id in matched.iter().take(limit) {
            if let Some(thread) = thread_of.get(id)
                && !order.contains(thread)
            {
                order.push(thread.clone());
            }
        }
        let emails = match answers.of(&emails, "Email/get") {
            Ok(answer) => emails_in(answer),
            Err(error) if refused_for(&error, "requestTooLarge") => {
                let listed = answers.of(&threads, "Thread/get")?;
                self.emails(&thread_emails(listed), ROW)?
            }
            Err(error) => return Err(error),
        };
        self.learn(&emails);
        let mut by_thread: HashMap<&str, Vec<Email>> = HashMap::new();
        for email in &emails {
            by_thread
                .entry(email.thread_id.as_str())
                .or_default()
                .push(email.clone());
        }
        let recipient = matches!(view.base(), View::Sent | View::Drafts);
        let receiver = self.receiver();
        let mut rows: Vec<Summary> = order
            .iter()
            .filter_map(|id| {
                let emails = by_thread.get(id.as_str())?;
                Some(row(id, emails, recipient, &mailboxes, &receiver))
            })
            .collect();
        if let Some(Ok(answer)) = snippets.map(|call| answers.of(&call, "SearchSnippet/get")) {
            let shown = &matched[..matched.len().min(limit)];
            query::apply_snippets(answer, shown, &thread_of, &mut rows);
        }
        if page.is_none() {
            // The rows are as new as the state of the first `Email/get`, read before them.
            for email in &emails {
                thread_of.insert(email.id.clone(), email.thread_id.clone());
            }
            let kept = found["state"]
                .as_str()
                .and_then(|state| query::Rows::new(state, &mailboxes, &rows, &matched, thread_of));
            self.remember_query(view, &filter, limit, answer, kept);
        }
        let next = if matched.len() > limit {
            matched
                .get(limit - 1)
                .map(|id| query::token(id, position.saturating_add(limit)))
        } else {
            None
        };
        Ok((rows, next))
    }

    /// A page's length: what was asked, no more than one `Email/get` (less the one past
    /// the page) and 500.
    fn page_limit(&self, limit: usize) -> Result<usize> {
        Ok(limit
            .min(self.session()?.limits.get.saturating_sub(1))
            .clamp(1, 500))
    }

    /// Where the page after the first `count` threads starts, when there is one. Blocking
    /// (network: one `Email/query`).
    pub(super) fn after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>> {
        let Some(filter) = self.mailboxes()?.filter(view, label_id)? else {
            return Ok(None);
        };
        let answer = self.call_one(
            "Email/query",
            json!({ "accountId": self.account_id()?, "filter": filter,
                "sort": newest_first(), "collapseThreads": true, "position": count.saturating_sub(1),
                "limit": if count == 0 { 1 } else { 2 } }),
        )?;
        let ids = ids_in(&answer, "ids");
        Ok(if count == 0 {
            (!ids.is_empty()).then(|| "0".to_string())
        } else if ids.len() > 1 {
            Some(query::token(&ids[0], count))
        } else {
            None
        })
    }

    /// How many conversations a search finds (`Provider::search_count`).
    pub(super) fn count_search(&self, query: &str) -> Result<Option<SearchCount>> {
        if query.trim().is_empty() {
            return Ok(Some(SearchCount::NONE));
        }
        let Some(filter) = self.mailboxes()?.filter(View::Search, Some(query))? else {
            return Ok(Some(SearchCount::NONE));
        };
        let answer = self.call_one(
            "Email/query",
            json!({ "accountId": self.account_id()?, "filter": filter,
                "collapseThreads": true, "calculateTotal": true, "limit": 1 }),
        )?;
        let results = answer
            .get("total")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("The mail server did not count the results."))?;
        Ok(Some(SearchCount {
            results: usize::try_from(results).unwrap_or(usize::MAX),
            exact: true,
        }))
    }

    /// Unread conversations in the user's own mailboxes and not in the inbox, counted by
    /// the server (`Provider::unread_elsewhere`). Blocking (network: the mailboxes, if not
    /// known, and one `Email/query`).
    pub(super) fn count_elsewhere(&self) -> Result<u32> {
        let Some(filter) = self.mailboxes()?.elsewhere_filter() else {
            return Ok(0);
        };
        let answer = self.call_one(
            "Email/query",
            json!({ "accountId": self.account_id()?, "filter": filter,
                "collapseThreads": true, "calculateTotal": true, "limit": 1 }),
        )?;
        let total = answer
            .get("total")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("The mail server did not count the unread."))?;
        Ok(u32::try_from(total).unwrap_or(u32::MAX))
    }

    /// The newest messages of Sent or the inbox, a page at a time (`page` is how many came
    /// before): only who they were from and to, and when. Blocking (network: one request).
    pub(super) fn people(
        &self,
        sent: bool,
        page: Option<&str>,
    ) -> Result<(Vec<Met>, Option<String>)> {
        let offset: usize = match page {
            Some(page) => page.parse().context("unexpected page token")?,
            None => 0,
        };
        let mailboxes = self.mailboxes()?;
        let Some(mailbox) = mailboxes.role_id(if sent { "sent" } else { "inbox" }) else {
            return Ok((Vec::new(), None));
        };
        let account = self.account_id()?;
        let mut batch = Batch::new();
        let query = batch.add(
            "Email/query",
            json!({ "accountId": account, "filter": { "inMailbox": mailbox },
                "sort": newest_first(), "position": offset, "limit": PEOPLE_PAGE }),
        );
        let got = batch.add(
            "Email/get",
            json!({ "accountId": account, "#ids": back(&query, "Email/query", "/ids"),
                "properties": ["id", "from", "to", "cc", "sentAt", "receivedAt"] }),
        );
        let answers = self.call(&batch)?;
        let found = ids_in(answers.of(&query, "Email/query")?, "ids").len();
        let people = emails_in(answers.of(&got, "Email/get")?)
            .into_iter()
            .map(|email| Met {
                timestamp_ms: email.timestamp_ms(),
                from: email.from.into_iter().next().unwrap_or_default(),
                to: email.to,
                cc: email.cc,
                sent,
            })
            .collect();
        let next = (found == PEOPLE_PAGE).then(|| (offset + PEOPLE_PAGE).to_string());
        Ok((people, next))
    }
}

/// Every message id of the threads in a `Thread/get` answer.
impl Client {
    /// A thread's messages with these properties: in one request, or when the server reads
    /// fewer at once, in parts. Gone when it has none. Blocking (network).
    pub(super) fn thread_messages(&self, id: &str, properties: &[&str]) -> Result<Vec<Email>> {
        checked(id, "thread")?;
        let account = self.account_id()?;
        let mut batch = Batch::new();
        let thread = batch.add("Thread/get", json!({ "accountId": account, "ids": [id] }));
        let mut args = json!({ "accountId": account,
            "#ids": back(&thread, "Thread/get", "/list/*/emailIds"),
            "properties": properties });
        if properties.contains(&"bodyStructure") {
            // Omit blob ids and the other unused fields on every part.
            args["bodyProperties"] =
                json!(["partId", "type", "name", "disposition", "size", "cid"]);
        }
        let emails = batch.add("Email/get", args);
        let answers = self.call(&batch)?;
        let emails = match answers.of(&emails, "Email/get") {
            Ok(answer) => emails_in(answer),
            Err(error) if refused_for(&error, "requestTooLarge") => self.emails(
                &thread_emails(answers.of(&thread, "Thread/get")?),
                properties,
            )?,
            Err(error) => return Err(error),
        };
        if emails.is_empty() {
            return Err(super::gone("conversation"));
        }
        self.learn(&emails);
        Ok(emails)
    }
}

fn thread_emails(answer: &Value) -> Vec<String> {
    answer
        .get("list")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|thread| ids_in(thread, "emailIds"))
        .collect()
}

/// A thread's row from its messages, as IMAP makes one (`imap_mail::summary`): the latest
/// message's sender (or, for Sent and Drafts, `recipient`, its recipients), the first one's
/// subject, every message's labels. A message is one for each Message-ID (`by_message`),
/// with the labels of all its copies.
pub(crate) fn row(
    id: &str,
    emails: &[Email],
    recipient: bool,
    mailboxes: &Mailboxes,
    receiver: &crate::mail::Receiver,
) -> Summary {
    let mut groups = super::by_message(emails, mailboxes.role_id("trash"));
    groups.sort_by_key(|copies| copies[0].timestamp_ms());
    let messages: Vec<&Email> = groups.iter().map(|copies| copies[0]).collect();
    let latest = messages.last().copied();
    let message_labels: Vec<Vec<String>> = groups
        .iter()
        .map(|copies| {
            let mut labels: Vec<String> = Vec::new();
            for label in copies.iter().flat_map(|copy| mailboxes.labels_of(copy)) {
                if !labels.contains(&label) {
                    labels.push(label);
                }
            }
            labels
        })
        .collect();
    let mut labels: Vec<String> = Vec::new();
    for label in message_labels.iter().flatten() {
        if !labels.contains(label) {
            labels.push(label.clone());
        }
    }
    let first_from = |m: &Email| m.from.first().cloned().unwrap_or_default();
    let people = messages
        .iter()
        .zip(&message_labels)
        .map(|(m, labels)| Met {
            from: first_from(m),
            to: m.to.clone(),
            cc: m.cc.clone(),
            timestamp_ms: m.timestamp_ms(),
            sent: labels.iter().any(|l| l == "SENT"),
        })
        .collect();
    let sender_address = latest
        .and_then(|m| {
            if recipient {
                m.to.first().map(|p| p.address.trim().to_string())
            } else {
                Some(first_from(m).address.trim().to_string())
            }
        })
        .unwrap_or_default();
    let sender = latest.map_or_else(String::new, |m| {
        if recipient {
            m.to.iter()
                .map(|p| p.label().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            let from: Person = first_from(m);
            crate::mail::sender_name(&if from.name.is_empty() {
                from.address.clone()
            } else {
                format!("{} <{}>", from.name, from.address)
            })
        }
    });
    // The sender's authenticity, from the provider's own results (`mail::provider_results`).
    let (brand_domain, authenticity) = latest
        .filter(|_| !recipient)
        .map(|m| {
            let address = first_from(m).address;
            let results = crate::mail::provider_results(&m.authentication, receiver);
            (
                crate::mail::dmarc_domain(&results, &address, receiver),
                crate::mail::authenticity(&results, &address, receiver),
            )
        })
        .unwrap_or_default();
    // A message has files when any copy says so.
    let looked: Vec<Option<bool>> = groups
        .iter()
        .map(|copies| {
            if copies.iter().any(|copy| copy.has_attachment == Some(true)) {
                Some(true)
            } else {
                copies[0].has_attachment
            }
        })
        .collect();
    let has_attachments = if looked.contains(&Some(true)) {
        Some(true)
    } else {
        looked.iter().all(Option::is_some).then_some(false)
    };
    Summary {
        id: id.to_string(),
        sender,
        sender_address,
        brand_domain,
        authenticity,
        subject: messages
            .first()
            .map(|m| m.subject.clone())
            .unwrap_or_default(),
        snippet: latest.map(|m| m.preview.clone()).unwrap_or_default(),
        timestamp_ms: latest.map_or(0, |m| m.timestamp_ms()),
        message_count: messages.len(),
        unread: labels.iter().any(|l| l == "UNREAD"),
        starred: labels.iter().any(|l| l == "STARRED"),
        labels,
        message_labels,
        senders: messages
            .iter()
            .map(|m| first_from(m).address.trim().to_lowercase())
            .collect(),
        has_attachments,
        people,
    }
}
