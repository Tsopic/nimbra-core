//! JMAP's mailboxes and keywords as the app's labels, and the app's mailboxes and searches
//! as `Email/query` filters.
//!
//! - A mailbox with a role the app knows is a system label (`ROLES`); one without a role is
//!   a label, its id `jmap-` and the mailbox id (so it can never be taken for a system
//!   label), its name the path of names from the top ("Work/Clients"). A mailbox with any
//!   other role (Fastmail's Scheduled, a server's virtual All or Flagged) is not shown, and
//!   what is only there is in no mailbox the app lists.
//! - A shared account's mailboxes (`Mailboxes::shared`) are every one a label, those with a
//!   role too: the role is the label's `mail::Shared::role`, never a system label, so its
//!   mail stays out of the account's own Inbox, Sent, Trash...
//! - `$seen` is UNREAD (left off the user's own messages, in Sent or Drafts, as on IMAP),
//!   `$flagged` STARRED.

use std::collections::HashMap;

use anyhow::Result;
use serde_json::{Value, json};

use super::{Email, is_mailbox_id};
use crate::mail::{Label, Role, Shared, View};
use crate::query::{Flag, Place, Query, What};

/// The roles the app knows (RFC 8621 2, from the IANA registry), and their labels.
pub(crate) const ROLES: [(&str, &str); 6] = [
    ("inbox", "INBOX"),
    ("sent", "SENT"),
    ("drafts", "DRAFT"),
    ("trash", "TRASH"),
    ("junk", "SPAM"),
    ("archive", "ARCHIVE"),
];

/// What a label's id starts with, before its mailbox id.
pub(crate) const LABEL_PREFIX: &str = "jmap-";

/// What a role is in a shared account (`mail::Shared::role`).
fn shared_role(role: &str) -> Option<Role> {
    Some(match role {
        "inbox" => Role::Inbox,
        "sent" => Role::Sent,
        "drafts" => Role::Drafts,
        "trash" => Role::Trash,
        "junk" => Role::Spam,
        "archive" => Role::Archive,
        _ => return None,
    })
}

/// A role's name in JMAP (`ROLES`).
fn role_name(role: Role) -> &'static str {
    match role {
        Role::Inbox => "inbox",
        Role::Sent => "sent",
        Role::Drafts => "drafts",
        Role::Trash => "trash",
        Role::Spam => "junk",
        Role::Archive => "archive",
    }
}

pub(crate) const SEEN: &str = "$seen";
pub(crate) const FLAGGED: &str = "$flagged";
pub(crate) const DRAFT: &str = "$draft";

/// One mailbox, as `Mailbox/get` gives it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Mailbox {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) parent_id: Option<String>,
    /// In lowercase.
    pub(crate) role: Option<String>,
    pub(crate) sort_order: u64,
    pub(crate) total_threads: u32,
    pub(crate) unread_threads: u32,
}

impl Mailbox {
    pub(crate) fn from_json(value: &Value) -> Option<Mailbox> {
        let id = value
            .get("id")?
            .as_str()
            .filter(|id| is_mailbox_id(id))?
            .to_string();
        let count = |name: &str| {
            value
                .get(name)
                .and_then(Value::as_u64)
                .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX))
        };
        Some(Mailbox {
            id,
            name: crate::mail::clean_header(value.get("name")?.as_str()?),
            parent_id: value
                .get("parentId")
                .and_then(Value::as_str)
                .filter(|id| is_mailbox_id(id))
                .map(str::to_string),
            role: value
                .get("role")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase),
            sort_order: value.get("sortOrder").and_then(Value::as_u64).unwrap_or(0),
            total_threads: count("totalThreads"),
            unread_threads: count("unreadThreads"),
        })
    }

    /// The system label of its role; `None` for a mailbox without one, and for a role the
    /// app does not show.
    fn system_label(&self) -> Option<&'static str> {
        let role = self.role.as_deref()?;
        ROLES.iter().find(|(r, _)| *r == role).map(|(_, l)| *l)
    }
}

/// Every mailbox of the account.
#[derive(Clone, Debug, Default)]
pub(crate) struct Mailboxes {
    pub(crate) all: Vec<Mailbox>,
    /// The shared account they are of (its `role` unset), for a shared account's client;
    /// `None` for the account's own.
    pub(crate) shared: Option<Shared>,
}

impl Mailboxes {
    pub(crate) fn from_answer(answer: &Value) -> Mailboxes {
        let mut all: Vec<Mailbox> = answer
            .get("list")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(Mailbox::from_json).collect())
            .unwrap_or_default();
        all.sort_by(|a, b| a.sort_order.cmp(&b.sort_order).then(a.name.cmp(&b.name)));
        Mailboxes { all, shared: None }
    }

    /// With the mailboxes chosen in Settings doing their jobs (`settings::Mailboxes`): each
    /// takes its role from the one the server gave it to, which is a label from then on. One
    /// that is not here (any more), has a role of its own or holds the account's own
    /// (`home`) leaves the server's, even once a chosen one took that role from it: Empty
    /// Trash would wipe the inbox or the archive chosen as Trash or Spam.
    pub(crate) fn choose(&mut self, chosen: &crate::settings::Mailboxes) {
        let free: Vec<bool> = self.all.iter().map(|m| m.role.is_none()).collect();
        for wanted in crate::settings::Mailboxes::ROLES {
            let Some(id) = chosen
                .get(wanted)
                .and_then(|label| label.strip_prefix(LABEL_PREFIX))
            else {
                continue;
            };
            let home = self.home().map(str::to_string);
            let Some(at) = self
                .all
                .iter()
                .position(|m| m.id == id && m.role.is_none() && home.as_deref() != Some(id))
            else {
                continue;
            };
            if !free[at] {
                continue;
            }
            let role = role_name(wanted);
            for mailbox in self.all.iter_mut() {
                if mailbox.role.as_deref() == Some(role) {
                    mailbox.role = None;
                }
            }
            self.all[at].role = Some(role.to_string());
        }
    }

    /// The mailbox doing each job Settings can give another one (`mail::Client::
    /// role_folders`), as a label of the user's: its id as one, and its path.
    pub(crate) fn role_folders(&self) -> Vec<(Role, Label)> {
        crate::settings::Mailboxes::ROLES
            .into_iter()
            .filter_map(|role| {
                let mailbox = self.with_role(role_name(role))?;
                Some((
                    role,
                    Label::new(
                        format!("{LABEL_PREFIX}{}", mailbox.id),
                        self.path(&mailbox.id),
                    ),
                ))
            })
            .collect()
    }

    /// The mailbox with this role (the first, should a server have two).
    pub(crate) fn with_role(&self, role: &str) -> Option<&Mailbox> {
        self.all.iter().find(|m| m.role.as_deref() == Some(role))
    }

    /// The id of the mailbox with this role.
    pub(crate) fn role_id(&self, role: &str) -> Option<&str> {
        self.with_role(role).map(|m| m.id.as_str())
    }

    pub(crate) fn get(&self, id: &str) -> Option<&Mailbox> {
        self.all.iter().find(|m| m.id == id)
    }

    /// The mailbox the account's own are kept in, where a server puts them all in one (a
    /// Mailflare box, `<box>`, holding `<box>~inbox`, `<box>~sent`... and the user's
    /// folders): a top-level mailbox without a role, holding the Inbox and another mailbox
    /// with a role. It is not a label: the labels in it are named from it down ("Work",
    /// not "<box>/Work"), and a new one is made in it.
    pub(crate) fn home(&self) -> Option<&str> {
        let inbox = self.with_role("inbox")?;
        let home = self.get(inbox.parent_id.as_deref()?)?;
        let roles_in = self
            .all
            .iter()
            .filter(|m| m.role.is_some() && m.parent_id.as_deref() == Some(home.id.as_str()))
            .count();
        (home.role.is_none() && home.parent_id.is_none() && roles_in >= 2)
            .then_some(home.id.as_str())
    }

    /// The label a mailbox is shown as: its role's system label (in a shared account a
    /// label of its own too), or a label of its own. `None` for one that is not shown.
    pub(crate) fn label_of(&self, id: &str) -> Option<String> {
        let mailbox = self.get(id)?;
        match (&mailbox.role, mailbox.system_label()) {
            (_, Some(label)) => {
                // Only the first mailbox of a role is it; another is not shown.
                (self.role_id(mailbox.role.as_deref()?) == Some(id)).then(|| {
                    if self.shared.is_some() {
                        format!("{LABEL_PREFIX}{id}")
                    } else {
                        label.to_string()
                    }
                })
            }
            (None, None) if self.home() == Some(id) => None,
            (None, None) => Some(format!("{LABEL_PREFIX}{id}")),
            (Some(_), None) => None,
        }
    }

    /// The mailbox a label is: a system label's role, or a label's own (in a shared
    /// account, any shown mailbox's). `None` for one that is not here (any more), and for
    /// UNREAD and STARRED, which are keywords.
    pub(crate) fn mailbox_of(&self, label: &str) -> Option<&str> {
        if let Some((role, _)) = ROLES.iter().find(|(_, l)| *l == label) {
            return self.role_id(role);
        }
        let id = label.strip_prefix(LABEL_PREFIX)?;
        let mailbox = self.get(id)?;
        let shown = match &self.shared {
            Some(_) => self.label_of(id).is_some(),
            None => mailbox.role.is_none() && self.home() != Some(id),
        };
        shown.then_some(mailbox.id.as_str())
    }

    /// The mailboxes that are not shown: a role the app does not know (Scheduled...), or a
    /// second one of a role it does.
    pub(crate) fn hidden(&self) -> Vec<&str> {
        self.all
            .iter()
            .filter(|m| m.role.is_some() && self.label_of(&m.id).is_none())
            .map(|m| m.id.as_str())
            .collect()
    }

    /// A mailbox's name with its parents' before it ("Work/Clients"), as the app shows
    /// nested labels. A loop in the parents (a server's mistake) ends the path.
    pub(crate) fn path(&self, id: &str) -> String {
        let home = self.home();
        let mut names = Vec::new();
        let mut at = self.get(id);
        while let Some(mailbox) = at {
            if names.len() > 32 || home == Some(mailbox.id.as_str()) {
                break;
            }
            names.push(mailbox.name.as_str());
            at = mailbox
                .parent_id
                .as_deref()
                .and_then(|parent| self.get(parent));
        }
        names.reverse();
        names.join("/")
    }

    /// The mailbox without a role whose path is `path`.
    pub(crate) fn by_path(&self, path: &str) -> Option<&Mailbox> {
        self.all.iter().find(|m| {
            m.role.is_none()
                && self.home() != Some(m.id.as_str())
                && self.path(&m.id).eq_ignore_ascii_case(path)
        })
    }

    /// The mailbox whose path is `path` that a label can go inside: a label (`by_path`), or
    /// else one with a role, as the Inbox, which a server lets hold the user's own (folders
    /// kept under INBOX on the IMAP server they came from).
    pub(crate) fn parent_by_path(&self, path: &str) -> Option<&Mailbox> {
        self.by_path(path).or_else(|| {
            self.all.iter().find(|m| {
                m.role.is_some()
                    && self.label_of(&m.id).is_some()
                    && self.path(&m.id).eq_ignore_ascii_case(path)
            })
        })
    }

    /// The labels: every mailbox without a role, by path, in name order. In a shared
    /// account, every shown mailbox, each with its role.
    pub(crate) fn labels(&self) -> Vec<Label> {
        let mut labels: Vec<Label> = self
            .all
            .iter()
            .filter(|m| match &self.shared {
                Some(_) => self.label_of(&m.id).is_some(),
                None => m.role.is_none() && self.home() != Some(m.id.as_str()),
            })
            .map(|m| Label {
                id: format!("{LABEL_PREFIX}{}", m.id),
                name: self.path(&m.id),
                color: None,
                proton: None,
                shared: self.shared.clone().map(|shared| Shared {
                    role: m.role.as_deref().and_then(shared_role),
                    ..shared
                }),
                fixed: false,
                kind: crate::mail::LabelKind::Folder,
            })
            .collect();
        crate::listing::sort_labels(&mut labels);
        labels
    }

    /// Whether a message is mail filed away (`Changes::new_unread_elsewhere`): in one of
    /// the user's own mailboxes (no role, not Blocked) and not in the inbox, Spam or Trash.
    /// Read or unread is the caller's to ask.
    pub(crate) fn filed(&self, email: &Email) -> bool {
        let in_role = |role: &str| self.role_id(role).is_some_and(|id| email.is_in(id));
        let own = email.mailbox_ids.iter().any(|id| {
            self.get(id)
                .is_some_and(|m| m.role.is_none() && !crate::blocking::is_label(&m.name))
        });
        own && !["inbox", "junk", "trash"].iter().any(|role| in_role(role))
    }

    /// Whether a message is the user's own copy of what they wrote: in Sent or Drafts, or a
    /// draft anywhere.
    pub(crate) fn own_copy(&self, email: &Email) -> bool {
        email.has(DRAFT)
            || ["sent", "drafts"]
                .iter()
                .any(|role| self.role_id(role).is_some_and(|id| email.is_in(id)))
    }

    /// A message's labels: its mailboxes', then UNREAD (not on the user's own) and STARRED.
    pub(crate) fn labels_of(&self, email: &Email) -> Vec<String> {
        let mut labels: Vec<String> = Vec::new();
        for id in &email.mailbox_ids {
            if let Some(label) = self.label_of(id)
                && !labels.contains(&label)
            {
                labels.push(label);
            }
        }
        if !email.has(SEEN) && !self.own_copy(email) {
            labels.push("UNREAD".into());
        }
        if email.has(FLAGGED) {
            labels.push("STARRED".into());
        }
        labels
    }

    /// A message's labels from all its copies (`by_message`), each once.
    pub(crate) fn labels_of_copies(&self, copies: &[&Email]) -> Vec<String> {
        let mut labels: Vec<String> = Vec::new();
        for label in copies.iter().flat_map(|copy| self.labels_of(copy)) {
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        labels
    }

    /// The counts of `label_ids` the sidebar shows: unread threads, or every thread for
    /// Drafts (a shared account's too, `Label::counts_total`), as the other providers
    /// count them.
    pub(crate) fn counts(&self, label_ids: &[String]) -> HashMap<String, (u32, u32)> {
        let mut counts = HashMap::new();
        for label in label_ids {
            let Some(mailbox) = self.mailbox_of(label).and_then(|id| self.get(id)) else {
                continue;
            };
            let counted = if mailbox.role.as_deref() == Some("drafts") {
                (0, mailbox.total_threads)
            } else {
                (mailbox.unread_threads, 0)
            };
            counts.insert(label.clone(), counted);
        }
        counts
    }

    /// The unread in the user's own mailboxes (those with no role) and not in the inbox,
    /// Spam, Trash or Blocked (`Provider::unread_elsewhere`): the `Email/query` filter, or `None`
    /// when the account has no mailbox of its own.
    pub(crate) fn elsewhere_filter(&self) -> Option<Value> {
        if !self.all.iter().any(|m| m.role.is_none()) {
            return None;
        }
        let roled: Vec<&str> = self
            .all
            .iter()
            .filter(|m| m.role.is_some())
            .map(|m| m.id.as_str())
            .collect();
        // The inbox counts its own; Spam, Trash and Blocked are put away.
        let away: Vec<&str> = ["inbox", "junk", "trash"]
            .into_iter()
            .filter_map(|role| self.role_id(role))
            .chain(
                self.all
                    .iter()
                    .filter(|m| m.role.is_none() && crate::blocking::is_label(&m.name))
                    .map(|m| m.id.as_str()),
            )
            .collect();
        let mut conditions = vec![
            json!({ "notKeyword": "$seen" }),
            json!({ "inMailboxOtherThan": roled }),
        ];
        conditions.extend(self.none_of(&away));
        Some(json!({ "operator": "AND", "conditions": conditions }))
    }

    /// In none of these mailboxes.
    fn none_of(&self, ids: &[&str]) -> Option<Value> {
        let conditions: Vec<Value> = ids.iter().map(|id| json!({ "inMailbox": id })).collect();
        (!conditions.is_empty()).then(|| json!({ "operator": "NOT", "conditions": conditions }))
    }

    /// What a mailbox lists: the `Email/query` filter, or `None` when this account has
    /// nothing for it (Gmail's own, the ones kept on the device, a label not here, a role
    /// the server has no mailbox for). A search is `View::Search` with the words as
    /// `label_id`. Spam and Trash, and the mailboxes not shown, are left out of the
    /// mailboxes that are searches (Starred, Done, All Mail, a search).
    pub(crate) fn filter(&self, view: View, label_id: Option<&str>) -> Result<Option<Value>> {
        let role = |role: &str| self.role_id(role).map(|id| json!({ "inMailbox": id }));
        let mut away: Vec<&str> = self.hidden();
        away.extend(self.role_id("junk"));
        away.extend(self.role_id("trash"));
        let and = |mut conditions: Vec<Value>, away: &[&str]| -> Option<Value> {
            conditions.extend(self.none_of(away));
            Some(match conditions.len() {
                0 => json!({}),
                1 => conditions.remove(0),
                _ => json!({ "operator": "AND", "conditions": conditions }),
            })
        };
        Ok(match view.base() {
            View::Inbox | View::Every(_) | View::Primary => role("inbox"),
            View::Sent => role("sent"),
            View::Drafts => role("drafts"),
            View::Trash => role("trash"),
            View::Spam => role("junk"),
            View::Label(_) => label_id
                .and_then(|label| self.mailbox_of(label))
                .map(|id| json!({ "inMailbox": id })),
            View::Starred => and(vec![json!({ "hasKeyword": FLAGGED })], &away),
            // Out of the inbox, and not only the user's own (Sent, Drafts), as Gmail's Done.
            View::Done => {
                let mut out = away.clone();
                for role in ["inbox", "sent", "drafts"] {
                    out.extend(self.role_id(role));
                }
                and(Vec::new(), &out)
            }
            View::AllMail => and(Vec::new(), &away),
            View::Search => self.search(
                &Query::parse(label_id.unwrap_or_default())?,
                crate::query::today(),
                crate::query::midnight,
            )?,
            View::Updates
            | View::Promotions
            | View::Social
            | View::Other
            | View::Priority
            | View::Important
            | View::Snoozed
            | View::Reminders
            | View::Scheduled => None,
        })
    }
}

impl Mailboxes {
    /// A search as an `Email/query` filter (RFC 8621 4.4.1): from:, to:, cc:, bcc:,
    /// subject:, with: (From, To or Cc), is:unread, is:read, is:starred, has:attachment,
    /// filename: (files, and the name in the text), dates (from `midnight` of each day),
    /// in: (a mailbox, by role or path), words and phrases anywhere in the message, with NOT
    /// and OR as typed. A group with a word only Gmail has is left out, so more is found,
    /// never less; `None` when nothing is left to search for. Without in:, Spam, Trash and
    /// the mailboxes not shown are left out. Values go as JSON strings, so nothing typed
    /// can change the filter.
    pub(crate) fn search(
        &self,
        query: &Query,
        today: chrono::NaiveDate,
        midnight: impl Fn(chrono::NaiveDate) -> i64,
    ) -> Result<Option<Value>> {
        let at = |day: chrono::NaiveDate| {
            chrono::DateTime::from_timestamp(midnight(day), 0)
                .unwrap_or_default()
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        };
        let mailbox = |id: Option<&str>| match id {
            Some(id) => json!({ "inMailbox": id }),
            // A mailbox not here: nothing is in it.
            None => json!({ "operator": "NOT", "conditions": [{}] }),
        };
        let one = |what: &What| -> Option<Value> {
            Some(match what {
                What::Text(text) => json!({ "text": text }),
                What::From(v) => json!({ "from": v }),
                What::To(v) => json!({ "to": v }),
                What::Cc(v) => json!({ "cc": v }),
                What::Bcc(v) => json!({ "bcc": v }),
                What::Subject(v) => json!({ "subject": v }),
                What::With(a) => json!({ "operator": "OR", "conditions": [
                    { "from": a }, { "to": a }, { "cc": a },
                ]}),
                What::Is(Flag::Unread) => json!({ "notKeyword": SEEN }),
                What::Is(Flag::Read) => json!({ "hasKeyword": SEEN }),
                What::Is(Flag::Starred) => json!({ "hasKeyword": FLAGGED }),
                What::Attachment => json!({ "hasAttachment": true }),
                What::Filename(name) => json!({ "operator": "AND", "conditions": [
                    { "hasAttachment": true }, { "text": name },
                ]}),
                What::Since(when) => json!({ "after": at(when.day(today)?) }),
                What::Before(when) => json!({ "before": at(when.day(today)?) }),
                What::In(place) => match place {
                    Place::Inbox => mailbox(self.role_id("inbox")),
                    Place::Sent => mailbox(self.role_id("sent")),
                    Place::Drafts => mailbox(self.role_id("drafts")),
                    Place::Trash => mailbox(self.role_id("trash")),
                    Place::Spam => mailbox(self.role_id("junk")),
                    Place::Done => mailbox(self.role_id("archive")),
                    Place::Anywhere => json!({}),
                    Place::Named(name) => mailbox(self.by_path(name).map(|m| m.id.as_str())),
                },
                What::Gmail(_) => return None,
            })
        };
        let mut conditions = Vec::new();
        'groups: for group in &query.groups {
            let mut either = Vec::new();
            for term in &group.0 {
                let Some(found) = one(&term.what) else {
                    continue 'groups;
                };
                either.push(if term.not {
                    json!({ "operator": "NOT", "conditions": [found] })
                } else {
                    found
                });
            }
            conditions.push(if either.len() == 1 {
                either.remove(0)
            } else {
                json!({ "operator": "OR", "conditions": either })
            });
        }
        if conditions.is_empty() && !query.has_place() {
            return Ok(None);
        }
        // `in:anywhere` is no condition itself: it only keeps Spam and Trash in.
        let anywhere = query
            .terms()
            .any(|t| !t.not && matches!(t.what, What::In(Place::Anywhere)));
        conditions.retain(|c| *c != json!({}));
        // Without a place named, Spam, Trash and the hidden mailboxes are left out; the
        // hidden ones stay out of `in:anywhere` too.
        if !query.has_place() || anywhere {
            let mut away: Vec<&str> = self.hidden();
            if !anywhere {
                away.extend(self.role_id("junk"));
                away.extend(self.role_id("trash"));
            }
            conditions.extend(self.none_of(&away));
        }
        Ok(Some(match conditions.len() {
            0 => json!({}),
            1 => conditions.remove(0),
            _ => json!({ "operator": "AND", "conditions": conditions }),
        }))
    }
}
