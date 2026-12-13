//! Senders whose remote images always load (`Settings::images_from`), although remote images
//! are otherwise held back (`Settings::load_images` off).
//!
//! An entry is an address (`news@example.com`) or a domain (`example.com`, which takes in
//! its subdomains), in lower case. A message that failed DMARC for its sender
//! (`Authenticity::Fail`) is never let in: a From forged where it can be told never loads a
//! tracking pixel in the name of a sender the user trusts. An address counts for a message
//! that passed (`Pass`) and for one nothing could be told of (`Unknown`: no results the
//! user's provider is known to add, or no DMARC record for the sender), as most mail apps
//! trust a sender by address alone; otherwise an IMAP account at a provider Nimbra doesn't
//! know could never use the list. A domain, which takes in everyone there, counts only for
//! a message that passed. A personal mail provider's domain (`gmail.com`, `icloud.com`:
//! `avatars::is_personal`) is never an entry, as anyone can have an address there: only an
//! address at one is.

use crate::mail::Authenticity;

/// The most entries kept: the list is read on every message shown.
pub const MAX_ENTRIES: usize = 500;

/// What to keep for `address`: the address itself, or with `whole_domain` its domain. `None`
/// when it is not an address (no `@`, nothing on either side, spaces inside), and for the
/// domain of a personal mail provider (`whole_domain`, `avatars::is_personal`).
pub fn entry(address: &str, whole_domain: bool) -> Option<String> {
    let address = address.trim().to_lowercase();
    let (local, domain) = address.rsplit_once('@')?;
    let domain = domain.trim_end_matches('.');
    if local.is_empty() || !is_domain(domain) || address.chars().any(char::is_whitespace) {
        return None;
    }
    Some(if whole_domain {
        if crate::avatars::is_personal(domain) {
            return None;
        }
        domain.to_string()
    } else {
        format!("{local}@{domain}")
    })
}

/// An entry as kept: an address in lower case, or a domain in lower case without a leading
/// `@` or `.`, or `None` when it is neither, or a personal mail provider's domain
/// (`normalize`, and what a user types in).
pub fn clean(entry: &str) -> Option<String> {
    let entry = entry.trim().to_lowercase();
    if entry.contains('@') && !entry.starts_with('@') {
        return self::entry(&entry, false);
    }
    let domain = entry.trim_start_matches(['@', '.']).trim_end_matches('.');
    (is_domain(domain) && !crate::avatars::is_personal(domain)).then(|| domain.to_string())
}

/// The entries cleaned (`clean`), without repeats or what is not an entry, in their order,
/// at most `MAX_ENTRIES`.
pub fn normalize(entries: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for entry in entries.iter().filter_map(|e| clean(e)) {
        if !kept.contains(&entry) && kept.len() < MAX_ENTRIES {
            kept.push(entry);
        }
    }
    kept
}

/// Whether a message from `address`, of this `authenticity`, loads its remote images
/// because of `entries`: its address is one of them and it did not fail DMARC, or it passed
/// and its domain (or a domain its domain is under) is one of them.
pub fn trusted(entries: &[String], address: &str, authenticity: Authenticity) -> bool {
    if authenticity == Authenticity::Fail {
        return false;
    }
    let Some(address) = entry(address, false) else {
        return false;
    };
    let domain = address.rsplit_once('@').map_or("", |(_, d)| d);
    let pass = authenticity == Authenticity::Pass;
    // A personal provider's domain never counts, even from settings kept by hand.
    entries.iter().any(|e| {
        *e == address
            || (pass
                && !e.contains('@')
                && !crate::avatars::is_personal(e)
                && (domain == e
                    || domain
                        .strip_suffix(e.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))))
    })
}

/// Whether `entries` has an entry that takes in `address` (its own or its domain's), even
/// before DMARC is asked: for a menu that offers to add or remove it.
pub fn listed(entries: &[String], address: &str) -> bool {
    trusted(entries, address, Authenticity::Pass)
}

/// A domain name: labels of letters, digits and hyphens (or any non-ASCII, for an
/// internationalized name) between dots, at least two of them.
fn is_domain(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '-' || !c.is_ascii())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|e| e.to_string()).collect()
    }

    #[test]
    fn an_entry_is_the_address_or_its_domain_in_lower_case() {
        assert_eq!(
            entry(" News@Example.COM ", false).as_deref(),
            Some("news@example.com")
        );
        assert_eq!(
            entry("News@Example.COM", true).as_deref(),
            Some("example.com")
        );
        assert_eq!(entry("no-at-sign", false), None);
        assert_eq!(entry("@example.com", false), None);
        assert_eq!(entry("a@localhost", false), None);
        assert_eq!(entry("a b@example.com", false), None);
    }

    #[test]
    fn a_personal_mail_provider_is_never_trusted_whole() {
        assert_eq!(entry("ana@gmail.com", true), None);
        assert_eq!(entry("ana@icloud.com", true), None);
        assert_eq!(
            entry("Ana@Gmail.com", false).as_deref(),
            Some("ana@gmail.com")
        );
        assert_eq!(clean("gmail.com"), None);
        assert_eq!(clean("@yahoo.co.jp"), None);
        assert_eq!(
            normalize(&list(&["gmail.com", "ana@gmail.com"])),
            list(&["ana@gmail.com"])
        );
        assert!(!trusted(
            &list(&["gmail.com"]),
            "anyone@gmail.com",
            Authenticity::Pass
        ));
    }

    #[test]
    fn a_typed_entry_is_cleaned() {
        assert_eq!(clean("@Example.com").as_deref(), Some("example.com"));
        assert_eq!(clean(".example.com.").as_deref(), Some("example.com"));
        assert_eq!(clean("Ana@Example.com").as_deref(), Some("ana@example.com"));
        assert_eq!(clean("example"), None);
        assert_eq!(clean("exa mple.com"), None);
        assert_eq!(clean(""), None);
    }

    #[test]
    fn the_list_is_kept_without_repeats_or_junk() {
        let kept = normalize(&list(&["Example.com", "example.com", "nope", "a@b.co"]));
        assert_eq!(kept, list(&["example.com", "a@b.co"]));
    }

    #[test]
    fn an_address_or_a_domain_lets_images_in() {
        let entries = list(&["news@example.com", "company.org"]);
        let pass = Authenticity::Pass;
        assert!(trusted(&entries, "News@Example.com", pass));
        assert!(!trusted(&entries, "other@example.com", pass));
        assert!(trusted(&entries, "anyone@company.org", pass));
        assert!(trusted(&entries, "hr@mail.company.org", pass));
        // Only under the domain, never a name that ends the same way.
        assert!(!trusted(&entries, "x@notcompany.org", pass));
        assert!(!trusted(&entries, "x@company.org.evil.com", pass));
    }

    #[test]
    fn a_domain_counts_only_for_mail_that_passed_dmarc() {
        let entries = list(&["company.org"]);
        assert!(trusted(&entries, "a@company.org", Authenticity::Pass));
        assert!(!trusted(&entries, "a@company.org", Authenticity::Fail));
        assert!(!trusted(&entries, "a@company.org", Authenticity::Unknown));
        assert!(listed(&entries, "a@company.org"));
        assert!(!listed(&entries, "a@other.org"));
    }

    #[test]
    fn an_address_counts_unless_its_mail_failed_dmarc() {
        let entries = list(&["news@shop.com"]);
        assert!(trusted(&entries, "News@Shop.com", Authenticity::Pass));
        // Nothing could be told: a provider Nimbra doesn't know, or no DMARC record.
        assert!(trusted(&entries, "news@shop.com", Authenticity::Unknown));
        // Forged, where it can be told.
        assert!(!trusted(&entries, "news@shop.com", Authenticity::Fail));
        assert!(!trusted(&entries, "other@shop.com", Authenticity::Unknown));
    }
}
