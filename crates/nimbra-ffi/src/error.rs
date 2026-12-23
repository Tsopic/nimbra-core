//! The one error Swift sees. Core errors are made to be shown: they never carry a token,
//! a password or a secret, and this keeps it that way (nothing is added to them).

use nimbra_core::{gmail, mail, push, smtp};

use crate::security::{KeyImportProblem, ProtectionProblem};

#[derive(Debug, uniffi::Error)]
pub enum NimbraError {
    /// A sign-in or password was not taken. `account_id` is the account on this device
    /// whose sign-in is gone (revoked, expired, the password changed): sign in to it again
    /// (`begin_google_sign_in` or `begin_microsoft_sign_in` with its id, or
    /// `update_imap_password`). `None` when it is not yet any account's: the address being
    /// added (`add_imap_account`, a new account's `finish_*_sign_in`) did not take it, and
    /// nothing was kept. Never an email address.
    SignedOut { account_id: Option<String> },
    /// As `SignedOut`, and the provider's servers take only an app password, not the
    /// account's own password: say so, and where to make one. `provider` is whose:
    /// `Google` when Gmail's refusal asks for one (2-Step Verification is on; Continue with
    /// Google works too), `Yahoo`, `Aol` or `Apple` for any refused password to Yahoo's,
    /// AOL's or iCloud's servers (they say no more than "invalid credentials", so it may also
    /// be a mistyped app password; iCloud calls it an app-specific password).
    NeedsAppPassword {
        account_id: Option<String>,
        provider: AppPasswordProvider,
    },
    /// No connection to the server.
    Offline,
    /// The thread, message, draft or label is gone. Also a thread whose draft is no longer
    /// in the account's Drafts (`draft_for_thread`, or `draft` by its id: sent, discarded
    /// or trashed elsewhere).
    NotFound,
    /// The change feed is too old: list the mailbox afresh.
    HistoryExpired,
    /// Deleting for good needs one more permission from Google.
    NeedsFullAccess,
    /// The mail service asked to slow down (Gmail's rate limit), still after the engine's
    /// own retries. Nothing was changed: try the same call again a little later, without
    /// telling the user anything is wrong.
    Busy,
    /// Push needs one more permission from this account's sign-in (made before the app
    /// asked for push): sign in to `account_id` again. The account itself still works.
    NeedsConsent { account_id: Option<String> },
    /// This kind of account cannot do it (push for an account with its own IMAP servers).
    Unsupported,
    /// The push server does not know this device: register it again
    /// (`register_push_device`), then try again.
    UnknownDevice,
    /// The push server refused this device's key (its id and secret no longer go together
    /// there): make a new device id and secret, register them (`register_push_device`),
    /// and enable each account's push again. Trying the same again does not help.
    DeviceRejected,
    /// The Keychain (or the store's key in it) could not be read. Never "signed out".
    Keychain { message: String },
    /// What was asked is not valid (an address, a server, an unknown account).
    Invalid { message: String },
    /// Anything else, in words that can be shown.
    Failed { message: String },
    /// Setting up an account with its own servers (`add_imap_account`,
    /// `update_imap_password`): the incoming (IMAP, `incoming` true) or outgoing (SMTP)
    /// server `host` showed a certificate that checks out but is for other names (`names`,
    /// as the certificate has them: a host name that is the user's own alias for a hosting
    /// company's server). Nothing was sent to it. `suggested` is the first name to reach
    /// that server by whose certificate checks out (as the Mac offers it), or `None` when
    /// none answers: offer it, and with a yes put it in that server's `host` and call the
    /// same method again. The certificate is checked again under that name, as any other.
    CertificateName {
        incoming: bool,
        host: String,
        names: Vec<String>,
        suggested: Option<String>,
    },
    /// The message cannot be signed or encrypted as its `protection` asks (OpenPGP or
    /// S/MIME): no key or certificate for the account or the address it is from, an
    /// expired one, or recipients without one (`ProtectionProblem`). Nothing was sent or
    /// saved. `queue_send` and `schedule_send` check before keeping it; a draft saved
    /// encrypted needs the account's own key.
    Protection { problem: ProtectionProblem },
    /// An OpenPGP key or S/MIME certificate was not imported: `problem` says why (on
    /// `needsPassphrase`, ask for the passphrase and import again with it).
    KeyImport { problem: KeyImportProblem },
}

/// Whose servers want an app password (`NimbraError::NeedsAppPassword`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppPasswordProvider {
    /// Gmail, with 2-Step Verification on.
    Google,
    Yahoo,
    Aol,
    /// iCloud Mail: an app-specific password, from account.apple.com.
    Apple,
}

impl From<mail::AppPasswordProvider> for AppPasswordProvider {
    fn from(provider: mail::AppPasswordProvider) -> Self {
        match provider {
            mail::AppPasswordProvider::Google => AppPasswordProvider::Google,
            mail::AppPasswordProvider::Yahoo => AppPasswordProvider::Yahoo,
            mail::AppPasswordProvider::Aol => AppPasswordProvider::Aol,
            mail::AppPasswordProvider::Apple => AppPasswordProvider::Apple,
        }
    }
}

impl From<AppPasswordProvider> for mail::AppPasswordProvider {
    fn from(provider: AppPasswordProvider) -> Self {
        match provider {
            AppPasswordProvider::Google => mail::AppPasswordProvider::Google,
            AppPasswordProvider::Yahoo => mail::AppPasswordProvider::Yahoo,
            AppPasswordProvider::Aol => mail::AppPasswordProvider::Aol,
            AppPasswordProvider::Apple => mail::AppPasswordProvider::Apple,
        }
    }
}

impl std::fmt::Display for NimbraError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NimbraError::SignedOut { .. } => f.write_str("Signed out. Please sign in again."),
            NimbraError::NeedsAppPassword { provider, .. } => {
                write!(f, "{}", mail::NeedsAppPassword((*provider).into()))
            }
            NimbraError::Offline => f.write_str("You’re offline."),
            NimbraError::NotFound => f.write_str("It is not there any more."),
            NimbraError::HistoryExpired => f.write_str("The mailbox has to be listed again."),
            NimbraError::NeedsFullAccess => {
                f.write_str("Deleting permanently needs one more permission from Google.")
            }
            NimbraError::Busy => f.write_str(&mail::RateLimited.to_string()),
            NimbraError::NeedsConsent { .. } => f.write_str(&push::NeedsSignIn.to_string()),
            NimbraError::Unsupported => f.write_str("This account cannot do that."),
            NimbraError::UnknownDevice => f.write_str(&push::UnknownDevice.to_string()),
            NimbraError::DeviceRejected => f.write_str(&push::DeviceRejected.to_string()),
            NimbraError::CertificateName { host, names, .. } => write!(
                f,
                "{}",
                nimbra_core::tls::CertificateProblem::OtherName {
                    host: host.clone(),
                    names: names.clone(),
                }
            ),
            NimbraError::Protection { problem } => write!(f, "{problem}"),
            NimbraError::KeyImport { problem } => write!(f, "{problem}"),
            NimbraError::Keychain { message }
            | NimbraError::Invalid { message }
            | NimbraError::Failed { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for NimbraError {}

impl NimbraError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        NimbraError::Invalid {
            message: message.into(),
        }
    }

    /// A refused sign-in for an account that is already here (signing in to it again):
    /// it names that account.
    pub(crate) fn for_account(self, account_id: &str) -> Self {
        match self {
            NimbraError::SignedOut { account_id: None } => NimbraError::SignedOut {
                account_id: Some(account_id.to_string()),
            },
            NimbraError::NeedsAppPassword {
                account_id: None,
                provider,
            } => NimbraError::NeedsAppPassword {
                account_id: Some(account_id.to_string()),
                provider,
            },
            NimbraError::NeedsConsent { account_id: None } => NimbraError::NeedsConsent {
                account_id: Some(account_id.to_string()),
            },
            other => other,
        }
    }
}

impl From<anyhow::Error> for NimbraError {
    fn from(error: anyhow::Error) -> Self {
        // Empty while a sign-in is not yet any account's (`mail::SignedOut`). Only checking a
        // password gives `smtp::AuthFailed` bare (`smtp::check_login`): a connection's
        // sending turns it into `SignedOut` for its account.
        let refused = match error.downcast_ref::<mail::SignedOut>() {
            Some(out) => Some(Some(out.account.clone()).filter(|id| !id.is_empty())),
            None => error.is::<smtp::AuthFailed>().then_some(None),
        };
        if let Some(account_id) = refused {
            return match error.downcast_ref::<mail::NeedsAppPassword>() {
                Some(needs) => NimbraError::NeedsAppPassword {
                    account_id,
                    provider: needs.0.into(),
                },
                None => NimbraError::SignedOut { account_id },
            };
        }
        if error.is::<mail::Offline>() {
            return NimbraError::Offline;
        }
        if let Some(problem) = crate::security::problem_in(&error) {
            return NimbraError::Protection { problem };
        }
        if error.is::<mail::HistoryExpired>() {
            return NimbraError::HistoryExpired;
        }
        if error.is::<gmail::NeedsFullAccess>() {
            return NimbraError::NeedsFullAccess;
        }
        if error.is::<push::NeedsSignIn>() {
            return NimbraError::NeedsConsent { account_id: None };
        }
        if error.is::<push::UnknownDevice>() {
            return NimbraError::UnknownDevice;
        }
        if error.is::<push::DeviceRejected>() {
            return NimbraError::DeviceRejected;
        }
        // The push server's proof failed: permanent, and said as it is (no "try again").
        if error.is::<push::ProofFailed>() {
            return NimbraError::Failed {
                message: push::ProofFailed.to_string(),
            };
        }
        if mail::is_gone(&error) || error.is::<mail::DraftGone>() {
            return NimbraError::NotFound;
        }
        if error
            .chain()
            .any(|cause| cause.is::<mail::RateLimited>() || cause.is::<mail::Busy>())
        {
            return NimbraError::Busy;
        }
        let message = format!("{error:#}");
        if error.chain().any(|cause| cause.is::<keyring_core::Error>()) {
            return NimbraError::Keychain { message };
        }
        NimbraError::Failed { message }
    }
}

pub type Result<T> = std::result::Result<T, NimbraError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rate_limit_is_busy_also_with_context() {
        assert!(matches!(
            NimbraError::from(anyhow::Error::from(mail::RateLimited)),
            NimbraError::Busy
        ));
        let reading = anyhow::Error::from(mail::RateLimited).context("reading the thread");
        assert!(matches!(NimbraError::from(reading), NimbraError::Busy));
        // So is a server with no room for the request.
        let waited = anyhow::Error::from(mail::Busy).context("listing the inbox");
        assert!(matches!(NimbraError::from(waited), NimbraError::Busy));
        // Anything else stays as it was.
        assert!(matches!(
            NimbraError::from(anyhow::anyhow!("something else")),
            NimbraError::Failed { .. }
        ));
    }

    #[test]
    fn a_draft_that_is_gone_is_not_found() {
        assert!(matches!(
            NimbraError::from(anyhow::Error::from(mail::DraftGone)),
            NimbraError::NotFound
        ));
        // Also with context added on its way up.
        let opening = anyhow::Error::from(mail::DraftGone).context("opening the draft");
        assert!(matches!(NimbraError::from(opening), NimbraError::NotFound));
    }

    #[test]
    fn signed_out_names_an_account_id_or_none() {
        let theirs = anyhow::Error::from(mail::SignedOut {
            account: "a1b2".into(),
        });
        assert!(matches!(
            NimbraError::from(theirs),
            NimbraError::SignedOut { account_id: Some(id) } if id == "a1b2"
        ));
        // A password checked while adding an account: no account yet.
        let adding = anyhow::Error::from(mail::SignedOut {
            account: String::new(),
        });
        assert!(matches!(
            NimbraError::from(adding),
            NimbraError::SignedOut { account_id: None }
        ));
        let smtp = anyhow::Error::from(smtp::AuthFailed);
        let refused = NimbraError::from(smtp);
        assert!(matches!(
            refused,
            NimbraError::SignedOut { account_id: None }
        ));
        assert!(matches!(
            refused.for_account("c3"),
            NimbraError::SignedOut { account_id: Some(id) } if id == "c3"
        ));
        assert!(matches!(
            NimbraError::Offline.for_account("c3"),
            NimbraError::Offline
        ));
    }

    #[test]
    fn a_password_where_an_app_password_is_needed_says_so_and_whose_from_either_server() {
        use mail::AppPasswordProvider as Core;
        for (core, provider) in [
            (Core::Google, AppPasswordProvider::Google),
            (Core::Yahoo, AppPasswordProvider::Yahoo),
            (Core::Aol, AppPasswordProvider::Aol),
            (Core::Apple, AppPasswordProvider::Apple),
        ] {
            let needs = mail::NeedsAppPassword(core);
            let imap = anyhow::Error::from(mail::SignedOut {
                account: String::new(),
            })
            .context(needs);
            let smtp = anyhow::Error::from(smtp::AuthFailed).context(needs);
            for error in [imap, smtp] {
                let refused = NimbraError::from(error);
                assert!(matches!(
                    refused,
                    NimbraError::NeedsAppPassword { account_id: None, provider: p } if p == provider
                ));
                assert_eq!(refused.to_string(), needs.to_string());
                assert!(matches!(
                    refused.for_account("c3"),
                    NimbraError::NeedsAppPassword { account_id: Some(id), provider: p }
                        if id == "c3" && p == provider
                ));
            }
            let theirs = anyhow::Error::from(mail::SignedOut {
                account: "a1b2".into(),
            })
            .context(needs);
            assert!(matches!(
                NimbraError::from(theirs),
                NimbraError::NeedsAppPassword { account_id: Some(id), provider: p }
                    if id == "a1b2" && p == provider
            ));
        }
        assert_eq!(
            NimbraError::NeedsAppPassword {
                account_id: None,
                provider: AppPasswordProvider::Yahoo
            }
            .to_string(),
            "Yahoo needs an app password here, not the account’s own password."
        );
    }
}
