//! The accounts on a device: which kind each is (`Kind`), its sign-in from the Keychain, its
//! connection, its picture, and what signing out or removing it deletes. Kept in
//! `settings.accounts`.
//!
//! An account's picture is, in turn: one the user chose for it (`choose_photo`), the
//! provider's photo (`keep_photo`: Gmail's profile, Microsoft Graph's), the photo on the
//! user's own card in Apple Contacts when it lists the account's address (handed in by the
//! caller, from `system_contacts`), or the Gravatar of its address while the user has the
//! Gravatar source on (`refresh_photo`; not asked while the card has one). They are kept
//! encrypted on the device and shown with no network (`shown_photo`), also
//! on the user's own copies of their mail, and on received mail from their address that
//! passed DMARC (`own_account`).

use std::sync::Arc;

use anyhow::{Context as _, Result};

use crate::imap_mail::Credential;
use crate::mail::Authenticity;
use crate::rich::ImageKind;
use crate::settings::{AccountRef, Settings};
use crate::{contacts, gmail, jmap, mail, microsoft, servers, store};

/// Which kind an account is: how it signs in and how its mail is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Gmail's API, with a Google sign-in.
    Gmail,
    /// Microsoft's IMAP and SMTP servers, with a Microsoft sign-in.
    Microsoft,
    /// Its own IMAP and SMTP servers, with a password.
    Imap,
    /// A JMAP server (RFC 8620, RFC 8621), such as Fastmail's, with an API token.
    Jmap,
}

impl AccountRef {
    /// The account's kind, from what its entry holds: JMAP when it has a session
    /// (`jmap`), Gmail when it has no servers (all an older settings file has), Microsoft
    /// when its servers sign in with Microsoft, else IMAP.
    pub fn kind(&self) -> Kind {
        if self.jmap.is_some() {
            Kind::Jmap
        } else if self.servers.is_none() {
            Kind::Gmail
        } else if self.oauth.as_deref() == Some(microsoft::PROVIDER) {
            Kind::Microsoft
        } else {
            Kind::Imap
        }
    }
}

/// The account signs in with Microsoft (its servers are Microsoft's).
pub fn is_microsoft(account: &AccountRef) -> bool {
    account.kind() == Kind::Microsoft
}

/// How an account with its own servers signs in, read from the keychain (blocking): its
/// Microsoft sign-in when `microsoft` is given, else its password. `None` when there is none.
pub fn stored_credential(
    id: &str,
    microsoft: Option<&microsoft::Config>,
) -> Result<Option<Credential>> {
    Ok(match microsoft {
        Some(config) => microsoft::stored_refresh_token(id)?.map(|token| {
            Credential::Microsoft(Arc::new(microsoft::Tokens::new(
                config.clone(),
                token,
                id.to_string(),
            )))
        }),
        None => servers::stored_password(id)?.map(Credential::Password),
    })
}

/// The connection to an account with its own servers, from its saved password or
/// sign-in: `None` when there is none (yet, or any more), or it is not an IMAP or
/// Microsoft account. A Microsoft account reads its shared mailboxes
/// (`AccountRef::shared_mailboxes`) beside its own, with the same sign-in
/// (`delegated::Delegated`); with none, it is its own mailbox's connection as it was, and
/// what was kept of one removed is deleted. Nothing is asked of the server until it is used.
pub fn imap_connection(
    account: &AccountRef,
    credential: Option<Credential>,
) -> Option<Arc<mail::Client>> {
    if !matches!(account.kind(), Kind::Imap | Kind::Microsoft) {
        return None;
    }
    let servers = account.servers.clone()?;
    let credential = credential?;
    let own = crate::imap_mail::Client::new(
        account.id.clone(),
        account.email.clone(),
        servers.clone(),
        credential.clone(),
    )
    .with_mailboxes(account.mailboxes.clone());
    if account.kind() != Kind::Microsoft {
        return Some(contacts::wrap(own, &account.email));
    }
    let shares = account
        .shared_mailboxes
        .iter()
        .map(|mailbox| crate::delegated::Share {
            id: mailbox.id.clone(),
            address: mailbox.address.clone(),
            client: Arc::new(crate::imap_mail::Client::shared_mailbox(
                mailbox.id.clone(),
                mailbox.address.clone(),
                &servers,
                credential.clone(),
            )),
        })
        .collect();
    Some(contacts::wrap(
        crate::delegated::Delegated::new(Arc::new(own), shares),
        &account.email,
    ))
}

/// Checks that Microsoft lets a Microsoft account's user into the shared mailbox at
/// `address`, before it is added (`AccountRef::add_shared_mailbox`): an IMAP sign-in with
/// the account's own sign-in (`credential`, `stored_credential`) and the mailbox's address
/// as its user name. Refused as `add_shared_mailbox` refuses (`SharedMailboxRefused`),
/// then by the server: `delegated::Unavailable` (no Full Access, or IMAP off for it, which
/// Exchange does not tell apart), `mail::SignedOut` when the account's own sign-in has
/// ended, `mail::Offline` when Microsoft could not be reached. Blocking (network).
pub fn check_shared_mailbox(
    account: &AccountRef,
    credential: Credential,
    address: &str,
) -> Result<()> {
    let mut trial = account.clone();
    trial.add_shared_mailbox(address)?;
    let servers = account
        .servers
        .as_ref()
        .context("This account has no mail servers.")?;
    crate::imap_mail::check_shared_mailbox(servers, credential, address.trim())
}

/// Checks that both of an account's servers take their passwords, as adding an account
/// does: IMAP with `password`, then SMTP with `smtp_password` when it signs in apart
/// (`Servers::smtp_has_own_login`), else with `password` too. A refused password is
/// `mail::SignedOut` (not yet any account's) from IMAP and `smtp::AuthFailed` from SMTP.
/// Blocking (network).
pub fn check_password(
    servers: &servers::Servers,
    password: &str,
    smtp_password: Option<&str>,
) -> Result<()> {
    crate::imap_mail::check_login(servers, Credential::Password(password.to_string()))?;
    let smtp_password = if servers.smtp_has_own_login() {
        smtp_password.context("The outgoing server needs its own password.")?
    } else {
        password
    };
    crate::smtp::check_login(
        &servers.smtp,
        servers.smtp_username(),
        &servers::Secret::Password(smtp_password.to_string()),
    )
}

/// The connection to a JMAP account, with its API token (`jmap::stored_token`): `None` when
/// there is none (yet, or any more), or it is not a JMAP account. Nothing is asked of the
/// server until it is used.
pub fn jmap_connection(account: &AccountRef, token: Option<String>) -> Option<Arc<mail::Client>> {
    let server = account.jmap.clone()?;
    Some(contacts::wrap(
        jmap::Client::new(account.id.clone(), account.email.clone(), server, token?)
            .with_mailboxes(account.mailboxes.clone()),
        &account.email,
    ))
}

/// The connection to a Gmail account from its saved sign-in.
pub fn gmail_connection(
    config: gmail::Config,
    token: String,
    account: &AccountRef,
) -> Arc<mail::Client> {
    contacts::wrap(
        gmail::Client::new(config, token, account.id.clone())
            .with_address(&account.email)
            .with_mailboxes(&account.mailboxes),
        &account.email,
    )
}

/// Signs an account out on this device, as removing it or signing out does: forgets
/// everything kept of it here (`forget_secrets_and_mail`). Its sign-in at the provider is
/// left alone: Google ends the whole grant when one token is revoked, which would sign the
/// same account out of Nimbra on every other device too. Blocking (Keychain, disk).
pub fn sign_out(id: &str) {
    forget_secrets_and_mail(id);
}

/// Deletes what the device keeps of an account: its sign-ins, password, API token, push
/// key, S/MIME certificate and OpenPGP key in the Keychain, and its encrypted store. Nothing at the
/// provider changes. Blocking (Keychain, disk).
pub fn forget_secrets_and_mail(id: &str) {
    gmail::forget_refresh_token(id);
    servers::forget_password(id);
    microsoft::forget_refresh_token(id);
    jmap::forget_token(id);
    crate::push::forget_secrets(id);
    crate::smime::remove(id);
    crate::openpgp::remove(id);
    store::wipe(id);
}

/// The store record an account's profile photo is kept under, to show at once before it
/// is asked for again.
pub const PHOTO: &str = "profile-photo";

/// Keeps what the provider answered about the account's photo in its store: the image
/// (also one Google could not check), or nothing when it has none. A sign-in that does not
/// include the profile changes nothing, so a photo kept before stays. Blocking (disk).
pub fn keep_photo(store: &store::Store, photo: &mail::Photo) -> Result<()> {
    match photo {
        mail::Photo::Image(bytes) | mail::Photo::Unchecked(bytes) => store.save(PHOTO, bytes),
        mail::Photo::NoPhoto => {
            store.remove(PHOTO);
            Ok(())
        }
        mail::Photo::NotAllowed => Ok(()),
    }
}

/// The account's photo as last kept (`keep_photo`). Blocking (disk).
pub fn kept_photo(store: &store::Store) -> Option<Vec<u8>> {
    store.load(PHOTO)
}

/// The store record of the picture the user chose for the account.
pub const CHOSEN_PHOTO: &str = "chosen-photo";
/// The store record of the Gravatar picture of the account's address.
pub const GRAVATAR_PHOTO: &str = "gravatar-photo";
/// The largest picture the user may choose: the apps scale it down before.
pub const MAX_CHOSEN_PHOTO: usize = 1024 * 1024;
/// The size the account's Gravatar is asked for, in pixels.
const GRAVATAR_SIZE: u32 = 256;

/// A picture as a store record: base64, a third larger rather than JSON's list of numbers.
#[derive(serde::Serialize, serde::Deserialize)]
struct Kept(String);

fn save_picture(store: &store::Store, name: &str, bytes: &[u8]) -> Result<()> {
    use base64::Engine as _;
    store.save(
        name,
        &Kept(base64::engine::general_purpose::STANDARD.encode(bytes)),
    )
}

/// A kept picture, only while it is still one the apps show (`avatars::showable`).
fn load_picture(store: &store::Store, name: &str) -> Option<(ImageKind, Vec<u8>)> {
    use base64::Engine as _;
    let Kept(text) = store.load(name)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()?;
    Some((crate::avatars::showable(&bytes)?, bytes))
}

/// Keeps `bytes` as the picture the user chose for the account, in place of the provider's
/// and Gravatar's. Refused unless it is a PNG, JPEG, GIF or WebP of 32 to 2048 pixels a
/// side (`avatars::showable`) and at most `MAX_CHOSEN_PHOTO`. Never sent anywhere.
/// Blocking (disk).
pub fn choose_photo(store: &store::Store, bytes: &[u8]) -> Result<ImageKind> {
    if bytes.len() > MAX_CHOSEN_PHOTO {
        anyhow::bail!("That picture is too large. Choose one under 1 MB.");
    }
    let Some(kind) = crate::avatars::showable(bytes) else {
        anyhow::bail!("That picture cannot be used. Choose a PNG, JPEG, GIF or WebP image.");
    };
    save_picture(store, CHOSEN_PHOTO, bytes)?;
    Ok(kind)
}

/// Forgets the picture the user chose: the provider's or Gravatar's shows again. Blocking
/// (disk).
pub fn clear_chosen_photo(store: &store::Store) {
    store.remove(CHOSEN_PHOTO);
}

/// The picture the user chose for the account (`choose_photo`), if any. Blocking (disk).
pub fn chosen_photo(store: &store::Store) -> Option<(ImageKind, Vec<u8>)> {
    load_picture(store, CHOSEN_PHOTO)
}

/// The photo on the user's own card in Apple Contacts (`system_contacts::SystemBook::my_photo`
/// for the account's address), when it is one the apps show.
fn card_photo(card: Option<Vec<u8>>) -> Option<(ImageKind, Vec<u8>)> {
    let bytes = card?;
    Some((crate::avatars::showable(&bytes)?, bytes))
}

/// The account's picture as it is shown, from what is kept alone: the one the user chose,
/// else the provider's photo, else the photo on the user's own card in Apple Contacts that
/// lists the account's address (`card`, as the caller read it: `None` while Apple Contacts
/// is off), else the Gravatar of its address while `gravatar_on` (the user's Gravatar
/// source). `None` when there is none: its initials show. No network: blocking (disk).
pub fn shown_photo(
    store: &store::Store,
    card: Option<Vec<u8>>,
    gravatar_on: bool,
) -> Option<(ImageKind, Vec<u8>)> {
    chosen_photo(store)
        .or_else(|| {
            let bytes = kept_photo(store)?;
            Some((crate::rich::sniff(&bytes)?, bytes))
        })
        .or_else(|| card_photo(card))
        .or_else(|| {
            gravatar_on
                .then(|| load_picture(store, GRAVATAR_PHOTO))
                .flatten()
        })
}

/// Asks the provider for the account's photo (`mail::Provider::profile_photo`) and keeps
/// its answer (`keep_photo`). When it has none, the photo on the user's own card (`card`,
/// as for `shown_photo`) is shown, read on the device; only without one, and while
/// `gravatar_on` (the user has the Gravatar source on), is Gravatar asked for `email`'s
/// picture, kept apart. With the source off, a Gravatar kept before is forgotten. The
/// answer is what is shown now: the chosen picture as an `Image` when there is one, else
/// the provider's, else the card's, else Gravatar's as an `Image`. Errors when the provider
/// could not be asked now. Blocking (network: the provider, and Gravatar).
pub fn refresh_photo(
    store: &store::Store,
    client: &mail::Client,
    email: &str,
    card: Option<Vec<u8>>,
    gravatar_on: bool,
) -> Result<mail::Photo> {
    let photo = client.profile_photo()?;
    keep_photo(store, &photo)?;
    let mut shown = photo;
    let none = matches!(shown, mail::Photo::NoPhoto | mail::Photo::NotAllowed);
    if !gravatar_on {
        store.remove(GRAVATAR_PHOTO);
    }
    if let Some((_, bytes)) = card_photo(card).filter(|_| none) {
        // On the device: Gravatar is not asked while the card has one.
        shown = mail::Photo::Image(bytes);
    } else if gravatar_on && none {
        match crate::avatars::own_gravatar(email, GRAVATAR_SIZE) {
            Ok(Some((_, bytes))) => {
                save_picture(store, GRAVATAR_PHOTO, &bytes)?;
                shown = mail::Photo::Image(bytes);
            }
            Ok(None) => store.remove(GRAVATAR_PHOTO),
            // Kept as it was: asked again next time.
            Err(_) => {}
        }
    }
    Ok(match chosen_photo(store) {
        Some((_, bytes)) => mail::Photo::Image(bytes),
        None => shown,
    })
}

/// How the mail whose sender is one of the user's own addresses is held, which says
/// whether its account's picture may be shown on it (`own_account`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// The account's own copy of what the user wrote: in Sent or Drafts (Gmail's `SENT`
    /// or `DRAFT` label, the IMAP `\Sent` or `\Drafts` mailbox), or waiting in the
    /// outbox or to be sent later. Nobody else can put mail there, so nothing is checked.
    OwnCopy,
    /// Mail that arrived (the Inbox, any other mailbox, mail to self that is not the sent
    /// copy), with the authenticity its provider found: anyone can write the user's own
    /// address in a From, so it must have passed DMARC (`Authenticity::Pass`), as for every
    /// other picture.
    Received(Authenticity),
}

impl Held {
    /// Whether a picture may be shown on mail held this way.
    pub fn vouched_for(self) -> bool {
        matches!(self, Held::OwnCopy | Held::Received(Authenticity::Pass))
    }
}

/// The account whose picture shows on mail from `address` (as written in a message), held
/// as `held` says: the account the address is for (its own address, else one of its
/// aliases: that account), when it is one of the user's, and only
/// for the user's own copies or for received mail that passed DMARC (`Held`). A forged
/// "From: me" in the Inbox never wears the user's picture. No network.
pub fn own_account<'a>(
    accounts: &'a [AccountRef],
    address: &str,
    held: Held,
) -> Option<&'a AccountRef> {
    let address = address.trim();
    if address.is_empty() || !held.vouched_for() {
        return None;
    }
    accounts
        .iter()
        .find(|account| account.email.trim().eq_ignore_ascii_case(address))
        .or_else(|| {
            accounts
                .iter()
                .find(|account| account.alias(address).is_some())
        })
}

/// Forgets the mail kept on the device for an account, as Settings › Privacy clears it:
/// every record of its store (after what was handed to its writer before), and the rows
/// its connection keeps in memory. The mail on the server, the sign-in and the store's key
/// stay; what is kept is downloaded again as needed. What the store also held goes with
/// it: the snoozes and reminders kept on the device, changes and messages waiting for the
/// connection, the blocked senders, the addresses learnt for suggestions and the photos
/// from the provider and Gravatar; the picture the user chose stays.
pub fn clear_kept_mail(store: &Arc<store::Store>, client: &mail::Client) {
    // The picture the user chose is theirs, not kept mail: written back after the clear
    // (the store's writer keeps the order).
    let chosen = store.load::<Kept>(CHOSEN_PHOTO);
    store.clear_soon();
    if let Some(chosen) = chosen {
        store.save_soon(CHOSEN_PHOTO, chosen);
    }
    crate::mailstore::clear(store);
    client.forget_rows();
}

/// Takes an account out of the settings: its entry, its signatures, its label colours, its
/// own "Keep mail on this Mac for", its S/MIME and OpenPGP defaults and chosen standard,
/// its Always Bcc, and its place as the default account. The last account on going, the first one turned off comes on.
pub fn remove(settings: &mut Settings, id: &str) {
    settings.accounts.retain(|a| a.id != id);
    settings.off_accounts.remove(id);
    settings.keep_one_on();
    settings.muted_accounts.remove(id);
    settings.inbox_categories.remove(id);
    settings.important_only.remove(id);
    settings.sort_on_gmail.remove(id);
    settings.forget_signatures(id);
    settings.forget_label_colors(id);
    settings.keep_mail_for.remove(id);
    settings.smime.remove(id);
    settings.openpgp.remove(id);
    settings.scheme.remove(id);
    settings.always_bcc.remove(id);
    if settings.default_account.as_deref() == Some(id) {
        settings.default_account = None;
    }
}

/// Turns an account off: it stays in the list with its sign-in, kept mail and settings,
/// but is not checked, listed or sent from (`Settings::on_accounts`), and another account
/// is shown in its place. The last account on stays on. Whether it was turned off.
pub fn turn_off(settings: &mut Settings, id: &str) -> bool {
    if !settings.accounts.iter().any(|a| a.id == id) || settings.is_off(id) {
        return false;
    }
    let Some(next) = settings.on_accounts().find(|a| a.id != id) else {
        return false;
    };
    let next = next.id.clone();
    settings.off_accounts.insert(id.to_string());
    if settings.active == id {
        settings.active = next;
    }
    true
}

/// Turns an account that was off on again, in its place. Whether it was off.
pub fn turn_on(settings: &mut Settings, id: &str) -> bool {
    settings.off_accounts.remove(id)
}

/// Another account with this address than `id`: a second sign-in to an account already
/// here, which is dropped for the one there is.
pub fn duplicate_of<'a>(settings: &'a Settings, email: &str, id: &str) -> Option<&'a AccountRef> {
    settings
        .accounts
        .iter()
        .find(|a| a.email.eq_ignore_ascii_case(email) && a.id != id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(id: &str, email: &str) -> AccountRef {
        AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id: id.into(),
            email: email.into(),
            name: String::new(),
            servers: None,
            oauth: None,
            aliases: Vec::new(),
            jmap: None,
            own: Default::default(),
        }
    }

    #[test]
    fn an_account_turned_off_keeps_its_settings_until_it_is_on_again() {
        let mut settings = Settings {
            accounts: vec![
                account("a1", "a@example.com"),
                account("b1", "b@example.com"),
            ],
            active: "b1".into(),
            default_account: Some("b1".into()),
            ..Settings::default()
        };
        let id = settings.add_signature("b1").unwrap();
        assert!(turn_off(&mut settings, "b1"));
        assert!(!turn_off(&mut settings, "b1"));
        // Another is shown and is the default meanwhile; the last one on stays on.
        assert_eq!(settings.active, "a1");
        assert_eq!(settings.default_account(), Some("a1"));
        assert!(!turn_off(&mut settings, "a1"));
        assert!(!turn_off(&mut settings, "nobody"));
        let on: Vec<&str> = settings.on_accounts().map(|a| a.id.as_str()).collect();
        assert_eq!(on, ["a1"]);
        // Still listed, in its place: a version that does not know the mark has it on.
        let file = crate::settings::to_file(&settings).unwrap();
        let older: serde_json::Value = serde_json::from_slice(&file).unwrap();
        assert_eq!(older["accounts"][1]["id"], "b1");
        let mut back = crate::settings::from_file(&file).unwrap();
        assert!(back.is_off("b1") && !back.is_off("a1"));
        assert!(turn_on(&mut back, "b1"));
        assert!(!turn_on(&mut back, "b1"));
        assert_eq!(back.accounts, settings.accounts);
        assert!(back.off_accounts.is_empty());
        assert_eq!(back.default_account(), Some("b1"));
        assert!(back.signature(&id).is_some());
        // With none off, the file has no mark at all.
        let none = crate::settings::to_file(&back).unwrap();
        assert!(!String::from_utf8_lossy(&none).contains("off_accounts"));
    }

    #[test]
    fn removing_an_account_forgets_it_was_off_and_keeps_one_on() {
        let mut settings = Settings {
            accounts: vec![
                account("a1", "a@example.com"),
                account("b1", "b@example.com"),
                account("c1", "c@example.com"),
            ],
            active: "a1".into(),
            ..Settings::default()
        };
        let id = settings.add_signature("c1").unwrap();
        settings.set_scheme_of("c1", Some(crate::protection::Scheme::OpenPgp));
        settings.set_scheme_of("b1", Some(crate::protection::Scheme::Smime));
        settings.set_always_bcc_of("c1", &["crm@example.com".to_string()]);
        assert!(turn_off(&mut settings, "b1"));
        assert!(turn_off(&mut settings, "c1"));
        // Removed while off, it goes for good.
        remove(&mut settings, "c1");
        assert!(!settings.is_off("c1"));
        assert!(settings.signature(&id).is_none());
        assert_eq!(settings.scheme_of("c1"), None);
        assert!(settings.always_bcc_of("c1").is_empty());
        assert_eq!(
            settings.scheme_of("b1"),
            Some(crate::protection::Scheme::Smime)
        );
        // The last one on going, the first one off comes on and is shown.
        remove(&mut settings, "a1");
        assert_eq!(settings.accounts, [account("b1", "b@example.com")]);
        assert!(settings.off_accounts.is_empty());
        assert_eq!(settings.default_account(), Some("b1"));
    }

    #[test]
    fn removing_an_account_takes_its_signatures_and_default_with_it() {
        let mut settings = Settings {
            accounts: vec![
                account("a1", "a@example.com"),
                account("b1", "b@example.com"),
            ],
            default_account: Some("b1".into()),
            ..Settings::default()
        };
        let id = settings.add_signature("b1").unwrap();
        assert!(settings.signature(&id).is_some());
        remove(&mut settings, "b1");
        assert_eq!(settings.accounts.len(), 1);
        assert!(settings.signature(&id).is_none());
        assert_eq!(settings.default_account, None);
    }

    #[test]
    fn a_second_sign_in_to_the_same_address_is_a_duplicate() {
        let settings = Settings {
            accounts: vec![
                account("a1", "Ana@example.com"),
                account("new", "ana@example.com"),
            ],
            ..Settings::default()
        };
        assert_eq!(
            duplicate_of(&settings, "ana@example.com", "new").map(|a| a.id.as_str()),
            Some("a1")
        );
        assert!(duplicate_of(&settings, "ana@example.com", "a1").is_some_and(|a| a.id == "new"));
        assert!(duplicate_of(&settings, "zed@example.com", "a1").is_none());
    }

    #[test]
    fn a_photo_is_kept_until_the_account_has_none_and_a_refusal_changes_nothing() {
        let store = store::Store::temp();
        assert_eq!(kept_photo(&store), None);
        keep_photo(&store, &mail::Photo::Image(b"png".to_vec())).unwrap();
        assert_eq!(kept_photo(&store).as_deref(), Some(&b"png"[..]));
        keep_photo(&store, &mail::Photo::NotAllowed).unwrap();
        assert_eq!(kept_photo(&store).as_deref(), Some(&b"png"[..]));
        keep_photo(&store, &mail::Photo::Unchecked(b"letter".to_vec())).unwrap();
        assert_eq!(kept_photo(&store).as_deref(), Some(&b"letter"[..]));
        keep_photo(&store, &mail::Photo::NoPhoto).unwrap();
        assert_eq!(kept_photo(&store), None);
    }

    fn png(side: u32) -> Vec<u8> {
        let mut pixmap = resvg::tiny_skia::Pixmap::new(side, side).unwrap();
        pixmap.fill(resvg::tiny_skia::Color::from_rgba8(20, 160, 90, 255));
        pixmap.encode_png().unwrap()
    }

    #[test]
    fn a_chosen_picture_must_be_a_picture_of_a_sensible_size() {
        let store = store::Store::temp();
        assert!(choose_photo(&store, b"<svg/>").is_err());
        assert!(choose_photo(&store, &png(8)).is_err());
        assert!(choose_photo(&store, &png(4000)).is_err());
        let mut large = png(64);
        large.resize(MAX_CHOSEN_PHOTO + 1, 0);
        assert!(choose_photo(&store, &large).is_err());
        assert_eq!(chosen_photo(&store), None);
        assert_eq!(choose_photo(&store, &png(64)).unwrap(), ImageKind::Png);
        assert_eq!(chosen_photo(&store), Some((ImageKind::Png, png(64))));
        clear_chosen_photo(&store);
        assert_eq!(chosen_photo(&store), None);
    }

    #[test]
    fn the_chosen_picture_comes_before_the_providers_and_gravatar_only_while_on() {
        let store = store::Store::temp();
        assert_eq!(shown_photo(&store, None, true), None);
        save_picture(&store, GRAVATAR_PHOTO, &png(40)).unwrap();
        assert_eq!(shown_photo(&store, None, false), None);
        assert_eq!(
            shown_photo(&store, None, true),
            Some((ImageKind::Png, png(40)))
        );
        keep_photo(&store, &mail::Photo::Image(png(50))).unwrap();
        assert_eq!(
            shown_photo(&store, None, true),
            Some((ImageKind::Png, png(50)))
        );
        choose_photo(&store, &png(60)).unwrap();
        assert_eq!(
            shown_photo(&store, None, false),
            Some((ImageKind::Png, png(60)))
        );
        clear_chosen_photo(&store);
        assert_eq!(
            shown_photo(&store, None, false),
            Some((ImageKind::Png, png(50)))
        );
    }

    #[test]
    fn gravatar_is_asked_for_the_accounts_address_only_while_the_source_is_on() {
        use crate::fetching::serve::{Reply, Server};
        let server = Server::start(&["gravatar.com"]);
        let fake = crate::testing::Fake::new("me@example.com");
        let store = store::Store::temp();
        let off = refresh_photo(&store, &*fake, "me@example.com", None, false).unwrap();
        assert!(matches!(off, mail::Photo::NoPhoto));
        assert_eq!(server.requests(), 0);

        use sha2::Digest as _;
        let hash: String = sha2::Sha256::digest(b"me@example.com")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        server.reply(
            &format!("/avatar/{hash}?s={GRAVATAR_SIZE}&d=404&r=g"),
            Reply::ok(png(64)),
        );
        let on = refresh_photo(&store, &*fake, "me@example.com", None, true).unwrap();
        assert!(matches!(on, mail::Photo::Image(ref b) if *b == png(64)));
        assert_eq!(server.requests(), 1);
        assert!(server.asked()[0].starts_with("gravatar.com/avatar/"));
        assert_eq!(
            shown_photo(&store, None, true),
            Some((ImageKind::Png, png(64)))
        );

        // Turned off: forgotten, and nothing asked.
        refresh_photo(&store, &*fake, "me@example.com", None, false).unwrap();
        assert_eq!(server.requests(), 1);
        assert_eq!(shown_photo(&store, None, true), None);

        // A chosen picture is what shows.
        choose_photo(&store, &png(70)).unwrap();
        let chosen = refresh_photo(&store, &*fake, "me@example.com", None, false).unwrap();
        assert!(matches!(chosen, mail::Photo::Image(ref b) if *b == png(70)));
    }

    #[test]
    fn the_own_contact_card_comes_after_the_providers_photo_and_before_gravatar() {
        let store = store::Store::temp();
        save_picture(&store, GRAVATAR_PHOTO, &png(40)).unwrap();
        let card = || Some(png(48));
        assert_eq!(
            shown_photo(&store, card(), true),
            Some((ImageKind::Png, png(48)))
        );
        // A card photo the apps cannot show is passed over.
        assert_eq!(
            shown_photo(&store, Some(b"not a picture".to_vec()), true),
            Some((ImageKind::Png, png(40)))
        );
        keep_photo(&store, &mail::Photo::Image(png(50))).unwrap();
        assert_eq!(
            shown_photo(&store, card(), true),
            Some((ImageKind::Png, png(50)))
        );
        choose_photo(&store, &png(60)).unwrap();
        assert_eq!(
            shown_photo(&store, card(), true),
            Some((ImageKind::Png, png(60)))
        );
    }

    #[test]
    fn gravatar_is_not_asked_while_the_own_contact_card_has_a_photo() {
        use crate::fetching::serve::Server;
        let server = Server::start(&["gravatar.com"]);
        let fake = crate::testing::Fake::new("card@example.com");
        let store = store::Store::temp();
        let shown = refresh_photo(&store, &*fake, "card@example.com", Some(png(48)), true).unwrap();
        assert!(matches!(shown, mail::Photo::Image(ref b) if *b == png(48)));
        assert_eq!(server.requests(), 0);
        // Without the card (Apple Contacts turned off), nothing of it is left.
        assert_eq!(shown_photo(&store, None, false), None);
    }

    #[test]
    fn own_mail_is_matched_to_its_account_by_address_in_any_case() {
        let accounts = [
            account("a1", "ana@example.com"),
            account("b2", "Ben@Example.org"),
        ];
        let own = |address| own_account(&accounts, address, Held::OwnCopy).map(|a| a.id.as_str());
        assert_eq!(own(" ben@example.org "), Some("b2"));
        assert_eq!(own("ANA@example.com"), Some("a1"));
        assert_eq!(own("ana@example.co"), None);
        assert_eq!(own(""), None);
    }

    #[test]
    fn mail_from_an_alias_is_its_accounts() {
        let mut a1 = account("a1", "ana@example.com");
        a1.add_alias("Hello@Work.example", "Ana at Work").unwrap();
        a1.add_alias("ben@example.org", "").unwrap();
        let accounts = [a1, account("b2", "ben@example.org")];
        let own = |address| own_account(&accounts, address, Held::OwnCopy).map(|a| a.id.as_str());
        assert_eq!(own(" hello@work.EXAMPLE "), Some("a1"));
        // An account's own address comes before another's alias of it.
        assert_eq!(own("ben@example.org"), Some("b2"));
        assert_eq!(
            own_account(
                &accounts,
                "hello@work.example",
                Held::Received(Authenticity::Fail)
            ),
            None
        );
    }

    #[test]
    fn received_mail_from_the_users_own_address_shows_their_picture_only_on_a_pass() {
        let accounts = [account("a1", "ana@example.com")];
        let received = |authenticity| {
            own_account(&accounts, "ana@example.com", Held::Received(authenticity))
                .map(|a| a.id.as_str())
        };
        // A forged "From: me" in the Inbox: unchecked or failed, so no picture.
        assert_eq!(received(Authenticity::Unknown), None);
        assert_eq!(received(Authenticity::Fail), None);
        assert_eq!(received(Authenticity::Pass), Some("a1"));
        // The sent copy itself needs no check.
        assert_eq!(
            own_account(&accounts, "ana@example.com", Held::OwnCopy).map(|a| a.id.as_str()),
            Some("a1")
        );
    }

    #[test]
    fn clearing_kept_mail_keeps_the_chosen_picture() {
        let store = Arc::new(store::Store::temp());
        choose_photo(&store, &png(64)).unwrap();
        keep_photo(&store, &mail::Photo::Image(png(50))).unwrap();
        let fake = crate::testing::Fake::new("clear@example.com");
        clear_kept_mail(&store, &*fake);
        assert!(store::flush_store(
            &store,
            std::time::Instant::now() + std::time::Duration::from_secs(5)
        ));
        assert_eq!(kept_photo(&store), None);
        assert_eq!(chosen_photo(&store), Some((ImageKind::Png, png(64))));
    }

    #[test]
    fn clearing_kept_mail_empties_the_store_and_keeps_it_usable() {
        let store = Arc::new(store::Store::temp());
        store.save("view-inbox", &vec![1u32, 2]).unwrap();
        store.save(PHOTO, &b"png".to_vec()).unwrap();
        let fake = crate::testing::Fake::new("clear@example.com");
        clear_kept_mail(&store, &*fake);
        assert!(store::flush_store(
            &store,
            std::time::Instant::now() + std::time::Duration::from_secs(5)
        ));
        assert_eq!(store.load::<Vec<u32>>("view-inbox"), None);
        assert_eq!(kept_photo(&store), None);
        store.save("view-inbox", &vec![3u32]).unwrap();
        assert_eq!(store.load::<Vec<u32>>("view-inbox"), Some(vec![3]));
    }

    #[test]
    fn every_kind_of_account_is_told_apart() {
        let account = |servers: bool, oauth: Option<&str>, jmap: bool| AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id: "a".into(),
            email: "a@example.com".into(),
            name: String::new(),
            servers: servers.then(|| crate::servers::gmail("a@example.com")),
            oauth: oauth.map(str::to_string),
            aliases: Vec::new(),
            jmap: jmap.then(|| crate::jmap::Server {
                session_url: "https://api.fastmail.com/jmap/session".into(),
                login: None,
                username: "a@example.com".into(),
            }),
            own: Default::default(),
        };
        assert_eq!(account(false, None, false).kind(), Kind::Gmail);
        assert_eq!(
            account(true, Some("microsoft"), false).kind(),
            Kind::Microsoft
        );
        assert_eq!(account(true, None, false).kind(), Kind::Imap);
        assert_eq!(account(false, None, true).kind(), Kind::Jmap);
        let jmap = account(false, None, true);
        assert!(!is_microsoft(&jmap));
        assert!(imap_connection(&jmap, Some(Credential::Password("pw".into()))).is_none());
        assert!(jmap_connection(&account(true, None, false), Some("t".into())).is_none());
        assert!(jmap_connection(&jmap, None).is_none());
    }

    /// Every test here that keeps files keeps them in one fresh folder of the process's
    /// temporary folder, with keys in a keychain in memory: never the app's own.
    fn test_folders() -> &'static std::path::Path {
        static DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        crate::testing::keychain_in_memory();
        let dir = DIR.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!(
                "nimbra-accounts-test-{}",
                crate::mail::random_hex(8).unwrap()
            ));
            crate::paths::set(&dir.join("data"), &dir.join("cache")).unwrap();
            dir
        });
        let data = dir.join("data");
        assert_eq!(crate::paths::data_dir(), Some(data.as_path()));
        crate::paths::data_dir().unwrap()
    }

    fn microsoft(id: &str) -> AccountRef {
        AccountRef {
            servers: Some(microsoft::servers("me@contoso.com")),
            oauth: Some(microsoft::PROVIDER.into()),
            ..account(id, "me@contoso.com")
        }
    }

    #[test]
    fn removing_an_account_wipes_its_shared_mailboxes_stores() {
        let data = test_folders();
        let mut account = microsoft("a1b2c3d4e5f6");
        let team = account
            .add_shared_mailbox("support@contoso.com")
            .unwrap()
            .id
            .clone();
        let store = store::Store::open(&account.id).unwrap();
        let shared = store.within(&team).unwrap();
        shared.save("imap-index", &1u32).unwrap();
        let folder = data.join(format!("store-{}", account.id));
        assert!(folder.join(format!("shared-{team}")).is_dir());
        drop((store, shared));
        let mut settings = Settings {
            accounts: vec![account.clone()],
            ..Settings::default()
        };
        sign_out(&account.id);
        remove(&mut settings, &account.id);
        assert!(settings.accounts.is_empty());
        assert!(!folder.exists());
        // Taken out of the account alone, its store goes when the connection next takes
        // up the account's (`delegated`).
        let store = Arc::new(store::Store::open(&account.id).unwrap());
        store.within(&team).unwrap();
        assert_eq!(store.within_ids(), [team]);
        assert!(account.remove_shared_mailbox("support@contoso.com"));
        let connection = imap_connection(&account, Some(Credential::Password("pw".into())));
        connection.unwrap().keep_rows_in(&store);
        assert!(store.within_ids().is_empty());
        account.add_shared_mailbox("billing@contoso.com").unwrap();
        imap_connection(&account, Some(Credential::Password("pw".into())))
            .unwrap()
            .keep_rows_in(&store);
        assert_eq!(store.within_ids(), [account.shared_mailboxes[0].id.clone()]);
        forget_secrets_and_mail(&account.id);
        assert!(!folder.exists());
    }

    #[test]
    fn a_shared_mailbox_is_checked_as_it_would_be_added_before_the_server_is_asked() {
        let ms = microsoft("a1");
        let credential = || Credential::Password("pw".into());
        for address in ["not an address", "me@contoso.com"] {
            let error = check_shared_mailbox(&ms, credential(), address).unwrap_err();
            assert!(
                error.is::<crate::settings::SharedMailboxRefused>(),
                "{address}: {error:#}"
            );
        }
        let imap = AccountRef {
            servers: Some(microsoft::servers("me@contoso.com")),
            ..account("b1", "me@example.com")
        };
        let error = check_shared_mailbox(&imap, credential(), "team@example.com").unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::settings::SharedMailboxRefused>(),
            Some(&crate::settings::SharedMailboxRefused::NotMicrosoft)
        );
    }
}
