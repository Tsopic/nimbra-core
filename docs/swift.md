# The engine in Swift

The iOS app uses nimbra-core as a Swift package, built from `crates/nimbra-ffi` with [UniFFI](https://mozilla.github.io/uniffi-rs). This page is how to depend on it, set it up, and which calls it has. [Building for iOS](../README.md#building-for-ios) has how the package is built.

## Depending on it

The iOS app ([ios](https://github.com/nimbra-mail/ios)) depends on the Swift package by this repo's URL, in
`project.yml`; SwiftPM takes the release's XCFramework by URL and checksum, without building Rust:

```yaml
packages:
  NimbraCore:
    url: https://github.com/nimbra-mail/core
    exactVersion: <version>
```

## Setting it up

In Swift:

```swift
import NimbraCore

let engine = try Engine(
    config: EngineConfig(googleClientId: googleId, googleClientSecret: nil, microsoftClientId: microsoftId),
    dataDir: applicationSupport.path,   // the app's own folders: there is no default
    cacheDir: caches.path,
    secrets: KeychainSecretStore()      // the app's Keychain, after first unlock, this device only
)
```

Every `Engine` method blocks (network, disk or Keychain): call it from a background task, never the main actor.
The generated types are `Sendable`. Sign-in runs in `ASWebAuthenticationSession`: `beginGoogleSignIn` (or
`beginMicrosoftSignIn`) gives the authorize URL (PKCE) for the app's custom-scheme redirect, and
`finishGoogleSignIn` takes the address the session came back to. An iOS Google client has no secret, and client
ids are passed in, never built in.
`EngineConfig.push` (off by default) makes sign-ins also ask for what push needs ([Push](push.md)).

## The calls

The Swift API, by area (each `Engine` method says in its doc whether it goes to the network):

| Area | Calls |
| --- | --- |
| Setup | `Engine(config:dataDir:cacheDir:secrets:)`, `flush`, `useDnsResolver` (MX and TXT lookups through the system on iOS), `coreVersion` |
| Accounts | `accounts`, `setDefaultAccount`, `moveAccount`, `accountPhoto`, `keptAccountPhoto`, `setAccountPicture`, `clearAccountPicture`, `chosenAccountPicture`, `begin`/`finishGoogleSignIn`, `begin`/`finishMicrosoftSignIn`, `cancelSignIn`, `knownServers`, `discoverServers`, `addImapAccount`, `updateImapPassword`, `removeAccount`, `isEmailAddress` |
| Mailboxes | `mailboxes`, `cachedThreads`, `refreshMailbox`, `loadMore`, `cachedAllInboxes`, `allInboxes`, `cachedEveryMailbox`, `everyMailbox`, `search` (with `peopleSearchQuery`), `labels`, `counts`, `cachedCounts` |
| Reading | `readThread`, `cachedThread`, `downloadAttachment`, `fetchRemoteImage`, `parseMailto`, `unsubscribeAction`, `brandLogo` (deprecated: `senderPicture`) |
| Sender pictures | `ownPicture`, `cachedSenderPictures`, `senderPicture`, `avatarSources`, `setAvatarSources`, `clearAvatarCache` |
| Apple Contacts | `setSystemContacts`, `clearSystemContacts`, `systemContactsCount`, `searchPeople` |
| Actions | `apply` (queued when offline), `undoAction`, `moveToInbox`, `moveToLabel`, `relabel`, label CRUD, tags (`keepsTags`, `createTag`; a tag is a `Label` with `tag` set, added and removed with `relabel` and never moving a thread), `deleteThread`, `blockSender`, `unblockSender`, `blockedSenders` |
| Snooze | `snooze`, `snoozed`, `unsnooze`, `wakeDue`, `snoozeTimes`, `parseTime`, `dayTime` |
| Writing | `startAnswer`, `messageHtml`, `splitDraftHtml`, `draftParts`, `messageHtmlQuoting`, `textToHtml`, `saveDraft` (a `SavedDraft`: the draft's id and the thread it is in now), `saveToDrafts`, `draftForThread`, `draft` (by its id), `deleteDraft`, `queueSend` then `OutgoingSend.deliver`/`undo`, `unsent`, `catchUp`, `scheduleSend`, `scheduledSends`, `cancelScheduled`, `sendDue`, `sendLaterTimes`, `suggestContacts`, `learnContacts` |
| Signatures | `signatures`, `addSignature`, `updateSignature`, `deleteSignature`, `setDefaultSignature` |
| Preferences | `preferences`, `setPreferences` (the shared `Settings`), `clearKeptMail` |
| Staying current | `checkForChanges` (what to notify about), `watch` (`ChangeWatch`), `checkIntervalSeconds`, `pendingWork` (the next deadline for a timer or background task), `badgeCount`, `markReadAfterMs` |
| Push | `registerPushDevice`, `forgetPushDevice`, `enablePush(accountId:target:existing:)`, `renewPush`, `disablePush` (a `PushRegistration` to keep; errors `NeedsConsent`, `Unsupported`, `UnknownDevice`, `DeviceRejected`); `PushPeek(config:secrets:)` with `peekGmail` and `peekGraph` (a `PushNews`) in the Notification Service Extension. See [Push](push.md) |

## Attachments in a list

`ThreadRow.hasAttachments` says whether any of the thread's messages has files attached (images shown in the
body are not files, nor is a calendar invitation): show a paperclip when it is `true`; `nil` (not known) is drawn
like `false`. `ThreadRow.hasInvite` says the same way whether any carries a calendar invitation (an `.ics` file,
or a nameless `text/calendar` part as Outlook sends one), for a calendar on the row: an invitation alone shows its
calendar and no paperclip. IMAP and JMAP rows say both as they are listed. Gmail rows do not: once rows are shown,
ask `attachmentFacts(accountId:mailbox:threadIds:newestMs:)` in the background for those where either is `nil`,
with the rows around them (a run of the list as shown, newest first, none left out between them, about 50 at a
time) and the newest one's `timestampMs`, and set the answers (`AttachmentFacts.files` on `hasAttachments`,
`.invite` on `hasInvite`) on the rows. It goes to the network (one `has:attachment` list, then a `filename:ics`
one when any has files, and a look at the parts of each thread on both, 10 quota units each), apart from the list,
so the rows never wait for it. A thread that changes (a new message) comes back `nil`: ask again.
`attachmentFlags(accountId:mailbox:threadIds:newestMs:)` is deprecated: it answers `files` alone. Code that builds
a `ThreadRow` with its initializer (sample data, tests) passes `hasAttachments:` too; `hasInvite:` defaults to
`nil`.

## Editing a saved draft

Gmail gives a draft a new message at every save and, for one that is not a reply, a new
thread too: the row Drafts listed it under is gone once it is saved. Take `threadId` from
the `SavedDraft` that `saveDraft` answers for its row, and open a draft this app saved with
`draft(accountId:draftId:)`, by its id, which stays the same; `draftForThread` is for a row
you know only from a listing.

A draft opened again (`draftForThread`) has its HTML with the quote of the message it
answers or forwards in it, and that quote as text in `DraftMessage.quoted`. Save it the way
it came, so the quote goes out once and as it was (its formatting and its "On … wrote:"
line kept):

1. `draftParts(html:)` splits the draft's HTML into `written` and `quote`. Keep `quote`
   (the HTML block, unchanged) with the composer; `splitDraftHtml(html: written)` then
   takes the signature apart from what was written, and `written` is what the editor
   loads. `written` has no `<div dir="ltr">` or trailing line breaks around it: no
   unwrapping of your own is needed.
2. On every save and on send, build the HTML part with
   `messageHtmlQuoting(written:signature:quote:)`, not `messageHtml(…, quoted:)`: the
   quote is never rebuilt from `quoted`. The text part stays as before: what was written,
   the signature after "-- ", then `quoted`.
3. `draftParts` is `nil` when the draft's HTML has no quote block (a new message, or one
   whose quote was not recognised): load all of the HTML, and save with `messageHtml` and
   `quoted` as for a new message.

Both are memory only. A saved draft opened and saved again without a change gives the
very same HTML.

`draftForThread` fails with `NotFound` when the thread's draft is no longer in Drafts (sent,
discarded or trashed elsewhere): take its row out of Drafts and list Drafts again.

## Sender pictures

A sender's picture comes from the first source in the user's order that has one: `apple` (the thumbnail of a
card with the address in Apple Contacts, `setSystemContacts`, read on the device each time), `business` (the
BIMI logo of a domain that passed DMARC), `gravatar`, `website` (the icon of a company's site, never a
personal mail provider's) and `google` (that icon as Google's favicon service keeps it). `apple` and `business` are on by default; `apple` gives nothing until the user turns
Apple Contacts on. Gravatar is sent a SHA-256 hash of the sender's address, which is
easy to reverse for an address someone already knows, and the reader's IP address; a site icon shows the
sender's site the reader's IP address; `google` shows Google the sender's domain and the reader's IP address. Say so beside their switches. Pass the row's or message's
`authenticity`: `business` is asked only on `pass`, the others unless it is `fail` (a domain with no DMARC policy can never pass), so a forged message never wears the real sender's face. The brand logo is looked up on the sender's own domain, then its organisation's. Pictures arrive as
bitmaps (`SenderPicture.kind`, an SVG already drawn into a PNG of the size asked) and are kept on the device for
every account, so ask by the size drawn in pixels.

How they are asked is in `Preferences`: with `secureDns` (on by default) the DNS behind pictures is asked of
1.1.1.1 over HTTPS, so the network's resolver does not see which senders are looked up.

To fill a list without waiting: show initials, call `cachedSenderPictures` for the visible rows (no network),
then `senderPicture` for the misses, a few at a time (at most 4 at once) and once per address. A `nil` from
`senderPicture` means there is none for now (asked again after a day); an error means ask again later.
`avatarSources` and `setAvatarSources` are the Settings list (a `Toggle` per source, reordered with
`.onMove`); after a change, ask again for what is shown. Clearing kept mail in Settings › Privacy & Security › Mail on this Mac ›
Clear mail kept on this Mac also calls
`clearAvatarCache`.

Mail from one of the user's own addresses shows that account's picture: call `ownPicture(address:held:)` first
(disk, no network) and use `senderPicture` only when it is `nil`. Pass `.ownCopy` only for the account's own
copies of what the user wrote: a message whose `ownCopy` is true (in a thread, the user's own replies), and rows
listed in Sent, Drafts, the outbox or send later. Everything else, the Inbox included and mail to self that is not the sent copy, is
`.received(authenticity:)` with the row's or message's `authenticity`: the picture shows only on `pass`, as
for any sender, so a forged "From: me" never wears the user's picture.

## Account pictures

An account's picture is, in turn: the one the user chose (`setAccountPicture(accountId:bytes:)`, "Choose a
picture…"), the provider's photo (Gmail's profile, Microsoft Graph's `/me/photo`), the photo on the user's own
card in Apple Contacts when it lists the account's address (`isMe` in `setSystemContacts`), or the Gravatar of
the account's address while the `gravatar` source is on. `keptAccountPhoto` gives it from the device at once;
`accountPhoto` (network) asks the provider again, and Gravatar only when neither the provider nor the card has
one and the source is on.
A chosen picture is kept in the account's encrypted store and never sent anywhere: scale it down first (at most
1 MB, a PNG, JPEG, GIF or WebP of 32 to 2048 pixels a side; anything else is `invalid`). `chosenAccountPicture`
says whether there is one to offer "Remove picture" (`clearAccountPicture`). Clearing kept mail keeps it;
removing the account deletes it. An Outlook account signed in before this version answers `notAllowed` until
it signs in again: the sign-in now also asks for Microsoft Graph's `User.Read`, for the photo alone.

## Searching for a person

`peopleSearchQuery(address:)` (memory only) gives the search for mail exchanged with someone, `with:` and the
address: from them, to them or copied to them. Pass it to `search` on any account, alone or with other words
(`with:ana@example.com invoice`); Gmail and IMAP servers (Microsoft's included) each run it as their own
search. It is `nil` for anything but one plain address, and `search` refuses a `with:` that does not hold one.

`searchPeople(query:limit:)` (disk, no network) gives the people to offer for what is typed (`FoundPerson`:
`name`, `address`, `organization`, `saved`): Apple Contacts first, then the people the accounts write with, each
address once, never the user's own, and nothing for a query with a search word such as `from:`.

## Apple Contacts

Apple Contacts is opt-in: off until the user turns it on in Settings › Privacy & Security, and only then does the app ask for
Contacts access (`CNContactStore.requestAccess`). It is read on the device only and never sent anywhere; the
engine never reads Contacts itself and never syncs contacts from any server.

While it is on and access is allowed, the app reads every card (`CNContactStore`, off the main actor) and
hands them over at once with `setSystemContacts`, which takes the place of the last set and returns how many it
kept: the first 50,000 with an address, each `identifier` once, 10 addresses each. Pass `name` from
`CNContactFormatter` (`.fullName`), the other names, `organizationName`, the addresses with their labels and
`thumbnailImageData` (kept only as a PNG or JPEG of at most 128 KB), and `isMe` for the user's own card
(`unifiedMeContactWithKeys`), whose photo becomes the picture of an account whose address it lists. Call it after each read: at launch, after
`CNContactStoreDidChange` (debounced) and after the limited-access picker closes. An unchanged set is not
written again. A hand-over that was still running when the cards were cleared keeps nothing. The cards feed `suggestContacts` (they count for more and give the name shown), `searchPeople`
and the `apple` sender pictures (on `pass` only).

What is kept is encrypted like mail, in an app-wide store. Call `clearSystemContacts` when the user turns
Apple Contacts off and when access is `.denied` or `.restricted`; `clearKeptMail` (Settings › Privacy & Security › Mail on this Mac › Clear mail kept on this Mac) and
`removeAccount` of the last account forget them too. When a read fails or access is refused, say so plainly in
Settings with a way to try again or to open System Settings. None of these calls uses the network.
