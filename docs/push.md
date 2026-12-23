# Push

New mail on iOS the moment it arrives, through Nimbra's push server (`https://push.nimbra.me`, the
[push](https://github.com/nimbra-mail/push) repo). The server's API (its endpoints, limits and the
APNs payloads it sends) is the push contract, kept with the server; this page is the engine's side
of it. Only the iOS app uses push: the Mac app's sign-ins ask for what they always have.

## What the engine does

- **Sign-in scopes.** An `EngineConfig` with `push: true` (off by default) makes sign-ins also ask
  for the Google account's address (`userinfo.email`, so the server can check with Google whose a
  token is) and for reading mail in Microsoft Graph (`Mail.Read`, for the subscription and the
  notification's preview). An account signed in before that answers `NeedsConsent(accountId:)`
  to `enablePush`: sign in to it again.
- **The device** (`registerPushDevice`, `forgetPushDevice`). The app makes a device id (UUID v4)
  and secret (32 random bytes in base64url without padding: exactly 43 characters) once and keeps
  them in its Keychain; every call to the server carries them. `DeviceRejected` means the server
  refused the key (401): make a new id and secret, register them, and enable each account again. Registering sends the APNs token, its environment and how Gmail changes
  arrive (`background` or `alert`). The server allows 30 registrations a day per device, devices
  and accounts together: register only when the token, environment or mode changed, or about once
  a day.
  An Android device registers with `registerPushDeviceFcm` instead: `POST /v1/devices` with
  `{"platform": "fcm", "fcmToken": "<its FCM registration token>"}` (32 to 4096 of
  `A-Z a-z 0-9 _ : -`), and no `env` or `gmailMode`: FCM pushes are data-only. The same 30 a day.
- **An account** (`enablePush(accountId:target:existing:)`, `renewPush`, `disablePush`). Pass the
  registration kept for the account as `existing` when enabling it again: it is ended first (at
  the server, and a Graph subscription at Graph, best effort), so no old one stays alive.
  - Gmail: `users.watch` on the inbox (labels `INBOX`, `include`) for Nimbra's Pub/Sub topic (100
    quota units), then `POST /v1/accounts` with the address, an access token (the server proves
    it with Google's tokeninfo and drops it), the hint and the watch's expiry. That token is a
    separate one, asked for by a refresh grant with `scope=…/auth/userinfo.email` alone, so the
    server never holds one that can read mail; it is never kept. A refresh asking for a subset
    of the granted scopes is OAuth 2.0's (RFC 6749, section 6), but Google's pages do not list
    `scope` for a refresh, so when Google refuses it the sign-in's own token is sent instead.
    Renewing is the same again.
    Disabling forgets it at the server first; Gmail's watch is stopped (`users.stop`, 50 units)
    only when the server says no device is left for the address.
  - Microsoft: a Graph subscription to `created` messages in the inbox, with the server's
    `/v1/graph` and `/v1/graph/lifecycle` as its notification URLs and a new random `clientState`,
    asked for as long as Graph allows (the granted time is read back), then `POST /v1/accounts`
    with the subscription, its `clientState` and the access token: the `Mail.Read` token the
    subscription was made with, which the server's proof reads the subscription with. The
    `clientState` is kept in the Keychain for that subscription only once both took it; when
    either fails, the subscription is ended and nothing is kept. Renewing makes it last longer
    (`PATCH`) with that subscription's own `clientState`, or ends it and makes a new one when it
    is gone or its `clientState` is not kept. Disabling forgets it at the server, then deletes it
    at Graph. Removing the account forgets every `clientState` it had.
  - **Every folder.** While `Preferences.notifyAllFolders` is on, the account is registered with
    `folders: "all"`, so new mail filed in the user's own folders and labels is pushed too. After
    changing it, call `renewPush` for each pushed account.
    - Gmail keeps one watch per address, shared by every device registered for it, so the
      server's answer to `POST /v1/accounts` (`{"watch": "inbox" | "all"}`; an older server's
      204 is the inbox) says what it must cover. The watch is made first for what this device
      asks (the server takes its expiry), and again when the answer differs: `"all"` is labels
      `SENT`, `DRAFT`, `SPAM`, `TRASH`, `exclude` (`Client::watch_all`), `"inbox"` the inbox's.
      Pushes are the usual Gmail ones; `checkForChanges` finds what is new outside the inbox
      (`newUnreadElsewhere`). Disabling does not narrow the watch for the devices left: their
      next renewal does.
    - Microsoft gets a second subscription beside the inbox's, to
      `me/messages?$filter=isRead eq false` (or `me/messages` when Graph refuses the filter),
      with its own `clientState`, registered with `folders: "all"`. The server cannot tell which
      folder a message is in, so its pushes are silent wakes (`"p":"f"`): the app calls
      `checkForChanges` and notifies only `newUnreadElsewhere` (the inbox's came as alerts).
      Renewing renews it, makes it when it is missing or gone, or, back to the inbox, forgets it
      at the server and deletes it at Graph; one that could not be renewed for now (offline,
      rate limited) stays, with its old end the registration's. When it cannot be made, the inbox
      push stands and the registration says so (`allFolders` false). `disablePush` ends both.
    - `PushRegistration.allFolders` says what is covered now; `foldersSubscriptionId` is the
      second subscription. Keep both with the rest of the registration.
  - An account with its own IMAP servers answers `Unsupported`.
  - The server's 403 (it could not confirm with Google or Microsoft that the account is this
    sign-in's) is a plain `Failed` that says so: trying the same again does not help. Its 502
    (it could not reach them) and 5xx are `Offline`, its 429 `Busy`, its 404 `UnknownDevice`.
  - Keep the `PushRegistration` each answers: renew before `expiresAtMs` (within a week) and when a
    renew push (`"p":"r"`) comes in; hand it to `disablePush` before `removeAccount`.
- **The notification** (`PushPeek`, in the Notification Service Extension). It opens no settings,
  store or folder of the app's: only the sign-ins in the shared Keychain and the network, every
  request ending by the deadline given (the time left is counted right before each request, token
  renewals included, and no wait for Gmail's quota goes past it).
  - `peekGmail(accountId:cursor:blocked:deadlineMs:)`: Gmail's change feed since `cursor`, the new
    unread inbox threads (each once), the first three named (sender, subject, first words), skipping blocked
    senders' and threads read or moved since; `more` counts the rest, `cursor` is the next point
    to read from, and `expired` says the cursor was too old (nothing named).
  - `peekGraph(accountId:address:messageId:blocked:deadlineMs:)`: the message the push named
    (`n.m`), unless it is gone, read, no longer in the inbox, the account's own, or a blocked
    sender's. Its `threadId` is the one the app lists the message under (over IMAP), read from its
    Message-ID, In-Reply-To and References the same way (`imap_mail::thread_id_for`).

Gmail starts in `background` mode: without Apple's notification filtering entitlement the
extension cannot drop a push, and Gmail tells every inbox change (reads and archives too), so a
Gmail push only wakes the app to refresh. `peekGmail` is there for `alert` mode once the
entitlement is granted. Microsoft pushes only new messages, so Graph is `alert` from the start.

## Security

- The push server is reached at an allowlisted host (`push.nimbra.me`) over https only, and no
  redirect is followed, so the device secret and the access tokens never go anywhere else. Graph
  calls follow no redirect either. Tests route the hosts to local servers in the crate's own test
  build; nothing at run time can change where requests go.
- Access tokens never cross to Swift: they go to Google or Microsoft and to the push server.
- Nothing here logs, and errors never carry a token, an address, an id or the device secret.
- A push names an account only by its opaque `hint`: 1 to 128 printable ASCII characters (`!` to
  `~`), no space and no `@`.
- The client's format checks (device id and secret, APNs token, hint, address, subscription id,
  `clientState`) are the server's (`push/src/validate.ts`); a test holds them to its regexes.
- Graph's 403 is a refusal with Graph's error code, not "sign in again": only the token endpoint
  says the sign-in lacks a permission.
- A refresh token refused with `invalid_grant` is forgotten only when it is still the one saved:
  the app and the extension share the Keychain, and one of them may have renewed and saved a new
  one meanwhile, which is then used (`oauth::renew`).
