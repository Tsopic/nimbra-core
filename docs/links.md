# Links to an email

Desktop discussion: nimbra-mail/desktop#716. A link names one email, the way Apple Mail's
`message://` links do, so it can be pasted into a to-do, a note, a GitHub issue or an AI
assistant, and clicked to open the email again.

## The link

```
nimbra://message/%3CCAF1x9z%2Bq@mail.gmail.com%3E
```

`nimbra://message/` and the email's **Message-ID** (RFC 5322), angle brackets included,
percent-encoded except for letters, digits, `-._~` and `@` (`links::message_link`).

The Message-ID is written into the email itself by whoever sent it, so the link holds:

- in every folder the email moves to, archived, labelled, snoozed or re-threaded;
- on every device and in every app that has the email, Nimbra's sync between devices
  included, whatever made the link;
- for every provider: Gmail, Microsoft, IMAP and JMAP.

It stops finding the email only when the email is deleted for good, or its account is no
longer in Nimbra. An email without a Message-ID has no link (`Row::message_id` is `None`),
nor has one whose Message-ID IMAP made up from where it is (`<…@nimbra.invalid>`), which no
other device would know.

Reading one (`links::parse`) takes `nimbra://message/…` and `nimbra:message/…`, the scheme
and the word `message` in any case, with or without the angle brackets. It refuses anything
else: another kind (`nimbra://notification`, Windows' own), a broken escape, a Message-ID
with a space or a control character, one that is not ASCII (as `mail::is_message_id`), and
anything longer than a header line can hold (998 bytes, `LINK_MOST` for the link).

Message-IDs are compared in one form (`mail::normal_message_id`): trimmed, in angle
brackets, letters kept as they are (the part before `@` is case-sensitive).

## A link only opens

A link names an email and nothing else. What an app does with one is find it and open its
conversation: never archive, delete, mark, move or send. So a link carries no key (unlike
the Windows notification links, which act), and a link anyone makes can at most show
someone their own mail. One that is not understood, or not found, only brings the app
forward.

In an email's own text, the reader's blocks (`rich`) keep a link to an email, whether it is a
link in the HTML or written out as text, and only one `links::parse` reads: any other
`nimbra:` address is dropped, as every scheme but http, https and mailto is.

## Finding the email

For each account, in the accounts' order, the first that has it wins:

1. **The store** (`MailStore::find_message`, disk only). The `message_ids` table
   (`docs/local-store.md`) holds the Message-ID of every message the store has listed or
   read, filled from what each provider already syncs for the list:
   - Gmail: the `Message-ID` header, asked with the list's other headers (`format=metadata`).
   - JMAP: each email's `messageId`, already in the list's `Email/get`.
   - IMAP (Microsoft accounts too): the IMAP index's own Message-ID of each message.

   So any email in the synced range is found on every device without the network. A
   conversation's id comes back even when the email was kept as a row of its own
   (`mail::thread_of_row`).
2. **The server** (`Provider::find_message`, network), for older mail the store has not
   listed. It only reads:
   - **Gmail**: one `threads.list` with `q=rfc822msgid:<id>`, Spam and Trash included,
     asking for the thread's id alone (10 quota units).
   - **IMAP**: the IMAP index first (memory), then `UID SEARCH HEADER Message-ID "<id>"`
     in the folders most likely to hold it, a group at a time, stopping at the first that
     does (`find_places`): on Gmail's servers All Mail, then Spam and Trash; elsewhere the
     Inbox, Sent and the Archive, then the account's other folders (never a shared
     mailbox's). What is found is indexed as a search's is.
   - **JMAP**: one `Email/query` with `{"header": ["Message-ID", "<id>"]}` and an
     `Email/get` of its `threadId`.

The requests go to the account's own mail server, as any search does, and only when a
link is opened. Nothing else is told about a link.

The app then opens the conversation it got back (`MailStore::thread`, or
`Provider::thread` when its messages are not kept), wherever it is listed.

## In the apps

- **Desktop** registers `nimbra:` on the Mac, Windows and Linux, offers Copy link on a
  conversation and on each message, and gives links to assistants over MCP (desktop's
  `docs/guide.md`, `docs/assistants.md`, `docs/platforms.md`).
- **iOS and Android**: not yet. The engine's part (`links`, the store's index and
  `Provider::find_message`) is theirs once they register the scheme; the Swift and Kotlin
  API do not have it yet.
