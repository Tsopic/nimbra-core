# The local mail store

Issue: nimbra-mail/desktop#53. Status: the engine side is implemented in
`crates/nimbra-core/src/mailstore/` (with its tests in `mailstore/tests.rs`); the desktop
moves to it next, the iOS app after.

## Goals

- Every thread Nimbra has listed or opened once is kept on the device, encrypted, with no
  cap of 300 rows per mailbox, within one window: "Keep mail on this Mac for" (1 year by
  default). Nothing older than the window is kept, whatever brought it in.
- Scrolling reads the store. The network is asked only past what the store holds, and the
  page token it gives is kept, so "load more" works after a relaunch.
- What changes elsewhere (deleted, moved, relabeled, read) changes the store, in every
  mailbox it is listed in, with no "more than 40 changes: list again and drop the rest".
- Older mail fills in the background, rows first, then every thread's messages: a
  resumable, rate-limited job the app starts, stops and reads progress from. The app owns
  the scheduling and the Settings row.
- Search covers what is kept, offline, the text of every message too once the fill has
  kept it.

Not goals here: the desktop's list (Wave 2), the Settings row, notifications.

## Where it lives

One SQLite database per account, encrypted with SQLCipher:

```
<data dir>/store-<account>/mail/mail.db      (and mail.db-wal, mail.db-shm)
```

`<data dir>/store-<account>/` is the folder of the account's existing record store
(`store.rs`). Living inside it means:

- Signing out (`store::wipe`) removes the folder, so the database goes with it, and the
  Keychain entry that protects both goes too.
- A new Keychain key (made when there is none, or what is there is no key) never meets
  files written with the old one: `key_for` sets the folder aside first, as
  `<folder>.set-aside`, for the old key should it come back (messages waiting to send are
  among it), and the account starts afresh. Signing out removes the set-aside folder too.
- `paths::set` (iOS) moves it with the rest. Tests use `Store::temp()`: a temporary
  folder, a fixed key, never the Keychain or `~/Library`.

It sits in a subfolder, not beside the record files, because `Store::clear` removes every
file of the folder while a database may be open. Clearing kept mail
(`accounts::clear_kept_mail`) clears the database through its own writer instead.

## Encryption

- **SQLCipher 4** (AES-256 in CBC with HMAC-SHA512 per page, PBKDF2 skipped: the key is
  already random), through `rusqlite` with `libsqlite3-sys`'s `bundled-sqlcipher` feature.
- **Crypto on Apple targets is CommonCrypto.** `libsqlite3-sys` builds SQLCipher with
  `-DSQLCIPHER_CRYPTO_CC` and links `Security` and `CoreFoundation` when host and target
  are both Apple and no OpenSSL is named (`OPENSSL_DIR`, or `OPENSSL_LIB_DIR` with
  `OPENSSL_INCLUDE_DIR`). So macOS and iOS (device and simulator) need no OpenSSL and ship
  nothing extra. A test checks `PRAGMA cipher_provider` says `commoncrypto`. Building with
  `OPENSSL_DIR` set would link Homebrew's libcrypto dynamically: never do that for a
  release. (`bundled-sqlcipher-vendored-openssl` is the fallback for a non-Apple target.)
- **The key** is not a new Keychain item. It is derived from the account's existing store
  key (32 random bytes in the Keychain, `store-key-<account>`, read by `Store::open`):
  `SHA-256("nimbra mail database v1" || store key)`, handed to SQLCipher as a raw key
  (`PRAGMA key = "x'…'"`), so there is no password stretching and no second Keychain prompt
  on macOS. The derived key lives only in memory, is never logged, and is zeroed when the
  `Store` goes.
- Everything is inside the encrypted file: rows, bodies, HTML, the full-text index, page
  tokens and sync points. `PRAGMA temp_store = MEMORY` keeps temporary tables off disk.
- Files are created with mode 0600 in a 0700 folder.
- A database that does not open with its key (tampered with, or a key that changed) is
  removed and started fresh: it is a copy of the server, never the only one. Any other
  error opening it (busy, locked, a full disk, no access) leaves the files in place for
  the next try, and a file another connection holds is waited for (5 s) before the first
  read.

## Threads and connections

- **One writer thread per database** (`nimbra-mail-db`), as `store.rs` has one writer: it
  owns the only write connection, runs each write in one transaction, in the order handed
  over. `write` waits for its answer (background threads); `write_soon` returns at once
  (any thread, the main thread included). Label changes (`relabel_soon`) waiting one behind
  the other share a transaction, up to 50: a selection archived is written at once, not a
  commit for each. If one fails, all of them are rolled back and each is made on its own.
- **Reads** use a small pool of read connections (WAL lets them run beside the writer).
  A read waits for the writes handed over before it, so a page read after a sync sees it.
  Reads are blocking: never on the main thread.
- One `MailStore` per account and process: opening it again gives the same one (the
  macOS app often holds an account twice), keyed by its path.
- `PRAGMA journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`,
  `busy_timeout = 5000`.

## Schema

`schema_version` in `PRAGMA user_version`. Version 2 (1 had no `authenticity`):

```sql
-- One row per thread the account has, as last fetched. `rowid` names the thread in the
-- full-text index.
CREATE TABLE threads (
  rowid          INTEGER PRIMARY KEY,
  id             TEXT NOT NULL UNIQUE,     -- the provider's thread id
  sender         TEXT NOT NULL,            -- Summary: the latest message's sender
  sender_address TEXT NOT NULL,
  brand_domain   TEXT,
  authenticity   TEXT,                     -- 'pass' or 'fail'; NULL is unknown
  recipient      TEXT,                     -- the same for Sent and Drafts: the first
  recipient_address TEXT,                  --   recipient (NULL until fetched that way)
  subject        TEXT NOT NULL,
  snippet        TEXT NOT NULL,
  timestamp_ms   INTEGER NOT NULL,
  message_count  INTEGER NOT NULL,
  unread         INTEGER NOT NULL,
  starred        INTEGER NOT NULL,
  labels         TEXT NOT NULL,            -- JSON: every label of any message
  message_labels TEXT NOT NULL,            -- JSON: each message's labels (View::takes)
  senders        TEXT NOT NULL,            -- JSON: bare sender addresses (blocking)
  fetched_ms     INTEGER NOT NULL,
  decrypted      TEXT                      -- JSON: the Subject and preview its encrypted
                                           --   messages gave once read, for the list
);
CREATE INDEX threads_time ON threads (timestamp_ms DESC);

-- Which mailbox lists which thread. A mailbox is named by its record name
-- (`listing::record`: "view-0" is the Inbox, "label-Label_12" a label).
CREATE TABLE members (
  mailbox      TEXT NOT NULL,
  thread       INTEGER NOT NULL REFERENCES threads (rowid) ON DELETE CASCADE,
  timestamp_ms INTEGER NOT NULL,           -- copied from the thread, for the order
  PRIMARY KEY (mailbox, thread)
) WITHOUT ROWID;
CREATE INDEX members_order ON members (mailbox, timestamp_ms DESC, thread DESC);

-- Each mailbox the store lists, and how far down the store has all of it.
CREATE TABLE mailboxes (
  name       TEXT PRIMARY KEY,             -- the record name
  view       INTEGER NOT NULL,             -- View::number
  label_id   TEXT,
  edge_ms    INTEGER,                      -- everything at or newer than this is here
  edge_id    INTEGER,                      --   (with the thread at the edge, for ties)
  next_page  TEXT,                         -- the server's token for the page past it
  complete   INTEGER NOT NULL DEFAULT 0,   -- the server has nothing past the edge
  stale      INTEGER NOT NULL DEFAULT 0,   -- after an expired feed: being checked again
  at_window  INTEGER NOT NULL DEFAULT 0,   -- kept down to the window; next_page is then
                                           --   the server's page that crosses it
  listed_ms  INTEGER NOT NULL              -- when its first page was last listed
);

-- A thread's messages, once opened or filled in: what `Row::fill` makes of them (headers, blocks,
-- each message's HTML), as one record per thread. Valid while the thread's snippet and
-- message count are the ones it was kept with (the rule `listing::merge` has).
CREATE TABLE contents (
  thread        INTEGER PRIMARY KEY REFERENCES threads (rowid) ON DELETE CASCADE,
  snippet       TEXT NOT NULL,
  message_count INTEGER NOT NULL,
  data          BLOB NOT NULL,             -- JSON: participants, header, body, earlier…
  html          TEXT,                      -- the latest message's HTML
  bytes         INTEGER NOT NULL,          -- its size
  opened_ms     INTEGER NOT NULL           -- when kept (read by nothing now)
);

-- Search: subject, people and text of every kept thread. Contentless (the text is in
-- `threads` and `contents`), with deletes, inside the encrypted file like the rest.
CREATE VIRTUAL TABLE search USING fts5 (
  subject, people, body,
  content = '', contentless_delete = 1,
  tokenize = 'unicode61 remove_diacritics 2'
);

-- Account-wide state, as JSON values: "history" (the change feed point every mailbox
-- follows), "window" (how long mail is kept), "imported".
CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- Each kept message's Message-ID and the thread it is in, for links to an email
-- (`docs/links.md`, `MailStore::find_message`). Filled from the list (`Summary::message_ids`)
-- and from kept contents (every message's header), never emptied by a row written again
-- without them; a thread's go with it.
CREATE TABLE message_ids (
  message_id TEXT NOT NULL,                -- `mail::normal_message_id`: "<…>"
  thread     INTEGER NOT NULL REFERENCES threads (rowid) ON DELETE CASCADE,
  PRIMARY KEY (message_id, thread)
) WITHOUT ROWID;
CREATE INDEX message_ids_thread ON message_ids (thread);
```

Added later, as columns and tables older versions do not name (`tidy`, each once), so a
database still opens in the version before: `threads.attachments` and `threads.invite`
(1, 0 or NULL), `threads.message_id` (the latest message's Message-ID, for a link to a row
not read yet, `Row::message_id`), the `listed` table, and `message_ids` above. The first
time `message_ids` is made it is filled from the contents already kept, in SQL
(`json_each` over `contents.data`), so opening a large store is not held up.

Why one content record per thread rather than a row per message: both apps work thread
by thread (`Row`), the content's shape is exactly `Row`'s (so old view caches import as
they are), and a thread's messages are always fetched and replaced together
(`Provider::thread`). Message-level state the providers need (IMAP UIDs, Message-ID to
UID, flags per folder) stays in the IMAP index (below).

Moving from version 1 to 2 adds the `authenticity` column (NULL, so `unknown`), empties
`brand_domain` (read by code that believed whichever `Authentication-Results` came first,
which a sender can write) and removes the "history" point. Nothing kept is dropped: the
next sync finds no point and lists every kept mailbox's first page afresh, marking it
stale so the rest is checked as it is paged, as when the feed expires. A row gains its
`authenticity` and brand domain again when it is listed or changes.

The IMAP index (`imap-index`: per folder UIDVALIDITY, UIDNEXT, HIGHESTMODSEQ, EXISTS and
the indexed messages) stays its own record for now: it is the IMAP provider's own state,
behind `Provider`, and moving it is a separate change ("move, don't rewrite"). It feeds
this store through the same change feed Gmail's does. It has a format of its own
(`INDEX_FORMAT`): one kept in an older format is indexed afresh, and its feed moves past
every point it gave, so the store lists each mailbox afresh rather than following it.

## Paging: the store first, then the network

`mailstore::page(client, store, view, label, cursor, count)`:

1. Not a stored mailbox (Search, Snoozed, Reminders, every account's): straight to the
   network, as today, nothing kept (the app merges every account's from each account's
   own pages).
2. **First page, never listed**: read the feed point first if the account has none
   (`profile`), then list `count` threads from the network, keep them (threads, members,
   the mailbox with its edge and `next_page`).
3. **First page, listed before**: the store's newest `count` (no network). The app calls
   `sync` to catch up.
4. **Later pages** (`cursor` = the last row's `(timestamp_ms, rowid)`, opaque to the app):
   rows of the mailbox older than the cursor and not older than the edge. Short of
   `count` and not `complete`: the page past the edge from the network (`next_page`, or
   `page_after(listed)` for a mailbox imported without a token), kept, its token kept,
   the edge moved down. Rows the store already had are not listed twice.
5. **The window**: a page from the network is kept only for its threads inside the
   window. A page that crosses the window marks the mailbox `at_window` and keeps its own
   token. From there, rows come from the server and are not kept: the store's rows, then
   the server's from that page on (leaving out what the store lists), with a cursor
   `past:<token>` that `page` follows on the server alone.
6. The answer says where the next page starts (`cursor`), whether there is more
   (`more`), and whether the network was asked (`fetched`).

The edge is what makes this right: members older than the edge (threads that came in by
sync or the background fill, out of order) are not shown until the edge passes them, so
nothing between the edge and them is skipped. For a mailbox that is a subset of All Mail
(every label mailbox, which is all but Spam, Trash and the searches), the All Mail edge
the background fill keeps counts as its edge too: All Mail down to a date holds every such
thread down to that date, and the feed keeps their labels current.

## Sync: the change feed, applied to every mailbox

`mailstore::sync(client, store)` once per account, not per mailbox:

1. `history(point)` (Gmail: `history.list`, up to 10 pages of 500; IMAP: the index's own
   feed, kept current by `sync_folder`).
2. Every changed thread's row, fetched together (`Provider::summaries`: Gmail's batch
   endpoint, 50 threads a request, the busy ones asked again; one by one elsewhere). A thread Gmail
   no longer has (404) is deleted: its row, every membership, its content and its search
   entry.
3. In one write: each thread's row is replaced; for **every** mailbox the store lists,
   the thread is added or removed (`View::takes`, the rule `apply_updates` uses), so a
   move, a label added or taken off, read or starred elsewhere, archive or trash updates
   Inbox, the label, Done and All Mail at once. A content kept with an older snippet or
   message count is dropped (it is fetched again when opened). The search entry is
   replaced. The new point is kept in the same transaction.
4. No limit on how many changed threads are applied: `MOST_CHANGES` is not used here.
5. **The feed expired** (Gmail keeps about a week, or more than 5000 changes): nothing is
   dropped. The new point is read first (`profile`), every mailbox is marked `stale` and
   its first page listed afresh; a stale mailbox's members within the range a fresh page
   covers but not on it are taken out, page by page as the list (or the background fill)
   goes down, until it reaches the end. Rows and contents stay; a row whose `history`
   matches the listing's is not fetched again.
6. The sidebar counts come with the answer when anything changed, as `listing::sync`
   gives them.

## IMAP

The IMAP provider keeps its index (above) and turns differences with the server into its
change feed, which `mailstore::sync` reads like Gmail's. What changes there:

- **QRESYNC** (RFC 7162) when the server offers it (implemented): `ENABLE QRESYNC`, and the CONDSTORE
  look becomes `UID FETCH <range> (UID FLAGS) (CHANGEDSINCE <modseq> VANISHED)`: one round
  trip returns the flags that changed and the UIDs that went (`VANISHED (EARLIER)`), so the
  `UID SEARCH` of every UID is not needed.
- **CONDSTORE** as today: a folder whose HIGHESTMODSEQ, UIDNEXT and EXISTS did not move is
  not asked; else only flags changed since the last HIGHESTMODSEQ.
- **UIDVALIDITY** changed: the folder is indexed afresh, as today; its threads are in the
  feed, so the store replaces their rows.
- **Moves**: a thread is the same thread wherever its messages are (threads are built from
  Message-ID, In-Reply-To and References; Gmail over IMAP has X-GM-THRID), so a move is a
  label change on the same thread id: the feed names it, sync moves it between mailboxes.

## Background fill

`mailstore::Backfill`: walks the account's All Mail (Gmail and IMAP alike, through
`threads_page(View::AllMail, …)`), newest to oldest, from where it last stopped. On an
IMAP server without an All Mail folder, that is every folder but Trash, Junk and Drafts,
however many. Once All Mail is kept down to the window, it fetches the messages of every
thread kept without them, `THREADS_A_STEP` (10) a step, newest first, as opening would
(`Provider::thread`), and keeps them (`contents`): each thread then opens at once, offline
too, and search finds the words in its messages.

- **Resumable**: its cursor (All Mail's `next_page` and the oldest date reached) is kept in
  the database after every page, in the same transaction as the page. The messages still
  to fetch are the threads without a `contents` row.
- **Out of the way**: on IMAP its requests go on a connection of their own (the
  background one), so opening a message never waits behind it. A thread that changed while
  its messages were on their way is left for the next step; one the server no longer has
  (or cannot give) is passed over until the next run. Offline, signed out or the rate
  limit stop the step, which is tried again as below.
- **Bounded by Gmail's rate limit** (below): the fill's requests run at background
  priority, so they wait for quota units and give way to everything else. `Pace::pause`
  (1 s) only spaces out providers without a limiter (IMAP). Any failure waits twice as
  long each time, up to `Pace::longest_wait` (10 minutes). A rate-limit answer is no
  error to show: `progress().error` stays empty while it backs off. Offline or the
  server not answering is shown ("offline", ...). Signed out stops it.

## Gmail's rate limit

Gmail allows a user 250 quota units a second. A thread's metadata (threads.get) costs
10, a list page 10, the change feed 2, a message 5, a send 100. The fill and scrolling
together used to pass the limit in bursts (a 50-thread batch is 500 units), and Gmail
answered "too many requests". `quota.rs` keeps the limit on this side:

- **One bucket per account**, shared by every connection to it. It fills at 200 units a
  second (`RATE`, under 250 for headroom) and holds 200 (`CAPACITY`). Every Gmail request
  takes its cost first (`cost_of`, by method and path; a batch costs the sum of its calls)
  and waits when the bucket is short. A retry pays again.
- **Two priorities**, the calling thread's (`quota::background(|| …)` sets it; worker
  threads take their starter's). Foreground (pages, opening a thread, sync, sends and
  changes) takes units as soon as there are enough. Background (the fill) takes them only
  while no foreground request waits, and never leaves fewer than 100 (`BACKGROUND_FLOOR`).
- **Batches sized to the bucket**: `summaries` splits into batches of 20 threads (200
  units) in the foreground and 10 in the background, rather than 50.
- **When Gmail still says to slow down**, the bucket is emptied and the background stays
  out for 10 s (`COOL_DOWN`). The foreground retries as before (1.5 s, 3 s, 6 s), and
  when Gmail stays busy the error is `mail::RateLimited` (typed, so the app can retry
  only that).
- **A paused fill gives way at once**: `Backfill::pause` and `stop` set a flag its
  requests carry (`quota::background_unless`). One waiting for units gives up its place
  (`quota::Held`), and the step is asked again after `resume`. A request already sent
  finishes. The pause between pages ends at a pause too.
- Tested on a fake clock: priority, the floor, splitting, the cool-down, and a minute of
  a page every 2 s beside a running fill. The list never waits more than its own cost takes
  to come back (about 1.6 s for 310 units from an empty bucket). The fill gets what is
  left, and the average stays under 200 a second.
- **The window** is the store's (below). The fill stops at the page that crosses it. A
  longer window lets it go on from that page. A shorter one prunes at once and the fill
  is done.
- **Controls**: `Backfill::start(client, db, pace)` (a thread of its own),
  `pause`/`resume`, `stop` (ends the thread; the cursor stays), `progress()` (threads
  kept, oldest date reached, whether the rows are all kept, how many threads are kept
  with their messages and how many still without, done, paused, the last error),
  `backfill_step(client, db)` (one step, for an app that schedules it itself) and
  `backfill_progress(db)`.

## Retention and disk use

**The window** (`Window`, the setting "Keep mail on this Mac for"): `OneWeek`,
`OneMonth` (30 days), `ThreeMonths`, `SixMonths`, `OneYear` (the default), `TwoYears`,
`FiveYears`, `Everything`. A name it does not know (a newer version's) reads as the
default, so a settings file, backup or store written by a newer version still opens.
`MailStore::window()` and `set_window(window)` read and change it. It is kept in the
database. `Window::ALL` lists the choices in order for the Settings row. Each account
has its own (`Settings::keep_mail_of`): the one chosen for it, else `Settings::keep_mail`.

- A thread is kept when its latest message is inside the window, so a thread with any
  message inside it is kept whole. Drafts are kept whatever their age. The outbox,
  snoozes and scheduled sends are in the record store and never pruned.
- Nothing older is written: not a page scrolled to, not a thread the feed names (one
  that fell out of the window is taken out), not an old view cache on import, not the
  fill.
- `prune()` runs after every `sync` and when `set_window` is called. It deletes the
  threads older than the window (rows, messages, search entries; memberships cascade)
  and moves each mailbox past it up to the window (`at_window`, the token found again
  from the top).
- Inside the window everything is kept, messages too, however much room they take: the
  window is the one limit, so a choice of "Everything" keeps everything. The app shows
  how much the account's folder takes (`Store::size_on_disk`).
- Rows: about 1 KB each with the index, so 100,000 threads is about 100 MB.
- A shorter window, like a clear, rebuilds the database without its free pages
  (`VACUUM`, on the writer), so the space it says it frees is given back.

## Migration

On first open:

- `outbox`, `snoozed`, `sending-*`, `meta`, `rows`, `imap-index` and the rest stay as
  they are, in the record store: they are small, their writers are tested, and both apps
  read them. Nothing of them moves.
- `view-*` and `label-*` (the 300 newest rows of each mailbox, the 100 newest with their
  messages) are imported: each row becomes a thread, a member of its mailbox, and its
  content if it had one; the mailbox's edge is its oldest row, with no token (found with
  `page_after` when paged past). The feed point is the oldest of `meta.synced_to`. The
  records are left in place for the apps that still read them, and `state.imported` says
  it was done.
- A store without them starts empty.

## Public API (Rust)

```rust
use nimbra_core::mailstore::{self, Backfill, MailStore, Page, Pace, Step, Window};

// Open: one per account and process (the same Arc when opened again). Imports the old
// view-*/label-* records the first time. Blocking (disk, the Keychain via Store::open).
let db: Arc<MailStore> = MailStore::for_store(&store)?;

// Paging, store first. `cursor` is None for the first page, then the last page.cursor.
// Network only past what is kept (and for the first listing of a mailbox).
let page: Page = mailstore::page(&*client, &db, view, label_id, cursor, 50)?;
//   page.rows: Vec<Row> (without their messages, kept or not), page.cursor: Option<String>,
//   page.more: bool, page.fetched: bool (the server was asked)
let kept: StoredPage = db.page(view, label_id, cursor, 50)?;   // the store only
//   kept.rows, kept.cursor, kept.at_edge (paging on asks the server), kept.end

// Catching up, every kept mailbox at once. `count_ids` (listing::count_ids) are counted
// for the sidebar when anything changed; &[] for none. Network.
let synced: Synced = mailstore::sync(&*client, &db, &count_ids)?;
//   synced.changed, synced.gone, synced.new_unread_inbox, synced.counts, synced.relisted

// Threads. Disk.
db.keep_thread(thread_id, messages)?;      // after Provider::thread; false if not kept
db.keep_content(&row)?;                    // a loaded Row as the app holds it
let row: Option<Row> = db.thread(thread_id)?;                // with its messages when kept
let row: Option<Row> = db.thread_listed(&listed)?;           // the same, of a page's row: in
                                                             // Trash, its messages there only
let thread: Option<String> = db.find_message("<id@host>")?;   // a link's email (docs/links.md)
db.relabel(thread_id, &["STARRED"], &["INBOX"])?;   // a change the app just made
db.relabel_soon(thread_id, add, remove);   // the same without waiting, in order (main thread)
db.keep_content_soon(row);                 // keep_content without waiting
db.forget_thread(thread_id)?;              // deleted for good

// Search, offline. Disk.
let hits: Vec<Row> = db.search("invoice march", 50)?;

// Background fill. The app decides when (idle, on power, the setting on).
let job = Backfill::start(client.clone(), db.clone(), Pace::default());
job.progress(); job.pause(); job.resume(); job.stop();   // none of them wait
let step: Step = mailstore::backfill_step(&*client, &db)?;   // one page
let progress = mailstore::backfill_progress(&db)?;           // no job needed

// The window: "Keep mail on this Mac for". Disk.
let window: Window = db.window()?;          // OneYear by default
db.set_window(Window::TwoYears)?;          // shorter prunes now; longer, the fill goes on
                                           //   (the app keeps it in Settings::keep_mail)
for choice in Window::ALL { /* the Settings row */ }

// Upkeep. Disk.
db.prune()?;                               // the window and the 1 GB of bodies (sync runs it)
db.clear_soon();                           // or mailstore::clear(&store), as
                                           //   accounts::clear_kept_mail now does
db.flush(deadline);                        // quitting
db.close();                                // store::wipe does it when signing out
```

Errors are `anyhow`, as elsewhere in the crate. `client` is `&mail::Client`
(`dyn Provider`), so Gmail and IMAP accounts take the same calls.

## FFI (iOS)

Unchanged for now: `refresh_mailbox`, `load_more`, `cached_threads` keep using
`listing::refresh` and `more` over the record store, so the iOS app works as it does. The
static library now carries SQLCipher; `./scripts/build-ios-core.sh` builds it for
`aarch64-apple-ios` and `aarch64-apple-ios-sim`. New calls (`page`, `search`,
`startBackfill`, `backfillProgress`) are added when the iOS app moves to the store, with
the Swift bindings regenerated then.

## Security

- Encrypted at rest (above); key from the Keychain, derived in memory, never logged.
- Every query is parameterized; full-text queries are built from the words typed, each
  quoted as an FTS5 string (`"…"`, quotes doubled), never spliced as syntax.
- Nothing logs mail content, addresses, ids or keys: errors name the operation only.
- Signing out removes the folder (the database and its WAL with it) and the key; open
  handles are closed first.
- Page tokens from the server are checked as today (`list`) before they are sent back.

## Not done yet

- After a prune, where the server's page past the window starts is found again from the
  top (pages the store has are skipped, but the server is asked for them).
- Not refetching a row whose Gmail `historyId` has not moved: `Provider::threads_page`
  already skips those inside the Gmail client (its row cache); the store does not keep
  the id yet.
- The IMAP index moving into the database; the FFI calls.

## Decisions

1. Bodies: 1 GB per account, a constant for now. Only bodies are pruned by it, oldest
   opened first.
2. The window bounds what is kept, whatever brought it in, and how far the fill goes.
   Scrolling past it works from the server. Drafts, the outbox, snoozes and scheduled
   sends are never pruned.
3. iOS keeps its current functions (`refresh_mailbox`, `load_more`, `cached_threads`). It
   moves to the store after the desktop has shipped it.
