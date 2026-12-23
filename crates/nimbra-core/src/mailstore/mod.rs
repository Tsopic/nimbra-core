//! The local mail store: every thread Nimbra has listed or opened, kept on the device in an
//! encrypted database, so lists scroll from the disk and work offline, and the server is
//! asked only for what is new or not kept yet. See `docs/local-store.md`.
//!
//! - One SQLite database per account (SQLCipher: AES-256, CommonCrypto on Apple), in a
//!   folder inside the account's record store (`store.rs`), keyed from that store's key:
//!   signing out (`store::wipe`) removes both.
//! - One writer thread per database runs every write, in one transaction each (label
//!   changes waiting one behind the other share one), in the order handed over; reads use
//!   a few connections of their own (WAL) and wait for the writes handed over before them.
//!   Everything here blocks: never on the main thread, except `write_soon`, `clear_soon`
//!   and the others in `_soon`, which return at once.
//! - `page` lists a mailbox from the store first and from the server only past what the
//!   store has of it; `sync` applies the change feed to every mailbox kept; `Backfill`
//!   fills older mail in the background.
//!
//! Security: everything (rows, bodies, HTML, the search index, page tokens) is inside the
//! encrypted file. Queries are parameterized. Nothing here logs mail content, addresses,
//! ids or keys.

mod backfill;
mod import;
mod network;

use std::cell::Cell;
use std::collections::HashMap;
use std::panic::Location;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError, Weak, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::listing::{self, Earlier, Header, Row};
use crate::mail::{self, Summary, View};
use crate::query::{Query, Term, What};
use crate::rich::Block;
use crate::store::{DbKey, Store};

pub use backfill::{
    Backfill, Pace, Progress, Stalled, Step, Window, backfill_step, progress as backfill_progress,
};
pub use network::{
    Page, Synced, attachment_flags, initial_page, messages_page, page, recheck, relist_kept, sync,
};

/// The schema's version, in `PRAGMA user_version`: 2 added `threads.authenticity`
/// (`migrate`).
const SCHEMA: i32 = 2;
/// Read connections kept open.
const READERS: usize = 4;
/// How long the database goes unused before its connections let go of the pages they keep
/// in memory (read again from the file when next needed).
const QUIET: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// How long a read waits for the writes handed over before it.
const READ_WAIT: Duration = Duration::from_secs(10);

/// How often a write waiting its turn looks whether its caller was given up on (`write`).
const GIVE_UP_EVERY: Duration = Duration::from_millis(250);
/// A write's turn (`write`): waiting, begun on the writer, or taken back by its caller.
const WAITING: u8 = 0;
const BEGUN: u8 = 1;
const TAKEN_BACK: u8 = 2;
/// The folder inside the record store, and the database in it.
const FOLDER: &str = "mail";
const FILE: &str = "mail.db";
/// The most words of a search.
const SEARCH_WORDS: usize = 16;

/// Each database open in this process, by path: an account opened twice shares one.
/// (Entries of databases gone are dropped when another is opened.)
static OPEN: LazyLock<Mutex<HashMap<PathBuf, Weak<MailStore>>>> = LazyLock::new(Default::default);

thread_local! {
    static ON_WRITER: Cell<bool> = const { Cell::new(false) };
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type Work = Box<dyn FnOnce(&mut Connection) + Send>;

/// A write in the queue.
enum Job {
    /// One that runs alone, in a transaction of its own (`in_transaction`).
    Alone(Work),
    /// A change to a thread's labels, which shares its transaction with those right behind
    /// it (`relabel_together`).
    Relabel(Relabel),
}

/// A write in the queue, with where in the code it was handed over.
type Queued = (Job, &'static Location<'static>);

/// What `MailStore::relabel_soon` was asked.
struct Relabel {
    id: String,
    add: Vec<String>,
    remove: Vec<String>,
}

/// The most label changes one transaction takes (`waiting_with`): most of what sharing one
/// saves, and still a short wait for the reads and writes behind it.
const RELABELS_TOGETHER: usize = 50;

/// Writes handed over, and writes done.
#[derive(Default)]
struct Tickets {
    counts: Mutex<(u64, u64)>,
    done: Condvar,
    /// The write running now: where in the code it was handed over, and since when.
    running: Mutex<Option<(&'static Location<'static>, Instant)>>,
}

/// A write that takes this long is said in the log, with where it was handed over.
const SLOW_WRITE: Duration = Duration::from_secs(3);

/// Where in this crate's code a write was handed over, for the log: the file and line,
/// never anything of the mail.
fn handed_from(from: &Location) -> String {
    let file = from
        .file()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(from.file());
    format!("{file}:{}", from.line())
}

impl Tickets {
    /// So many more writes are done, in the order they were handed over.
    fn finish(&self, writes: usize) {
        locked(&self.counts).1 += writes as u64;
        self.done.notify_all();
    }

    /// Waits until the write with this place in the queue is done, or `patience` runs out.
    fn wait_for(&self, ticket: u64, patience: Duration) -> bool {
        let counts = locked(&self.counts);
        let (counts, _) = self
            .done
            .wait_timeout_while(counts, patience, |counts| counts.1 < ticket)
            .unwrap_or_else(PoisonError::into_inner);
        counts.1 >= ticket
    }
}

/// What an account's mail database keeps (`MailStore::kept`): for Settings to show beside
/// its size on disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeptMail {
    /// Conversations kept.
    pub threads: u64,
    /// The messages in them, as the server counts them.
    pub messages: u64,
    /// The oldest kept conversation's time, in milliseconds since the epoch; `None` when
    /// nothing is kept.
    pub oldest_ms: Option<i64>,
}

/// One account's mail database.
pub struct MailStore {
    path: PathBuf,
    key: DbKey,
    jobs: Mutex<Option<mpsc::Sender<Queued>>>,
    tickets: Arc<Tickets>,
    /// The writer thread, joined on `close` and on drop: its connection closes before
    /// they return, never while the process exits (SQLCipher frees its memory at exit).
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
    readers: Arc<Mutex<Vec<Connection>>>,
    /// Read or written since the connections last let go of their pages (`QUIET`).
    used: Arc<AtomicBool>,
    closed: AtomicBool,
    /// The account's record store, where the apps keep its labels (`listing::META`):
    /// whether a label is a shared mailbox's folder. `None` for a database of its own.
    records: Option<Store>,
}

impl Drop for MailStore {
    fn drop(&mut self) {
        self.stop_writer();
    }
}

impl std::fmt::Debug for MailStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MailStore")
    }
}

impl MailStore {
    /// The mail database of the account whose record store this is, opened (and made, and
    /// filled from the old mailbox records, on first use) or the one already open.
    /// Blocking (disk).
    pub fn for_store(store: &Store) -> Result<Arc<Self>> {
        let path = store.dir().join(FOLDER).join(FILE);
        let mut open = locked(&OPEN);
        if let Some(db) = open.get(&path).and_then(Weak::upgrade)
            && !db.closed.load(Ordering::SeqCst)
        {
            return Ok(db);
        }
        let mut db = Self::open_at(&path, store.db_key().clone())?;
        db.records = Some(store.reader());
        let db = Arc::new(db);
        open.retain(|_, db| db.strong_count() > 0);
        open.insert(path.clone(), Arc::downgrade(&db));
        // Under the lock, so that a second open of the account waits for it.
        let imported = import::once(store, &db);
        if imported.is_err() {
            open.remove(&path);
        }
        drop(open);
        imported?;
        Ok(db)
    }

    /// Opens (or makes) the database at `path`. One that is not this key's, or is damaged
    /// (`unreadable`), is removed and made afresh: it only ever holds what the server has.
    /// Any other error (busy, locked, out of space, no access) may pass, so the files stay
    /// for the next try and the error goes to the caller.
    fn open_at(path: &Path, key: DbKey) -> Result<Self> {
        let folder = path.parent().context("the mail database has no folder")?;
        std::fs::create_dir_all(folder).context("creating the mail database folder")?;
        restrict(folder, 0o700);
        let mut connection = match connect(path, &key, true) {
            Ok(connection) => connection,
            Err(error) if unreadable(&error) => {
                remove_files(path);
                connect(path, &key, true)?
            }
            Err(error) => return Err(error),
        };
        migrate(&mut connection)?;
        index_quotes(&mut connection)?;
        refetch_html_cut_by_old_limits(&mut connection)?;
        refetch_smime(&mut connection)?;
        refetch_openpgp_misread(&mut connection)?;
        refetch_signed_sender(&mut connection)?;
        tidy(&mut connection)?;
        for file in files_of(path) {
            restrict(&file, 0o600);
        }
        let tickets = Arc::new(Tickets::default());
        let (sender, jobs) = mpsc::channel::<Queued>();
        let done = tickets.clone();
        let readers: Arc<Mutex<Vec<Connection>>> = Arc::default();
        let used = Arc::new(AtomicBool::new(false));
        let (idle_readers, idle) = (readers.clone(), used.clone());
        let writer = std::thread::Builder::new()
            .name("nimbra-mail-db".into())
            .spawn(move || {
                ON_WRITER.set(true);
                let mut connection = connection;
                // Taken off the queue with label changes it does not go with: the next.
                let mut next = None;
                loop {
                    let queued = match next.take() {
                        Some(queued) => Ok(queued),
                        None => jobs.recv_timeout(QUIET),
                    };
                    match queued {
                        Ok((job, from)) => {
                            idle.store(true, Ordering::SeqCst);
                            let started = Instant::now();
                            *locked(&done.running) = Some((from, started));
                            let writes = match job {
                                Job::Alone(work) => {
                                    // A write that panics must not take the ones after it
                                    // down too.
                                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                        || work(&mut connection),
                                    ));
                                    1
                                }
                                Job::Relabel(first) => {
                                    let relabels;
                                    (relabels, next) = waiting_with(first, &jobs);
                                    relabel_together(&mut connection, &relabels);
                                    relabels.len()
                                }
                            };
                            *locked(&done.running) = None;
                            let took = started.elapsed();
                            if took >= SLOW_WRITE {
                                eprintln!(
                                    "nimbra: a mail database write took {:.1} s ({})",
                                    took.as_secs_f32(),
                                    handed_from(from)
                                );
                            }
                            done.finish(writes);
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if idle.swap(false, Ordering::SeqCst) {
                                release_memory(&connection, &idle_readers);
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .context("starting the mail database's writer")?;
        Ok(MailStore {
            path: path.to_path_buf(),
            key,
            jobs: Mutex::new(Some(sender)),
            tickets,
            writer: Mutex::new(Some(writer)),
            readers,
            used,
            closed: AtomicBool::new(false),
            records: None,
        })
    }

    /// A database in a fresh temporary folder, with a key of its own, for tests here and
    /// in the apps.
    #[cfg(any(test, feature = "test-support"))]
    pub fn temp() -> Arc<Self> {
        let dir =
            std::env::temp_dir().join(format!("nimbra-db-test-{}", mail::random_hex(8).unwrap()));
        Arc::new(Self::open_at(&dir.join(FILE), DbKey::from_bytes([3; 32])).unwrap())
    }

    /// Where the database is (tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn path(&self) -> &Path {
        &self.path
    }

    // ------------------------------------------------------------ the writer and readers

    #[track_caller]
    fn hand_over(&self, work: Work) -> u64 {
        self.queue(Job::Alone(work))
    }

    #[track_caller]
    fn queue(&self, job: Job) -> u64 {
        let from = Location::caller();
        let jobs = locked(&self.jobs);
        let ticket = {
            let mut counts = locked(&self.tickets.counts);
            counts.0 += 1;
            counts.0
        };
        let sent = match jobs.as_ref() {
            Some(sender) if !self.closed.load(Ordering::SeqCst) => sender.send((job, from)).is_ok(),
            _ => false,
        };
        if !sent {
            // Closed: the job is dropped, and counted as done so nothing waits for it.
            self.tickets.finish(1);
        }
        ticket
    }

    /// Runs `work` in one transaction on the writer, after everything handed over before,
    /// and waits for its answer. Blocking. Not from inside another write.
    #[track_caller]
    pub fn write<R: Send + 'static>(
        &self,
        work: impl FnOnce(&Transaction) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        if ON_WRITER.get() {
            bail!("a mail database write inside another");
        }
        let (answer, answered) = mpsc::channel();
        // Taken back while it waits its turn once the caller is given up on for good
        // (`quota::unless`: a check nobody waits for any more), so a jammed writer is not
        // also kept busy with work nobody wants. Once begun it is waited for: nothing is
        // half done, and nothing written after the caller was told it was not.
        let turn = Arc::new(AtomicU8::new(WAITING));
        let taken = turn.clone();
        self.hand_over(Box::new(move |connection| {
            if taken
                .compare_exchange(WAITING, BEGUN, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                answer.send(in_transaction(connection, work)).ok();
            }
        }));
        loop {
            match answered.recv_timeout(GIVE_UP_EVERY) {
                Ok(answer) => return answer,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(anyhow!("the mail database is closed"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if crate::quota::stopped()
                        && turn
                            .compare_exchange(
                                WAITING,
                                TAKEN_BACK,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            )
                            .is_ok()
                    {
                        return Err(crate::quota::Held.into());
                    }
                }
            }
        }
    }

    /// Hands `work` to the writer and returns at once. A failure is reported (without its
    /// data) and rolled back.
    #[track_caller]
    pub fn write_soon(&self, work: impl FnOnce(&Transaction) -> Result<()> + Send + 'static) {
        self.hand_over(Box::new(move |connection| {
            if let Err(error) = in_transaction(connection, work) {
                say_failed(&error);
            }
        }));
    }

    /// Runs `look` on a read connection, after the writes handed over before. Blocking.
    pub fn read<R>(&self, look: impl FnOnce(&Connection) -> Result<R>) -> Result<R> {
        self.read_after_writes(true, look)
    }

    /// `read`, but `after_writes` false reads what the database has now, without waiting
    /// for the writes handed over before: for a shortcut, which must never wait behind the
    /// fill's writes. Blocking.
    fn read_after_writes<R>(
        &self,
        after_writes: bool,
        look: impl FnOnce(&Connection) -> Result<R>,
    ) -> Result<R> {
        if self.closed.load(Ordering::SeqCst) {
            bail!("the mail database is closed");
        }
        if after_writes && !ON_WRITER.get() {
            let asked = locked(&self.tickets.counts).0;
            if !self.tickets.wait_for(asked, READ_WAIT) {
                let waiting = {
                    let counts = locked(&self.tickets.counts);
                    counts.0.saturating_sub(counts.1)
                };
                let running = match *locked(&self.tickets.running) {
                    Some((from, since)) => format!(
                        "a write from {} running for {} s",
                        handed_from(from),
                        since.elapsed().as_secs()
                    ),
                    None => "no write running".into(),
                };
                eprintln!(
                    "nimbra: read the mail database before the writer got to it ({running}, {waiting} writes waiting)"
                );
            }
        }
        let connection = locked(&self.readers).pop();
        let connection = match connection {
            Some(connection) => connection,
            None => connect(&self.path, &self.key, false)?,
        };
        let answer = look(&connection);
        self.used.store(true, Ordering::SeqCst);
        let mut readers = locked(&self.readers);
        if readers.len() < READERS {
            readers.push(connection);
        }
        answer
    }

    /// Waits until every write handed over so far is done, or `deadline` (quitting).
    pub fn flush(&self, deadline: Instant) -> bool {
        let asked = locked(&self.tickets.counts).0;
        self.tickets
            .wait_for(asked, deadline.saturating_duration_since(Instant::now()))
    }

    /// Closes it: nothing more is written or read, and it returns once the writes handed
    /// over are done and the connections are closed. Signing out closes it before the
    /// files are removed. Blocking (disk).
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        locked(&self.readers).clear();
        locked(&OPEN).remove(&self.path);
        self.stop_writer();
    }

    /// Ends the writer's queue and waits for the writer to finish it and close its
    /// connection (not from the writer itself, which cannot wait for itself).
    fn stop_writer(&self) {
        locked(&self.jobs).take();
        let writer = locked(&self.writer).take();
        if let Some(writer) = writer
            && writer.thread().id() != std::thread::current().id()
        {
            // A write that panicked was caught on the writer, so this only fails if the
            // connection's close did; there is nothing left to do about it here.
            let _ = writer.join();
        }
    }

    /// Forgets every thread kept (Settings › clear kept mail), after the writes handed over
    /// before, and gives the space back: the file is rebuilt at its new size and the
    /// write-ahead log emptied, so a clear frees what it says. The database, its key and its
    /// window stay.
    pub fn clear_soon(&self) {
        self.hand_over(Box::new(|connection| {
            let cleared = in_transaction(connection, |tx| {
                tx.execute_batch(
                    "DELETE FROM search; DELETE FROM members; DELETE FROM contents;
                     DELETE FROM threads; DELETE FROM mailboxes; DELETE FROM listed;
                     DELETE FROM state WHERE key NOT IN ('imported', 'window', 'fill_bytes');",
                )?;
                Ok(())
            });
            if let Err(error) = cleared {
                eprintln!(
                    "nimbra: clearing the mail database failed: {}",
                    error.root_cause()
                );
                return;
            }
            // Outside a transaction, which VACUUM cannot run in. A reader still holding the
            // log only keeps the checkpoint from emptying it this time.
            if let Err(error) = compact(connection) {
                eprintln!("nimbra: compacting the mail database failed: {error}");
            }
        }));
    }

    /// What the database keeps: its threads, their messages, and the oldest thread's
    /// time. Blocking (disk).
    pub fn kept(&self) -> Result<KeptMail> {
        let kind = rows_of(false);
        self.read(|db| {
            let (threads, messages, oldest_ms) = db.query_row(
                &format!(
                    "SELECT count(*), coalesce(sum(message_count), 0), min(timestamp_ms)
                     FROM threads WHERE {kind}"
                ),
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                    ))
                },
            )?;
            Ok(KeptMail {
                threads: threads.max(0) as u64,
                messages: messages.max(0) as u64,
                oldest_ms,
            })
        })
    }

    // ------------------------------------------------------------ state

    /// An account-wide value kept as JSON. Blocking (disk).
    pub fn value<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let key = key.to_string();
        self.read(move |db| get_value(db, &key))
    }

    /// Where the change feed was last read. Blocking (disk).
    pub fn history(&self) -> Result<Option<String>> {
        self.value(HISTORY)
    }

    /// Keeps whether threads have files attached and invitations (`Summary::has_attachments`,
    /// `Summary::has_invite`), as `attachment_flags` found, for those the store keeps; the
    /// others, and what was not found, are left alone. Blocking (disk).
    pub fn keep_attachment_flags(&self, flags: Vec<(String, mail::Attached)>) -> Result<()> {
        if flags.is_empty() {
            return Ok(());
        }
        self.write(move |tx| {
            let mut statement = tx.prepare_cached(
                "UPDATE threads SET attachments = coalesce(?2, attachments),
                   invite = coalesce(?3, invite) WHERE id = ?1",
            )?;
            for (id, found) in &flags {
                statement.execute(params![id, found.files, found.invite])?;
            }
            Ok(())
        })
    }

    // ------------------------------------------------------------ reading

    /// A page of a kept mailbox from the store alone (never the network): up to `count`
    /// rows older than `cursor` (from the newest without one), and not past what the store
    /// is known to have all of. Empty for a mailbox that is not kept. The rows come without
    /// their messages (`Row::loaded` is false), kept or not: reading those takes far longer
    /// than reading the rows, and `thread_listed` has them once a row is opened. Blocking
    /// (disk).
    pub fn page(
        &self,
        view: View,
        label_id: Option<&str>,
        cursor: Option<&str>,
        count: usize,
    ) -> Result<StoredPage> {
        self.page_of(view, label_id, cursor, count, false)
    }

    /// `page`, of the mailbox's messages listed one by one (`stored_messages_name`) with
    /// `messages`, else of its conversations. Blocking (disk).
    pub fn page_of(
        &self,
        view: View,
        label_id: Option<&str>,
        cursor: Option<&str>,
        count: usize,
        messages: bool,
    ) -> Result<StoredPage> {
        let Some(name) = stored_name_of(view, label_id, messages) else {
            return Ok(StoredPage::default());
        };
        let after = match cursor {
            // Past the window: the server's alone (`page`).
            Some(cursor) if cursor.starts_with(PAST_WINDOW) => {
                return Ok(StoredPage {
                    at_edge: true,
                    ..Default::default()
                });
            }
            Some(cursor) => Some(Cursor::parse(cursor)?),
            None => None,
        };
        let shared = self.shared_label(view, label_id);
        let read =
            |name: String| self.read(move |db| stored_page(db, &name, view, after, count, shared));
        let stored = read(name.clone())?;
        // Only a mailbox that can be adopted takes a write (Trash, Spam, Sent and Drafts
        // are opened often and never are). Its threads are picked on a reader first, so
        // the write holds the writer only to add them: on a busy computer a long write
        // keeps every other one waiting, and the lists with them.
        if after.is_none()
            && stored.rows.is_empty()
            && stored.at_edge
            && in_all_mail(view)
            && !names_recipient(view)
        {
            let picked = self.read(|db| adoption(db, &name, view, label_id, shared))?;
            if let Some(picked) = picked {
                let label = label_id.map(String::from);
                let named = name.clone();
                if self
                    .write(move |tx| adopt(tx, &named, view, label.as_deref(), shared, picked))?
                {
                    return read(name);
                }
            }
        }
        Ok(stored)
    }

    /// Whether a label is a shared mailbox's folder (`mail::Label::shared`), as the
    /// account's labels kept beside the database say; `None` when they do not know it, and
    /// for any other mailbox. Blocking (disk).
    fn shared_label(&self, view: View, label_id: Option<&str>) -> Option<bool> {
        if !matches!(view, View::Label(_)) {
            return None;
        }
        let meta: listing::Meta = self.records.as_ref()?.load(listing::META)?;
        let label = meta
            .labels
            .iter()
            .find(|l| Some(l.id.as_str()) == label_id)?;
        Some(label.shared.is_some())
    }

    /// The kept thread that holds the email with this Message-ID (`links`): its id, a
    /// thread's even when the email was kept as a row of its own (`mail::thread_of_row`),
    /// the newest when several have it. `None` when no kept row or contents name it, or it
    /// is not a Message-ID. Blocking (disk), never the network.
    pub fn find_message(&self, message_id: &str) -> Result<Option<String>> {
        let Some(id) = mail::normal_message_id(message_id) else {
            return Ok(None);
        };
        let found: Option<String> = self.read(move |db| {
            Ok(db
                .prepare_cached(
                    "SELECT t.id FROM message_ids m JOIN threads t ON t.rowid = m.thread
                     WHERE m.message_id = ?1 ORDER BY t.timestamp_ms DESC LIMIT 1",
                )?
                .query_row(params![id], |row| row.get(0))
                .optional()?)
        })?;
        Ok(found.map(|row| mail::thread_of_row(&row).to_string()))
    }

    /// A thread as kept: its row, with its messages when they are kept and still current.
    /// Blocking (disk).
    pub fn thread(&self, thread_id: &str) -> Result<Option<Row>> {
        self.thread_in(thread_id, None)
    }

    /// `thread` of a listed row, showing what that row shows of it: in Trash or Spam only its
    /// messages there (`Row::place`). `None` for a row with no thread. Blocking (disk).
    pub fn thread_listed(&self, row: &Row) -> Result<Option<Row>> {
        let Some(id) = row.id.as_deref() else {
            return Ok(None);
        };
        let view = match row.listed_in {
            Some(mail::Bin::Trash) => View::Trash,
            Some(mail::Bin::Spam) => View::Spam,
            None => View::Inbox,
        };
        self.thread_in(id, Some(view))
    }

    fn thread_in(&self, thread_id: &str, view: Option<View>) -> Result<Option<Row>> {
        let id = thread_id.to_string();
        self.read(move |db| {
            let mut statement = db.prepare_cached(&format!(
                "SELECT {COLUMNS} FROM threads t LEFT JOIN contents c ON c.thread = t.rowid
                 WHERE t.id = ?1"
            ))?;
            Ok(statement
                .query_row(params![id], |row| read_row(row, false, view))
                .optional()?
                .map(|(_, row)| row))
        })
    }

    /// The kept threads a search surely finds (`Query::matches`), newest first: its words
    /// from the index (in the subject, the people or the text, any case and accents, words
    /// starting so), the rest from each row. `label` is the id of a label (`in:`) by its
    /// name. Nothing when the kept mail cannot answer it (`can_search`), and never a shared
    /// mailbox's (`mail::SHARED`), as no search on the server finds it. Blocking (disk).
    pub fn search(
        &self,
        query: &Query,
        count: usize,
        label: impl Fn(&str) -> Option<String>,
    ) -> Result<Vec<Row>> {
        self.search_rows(query, count, label, false)
    }

    /// `search` of the messages kept one by one (`mail::message_row_id`), for a list of
    /// messages (conversations off): each message the search surely finds, newest first,
    /// never a conversation. Only messages listed before are kept so. Blocking (disk).
    pub fn search_messages(
        &self,
        query: &Query,
        count: usize,
        label: impl Fn(&str) -> Option<String>,
    ) -> Result<Vec<Row>> {
        self.search_rows(query, count, label, true)
    }

    /// `search` of the conversations, or of the `messages` kept one by one.
    fn search_rows(
        &self,
        query: &Query,
        count: usize,
        label: impl Fn(&str) -> Option<String>,
        messages: bool,
    ) -> Result<Vec<Row>> {
        let Some((matching, rest)) = fts_query(query) else {
            return Ok(Vec::new());
        };
        // More than asked for when each row is still to be settled: some may not be found
        // in the end.
        let asked = if rest.is_empty() {
            count
        } else {
            count.saturating_mul(4)
        };
        let rows = self.read(move |db| {
            let mut statement = db.prepare_cached(&search_sql(messages))?;
            let rows = statement
                .query_map(params![matching, asked as i64, mail::SHARED], |row| {
                    read_row(row, false, None)
                })?
                .map(|row| row.map(|(_, row)| row))
                .collect::<rusqlite::Result<Vec<Row>>>()?;
            Ok(rows)
        })?;
        let today = crate::query::today();
        Ok(rows
            .into_iter()
            .filter(|row| {
                rest.is_empty()
                    || rest.matches(row, &crate::query::haystack(row), today, &label) == Some(true)
            })
            .take(count)
            .collect())
    }

    /// How many threads are kept, and how many with their messages. Blocking (disk).
    pub fn counts(&self) -> Result<(u64, u64)> {
        let kind = rows_of(false);
        self.read(|db| {
            let threads: i64 = db.query_row(
                &format!("SELECT count(*) FROM threads WHERE {kind}"),
                [],
                |r| r.get(0),
            )?;
            let contents: i64 = db.query_row(
                &format!(
                    "SELECT count(*) FROM contents c JOIN threads t ON t.rowid = c.thread
                     WHERE {kind}"
                ),
                [],
                |r| r.get(0),
            )?;
            Ok((threads as u64, contents as u64))
        })
    }

    // ------------------------------------------------------------ writing

    /// Keeps a thread's messages (oldest first, as `Provider::thread` gives them) with its
    /// row, so it opens at once, also offline. False when the store has no row for it.
    /// Blocking (disk).
    pub fn keep_thread(&self, thread_id: &str, messages: Vec<mail::Message>) -> Result<bool> {
        let Some(mut row) = self.thread(thread_id)? else {
            return Ok(false);
        };
        row.fill(messages);
        self.keep_content(&row)
    }

    /// Keeps the messages of a row that has them (`Row::loaded`), as an app holds it.
    /// False when it has none or the store has no row for it. Blocking (disk).
    pub fn keep_content(&self, row: &Row) -> Result<bool> {
        let (Some(id), true) = (row.id.clone(), row.loaded) else {
            return Ok(false);
        };
        let content = Content::of(row);
        let html = row.html.clone();
        self.write(move |tx| put_content(tx, &id, &content, html.as_deref()))
    }

    /// `keep_content` without waiting, after what was handed to the writer before. For the
    /// main thread.
    pub fn keep_content_soon(&self, row: Row) {
        let (Some(id), true) = (row.id.clone(), row.loaded) else {
            return;
        };
        let content = Content::of(&row);
        self.write_soon(move |tx| {
            put_content(tx, &id, &content, row.html.as_deref())?;
            Ok(())
        });
    }

    /// `relabel` without waiting: changes land in the order they were handed over (star
    /// then unstar, archive then undo). Those of a selection, handed over one after the
    /// other, are written together. A failure is reported as `write_soon`'s is, and undoes
    /// that change alone. For the main thread.
    pub fn relabel_soon(&self, thread_id: &str, add: Vec<String>, remove: Vec<String>) {
        self.queue(Job::Relabel(Relabel {
            id: thread_id.to_string(),
            add,
            remove,
        }));
    }

    /// Adds and takes off labels of a kept thread, as a change the app just asked the
    /// server for, so every kept mailbox shows it at once (the change feed confirms it
    /// later). Unknown threads are left alone. Blocking (disk).
    pub fn relabel(&self, thread_id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        let id = thread_id.to_string();
        let add: Vec<String> = add.iter().map(|l| l.to_string()).collect();
        let remove: Vec<String> = remove.iter().map(|l| l.to_string()).collect();
        self.write(move |tx| relabel_in(tx, &id, &add, &remove))
    }

    /// Takes every list of messages one by one (`stored_messages_name`) and every message
    /// row out of the store, for when the user goes back to conversations: syncs no longer
    /// read messages for them. Listing messages again starts them afresh. Blocking (disk).
    pub fn forget_messages(&self) -> Result<()> {
        self.write(forget_messages_in)
    }

    /// Takes a thread out of the store (deleted for good). Blocking (disk).
    pub fn forget_thread(&self, thread_id: &str) -> Result<()> {
        let id = thread_id.to_string();
        self.write(move |tx| delete_thread(tx, &id))
    }

    /// What the background fill downloaded (`Provider::downloaded`), in bytes by hour
    /// (hours since 1970), for its daily budget (`Pace::daily_bytes`). Kept through a clear,
    /// so mail downloaded again counts too. Blocking (disk).
    pub(crate) fn fill_bytes(&self) -> Result<Vec<(u64, u64)>> {
        self.read(|db| Ok(get_value(db, FILL_BYTES)?.unwrap_or_default()))
    }

    /// Keeps what the background fill downloaded (`fill_bytes`). Blocking (disk).
    pub(crate) fn set_fill_bytes(&self, by_hour: Vec<(u64, u64)>) -> Result<()> {
        self.write(move |tx| set_value(tx, FILL_BYTES, &by_hour))
    }

    /// How long mail is kept on the device (the setting "Keep mail on this Mac for").
    /// Blocking (disk).
    pub fn window(&self) -> Result<Window> {
        self.read(window_of)
    }

    /// Changes how long mail is kept. Shorter: what is older goes at once (`prune`).
    /// Longer: the background fill goes further back. Blocking (disk).
    pub fn set_window(&self, window: Window) -> Result<()> {
        let now = now_ms();
        let before = self.read(|db| Ok(window_of(db)?.cutoff_ms(now)))?;
        self.write(move |tx| set_value(tx, WINDOW, &window))?;
        self.prune()?;
        // Shorter: the space of what went is given back, as a clear gives it.
        if window
            .cutoff_ms(now)
            .is_some_and(|cutoff| before.is_none_or(|before| cutoff > before))
        {
            self.hand_over(Box::new(|connection| {
                if let Err(error) = compact(connection) {
                    eprintln!("nimbra: compacting the mail database failed: {error}");
                }
            }));
        }
        Ok(())
    }

    /// Keeps the store within its window: threads whose latest message is older go
    /// (their rows, messages and search entries; drafts stay). Inside it, everything is
    /// kept, however much: the window is how much room the mail takes. Blocking (disk).
    pub fn prune(&self) -> Result<()> {
        self.write(move |tx| {
            if let Some(cutoff) = window_of(tx)?.cutoff_ms(now_ms()) {
                prune_window(tx, cutoff)?;
            }
            prune_listed(tx)
        })
    }
}

/// The state key of the window.
const WINDOW: &str = "window";
/// The state key of what the fill downloaded (`MailStore::fill_bytes`).
const FILL_BYTES: &str = "fill_bytes";
/// A cursor past the window: the server's page token after it (`page`).
pub(crate) const PAST_WINDOW: &str = "past:";
/// Drafts are kept whatever their age.
const NOT_A_DRAFT: &str = "labels NOT LIKE '%\"DRAFT\"%'";
/// `NOT_A_DRAFT` for a listed row, whose labels are inside its JSON.
const NOT_A_DRAFT_ROW: &str = "row NOT LIKE '%\"DRAFT\"%'";

fn window_of(db: &Connection) -> Result<Window> {
    Ok(get_value(db, WINDOW)?.unwrap_or_default())
}

/// The oldest a thread kept may be (its latest message), `None` for any.
fn cutoff_of(db: &Connection) -> Result<Option<i64>> {
    Ok(window_of(db)?.cutoff_ms(now_ms()))
}

/// Whether a thread is kept: its latest message inside the window, or a draft.
fn in_window(summary: &Summary, cutoff: Option<i64>) -> bool {
    cutoff.is_none_or(|cutoff| summary.timestamp_ms >= cutoff)
        || summary.labels.iter().any(|l| l == "DRAFT")
}

fn prune_window(tx: &Transaction, cutoff: i64) -> Result<()> {
    tx.execute(
        &format!("DELETE FROM listed WHERE timestamp_ms < ?1 AND {NOT_A_DRAFT_ROW}"),
        params![cutoff],
    )?;
    tx.execute(
        &format!(
            "DELETE FROM search WHERE rowid IN
             (SELECT rowid FROM threads WHERE timestamp_ms < ?1 AND {NOT_A_DRAFT})"
        ),
        params![cutoff],
    )?;
    tx.execute(
        &format!("DELETE FROM threads WHERE timestamp_ms < ?1 AND {NOT_A_DRAFT}"),
        params![cutoff],
    )?;
    // Each mailbox that had more than the window now has it down to the window; where
    // the server's page past it starts is found again from the top (`network::extend`).
    // One the store has all of, inside the window, stays whole (`past_window_in`).
    tx.execute(
        "UPDATE mailboxes SET edge_ms = ?1, edge_id = ?2, next_page = NULL, complete = 0,
         at_window = 1
         WHERE view <> ?3 AND edge_ms < ?1",
        params![cutoff, i64::MIN, View::Drafts.number() as i64],
    )?;
    Ok(())
}

/// A row older than the window, so not kept, now in kept mailboxes (the feed named it):
/// each that the store had all of has it only down to the window from now on, as the
/// prune leaves one (`prune_window`), so paging past its rows finds that row on the server.
fn past_window_in(
    tx: &Transaction,
    summary: &Summary,
    all: &[Mailbox],
    cutoff: Option<i64>,
) -> Result<()> {
    let Some(cutoff) = cutoff else {
        return Ok(());
    };
    let edge = Cursor {
        timestamp_ms: cutoff,
        thread: i64::MIN,
    };
    for kept in all.iter().filter(|m| m.complete && m.takes(summary)) {
        set_edge(tx, &kept.name, Some(edge), None, false, true)?;
    }
    Ok(())
}

fn relabel_in(tx: &Transaction, id: &str, add: &[String], remove: &[String]) -> Result<()> {
    let Some(mut kept) = stored_thread(tx, id)? else {
        return Ok(());
    };
    let summary = &mut kept.summary;
    let edit = |labels: &mut Vec<String>| {
        labels.retain(|l| !remove.contains(l));
        for label in add {
            if !labels.contains(label) {
                labels.push(label.clone());
            }
        }
    };
    edit(&mut summary.labels);
    summary.message_labels.iter_mut().for_each(edit);
    summary.unread = summary.labels.iter().any(|l| l == "UNREAD");
    summary.starred = summary.labels.iter().any(|l| l == "STARRED");
    let rowid = put_thread(tx, &kept.summary, None)?;
    place(tx, rowid, &kept.summary, &mailboxes(tx)?)?;
    // A change to a conversation is one to each of its messages (the feed confirms it).
    if !mail::is_message_row(id) {
        for message in messages_of(tx, id)? {
            relabel_in(tx, &message, add, remove)?;
        }
    }
    Ok(())
}

/// The label changes that go in one transaction: `first`, and those waiting right behind
/// it, `RELABELS_TOGETHER` at most. Never one behind another write, so all land in the
/// order they were handed over; that write, taken off the queue to look, is the second.
fn waiting_with(first: Relabel, jobs: &mpsc::Receiver<Queued>) -> (Vec<Relabel>, Option<Queued>) {
    let mut relabels = vec![first];
    while relabels.len() < RELABELS_TOGETHER {
        match jobs.try_recv() {
            Ok((Job::Relabel(relabel), _)) => relabels.push(relabel),
            Ok(other) => return (relabels, Some(other)),
            Err(_) => break,
        }
    }
    (relabels, None)
}

/// Makes these label changes, in order, in one transaction. When anything in it fails, all
/// of it is rolled back and each is made again in a transaction of its own, so the one that
/// fails is the only one lost.
fn relabel_together(connection: &mut Connection, relabels: &[Relabel]) {
    // `None` when it panicked, which must not take the writes after it down too.
    let mut make = |relabels: &[Relabel]| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            in_transaction(connection, |tx| {
                relabels
                    .iter()
                    .try_for_each(|r| relabel_in(tx, &r.id, &r.add, &r.remove))
            })
        }))
        .ok()
    };
    if relabels.len() > 1 && matches!(make(relabels), Some(Ok(()))) {
        return;
    }
    for relabel in relabels {
        if let Some(Err(error)) = make(std::slice::from_ref(relabel)) {
            say_failed(&error);
        }
    }
}

/// Says in the log that a write nobody waits for failed, without its data.
fn say_failed(error: &anyhow::Error) {
    eprintln!(
        "nimbra: a mail database write failed: {}",
        error.root_cause()
    );
}

/// Signing out: closes the mail database in a record store's folder, if it is open,
/// before `store::wipe` removes the folder.
pub(crate) fn close_in(store_dir: &Path) {
    let path = store_dir.join(FOLDER).join(FILE);
    let open = locked(&OPEN).get(&path).and_then(Weak::upgrade);
    if let Some(db) = open {
        db.close();
    }
}

/// Forgets the mail kept in the account's database (Settings › clear kept mail), without
/// waiting: through its writer when it is open, else by removing its files. Its key stays.
pub fn clear(store: &Store) {
    let path = store.dir().join(FOLDER).join(FILE);
    let open = locked(&OPEN).get(&path).and_then(Weak::upgrade);
    match open {
        Some(db) => db.clear_soon(),
        None => remove_files(&path),
    }
}

// ---------------------------------------------------------------- connections

/// Lets the connections' page caches go once the database has been quiet (`QUIET`): they
/// fill to SQLite's 2 MB each while mail syncs and is read, and would hold it from then on.
fn release_memory(writer: &Connection, readers: &Mutex<Vec<Connection>>) {
    let _ = writer.release_memory();
    for reader in locked(readers).iter() {
        let _ = reader.release_memory();
    }
}

fn connect(path: &Path, key: &DbKey, writer: bool) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    // Before SQLCipher first calls into OpenSSL (on Linux, the libcrypto it shares with
    // S/MIME): initialized without OpenSSL's cleanup at exit, which frees its locks while
    // the writer threads may still be committing, and a commit then crashes the process
    // as it ends.
    openssl::init();
    let connection =
        Connection::open_with_flags(path, flags).context("opening the mail database")?;
    // Before the first read: a file another connection holds for a moment is waited for,
    // not taken for one that does not open.
    connection.busy_timeout(Duration::from_secs(5))?;
    let hex: String = key.bytes().iter().map(|b| format!("{b:02x}")).collect();
    // A raw key: hex digits only, so nothing can be spliced in.
    connection
        .execute_batch(&format!("PRAGMA key = \"x'{hex}'\";"))
        .context("keying the mail database")?;
    drop(hex);
    // Fails here when the key is not this file's.
    connection
        .query_row("SELECT count(*) FROM sqlite_master", [], |r| {
            r.get::<_, i64>(0)
        })
        .context("reading the mail database")?;
    connection.execute_batch(
        "PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY; PRAGMA synchronous = NORMAL;",
    )?;
    if writer {
        connection.pragma_update(None, "journal_mode", "WAL")?;
    } else {
        connection.pragma_update(None, "query_only", true)?;
    }
    Ok(connection)
}

/// Rebuilds the file without its free pages, then folds the write-ahead log in and
/// truncates it.
fn compact(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch("VACUUM;")?;
    connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
}

fn in_transaction<R>(
    connection: &mut Connection,
    work: impl FnOnce(&Transaction) -> Result<R>,
) -> Result<R> {
    let tx = connection.transaction()?;
    let answer = work(&tx)?;
    tx.commit()?;
    Ok(answer)
}

fn files_of(path: &Path) -> Vec<PathBuf> {
    let mut files = vec![path.to_path_buf()];
    for suffix in ["-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        files.push(PathBuf::from(name));
    }
    files
}

/// Whether opening failed because the file is not this key's database, or is damaged:
/// what SQLCipher says (`NotADatabase`) when the key is wrong, and SQLite for a file
/// that is not a database or is corrupt. Never for a busy or locked file, or a disk error.
fn unreadable(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(failure, _))
                if matches!(
                    failure.code,
                    rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
                )
        )
    })
}

fn remove_files(path: &Path) {
    for file in files_of(path) {
        let _ = std::fs::remove_file(file);
    }
}

#[cfg(unix)]
fn restrict(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn restrict(_path: &Path, _mode: u32) {}

fn migrate(connection: &mut Connection) -> Result<()> {
    let version: i32 = connection.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version == SCHEMA {
        return Ok(());
    }
    if version > SCHEMA {
        bail!("the mail database is from a newer Nimbra");
    }
    let tx = connection.transaction()?;
    if version == 1 {
        // Rows kept before `authenticity` was read: Unknown (NULL) until listed again. Their
        // brand domain was read from whichever `Authentication-Results` came first, which a
        // sender can write on IMAP: it goes too. Without the feed's point, the next sync
        // lists every kept mailbox's first page afresh, and the rest is checked as it is
        // paged (as when the feed expires), so nothing kept is lost.
        tx.execute_batch(
            "ALTER TABLE threads ADD COLUMN authenticity TEXT;
             UPDATE threads SET brand_domain = NULL;",
        )?;
        tx.execute("DELETE FROM state WHERE key = ?1", params![HISTORY])?;
        tx.pragma_update(None, "user_version", SCHEMA)?;
        tx.commit()?;
        return Ok(());
    }
    tx.execute_batch(
        "CREATE TABLE threads (
           rowid INTEGER PRIMARY KEY,
           id TEXT NOT NULL UNIQUE,
           history TEXT,
           sender TEXT NOT NULL,
           sender_address TEXT NOT NULL,
           brand_domain TEXT,
           authenticity TEXT,
           attachments INTEGER,
           invite INTEGER,
           recipient TEXT,
           recipient_address TEXT,
           subject TEXT NOT NULL,
           snippet TEXT NOT NULL,
           timestamp_ms INTEGER NOT NULL,
           message_count INTEGER NOT NULL,
           unread INTEGER NOT NULL,
           starred INTEGER NOT NULL,
           labels TEXT NOT NULL,
           message_labels TEXT NOT NULL,
           senders TEXT NOT NULL,
           fetched_ms INTEGER NOT NULL
         );
         CREATE INDEX threads_time ON threads (timestamp_ms DESC);
         CREATE TABLE members (
           mailbox TEXT NOT NULL,
           thread INTEGER NOT NULL REFERENCES threads (rowid) ON DELETE CASCADE,
           timestamp_ms INTEGER NOT NULL,
           PRIMARY KEY (mailbox, thread)
         ) WITHOUT ROWID;
         CREATE INDEX members_order ON members (mailbox, timestamp_ms DESC, thread DESC);
         CREATE INDEX members_thread ON members (thread);
         CREATE TABLE mailboxes (
           name TEXT PRIMARY KEY,
           view INTEGER NOT NULL,
           label_id TEXT,
           edge_ms INTEGER,
           edge_id INTEGER,
           next_page TEXT,
           complete INTEGER NOT NULL DEFAULT 0,
           stale INTEGER NOT NULL DEFAULT 0,
           at_window INTEGER NOT NULL DEFAULT 0,
           listed_ms INTEGER NOT NULL
         );
         CREATE TABLE contents (
           thread INTEGER PRIMARY KEY REFERENCES threads (rowid) ON DELETE CASCADE,
           snippet TEXT NOT NULL,
           message_count INTEGER NOT NULL,
           data BLOB NOT NULL,
           html TEXT,
           bytes INTEGER NOT NULL,
           opened_ms INTEGER NOT NULL
         );
         CREATE INDEX contents_opened ON contents (opened_ms);
         CREATE VIRTUAL TABLE search USING fts5 (
           subject, people, body,
           content = '', contentless_delete = 1,
           tokenize = 'unicode61 remove_diacritics 2'
         );
         CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    tx.pragma_update(None, "user_version", SCHEMA)?;
    tx.commit()?;
    Ok(())
}

/// The state key set once `leave_spam_and_trash` ran (`tidy`).
const LEFT_SPAM_AND_TRASH: &str = "left_spam_and_trash";

/// Fixes, once, what earlier versions kept wrongly. A flag in `state` rather than a schema
/// version, so a database tidied this way still opens in those versions.
fn tidy(connection: &mut Connection) -> Result<()> {
    keep_columns(connection)?;
    keep_decrypted(connection)?;
    keep_listed(connection)?;
    keep_message_ids(connection)?;
    forget_misnamed(connection)?;
    if get_value::<bool>(connection, LEFT_SPAM_AND_TRASH)?.is_some() {
        return Ok(());
    }
    let tx = connection.transaction()?;
    leave_spam_and_trash(&tx)?;
    set_value(&tx, LEFT_SPAM_AND_TRASH, &true)?;
    tx.commit()?;
    Ok(())
}

/// Takes out the kept labels with a long id still kept under its old record
/// (`listing::old_record`): named by the start of their id alone, labels whose ids began
/// alike (an IMAP shared mailbox's folders) shared one and showed each other's mail. Each
/// is listed afresh under its own. Every other mailbox is left as it is.
fn forget_misnamed(connection: &mut Connection) -> Result<()> {
    let misnamed: Vec<String> = mailboxes(connection)?
        .into_iter()
        .filter(|m| {
            // A list of messages is named so after `MESSAGES`.
            let name = m.name.strip_prefix(MESSAGES).unwrap_or(&m.name);
            matches!(m.view, View::Label(_))
                && m.label_id
                    .as_deref()
                    .and_then(listing::old_record)
                    .is_some_and(|old| name == old)
        })
        .map(|m| m.name)
        .collect();
    if misnamed.is_empty() {
        return Ok(());
    }
    let tx = connection.transaction()?;
    for name in misnamed {
        tx.execute("DELETE FROM members WHERE mailbox = ?1", params![name])?;
        tx.execute("DELETE FROM mailboxes WHERE name = ?1", params![name])?;
    }
    tx.commit()?;
    Ok(())
}

/// Adds to a database made before them, once, the `threads` columns that came later:
/// `attachments` and `invite` (`Summary::has_attachments`, `Summary::has_invite`: 1, 0, or
/// NULL when not known), `message_id` (the latest message's Message-ID, from
/// `Summary::message_ids`, for a link to the row), `people` (`Row::cast`, as JSON) and
/// `decrypted` (`Decrypted`, as JSON).
/// Columns older versions do not name, so the database still opens in them. Rows kept
/// before them are NULL: the flags until an app asks for them (`attachment_flags`), as it
/// does for any row shown that does not know; the Message-ID and people until the row is
/// listed again. What was decrypted is filled in at once (`keep_decrypted`).
fn keep_columns(connection: &mut Connection) -> Result<()> {
    for (column, kind) in [
        ("attachments", "INTEGER"),
        ("invite", "INTEGER"),
        ("message_id", "TEXT"),
        ("people", "TEXT"),
        ("decrypted", "TEXT"),
    ] {
        let has: bool = connection.query_row(
            "SELECT count(*) > 0 FROM pragma_table_info('threads') WHERE name = ?1",
            [column],
            |row| row.get(0),
        )?;
        if !has {
            connection.execute(
                &format!("ALTER TABLE threads ADD COLUMN {column} {kind}"),
                [],
            )?;
        }
    }
    Ok(())
}

fn put_decrypted(tx: &Transaction, rowid: i64, content: &Content) -> Result<()> {
    tx.execute(
        "UPDATE threads SET decrypted = ?2 WHERE rowid = ?1 AND decrypted IS NOT ?2",
        params![rowid, content.decrypted().map(|d| to_json(&d))],
    )?;
    Ok(())
}

/// Adds the `listed` table (`MailStore::listed`) to a database made before it was. A
/// table older versions do not name, so the database still opens in them.
fn keep_listed(connection: &mut Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS listed (
           id TEXT NOT NULL,
           recipient INTEGER NOT NULL,
           version TEXT NOT NULL,
           timestamp_ms INTEGER NOT NULL,
           row TEXT NOT NULL,
           PRIMARY KEY (id, recipient)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS listed_time ON listed (timestamp_ms DESC);",
    )?;
    Ok(())
}

/// The state key marking `message_ids` filled from the contents kept before it was.
const MESSAGE_IDS_FILLED: &str = "message_ids_filled";

/// Adds the `message_ids` table (`MailStore::find_message`): each kept message's
/// Message-ID and the row it is in, filled as rows and contents are kept (`put_message_ids`).
/// A table older versions do not name, so the database still opens in them; its rows go
/// with their thread's. The first time, it is filled from the contents already kept, in
/// SQL (reading them in Rust would hold the opening up on a large store).
fn keep_message_ids(connection: &mut Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS message_ids (
           message_id TEXT NOT NULL,
           thread INTEGER NOT NULL REFERENCES threads (rowid) ON DELETE CASCADE,
           PRIMARY KEY (message_id, thread)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS message_ids_thread ON message_ids (thread);",
    )?;
    // Each message's header in the kept contents (`Content`): the latest's, the earlier
    // ones' and those set aside. Only what reads as a Message-ID (in angle brackets, no
    // space), trimmed as `mail::normal_message_id` keeps them.
    once(
        connection,
        MESSAGE_IDS_FILLED,
        "INSERT OR IGNORE INTO message_ids (message_id, thread)
         SELECT id, thread FROM (
           SELECT trim(json_extract(CAST(data AS TEXT), '$.header.message_id')) AS id,
             thread FROM contents WHERE json_valid(CAST(data AS TEXT))
           UNION ALL
           SELECT trim(json_extract(e.value, '$.header.message_id')), c.thread
             FROM contents c, json_each(CAST(c.data AS TEXT), '$.earlier') e
             WHERE json_valid(CAST(c.data AS TEXT))
           UNION ALL
           SELECT trim(json_extract(e.value, '$.header.message_id')), c.thread
             FROM contents c, json_each(CAST(c.data AS TEXT), '$.aside') e
             WHERE json_valid(CAST(c.data AS TEXT))
         )
         WHERE id LIKE '<%>' AND length(id) BETWEEN 3 AND 998 AND instr(id, ' ') = 0
           AND instr(substr(id, 2, length(id) - 2), '<') = 0
           AND instr(substr(id, 2, length(id) - 2), '>') = 0",
    )
}

/// Keeps `ids` (Message-IDs, put in `mail::normal_message_id`'s form here) as the
/// messages of row `rowid`. Ids kept before stay: a row written again with fewer (from a
/// cache that kept none) loses none, and a thread that goes takes its ids with it.
fn put_message_ids<'a>(
    tx: &Transaction,
    rowid: i64,
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let mut insert = tx
        .prepare_cached("INSERT OR IGNORE INTO message_ids (message_id, thread) VALUES (?1, ?2)")?;
    for id in ids.into_iter().filter_map(mail::normal_message_id) {
        insert.execute(params![id, rowid])?;
    }
    Ok(())
}

/// Takes out of every mailbox but Spam and Trash the threads listed there only by a
/// message in one of those two (as versions before kept them: a draft moved to Trash
/// stayed in Drafts, where Gmail no longer lists it). Their rows stay, for Trash or Spam.
fn leave_spam_and_trash(tx: &Transaction) -> Result<()> {
    for kept in mailboxes(tx)? {
        let mut statement = tx.prepare(&format!(
            "SELECT {COLUMNS} FROM members m JOIN threads t ON t.rowid = m.thread
             {NO_CONTENTS} WHERE m.mailbox = ?1"
        ))?;
        let listed = statement
            .query_map(params![kept.name], read_stored)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for thread in listed {
            let labels = &thread.summary.labels;
            let held = kept.view.holds(labels, kept.label_id.as_deref()) == Some(true);
            if held && !kept.takes(&thread.summary) {
                tx.execute(
                    "DELETE FROM members WHERE mailbox = ?1 AND thread = ?2",
                    params![kept.name, thread.rowid],
                )?;
            }
        }
    }
    Ok(())
}

/// Set once the threads kept under the old HTML limits (2 MB of HTML, 6 MB of embedded
/// images, before 0.1.67) are let go. A mark of its own, as `QUOTES_INDEXED`.
const HTML_LIMITS_RAISED: &str = "html_limits_raised";

/// Lets go, once, of the kept messages that may have been cut by the old HTML limits: a
/// message with no HTML (too large then, or plain text) or with an embedded image left out
/// (a `cid:` link). A kept thread is never fetched again on its own, so without this they
/// would never show as HTML. They are fetched again when opened; their search entries stay
/// until then, as when a thread changes (`put_thread`).
fn refetch_html_cut_by_old_limits(connection: &mut Connection) -> Result<()> {
    // An earlier message's HTML is in `data` (`Earlier::html`).
    once(
        connection,
        HTML_LIMITS_RAISED,
        "DELETE FROM contents
         WHERE html IS NULL OR html LIKE '%cid:%'
            OR CAST(data AS TEXT) LIKE '%\"html\":null%'
            OR CAST(data AS TEXT) LIKE '%cid:%'",
    )
}

/// Set once the threads kept with an S/MIME message read before 0.1.79 are let go: they
/// were kept with its signature as a file and no verdict, or still encrypted, and are read
/// again, opened (`smime`).
const SMIME_READ: &str = "smime_read";

fn refetch_smime(connection: &mut Connection) -> Result<()> {
    once(
        connection,
        SMIME_READ,
        "DELETE FROM contents WHERE CAST(data AS TEXT) LIKE '%pkcs7%'",
    )
}

/// Set once the threads kept with PGP/MIME mail read before OpenPGP was told from S/MIME
/// are let go: a signed one was kept with an S/MIME "Invalid" verdict and its
/// `signature.asc` as a file, an encrypted one as not encrypted. They are read again
/// (`mime::is_openpgp_type`).
const OPENPGP_MISREAD: &str = "refetch_openpgp_misread";

fn refetch_openpgp_misread(connection: &mut Connection) -> Result<()> {
    once(
        connection,
        OPENPGP_MISREAD,
        "DELETE FROM contents
         WHERE CAST(data AS TEXT) LIKE '%pgp-signature%'
            OR CAST(data AS TEXT) LIKE '%pgp-encrypted%'
            OR CAST(data AS TEXT) LIKE '%encrypted.asc%'",
    )
}

/// Set once the threads kept with a signed message read before its signed part stopped
/// naming the sender are let go: one may be kept with a sender its writer made up. They are
/// read again (`protection::layers::spliced`). Signed mail is found by its verdict, and
/// encrypted mail, whose decrypted entity was put under the outer headers the same way, by
/// its `encryption` (`Security`, written only when it is not `None`).
///
/// The limit: an OpenPGP `multipart/signed` message without its signature part was read as
/// ordinary mail and kept with no `Security` at all, so nothing kept marks it, and it is
/// not read again. Only core 0.1.113 and 0.1.114, which read OpenPGP, kept one that way.
const SIGNED_SENDER: &str = "refetch_signed_sender";

fn refetch_signed_sender(connection: &mut Connection) -> Result<()> {
    once(
        connection,
        SIGNED_SENDER,
        "DELETE FROM contents
         WHERE CAST(data AS TEXT) LIKE '%\"verdict\":%'
            OR CAST(data AS TEXT) LIKE '%\"encryption\":%'",
    )
}

/// Set once `threads.decrypted` is filled in from the messages kept before it was: a thread
/// that does not change is never kept again on its own, so a list would show its encrypted
/// message's Subject for good. After those let go of above, which are read again.
const DECRYPTED_KEPT: &str = "decrypted_kept";

fn keep_decrypted(connection: &mut Connection) -> Result<()> {
    if get_value::<i32>(connection, DECRYPTED_KEPT)?.is_some() {
        return Ok(());
    }
    let tx = connection.transaction()?;
    let kept: Vec<(i64, Vec<u8>)> = tx
        .prepare(
            "SELECT t.rowid, c.data FROM contents c JOIN threads t ON t.rowid = c.thread
             WHERE CAST(c.data AS TEXT) LIKE '%\"encryption\":%'
               AND c.snippet = t.snippet AND c.message_count = t.message_count",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (rowid, data) in kept {
        if let Ok(content) = serde_json::from_slice::<Content>(&data) {
            put_decrypted(&tx, rowid, &content)?;
        }
    }
    set_value(&tx, DECRYPTED_KEPT, &1)?;
    tx.commit()?;
    Ok(())
}

/// Runs `sql` the first time a database is opened after `mark` came in, then never again.
fn once(connection: &mut Connection, mark: &str, sql: &str) -> Result<()> {
    let tx = connection.transaction()?;
    let done: Option<String> = tx
        .query_row(
            "SELECT value FROM state WHERE key = ?1",
            params![mark],
            |r| r.get(0),
        )
        .optional()?;
    if done.is_some() {
        return Ok(());
    }
    tx.execute(sql, [])?;
    tx.execute(
        "INSERT INTO state (key, value) VALUES (?1, '1')",
        params![mark],
    )?;
    tx.commit()?;
    Ok(())
}

// ---------------------------------------------------------------- mailboxes

/// The state key of the change feed's point.
const HISTORY: &str = "history";

/// Set once the threads kept before quoted history was indexed (`Content::text_into`) are
/// indexed again. A mark of its own, not a new schema, so older versions still open the
/// store.
const QUOTES_INDEXED: &str = "quotes_indexed";

/// Indexes again, once, the kept threads with Gmail-style quoted history.
fn index_quotes(connection: &mut Connection) -> Result<()> {
    let tx = connection.transaction()?;
    let done: Option<String> = tx
        .query_row(
            "SELECT value FROM state WHERE key = ?1",
            params![QUOTES_INDEXED],
            |r| r.get(0),
        )
        .optional()?;
    if done.is_some() {
        return Ok(());
    }
    let rows: Vec<i64> = tx
        .prepare(
            "SELECT thread FROM contents
             WHERE html LIKE '%gmail_quote%' OR CAST(data AS TEXT) LIKE '%gmail_quote%'",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for rowid in rows {
        index(&tx, rowid)?;
    }
    tx.execute(
        "INSERT INTO state (key, value) VALUES (?1, '1')",
        params![QUOTES_INDEXED],
    )?;
    tx.commit()?;
    Ok(())
}

/// The mailbox a view is kept under, when it is kept: one the change feed can keep up to
/// date (not a search, Snoozed, Reminders or every account's).
pub fn stored_name(view: View, label_id: Option<&str>) -> Option<String> {
    if view.is_every() || matches!(view, View::Search) || !view.syncs(label_id) {
        return None;
    }
    if matches!(view, View::Label(_)) && label_id.is_none() {
        return None;
    }
    Some(listing::record(view, label_id))
}

/// How the mailbox of a view's messages listed one by one is named: before its
/// conversations' name (`stored_messages_name`).
const MESSAGES: &str = "messages/";

/// The kept rows of one kind, in SQL on `threads.id` (as `t`, or alone): message rows
/// (`mail::is_message_row`) with `messages`, else conversations'. A range on the id, from
/// `mail::MESSAGE_ROW`, so the index on `threads.id` answers it without reading every row.
fn rows_of(messages: bool) -> &'static str {
    static KINDS: LazyLock<[String; 2]> = LazyLock::new(|| {
        let (from, to) = (mail::MESSAGE_ROW, past_prefix(mail::MESSAGE_ROW));
        [
            format!("(id < '{from}' OR id >= '{to}')"),
            format!("(id >= '{from}' AND id < '{to}')"),
        ]
    });
    &KINDS[usize::from(messages)]
}

/// What sorts right after every text that starts with `prefix` (ASCII, never empty): those
/// texts are the ones from `prefix` up to it, a range an index answers.
fn past_prefix(prefix: &str) -> String {
    let (head, last) = prefix.split_at(prefix.len() - 1);
    format!("{head}{}", char::from(last.as_bytes()[0] + 1))
}

/// The state key of the threads whose message rows a sync could not read: read again with
/// the next changes (`network::keep_message_rows`).
const MESSAGES_DUE: &str = "messages_due";

/// The state key of a relist under way (`network::relist`): the feed's point it saves once
/// done, and the kept mailboxes still to list. A relist cut short goes on from it.
const RELIST_DUE: &str = "relist_due";

/// The mailbox a view's messages are kept under when listed one by one
/// (`Provider::messages_page`), beside its conversations' (`stored_name`): both lists are
/// kept, each its own rows. `None` where the view is not kept.
pub fn stored_messages_name(view: View, label_id: Option<&str>) -> Option<String> {
    stored_name(view, label_id).map(|name| format!("{MESSAGES}{name}"))
}

/// `stored_name`, or `stored_messages_name` with `messages`.
pub(crate) fn stored_name_of(view: View, label_id: Option<&str>, messages: bool) -> Option<String> {
    if messages {
        stored_messages_name(view, label_id)
    } else {
        stored_name(view, label_id)
    }
}

/// Whether a kept mailbox lists messages one by one (`stored_messages_name`).
pub(crate) fn lists_messages(name: &str) -> bool {
    name.starts_with(MESSAGES)
}

/// The All Mail a kept mailbox is part of: its conversations', or its messages'.
fn all_mail_of(messages: bool) -> String {
    let all = listing::record(View::AllMail, None);
    if messages {
        format!("{MESSAGES}{all}")
    } else {
        all
    }
}

/// Mailboxes whose threads are all in All Mail: All Mail's edge is theirs too. A label's
/// are only when it is the account's own (`borrows_all_mail`).
fn in_all_mail(view: View) -> bool {
    !matches!(view, View::Spam | View::Trash | View::AllMail)
}

/// Whether a kept mailbox (`name`) goes as far down as All Mail: one in All Mail, but a
/// shared mailbox's folder, which never is. `shared`: whether the label is one, as the
/// account's labels say (`MailStore::shared_label`); not known there, as a thread kept with
/// it says (`shared_by_rows`).
fn borrows_all_mail(
    db: &Connection,
    view: View,
    name: &str,
    label_id: Option<&str>,
    shared: Option<bool>,
) -> Result<bool> {
    if !in_all_mail(view) || !matches!(view, View::Label(_)) {
        return Ok(in_all_mail(view));
    }
    let shared = match shared {
        Some(shared) => shared,
        None => shared_by_rows(db, name, label_id)?,
    };
    Ok(!shared)
}

/// Whether a thread kept with a label (the first in its kept mailbox `name`, else any)
/// carries `mail::SHARED`: the label is a shared mailbox's folder. None kept: not.
fn shared_by_rows(db: &Connection, name: &str, label_id: Option<&str>) -> Result<bool> {
    let Some(label_id) = label_id else {
        return Ok(false);
    };
    let shared: Option<bool> = db
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM json_each(labels) WHERE value = ?3) FROM threads
             WHERE rowid = coalesce(
               (SELECT thread FROM members WHERE mailbox = ?1 LIMIT 1),
               (SELECT t.rowid FROM threads t
                WHERE EXISTS (SELECT 1 FROM json_each(t.labels) WHERE value = ?2) LIMIT 1))",
            params![name, label_id, mail::SHARED],
            |r| r.get(0),
        )
        .optional()?;
    Ok(shared == Some(true))
}

/// In Sent and Drafts a row names its recipient.
fn names_recipient(view: View) -> bool {
    matches!(view, View::Sent | View::Drafts)
}

/// Where a list is: a row's place in a mailbox, newest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Cursor {
    timestamp_ms: i64,
    thread: i64,
}

impl Cursor {
    const TOP: Cursor = Cursor {
        timestamp_ms: i64::MAX,
        thread: i64::MAX,
    };
    const BOTTOM: Cursor = Cursor {
        timestamp_ms: i64::MIN,
        thread: i64::MIN,
    };

    fn parse(text: &str) -> Result<Cursor> {
        let (time, thread) = text.split_once(':').context("unexpected cursor")?;
        Ok(Cursor {
            timestamp_ms: time.parse().context("unexpected cursor")?,
            thread: thread.parse().context("unexpected cursor")?,
        })
    }

    fn text(self) -> String {
        format!("{}:{}", self.timestamp_ms, self.thread)
    }
}

#[derive(Clone, Debug)]
struct Mailbox {
    name: String,
    view: View,
    label_id: Option<String>,
    edge: Option<Cursor>,
    next_page: Option<String>,
    complete: bool,
    stale: bool,
    /// The store has it down to the window, and `next_page` is where the server's page
    /// that crosses the window starts (`None`: from the top).
    at_window: bool,
    /// It lists messages one by one (`stored_messages_name`): only message rows go in it,
    /// and only conversations' in the others.
    messages: bool,
}

impl Mailbox {
    /// A mailbox not kept yet: nothing of it known.
    fn new(name: &str, view: View, label_id: Option<&str>) -> Self {
        Mailbox {
            messages: lists_messages(name),
            name: name.to_string(),
            view,
            label_id: label_id.map(String::from),
            edge: None,
            next_page: None,
            complete: false,
            stale: false,
            at_window: false,
        }
    }

    fn takes(&self, summary: &Summary) -> bool {
        mail::is_message_row(&summary.id) == self.messages
            && self.view.takes(summary, self.label_id.as_deref())
    }
}

fn mailboxes(db: &Connection) -> Result<Vec<Mailbox>> {
    let mut statement = db.prepare_cached(
        "SELECT name, view, label_id, edge_ms, edge_id, next_page, complete, stale, at_window
         FROM mailboxes",
    )?;
    let all = statement
        .query_map([], |row| {
            let edge = match (row.get::<_, Option<i64>>(3)?, row.get::<_, Option<i64>>(4)?) {
                (Some(timestamp_ms), Some(thread)) => Some(Cursor {
                    timestamp_ms,
                    thread,
                }),
                _ => None,
            };
            let name: String = row.get(0)?;
            Ok(Mailbox {
                messages: lists_messages(&name),
                name,
                view: View::from_number(row.get::<_, i64>(1)?.max(0) as usize),
                label_id: row.get(2)?,
                edge,
                next_page: row.get(5)?,
                complete: row.get(6)?,
                stale: row.get(7)?,
                at_window: row.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(all)
}

fn mailbox(db: &Connection, name: &str) -> Result<Option<Mailbox>> {
    Ok(mailboxes(db)?.into_iter().find(|m| m.name == name))
}

/// Starts keeping a mailbox: every thread kept already that belongs in it is listed in it.
fn add_mailbox(
    tx: &Transaction,
    name: &str,
    view: View,
    label_id: Option<&str>,
) -> Result<Mailbox> {
    let added = insert_mailbox(tx, name, view, label_id)?;
    for kept in kept_for(tx, &added, None)? {
        if added.takes(&kept.summary) {
            tx.execute(
                "INSERT OR IGNORE INTO members (mailbox, thread, timestamp_ms) VALUES (?1, ?2, ?3)",
                params![name, kept.rowid, kept.summary.timestamp_ms],
            )?;
        }
    }
    Ok(added)
}

/// The row of a mailbox starting to be kept, with none of its threads listed yet.
fn insert_mailbox(
    tx: &Transaction,
    name: &str,
    view: View,
    label_id: Option<&str>,
) -> Result<Mailbox> {
    tx.execute(
        "INSERT OR IGNORE INTO mailboxes (name, view, label_id, listed_ms) VALUES (?1, ?2, ?3, ?4)",
        params![name, view.number() as i64, label_id, now_ms()],
    )?;
    Ok(Mailbox::new(name, view, label_id))
}

/// The kept threads a mailbox may take (each still to be asked, `Mailbox::takes`): of its
/// kind of row, and of its label for a label's. With `since`, every one of its kind kept
/// at or after it (`fetched_ms`), with the label or not: one taken out of the label since
/// must be found to come out of the mailbox.
fn kept_for(db: &Connection, kept: &Mailbox, since: Option<i64>) -> Result<Vec<Kept>> {
    // A label's threads all carry it: only those are read (a store can hold tens of
    // thousands), then each is asked as any other.
    // A list of messages takes message rows alone, and a list of conversations none.
    let label = matches!(kept.view, View::Label(_))
        .then_some(kept.label_id.as_deref())
        .flatten()
        .filter(|_| since.is_none());
    let mut every = db.prepare(&format!(
        "SELECT {COLUMNS} FROM threads t {NO_CONTENTS}
         WHERE {} AND (?1 IS NULL OR EXISTS (SELECT 1 FROM json_each(t.labels) WHERE value = ?1))
           AND (?2 IS NULL OR t.fetched_ms >= ?2)",
        rows_of(kept.messages)
    ))?;
    let threads = every
        .query_map(params![label, since], read_stored)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(threads)
}

/// The threads a mailbox never listed starts with, picked on a reader (`adoption`) so the
/// write that adopts it (`adopt`) only adds them.
struct Adoption {
    /// The kept threads it takes, as the reader saw them.
    members: Vec<i64>,
    /// The latest a thread the reader saw was kept (`fetched_ms`). Writes go one after
    /// the other, each stamping its threads as it runs, so any thread kept after the
    /// reader looked is stamped at or after it, and is asked again in the write.
    seen_ms: Option<i64>,
}

/// How far back from `Adoption::seen_ms` the write asks again: a clock set back a little
/// (by the network's time) must not hide a thread kept meanwhile.
const CLOCK_SLACK_MS: i64 = 5 * 60 * 1000;

/// Whether a mailbox can be adopted (`adopt`): never listed, part of All Mail
/// (`borrows_all_mail`), and the fill has that All Mail down to the window. That All
/// Mail when it can.
fn adoptable(
    db: &Connection,
    name: &str,
    view: View,
    label_id: Option<&str>,
    shared: Option<bool>,
) -> Result<Option<Mailbox>> {
    if names_recipient(view)
        || mailbox(db, name)?.is_some()
        || !borrows_all_mail(db, view, name, label_id, shared)?
    {
        return Ok(None);
    }
    let Some(all) = mailbox(db, &all_mail_of(lists_messages(name)))? else {
        return Ok(None);
    };
    Ok(down_to_window(db, &all)?.then_some(all))
}

/// Picks what a mailbox never listed would start with (`adopt`), when it can be adopted.
/// Reads every kept thread of its kind: on a reader, never the writer.
fn adoption(
    db: &Connection,
    name: &str,
    view: View,
    label_id: Option<&str>,
    shared: Option<bool>,
) -> Result<Option<Adoption>> {
    if adoptable(db, name, view, label_id, shared)?.is_none() {
        return Ok(None);
    }
    let seen_ms: Option<i64> =
        db.query_row("SELECT max(fetched_ms) FROM threads", [], |r| r.get(0))?;
    let wanted = Mailbox::new(name, view, label_id);
    let members = kept_for(db, &wanted, None)?
        .into_iter()
        .filter(|kept| wanted.takes(&kept.summary))
        .map(|kept| kept.rowid)
        .collect();
    Ok(Some(Adoption { members, seen_ms }))
}

/// Starts keeping a mailbox never listed from what the store has, as far down as All
/// Mail, when it can be adopted (`adoptable`): it opens without the server, and `sync`
/// keeps it up to date. A list of messages one by one (`stored_messages_name`) is adopted
/// so from the messages' All Mail. Its threads are those `adoption` picked, with any kept
/// since asked again, so the writer never reads the whole store. Whether it did.
fn adopt(
    tx: &Transaction,
    name: &str,
    view: View,
    label_id: Option<&str>,
    shared: Option<bool>,
    picked: Adoption,
) -> Result<bool> {
    let Some(all) = adoptable(tx, name, view, label_id, shared)? else {
        return Ok(false);
    };
    let added = insert_mailbox(tx, name, view, label_id)?;
    // A thread gone since the reader looked is not listed.
    let mut listing = tx.prepare_cached(
        "INSERT OR IGNORE INTO members (mailbox, thread, timestamp_ms)
         SELECT ?1, rowid, timestamp_ms FROM threads WHERE rowid = ?2",
    )?;
    for rowid in picked.members {
        listing.execute(params![name, rowid])?;
    }
    // Kept since (or the store had none): listed as they are now, in or out.
    let since = picked.seen_ms.map(|seen| seen - CLOCK_SLACK_MS);
    place_in(tx, &added, &kept_for(tx, &added, since)?)?;
    set_edge(tx, name, all.edge, None, all.complete, all.at_window)?;
    Ok(true)
}

/// Lists each of `threads` in `kept` when it belongs there, and takes it out when not.
fn place_in(tx: &Transaction, kept: &Mailbox, threads: &[Kept]) -> Result<()> {
    for thread in threads {
        if kept.takes(&thread.summary) {
            tx.execute(
                "INSERT INTO members (mailbox, thread, timestamp_ms) VALUES (?1, ?2, ?3)
                 ON CONFLICT DO UPDATE SET timestamp_ms = excluded.timestamp_ms",
                params![kept.name, thread.rowid, thread.summary.timestamp_ms],
            )?;
        } else {
            tx.execute(
                "DELETE FROM members WHERE mailbox = ?1 AND thread = ?2",
                params![kept.name, thread.rowid],
            )?;
        }
    }
    Ok(())
}

/// Whether the store has all of a kept mailbox, or all of it down to the window (and the
/// window no longer than when it got there), and is not checking it again (`stale`).
fn down_to_window(db: &Connection, kept: &Mailbox) -> Result<bool> {
    let at_window = kept.at_window
        && cutoff_of(db)?.is_some_and(|cutoff| kept.edge.is_none_or(|e| cutoff >= e.timestamp_ms));
    Ok(!kept.stale && (kept.complete || at_window))
}

fn set_edge(
    tx: &Transaction,
    name: &str,
    edge: Option<Cursor>,
    next_page: Option<&str>,
    complete: bool,
    at_window: bool,
) -> Result<()> {
    tx.execute(
        "UPDATE mailboxes SET edge_ms = ?2, edge_id = ?3, next_page = ?4, complete = ?5,
         at_window = ?6 WHERE name = ?1",
        params![
            name,
            edge.map(|e| e.timestamp_ms),
            edge.map(|e| e.thread),
            next_page,
            complete,
            at_window
        ],
    )?;
    Ok(())
}

/// How far down a mailbox's rows can be shown from the store: its own edge, or All Mail's
/// when that is further down and the mailbox is part of All Mail (`borrows_all_mail`);
/// never past the window (but in Drafts). The second: whether the server has nothing past
/// it.
fn shown_down_to(db: &Connection, kept: &Mailbox, shared: Option<bool>) -> Result<(Cursor, bool)> {
    let known = known_down_to(db, kept, shared)?;
    let floor = match cutoff_of(db)? {
        Some(cutoff) if kept.view != View::Drafts => known.max(Cursor {
            timestamp_ms: cutoff,
            thread: i64::MIN,
        }),
        _ => known,
    };
    Ok((floor, known == Cursor::BOTTOM))
}

fn known_down_to(db: &Connection, kept: &Mailbox, shared: Option<bool>) -> Result<Cursor> {
    if kept.complete {
        return Ok(Cursor::BOTTOM);
    }
    let own = kept.edge.unwrap_or(Cursor::TOP);
    if !borrows_all_mail(db, kept.view, &kept.name, kept.label_id.as_deref(), shared)? {
        return Ok(own);
    }
    let all_mail = mailbox(db, &all_mail_of(kept.messages))?;
    Ok(match all_mail {
        Some(all) if !all.stale && all.complete => Cursor::BOTTOM,
        Some(all) if !all.stale => own.min(all.edge.unwrap_or(Cursor::TOP)),
        _ => own,
    })
}

/// What the store has of a mailbox past a cursor (`MailStore::page`).
#[derive(Default)]
pub struct StoredPage {
    pub rows: Vec<Row>,
    /// Where the page after these rows starts: hand it back as `cursor`.
    pub cursor: Option<String>,
    /// The store has none of it past these rows (paging further asks the server).
    pub at_edge: bool,
    /// The server has nothing past these rows either.
    pub end: bool,
}

/// A page's rows, without their messages (`MailStore::page`).
fn stored_page(
    db: &Connection,
    name: &str,
    view: View,
    after: Option<Cursor>,
    count: usize,
    shared: Option<bool>,
) -> Result<StoredPage> {
    let Some(kept) = mailbox(db, name)? else {
        return Ok(StoredPage {
            at_edge: true,
            ..Default::default()
        });
    };
    let (floor, all_known) = shown_down_to(db, &kept, shared)?;
    let after = after.unwrap_or(Cursor::TOP);
    let mut statement = db.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM members m JOIN threads t ON t.rowid = m.thread
         {NO_CONTENTS}
         WHERE m.mailbox = ?1 AND (m.timestamp_ms, m.thread) < (?2, ?3)
           AND (m.timestamp_ms, m.thread) >= (?4, ?5)
         ORDER BY m.timestamp_ms DESC, m.thread DESC LIMIT ?6"
    ))?;
    let recipient = names_recipient(view);
    let found = statement
        .query_map(
            params![
                name,
                after.timestamp_ms,
                after.thread,
                floor.timestamp_ms,
                floor.thread,
                count as i64
            ],
            |row| read_row(row, recipient, Some(view)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let short = found.len() < count;
    let last = found.last().map(|(rowid, row)| Cursor {
        timestamp_ms: row.timestamp_ms,
        thread: *rowid,
    });
    // The end: the server has nothing past what the store has, and none of that is past
    // the window (the prune would have said otherwise).
    let end = short && all_known;
    Ok(StoredPage {
        cursor: last.or(Some(after)).filter(|_| !end).map(Cursor::text),
        rows: found.into_iter().map(|(_, row)| row).collect(),
        at_edge: short,
        end,
    })
}

// ---------------------------------------------------------------- listed rows

/// The most rows `listed` keeps: past it, the oldest go (`prune`).
const MOST_LISTED: i64 = 20_000;

impl MailStore {
    /// The rows a provider listed for these threads (`recipient`: named as Sent and Drafts
    /// name them), each with the version it was listed at (`keep_listed_soon`), in the
    /// order asked: what the provider need not fetch again while the thread has not moved.
    /// Rows handed over a moment ago may not be read yet. Blocking (disk).
    pub fn listed(&self, keys: &[(String, bool)]) -> Result<Vec<Option<(String, Summary)>>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        // A shortcut: what is kept now, never waiting behind the writer.
        self.read_after_writes(false, |db| {
            let mut statement = db.prepare_cached(
                "SELECT version, row FROM listed WHERE id = ?1 AND recipient = ?2",
            )?;
            keys.iter()
                .map(|(id, recipient)| {
                    let found = statement
                        .query_row(params![id, recipient], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                        })
                        .optional()?;
                    Ok(found.and_then(|(version, row)| {
                        Some((version, serde_json::from_str(&row).ok()?))
                    }))
                })
                .collect()
        })
    }

    /// Keeps rows a provider listed, each `(id, recipient, version, row)`, after the
    /// writes handed over before, and returns at once. Rows older than the window are not
    /// kept, as no other mail of theirs is.
    pub fn keep_listed_soon(&self, rows: Vec<(String, bool, String, Summary)>) {
        if rows.is_empty() {
            return;
        }
        self.write_soon(move |tx| {
            let cutoff = cutoff_of(tx)?;
            let mut statement = tx.prepare_cached(
                "INSERT OR REPLACE INTO listed (id, recipient, version, timestamp_ms, row)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (id, recipient, version, summary) in &rows {
                if in_window(summary, cutoff) {
                    let row = serde_json::to_string(summary)?;
                    statement.execute(params![
                        id,
                        recipient,
                        version,
                        summary.timestamp_ms,
                        row
                    ])?;
                }
            }
            Ok(())
        });
    }
}

/// Keeps `listed` to its newest `MOST_LISTED`.
fn prune_listed(tx: &Transaction) -> Result<()> {
    tx.execute(
        "DELETE FROM listed WHERE (id, recipient) IN
         (SELECT id, recipient FROM listed ORDER BY timestamp_ms DESC LIMIT -1 OFFSET ?1)",
        params![MOST_LISTED],
    )?;
    Ok(())
}

// ---------------------------------------------------------------- threads

/// What a thread read without its content joins as `c`: its content's columns, all NULL
/// (`read_stored`). A row of NULLs, not `contents` itself: `LEFT JOIN contents c ON 0`
/// walks the whole table for each thread, and drops every row only after.
const NO_CONTENTS: &str = "LEFT JOIN (SELECT NULL AS snippet, NULL AS message_count,
    NULL AS data, NULL AS html) c ON 0";

/// The columns a thread is read with (`read_row`), its content's beside them.
const COLUMNS: &str = "t.rowid, t.id, t.sender, t.sender_address, t.brand_domain, t.recipient,
    t.recipient_address, t.subject, t.snippet, t.timestamp_ms, t.message_count, t.unread,
    t.starred, t.labels, t.message_labels, t.senders, t.history,
    c.snippet, c.message_count, c.data, c.html, t.authenticity, t.attachments, t.invite,
    t.message_id, t.people, t.decrypted,
    (SELECT json_group_array(m.message_id) FROM message_ids m WHERE m.thread = t.rowid)";

/// The newest rows the index finds (`MailStore::search`), with their contents: of `?1` (an
/// FTS5 query), `?2` at most, none labelled `?3`. They are picked first and only those are
/// read: a common word is in most of the mail kept, which would all be read to keep a few.
fn search_sql(messages: bool) -> String {
    let kind = rows_of(messages);
    format!(
        "SELECT {COLUMNS} FROM (
           SELECT t.rowid AS found FROM search s JOIN threads t ON t.rowid = s.rowid
           WHERE search MATCH ?1 AND {kind}
             AND NOT EXISTS (SELECT 1 FROM json_each(t.labels) WHERE value = ?3)
           ORDER BY t.timestamp_ms DESC, t.rowid DESC LIMIT ?2)
         JOIN threads t ON t.rowid = found LEFT JOIN contents c ON c.thread = t.rowid
         ORDER BY t.timestamp_ms DESC, t.rowid DESC"
    )
}

/// How `threads.authenticity` keeps it (NULL, for rows kept before it was, is `Unknown`).
fn authenticity_text(authenticity: mail::Authenticity) -> Option<&'static str> {
    match authenticity {
        mail::Authenticity::Pass => Some("pass"),
        mail::Authenticity::Fail => Some("fail"),
        mail::Authenticity::Unknown => None,
    }
}

fn authenticity_of(text: Option<String>) -> mail::Authenticity {
    match text.as_deref() {
        Some("pass") => mail::Authenticity::Pass,
        Some("fail") => mail::Authenticity::Fail,
        _ => mail::Authenticity::Unknown,
    }
}

/// A thread as kept: its row's summary, and its recipient's name for Sent and Drafts.
struct Kept {
    rowid: i64,
    summary: Summary,
    recipient: Option<(String, String)>,
}

fn json<T: serde::de::DeserializeOwned + Default>(text: Option<String>) -> T {
    text.and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn read_stored(row: &rusqlite::Row) -> rusqlite::Result<Kept> {
    let recipient = match (
        row.get::<_, Option<String>>(5)?,
        row.get::<_, Option<String>>(6)?,
    ) {
        (Some(name), Some(address)) => Some((name, address)),
        _ => None,
    };
    Ok(Kept {
        rowid: row.get(0)?,
        summary: Summary {
            id: row.get(1)?,
            sender: row.get(2)?,
            sender_address: row.get(3)?,
            brand_domain: row.get(4)?,
            authenticity: authenticity_of(row.get(21)?),
            subject: row.get(7)?,
            snippet: row.get(8)?,
            timestamp_ms: row.get(9)?,
            message_count: row.get::<_, i64>(10)?.max(0) as usize,
            unread: row.get(11)?,
            starred: row.get(12)?,
            labels: json(row.get(13)?),
            message_labels: json(row.get(14)?),
            senders: json(row.get(15)?),
            // Every known Message-ID from `message_ids`, keeping `threads.message_id` last.
            message_ids: {
                let mut ids: Vec<String> = json(row.get(27)?);
                if let Some(latest) = row.get::<_, Option<String>>(24)? {
                    ids.retain(|id| id != &latest);
                    ids.push(latest);
                }
                ids
            },
            has_attachments: row.get::<_, Option<i64>>(22)?.map(|n| n != 0),
            has_invite: row.get::<_, Option<i64>>(23)?.map(|n| n != 0),
            people: Vec::new(),
            shapes: Vec::new(),
        },
        recipient,
    })
}

/// A row as an app lists it, with its messages when they are kept and still current.
/// In `view`, it shows what that mailbox shows of the thread (`Row::place`).
fn read_row(
    row: &rusqlite::Row,
    recipient: bool,
    view: Option<View>,
) -> rusqlite::Result<(i64, Row)> {
    let kept = read_stored(row)?;
    let content: Option<(String, i64, Vec<u8>, Option<String>)> =
        match row.get::<_, Option<Vec<u8>>>(19)? {
            Some(data) => Some((row.get(17)?, row.get(18)?, data, row.get(20)?)),
            None => None,
        };
    let mut listed = match view {
        Some(view) => Row::listed(kept.summary.clone(), view),
        None => Row::from_summary(kept.summary.clone()),
    };
    if let Some(cast) = row.get::<_, Option<String>>(25)? {
        listed.cast = json(Some(cast));
    }
    if let Some(decrypted) = row.get::<_, Option<String>>(26)? {
        let decrypted: Decrypted = json(Some(decrypted));
        if let Some(subject) = decrypted.subject {
            listed.subject = subject;
        }
        listed.decrypted_preview = decrypted.preview;
    }
    if recipient && let Some((name, address)) = kept.recipient {
        listed.sender = name.clone();
        listed.participants = name;
        listed.sender_address = address;
        listed.brand_domain = None;
        listed.authenticity = mail::Authenticity::Unknown;
    }
    if let Some((snippet, count, data, html)) = content
        && snippet == kept.summary.snippet
        && count as usize == kept.summary.message_count
        && let Ok(content) = serde_json::from_slice::<Content>(&data)
        && content.filed_as(&kept.summary.message_labels)
    {
        let listed_in = listed.listed_in;
        content.fill(&mut listed);
        listed.html = html.map(listing::Shared::from);
        if view.is_some() && listed.listed_in != listed_in {
            listed.listed_in = listed_in;
            listed.rearrange();
        }
    }
    Ok((kept.rowid, listed))
}

fn stored_thread(db: &Connection, id: &str) -> Result<Option<Kept>> {
    let mut statement = db.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM threads t {NO_CONTENTS} WHERE t.id = ?1"
    ))?;
    Ok(statement.query_row(params![id], read_stored).optional()?)
}

/// Keeps a thread's row (and, from Sent or Drafts, its recipient's name), and its search
/// entry. A kept content made for another snippet or message count goes: the thread
/// changed. So does one of a thread whose date moved with neither (a draft saved again,
/// or sent). Its rowid.
///
/// The search entry is made again only when what it is made of changed (`INDEXED`, or a
/// kept content gone), or the thread has none: making it reads the thread's kept HTML,
/// every quoted reply in it, so doing it for each thread a page lists again unchanged
/// held the database for a minute on a big account. A change to how entries are made
/// (`index`, `Content::text_into`) indexes the kept threads again once, as
/// `QUOTES_INDEXED` does.
fn put_thread(tx: &Transaction, summary: &Summary, recipient: Option<(&str, &str)>) -> Result<i64> {
    let before = indexed_of(tx, &summary.id)?;
    // Prepared once and kept, as `place`'s are: a page listed or a selection changed runs
    // them for each of its threads.
    let mut changed = tx
        .prepare_cached(
            "DELETE FROM contents WHERE thread =
               (SELECT rowid FROM threads WHERE id = ?1 AND timestamp_ms <> ?2)",
        )?
        .execute(params![summary.id, summary.timestamp_ms])?
        > 0;
    let mut put = tx.prepare_cached(
        "INSERT INTO threads (id, sender, sender_address, brand_domain, recipient,
           recipient_address, subject, snippet, timestamp_ms, message_count, unread, starred,
           labels, message_labels, senders, fetched_ms, authenticity, attachments,
           invite, message_id, people)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
           ?19, ?20, ?21)
         ON CONFLICT (id) DO UPDATE SET
           sender = excluded.sender, sender_address = excluded.sender_address,
           brand_domain = excluded.brand_domain, authenticity = excluded.authenticity,
           recipient = coalesce(excluded.recipient, recipient),
           recipient_address = coalesce(excluded.recipient_address, recipient_address),
           subject = excluded.subject, snippet = excluded.snippet,
           timestamp_ms = excluded.timestamp_ms, message_count = excluded.message_count,
           unread = excluded.unread, starred = excluded.starred, labels = excluded.labels,
           message_labels = excluded.message_labels, senders = excluded.senders,
           fetched_ms = excluded.fetched_ms,
           attachments = CASE
             WHEN excluded.timestamp_ms <> timestamp_ms
               OR excluded.message_count <> message_count THEN excluded.attachments
             ELSE coalesce(excluded.attachments, attachments) END,
           invite = CASE
             WHEN excluded.timestamp_ms <> timestamp_ms
               OR excluded.message_count <> message_count THEN excluded.invite
             ELSE coalesce(excluded.invite, invite) END,
           message_id = coalesce(excluded.message_id, message_id),
           people = coalesce(excluded.people, people),
           decrypted = CASE
             WHEN excluded.timestamp_ms <> timestamp_ms OR excluded.snippet <> snippet
               OR excluded.message_count <> message_count THEN NULL
             ELSE decrypted END
         RETURNING rowid",
    )?;
    let rowid: i64 = put.query_row(
        params![
            summary.id,
            summary.sender,
            summary.sender_address,
            summary.brand_domain,
            recipient.map(|r| r.0),
            recipient.map(|r| r.1),
            summary.subject,
            summary.snippet,
            summary.timestamp_ms,
            summary.message_count as i64,
            summary.unread,
            summary.starred,
            to_json(&summary.labels),
            to_json(&summary.message_labels),
            to_json(&summary.senders),
            now_ms(),
            authenticity_text(summary.authenticity),
            summary.has_attachments,
            summary.has_invite,
            summary
                .message_ids
                .last()
                .and_then(|id| mail::normal_message_id(id)),
            Some(mail::Cast::of(&summary.people))
                .filter(|cast| !cast.is_empty())
                .map(|cast| to_json(&cast)),
        ],
        |row| row.get(0),
    )?;
    changed |=
        tx.prepare_cached(
            "DELETE FROM contents WHERE thread = ?1 AND (snippet <> ?2 OR message_count <> ?3)",
        )?
        .execute(params![
            rowid,
            summary.snippet,
            summary.message_count as i64
        ])? > 0;
    tx.prepare_cached("UPDATE members SET timestamp_ms = ?2 WHERE thread = ?1")?
        .execute(params![rowid, summary.timestamp_ms])?;
    put_message_ids(tx, rowid, summary.message_ids.iter().map(String::as_str))?;
    let unindexed = || -> Result<bool> {
        Ok(tx
            .prepare_cached("SELECT 1 FROM search WHERE rowid = ?1")?
            .query_row(params![rowid], |_| Ok(()))
            .optional()?
            .is_none())
    };
    if changed || before.is_none() || before != indexed_of(tx, &summary.id)? || unindexed()? {
        index(tx, rowid)?;
    }
    Ok(rowid)
}

/// Lists a kept thread in every kept mailbox it belongs in, and in none it does not.
fn place(tx: &Transaction, rowid: i64, summary: &Summary, all: &[Mailbox]) -> Result<()> {
    let mut list = tx.prepare_cached(
        "INSERT INTO members (mailbox, thread, timestamp_ms) VALUES (?1, ?2, ?3)
         ON CONFLICT DO UPDATE SET timestamp_ms = excluded.timestamp_ms",
    )?;
    let mut take_out =
        tx.prepare_cached("DELETE FROM members WHERE mailbox = ?1 AND thread = ?2")?;
    for kept in all {
        if kept.takes(summary) {
            list.execute(params![kept.name, rowid, summary.timestamp_ms])?;
        } else {
            take_out.execute(params![kept.name, rowid])?;
        }
    }
    Ok(())
}

fn delete_thread(tx: &Transaction, id: &str) -> Result<()> {
    if !mail::is_message_row(id) {
        delete_messages_of(tx, id, &std::collections::HashSet::new())?;
    }
    let rowid: Option<i64> = tx
        .query_row(
            "SELECT rowid FROM threads WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(rowid) = rowid {
        tx.execute("DELETE FROM search WHERE rowid = ?1", params![rowid])?;
        tx.execute("DELETE FROM threads WHERE rowid = ?1", params![rowid])?;
    }
    tx.execute("DELETE FROM listed WHERE id = ?1", params![id])?;
    Ok(())
}

/// `MailStore::forget_messages`, in a transaction.
pub(super) fn forget_messages_in(tx: &Transaction) -> Result<()> {
    let ids = {
        let mut statement =
            tx.prepare(&format!("SELECT id FROM threads WHERE {}", rows_of(true)))?;
        statement
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?
    };
    for id in ids {
        delete_thread(tx, &id)?;
    }
    for table in [
        "DELETE FROM members WHERE mailbox >= ?1 AND mailbox < ?2",
        "DELETE FROM mailboxes WHERE name >= ?1 AND name < ?2",
    ] {
        tx.execute(table, params![MESSAGES, past_prefix(MESSAGES)])?;
    }
    tx.execute("DELETE FROM state WHERE key = ?1", params![MESSAGES_DUE])?;
    Ok(())
}

/// The ids of a thread's kept message rows (`mail::message_row_id`).
fn messages_of(db: &Connection, thread: &str) -> Result<Vec<String>> {
    // Every message row of the thread starts so.
    let from = mail::message_row_id(thread, "");
    let to = past_prefix(&from);
    let mut statement = db.prepare_cached("SELECT id FROM threads WHERE id >= ?1 AND id < ?2")?;
    let ids = statement
        .query_map(params![from, to], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    // Not another thread's whose id starts with this one's and a colon.
    Ok(ids
        .into_iter()
        .filter(|id| mail::message_row(id).is_some_and(|(t, _)| t == thread))
        .collect())
}

/// Takes a thread's message rows out of the store, but those in `keep`.
fn delete_messages_of(
    tx: &Transaction,
    thread: &str,
    keep: &std::collections::HashSet<String>,
) -> Result<()> {
    for id in messages_of(tx, thread)? {
        if !keep.contains(&id) {
            delete_thread(tx, &id)?;
        }
    }
    Ok(())
}

/// What a thread's search entry is made of from its row (`index`), besides its kept
/// content: its subject, its people and its snippet. `put_thread` makes the entry again
/// when these change, so anything `index` reads from the row goes here.
const INDEXED: &str = "t.subject, t.sender || ' ' || t.sender_address || ' ' ||
    coalesce(t.recipient, '') || ' ' || coalesce(t.recipient_address, '') || ' ' || t.senders,
    t.snippet";

/// A kept thread's `INDEXED`, by its id. None when it is not kept.
fn indexed_of(tx: &Transaction, id: &str) -> Result<Option<(String, String, String)>> {
    Ok(tx
        .prepare_cached(&format!("SELECT {INDEXED} FROM threads t WHERE t.id = ?1"))?
        .query_row(params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?)
}

/// What the search index has of a thread: its subject, its people (each message's sender
/// too, so that a `with:` search finds a thread they wrote to before its last message) and
/// its text.
fn index(tx: &Transaction, rowid: i64) -> Result<()> {
    #[allow(clippy::type_complexity)]
    let (subject, people, snippet, data, html): (
        String,
        String,
        String,
        Option<Vec<u8>>,
        Option<String>,
    ) = tx.query_row(
        &format!(
            "SELECT {INDEXED}, c.data, c.html
             FROM threads t LEFT JOIN contents c ON c.thread = t.rowid WHERE t.rowid = ?1"
        ),
        params![rowid],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    let mut people = people;
    let mut body = snippet;
    let mut subject = subject;
    if let Some(content) = data.and_then(|d| serde_json::from_slice::<Content>(&d).ok()) {
        content.text_into(&mut people, &mut body, html.as_deref());
        // Found by the Subject its encryption hid, as it is listed.
        if let Some(protected) = content.protected_subject() {
            subject = protected.to_string();
        }
    }
    tx.execute("DELETE FROM search WHERE rowid = ?1", params![rowid])?;
    tx.execute(
        "INSERT INTO search (rowid, subject, people, body) VALUES (?1, ?2, ?3, ?4)",
        params![rowid, subject, people, body],
    )?;
    Ok(())
}

fn put_content(tx: &Transaction, id: &str, content: &Content, html: Option<&str>) -> Result<bool> {
    let Some(kept) = stored_thread(tx, id)? else {
        return Ok(false);
    };
    let data = serde_json::to_vec(content)?;
    let bytes = data.len() + html.map_or(0, str::len);
    tx.execute(
        "INSERT INTO contents (thread, snippet, message_count, data, html, bytes, opened_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (thread) DO UPDATE SET snippet = excluded.snippet,
           message_count = excluded.message_count, data = excluded.data, html = excluded.html,
           bytes = excluded.bytes, opened_ms = excluded.opened_ms",
        params![
            kept.rowid,
            kept.summary.snippet,
            kept.summary.message_count as i64,
            data,
            html,
            bytes as i64,
            now_ms()
        ],
    )?;
    let headers = std::iter::once(&content.header)
        .chain(content.earlier.iter().map(|e| &e.header))
        .chain(content.aside.iter().map(|e| &e.header));
    put_message_ids(tx, kept.rowid, headers.map(|h| h.message_id.as_str()))?;
    put_decrypted(tx, kept.rowid, content)?;
    index(tx, kept.rowid)?;
    Ok(true)
}

fn get_value<T: serde::de::DeserializeOwned>(db: &Connection, key: &str) -> Result<Option<T>> {
    let text: Option<String> = db
        .query_row(
            "SELECT value FROM state WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
}

fn set_value<T: Serialize>(tx: &Transaction, key: &str, value: &T) -> Result<()> {
    tx.execute(
        "INSERT INTO state (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![key, serde_json::to_string(value)?],
    )?;
    Ok(())
}

/// JSON for a column.
fn to_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "[]".into())
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// What a list shows of a thread's messages that only decrypting them told, kept with its
/// row: a page is read without its messages (`stored_page`), and the server's Subject and
/// snippet are the encrypted message's.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Decrypted {
    /// `Content::protected_subject`.
    subject: Option<String>,
    /// `Row::decrypted_preview`. `None` when some of its messages are set aside, as the
    /// latest one shown is then not the same in every mailbox.
    preview: Option<String>,
}

/// What a row has once its messages are fetched (`Row::fill`), as kept beside it.
#[derive(Serialize, Deserialize, Default)]
struct Content {
    participants: String,
    earlier: Vec<Earlier>,
    /// What the row it was kept from set aside (`Row::aside`): it is laid out again for the
    /// mailbox it is read into.
    #[serde(default)]
    aside: Vec<Earlier>,
    #[serde(default)]
    listed_in: Option<mail::Bin>,
    #[serde(default)]
    latest_sender: String,
    #[serde(default)]
    latest_snippet: String,
    body: Vec<Block>,
    reply: Option<(String, mail::ReplyTo)>,
    reply_all: Vec<String>,
    header: Header,
}

impl Content {
    fn of(row: &Row) -> Self {
        // Kept as it is laid out with what it sets aside put away (`Row::show_aside`).
        if row.showing_aside {
            let mut row = row.clone();
            row.show_aside(false);
            return Content::of(&row);
        }
        Content {
            participants: row.participants.clone(),
            earlier: row.earlier.to_vec(),
            aside: row.aside.to_vec(),
            listed_in: row.listed_in,
            latest_sender: row.latest_sender.clone(),
            latest_snippet: row.latest_snippet.clone(),
            body: row.body.to_vec(),
            reply: row.reply.clone(),
            reply_all: row.reply_all.clone(),
            header: row.header.clone(),
        }
    }

    fn fill(self, row: &mut Row) {
        row.participants = self.participants;
        row.earlier = self.earlier.into();
        row.body = self.body.into();
        row.reply = self.reply;
        row.reply_all = self.reply_all;
        row.header = self.header;
        // Laid out as it was kept: `Row::place` lays it out again for another mailbox.
        row.aside = self.aside.into();
        row.listed_in = self.listed_in;
        row.latest_sender = self.latest_sender;
        row.latest_snippet = self.latest_snippet;
        row.loaded = true;
        row.protect_subject();
    }

    /// The Subject its messages' encryption hid, newest first (`Row::protect_subject`).
    fn protected_subject(&self) -> Option<&str> {
        std::iter::once(&self.header)
            .chain(self.earlier.iter().map(|m| &m.header))
            .find_map(|header| header.protected_subject.as_deref())
    }

    /// What a list shows of it that the server does not know, when anything.
    fn decrypted(&self) -> Option<Decrypted> {
        let subject = self.protected_subject().map(String::from);
        let preview = self
            .header
            .decrypted_from_openpgp()
            .then(|| self.latest_snippet.clone())
            .filter(|preview| !preview.is_empty() && self.aside.is_empty());
        (subject.is_some() || preview.is_some()).then_some(Decrypted { subject, preview })
    }

    /// Whether its messages are in Trash and Spam, and drafts, as the row's labels have them
    /// now: a message moved in or out since they were kept (a reply trashed after the rest)
    /// would be set aside where it is not, and a draft sent since (or kept before
    /// `Header::draft`) would show as what it is not. True when the labels do not say
    /// (`message_labels`).
    fn filed_as(&self, message_labels: &[Vec<String>]) -> bool {
        let key = |bin: Option<mail::Bin>, draft: bool| (bin.map_or(0, |bin| bin as u8 + 1), draft);
        let mut kept: Vec<(u8, bool)> = self
            .earlier
            .iter()
            .chain(&self.aside)
            .map(|m| &m.header)
            .chain([&self.header])
            .map(|header| key(header.bin, header.draft))
            .collect();
        let mut now: Vec<(u8, bool)> = message_labels
            .iter()
            .map(|labels| key(mail::Bin::of_labels(labels), mail::is_unsent(labels)))
            .collect();
        kept.sort_unstable();
        now.sort_unstable();
        kept.len() != now.len() || kept == now
    }

    /// Its people and text, for the search index.
    /// Its people and text, for the index. `html` is its latest message's (kept beside
    /// it). The quoted history Gmail-style replies wrap (`gmail_quote`), which the reader's
    /// blocks leave out, is read from each message's HTML, so a word only quoted is found.
    fn text_into(&self, people: &mut String, body: &mut String, html: Option<&str>) {
        let mut add_people = |header: &Header| {
            for person in std::iter::once(&header.from)
                .chain(&header.to)
                .chain(&header.cc)
            {
                people.push(' ');
                people.push_str(&person.name);
                people.push(' ');
                people.push_str(&person.address);
            }
        };
        add_people(&self.header);
        for earlier in &self.earlier {
            add_people(&earlier.header);
        }
        let blocks = self
            .body
            .iter()
            .chain(self.earlier.iter().flat_map(|e| &e.blocks));
        for block in blocks {
            body.push('\n');
            body.push_str(&block.text);
        }
        let pages = html
            .into_iter()
            .chain(self.earlier.iter().filter_map(|e| e.html.as_deref()));
        for page in pages.filter(|page| page.contains("gmail_quote")) {
            body.push('\n');
            body.push_str(&crate::signature::to_text(page));
        }
    }
}

/// Whether the kept mail can answer a search (`MailStore::search`): it has words to look up
/// in the index (a word, a phrase, `with:`, `from:`, `to:`, `cc:` or `subject:`), and none
/// it could only guess at (a word in an `OR` with other kinds of words).
pub fn can_search(query: &Query) -> bool {
    fts_query(query).is_some()
}

/// Whether the kept mail answers a search whole, not only surely: words the index finds
/// (or leaves out), and nothing each row cannot settle for sure (`MailStore::search` drops
/// a row it cannot settle). When every message is kept, the servers add nothing.
pub fn answers_whole(query: &Query) -> bool {
    use crate::query::{Place, Term};
    // What each kept row settles for sure: its people (with its messages kept, as they all
    // are then), subject, flags, date and folders. Not Bcc (others' copies don't show it),
    // Trash, Spam or Done (the kept mail may not hold them), nor files or Gmail words.
    let settled = |term: &Term| match &term.what {
        What::In(place) => matches!(
            place,
            Place::Inbox | Place::Sent | Place::Drafts | Place::Named(_)
        ),
        What::From(_)
        | What::To(_)
        | What::Cc(_)
        | What::With(_)
        | What::Subject(_)
        | What::Is(_)
        | What::Since(_)
        | What::Before(_) => true,
        _ => false,
    };
    fts_query(query).is_some_and(|(_, rest)| {
        rest.groups
            .iter()
            .all(|group| matches!(group.0.as_slice(), [term] if settled(term)))
    })
}

/// An FTS5 query for a search's words, and the rest of the search, for each row found: each
/// word a quoted string (quotes doubled), any word starting so, all of them (`OR` between
/// words as typed, `NOT` before those left out); the people and subject words as words in
/// those columns, to narrow it. Never the words as syntax. `None` when nothing narrows it
/// (it would read every row) or a word sits in an `OR` with other kinds.
fn fts_query(query: &Query) -> Option<(String, Query)> {
    let quoted = |text: &str| format!("\"{}\"", text.replace('"', "\"\""));
    let word = |term: &Term| match &term.what {
        What::Text(text) if !term.not => Some(format!("{}*", quoted(text))),
        What::With(address) if !term.not => Some(format!("people : {}", quoted(address))),
        _ => None,
    };
    let mut all = Vec::new();
    let mut left_out = Vec::new();
    let mut rest = Query::default();
    if query.groups.len() > SEARCH_WORDS {
        return None;
    }
    for group in &query.groups {
        let words: Vec<String> = group.0.iter().filter_map(word).collect();
        if words.len() == group.0.len() {
            all.push(match words.as_slice() {
                [one] => one.clone(),
                _ => format!("({})", words.join(" OR ")),
            });
            continue;
        }
        match group.0.as_slice() {
            [
                Term {
                    not: true,
                    what: What::Text(text),
                },
            ] => {
                left_out.push(format!("{}*", quoted(text)));
                continue;
            }
            [Term { not: false, what }] => match what {
                What::From(v) | What::To(v) | What::Cc(v) => {
                    all.push(format!("people : {}*", quoted(v)));
                }
                What::Subject(v) => all.push(format!("subject : {}*", quoted(v))),
                _ => {}
            },
            terms if terms.iter().any(|t| matches!(t.what, What::Text(_))) => return None,
            _ => {}
        }
        rest.groups.push(group.clone());
    }
    if all.is_empty() {
        return None;
    }
    let mut matching = all.join(" ");
    for word in left_out {
        matching = format!("{matching} NOT {word}");
    }
    Some((matching, rest))
}

#[cfg(test)]
mod tests;
