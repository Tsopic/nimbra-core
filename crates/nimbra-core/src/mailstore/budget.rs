//! Account cache limits. Without an explicit budget only retention applies. Live database pages include FTS, rows and indexes.
//! This is a soft disk limit: protected drafts/pending work and SQLite's minimum schema
//! may exceed it. Free pages are reused, then reclaimed by the idle writer; WAL, readers
//! holding snapshots and the temporary space required by VACUUM can exceed it meanwhile.

use super::*;

const KEY: &str = "cache_budget";
const BODIES_FULL: &str = "cache_bodies_full";
const FULL: &str = "cache_budget_full";
const BATCH: i64 = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CacheBudget {
    Mb100,
    #[default]
    Mb500,
    Gb1,
    Gb5,
    Unlimited,
}

impl CacheBudget {
    pub const ALL: [Self; 5] = [
        Self::Mb100,
        Self::Mb500,
        Self::Gb1,
        Self::Gb5,
        Self::Unlimited,
    ];

    /// Binary megabytes/gigabytes, matching the existing cache size display.
    pub const fn bytes(self) -> Option<u64> {
        match self {
            Self::Mb100 => Some(100 << 20),
            Self::Mb500 => Some(500 << 20),
            Self::Gb1 => Some(1 << 30),
            Self::Gb5 => Some(5 << 30),
            Self::Unlimited => None,
        }
    }
}

impl MailStore {
    /// Selected account budget, or the desktop default before a selection is saved.
    /// Until `set_budget[_soon]`, only the retention window applies.
    pub fn budget(&self) -> Result<CacheBudget> {
        self.read(|db| Ok(get_value(db, KEY)?.unwrap_or_default()))
    }

    /// Save a budget and prune in the same ordered transaction. Blocking (disk).
    pub fn set_budget(&self, budget: CacheBudget) -> Result<()> {
        self.write(move |tx| select(tx, budget))
    }

    /// Save and prune through the writer without blocking the main thread.
    pub fn set_budget_soon(&self, budget: CacheBudget) {
        self.write_soon(move |tx| select(tx, budget));
    }

    /// Background history fill should stop once a budget evicts summaries. User paging
    /// remains available. A changed budget clears this latch before checking again.
    pub fn budget_full(&self) -> Result<bool> {
        self.read(at_capacity)
    }
}

fn select(tx: &Transaction, budget: CacheBudget) -> Result<()> {
    if get_value::<CacheBudget>(tx, KEY)? != Some(budget) {
        set_value(tx, BODIES_FULL, &false)?;
        set_value(tx, FULL, &false)?;
    }
    set_value(tx, KEY, &budget)
}

pub(super) fn bodies_full(db: &Connection) -> Result<bool> {
    Ok(get_value::<bool>(db, BODIES_FULL)?.unwrap_or(false))
}

#[cfg(test)]
pub(super) fn configured(db: &Connection) -> Result<bool> {
    Ok(get_value::<CacheBudget>(db, KEY)?.is_some())
}

pub(super) fn at_capacity(db: &Connection) -> Result<bool> {
    Ok(get_value::<bool>(db, FULL)?.unwrap_or(false))
}

fn used_bytes(db: &Connection) -> Result<u64> {
    let pages: i64 = db.pragma_query_value(None, "page_count", |r| r.get(0))?;
    let free: i64 = db.pragma_query_value(None, "freelist_count", |r| r.get(0))?;
    let size: i64 = db.query_row(
        "SELECT CAST(page_size AS INTEGER) FROM pragma_page_size",
        [],
        |r| r.get(0),
    )?;
    Ok(pages.saturating_sub(free).saturating_mul(size).max(0) as u64)
}

/// O(1) page accounting on normal writes; eviction uses bounded batches and checks
/// actual allocated pages after each batch, rather than estimating serialized rows.
pub(super) fn check(tx: &Transaction) -> Result<()> {
    let Some(budget) = get_value::<CacheBudget>(tx, KEY)? else {
        return Ok(());
    };
    let Some(bytes) = budget.bytes() else {
        return Ok(());
    };
    enforce(tx, bytes)
}

fn optimize(tx: &Transaction) -> Result<()> {
    // FTS deletes otherwise retain old body terms in segments until a later merge.
    tx.execute("INSERT INTO search(search) VALUES ('optimize')", [])?;
    Ok(())
}

pub(super) fn enforce(tx: &Transaction, bytes: u64) -> Result<()> {
    let used = used_bytes(tx)?;
    if used <= bytes {
        // Leave headroom before allowing a refill, otherwise evicting a
        // single page immediately invites the worker to fetch it again.
        if used < bytes - bytes / 10 && (at_capacity(tx)? || bodies_full(tx)?) {
            set_value(tx, BODIES_FULL, &false)?;
            set_value(tx, FULL, &false)?;
        }
        return Ok(());
    }
    let mut body_changed = false;
    loop {
        let ids = {
            let mut statement = tx.prepare(
                "SELECT c.thread, c.bytes FROM contents c JOIN threads t ON t.rowid = c.thread
                 WHERE t.labels NOT LIKE '%\"DRAFT\"%'
                   AND NOT EXISTS (SELECT 1 FROM cache_pending p WHERE p.thread = t.rowid)
                 ORDER BY c.opened_ms, c.thread LIMIT ?1",
            )?;
            statement
                .query_map([BATCH], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if ids.is_empty() {
            break;
        }
        let mut deficit = used_bytes(tx)?.saturating_sub(bytes);
        for (id, size) in ids {
            tx.execute("DELETE FROM contents WHERE thread = ?1", [id])?;
            index(tx, id)?;
            deficit = deficit.saturating_sub(size.max(0) as u64);
            if deficit == 0 {
                break;
            }
        }
        if !body_changed {
            set_value(tx, BODIES_FULL, &true)?;
        }
        body_changed = true;
        if used_bytes(tx)? <= bytes {
            return Ok(());
        }
    }
    // Only merge once, before giving up summaries. FTS5 merges smaller
    // deletes during normal writes. Optimizing each batch rewrites the
    // entire index hundreds of times during a large budget reduction.
    if body_changed {
        optimize(tx)?;
        if used_bytes(tx)? <= bytes {
            return Ok(());
        }
    }
    // Provider listing shortcuts are expendable before canonical summaries.
    loop {
        let removed = tx.execute(
            "DELETE FROM listed WHERE (id, recipient) IN
             (SELECT id, recipient FROM listed WHERE row NOT LIKE '%\"DRAFT\"%'
              AND NOT EXISTS (SELECT 1 FROM threads t JOIN cache_pending p ON p.thread=t.rowid
                              WHERE t.id=listed.id)
              ORDER BY timestamp_ms LIMIT ?1)",
            [BATCH],
        )?;
        if removed == 0 {
            break;
        }
        if used_bytes(tx)? <= bytes {
            return Ok(());
        }
    }
    loop {
        let ids = {
            let mut statement = tx.prepare(
                "SELECT rowid, timestamp_ms FROM threads t WHERE labels NOT LIKE '%\"DRAFT\"%'
                 AND NOT EXISTS (SELECT 1 FROM cache_pending p WHERE p.thread = t.rowid)
                 ORDER BY fetched_ms, rowid LIMIT ?1",
            )?;
            statement
                .query_map([BATCH], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if ids.is_empty() {
            break;
        }
        set_value(tx, FULL, &true)?;
        for (id, timestamp) in ids {
            // Every mailbox (including All Mail's shared coverage) must stop before
            // this gap. NULL next_page makes extend rediscover a safe server token.
            tx.execute(
                "UPDATE mailboxes SET edge_ms=?1, edge_id=?2, next_page=NULL,
                 complete=0, at_window=0 WHERE complete=1
                 OR (edge_ms,edge_id) <= (?1,?3)",
                params![timestamp, id.saturating_add(1), id],
            )?;
            tx.execute("DELETE FROM search WHERE rowid = ?1", [id])?;
            tx.execute("DELETE FROM threads WHERE rowid = ?1", [id])?;
        }
        if used_bytes(tx)? <= bytes {
            return Ok(());
        }
    }
    // Only protected work or irreducible database overhead remains.
    set_value(tx, FULL, &true)
}
