//! Blocking nodes, the queue of new images waiting for a title and tags,
//! and clearing cached data.

use crate::catalog::{Catalog, IMAGE_COLS, ImageRecord};
use anyhow::Result;
use rusqlite::{OptionalExtension, params};

/// A blocked node, by persona key or by I2P address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blocked {
    /// The persona (hex) or address (`….b32.i2p`) that is blocked.
    pub key: String,
    /// "persona" or "addr".
    pub kind: String,
    /// What it was called when blocked.
    pub label: String,
    /// For an address: the persona it belonged to, if known.
    pub persona: String,
    pub blocked_at: i64,
}

/// How much cached data there is, for Settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Pins from other people in the Discover cache.
    pub pins: usize,
    /// Nodes met through introductions, address books or inbound calls
    /// that you never added yourself (strangers).
    pub peers: usize,
    /// Address-book names already checked.
    pub probes: usize,
    pub thumbnails: usize,
    pub thumbnail_bytes: u64,
    /// Full-size images viewed but not saved, and unfinished downloads.
    pub other_files: usize,
    pub other_bytes: u64,
}

/// What a clear removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleared {
    pub pins: usize,
    pub peers: usize,
    pub thumbnails: usize,
    pub other_files: usize,
    pub bytes: u64,
}

impl Catalog {
    // ---------- blocking ----------

    /// Block a persona (and the address it uses): it is forgotten (peer
    /// record, cached pins, follow, NSFW subscription) and never contacted
    /// or accepted again until unblocked.
    pub fn block(&mut self, persona: &str, addr: &str, label: &str, now: i64) -> Result<()> {
        let tx = self.conn.transaction()?;
        if !persona.is_empty() {
            tx.execute(
                "INSERT INTO blocked (key, kind, label, persona, blocked_at) VALUES (?1, 'persona', ?2, ?1, ?3)
                 ON CONFLICT (key) DO UPDATE SET label = excluded.label",
                params![persona, label, now],
            )?;
            for sql in [
                "DELETE FROM feed_items WHERE persona = ?1",
                "DELETE FROM feed_sources WHERE persona = ?1",
                "DELETE FROM follows WHERE persona = ?1",
                "DELETE FROM nsfw_subs WHERE persona = ?1",
                "DELETE FROM nsfw_shared WHERE persona = ?1",
                "DELETE FROM peers WHERE persona = ?1",
            ] {
                tx.execute(sql, [persona])?;
            }
        }
        if !addr.is_empty() {
            tx.execute(
                "INSERT INTO blocked (key, kind, label, persona, blocked_at) VALUES (?1, 'addr', ?2, ?3, ?4)
                 ON CONFLICT (key) DO UPDATE SET label = excluded.label",
                params![addr, label, persona, now],
            )?;
            // Someone else's record at that address goes too.
            let others: Vec<String> = {
                let mut st = tx.prepare("SELECT persona FROM peers WHERE addr = ?1")?;
                st.query_map([addr], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?
            };
            for p in others {
                for sql in [
                    "DELETE FROM feed_items WHERE persona = ?1",
                    "DELETE FROM feed_sources WHERE persona = ?1",
                    "DELETE FROM follows WHERE persona = ?1",
                    "DELETE FROM peers WHERE persona = ?1",
                ] {
                    tx.execute(sql, [&p])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Unblock a persona or address, and the address or persona blocked
    /// with it.
    pub fn unblock(&mut self, key: &str) -> Result<()> {
        let persona: Option<String> = self
            .conn
            .query_row("SELECT persona FROM blocked WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?;
        self.conn
            .execute("DELETE FROM blocked WHERE key = ?1", [key])?;
        if let Some(p) = persona.filter(|p| !p.is_empty()) {
            self.conn
                .execute("DELETE FROM blocked WHERE key = ?1 OR persona = ?1", [p])?;
        }
        Ok(())
    }

    pub fn is_blocked(&self, key: &str) -> Result<bool> {
        if key.is_empty() {
            return Ok(false);
        }
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM blocked WHERE key = ?1")?
            .exists([key])?)
    }

    /// Blocked personas and addresses, newest first. An address blocked
    /// together with its persona is listed once, under the persona.
    pub fn blocked(&self) -> Result<Vec<Blocked>> {
        let mut st = self.conn.prepare(
            "SELECT key, kind, label, persona, blocked_at FROM blocked b
             WHERE kind = 'persona' OR persona = ''
                OR NOT EXISTS (SELECT 1 FROM blocked p WHERE p.key = b.persona)
             ORDER BY blocked_at DESC, key",
        )?;
        let rows = st.query_map([], |r| {
            Ok(Blocked {
                key: r.get(0)?,
                kind: r.get(1)?,
                label: r.get(2)?,
                persona: r.get(3)?,
                blocked_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---------- review queue ----------

    pub fn queue_review(&mut self, hash: &str, now: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO to_review (hash, added_at, seq)
             VALUES (?1, ?2, (SELECT COALESCE(MAX(seq), 0) + 1 FROM to_review))",
            params![hash, now],
        )?;
        Ok(())
    }

    /// Images waiting for review, in the order they came in.
    pub fn review_queue(&self, limit: usize) -> Result<Vec<ImageRecord>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {IMAGE_COLS} FROM to_review r JOIN images i ON i.hash = r.hash
             ORDER BY r.seq LIMIT ?1"
        ))?;
        let mut v: Vec<ImageRecord> = st
            .query_map([limit as i64], Catalog::row_to_image)?
            .collect::<rusqlite::Result<_>>()?;
        self.fill_tags(&mut v)?;
        Ok(v)
    }

    pub fn review_count(&self) -> Result<usize> {
        Ok(self.conn.query_row(
            "SELECT count(*) FROM to_review r JOIN images i ON i.hash = r.hash",
            [],
            |r| r.get::<_, i64>(0),
        )? as usize)
    }

    pub fn reviewed(&mut self, hash: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM to_review WHERE hash = ?1", [hash])?;
        Ok(())
    }

    pub fn clear_review(&mut self) -> Result<usize> {
        Ok(self.conn.execute("DELETE FROM to_review", [])?)
    }

    // ---------- caches ----------

    /// Strangers: nodes the user never added and never raised to known or
    /// friend.
    pub fn stranger_count(&self) -> Result<usize> {
        Ok(self.conn.query_row(
            "SELECT count(*) FROM peers WHERE trust = 'stranger' AND source != 'manual'",
            [],
            |r| r.get::<_, i64>(0),
        )? as usize)
    }

    pub fn probe_count(&self) -> Result<usize> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM name_probes", [], |r| {
                r.get::<_, i64>(0)
            })? as usize)
    }

    /// Drop every cached pin. Returns how many there were.
    pub fn clear_feed_cache(&mut self) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let n = tx.execute("DELETE FROM feed_items", [])?;
        tx.execute("DELETE FROM feed_sources", [])?;
        tx.commit()?;
        Ok(n)
    }

    /// Forget strangers that aren't followed (and their pins), plus which
    /// address-book names were checked, so discovery starts afresh.
    pub fn clear_strangers(&mut self) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let gone: Vec<String> = {
            let mut st = tx.prepare(
                "SELECT persona FROM peers WHERE trust = 'stranger' AND source != 'manual'
                   AND persona NOT IN (SELECT persona FROM follows)
                   AND persona NOT IN (SELECT persona FROM nsfw_subs)
                   AND persona NOT IN (SELECT DISTINCT peer FROM messages)",
            )?;
            st.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        for p in &gone {
            tx.execute("DELETE FROM feed_items WHERE persona = ?1", [p])?;
            tx.execute("DELETE FROM feed_sources WHERE persona = ?1", [p])?;
            tx.execute("DELETE FROM peers WHERE persona = ?1", [p])?;
        }
        tx.execute("DELETE FROM name_probes", [])?;
        tx.execute(
            "UPDATE address_books SET last_fetch = NULL, last_ok = NULL",
            [],
        )?;
        tx.commit()?;
        Ok(gone.len())
    }

    /// Previews the library still needs (its own images').
    pub fn library_previews(&self) -> Result<std::collections::HashSet<String>> {
        let mut st = self.conn.prepare("SELECT preview FROM images")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
