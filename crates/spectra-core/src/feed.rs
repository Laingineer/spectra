//! What Spectra knows about other people's public images: the Discover feed
//! (a local cache of their pins), who you follow, and the NSFW hash list.
//!
//! The feed is a cache: everything in it came from a peer's shared boards
//! and can be fetched again. Keeping it locally is what lets Discover show
//! something the moment Spectra opens, before I2P tunnels are up, and keeps
//! browsed boards viewable offline.

use crate::catalog::Catalog;
use anyhow::Result;
use rusqlite::{OptionalExtension, params};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS feed_items (
    persona TEXT NOT NULL,
    hash TEXT NOT NULL,
    preview TEXT NOT NULL,
    placeholder BLOB,
    title TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '',
    width INTEGER NOT NULL DEFAULT 0,
    height INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL DEFAULT 0,
    board TEXT NOT NULL DEFAULT '',
    first_seen INTEGER NOT NULL,
    PRIMARY KEY (persona, hash)
);
CREATE INDEX IF NOT EXISTS feed_items_seen ON feed_items (first_seen DESC);
CREATE TABLE IF NOT EXISTS feed_sources (
    persona TEXT PRIMARY KEY,
    fetched_at INTEGER NOT NULL,
    heads TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS follows (
    persona TEXT PRIMARY KEY,
    since INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS nsfw (
    hash TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    added_at INTEGER NOT NULL
);
";

/// Tags that put an image on the local NSFW list by default.
pub const DEFAULT_NSFW_TAGS: &str = "nsfw, explicit, 18+, adult, porn, nude, nudity, lewd, gore";

/// One pin seen on someone else's node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedItem {
    pub persona: String,
    pub hash: String,
    pub preview: String,
    pub placeholder: Vec<u8>,
    pub title: String,
    pub tags: Vec<String>,
    pub width: u32,
    pub height: u32,
    pub size: u64,
    /// Title of the board it was on, if any.
    pub board: String,
    pub first_seen: i64,
}

#[derive(Clone, Debug, Default)]
pub struct FeedSource {
    pub fetched_at: i64,
    /// The peer's board heads at the last fetch, so unchanged boards
    /// needn't be fetched again.
    pub heads: String,
    pub error: String,
}

/// How NSFW-listed images are shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NsfwMode {
    Blur,
    Hide,
    Show,
}

impl NsfwMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NsfwMode::Blur => "blur",
            NsfwMode::Hide => "hide",
            NsfwMode::Show => "show",
        }
    }

    pub fn parse(s: &str) -> NsfwMode {
        match s {
            "hide" => NsfwMode::Hide,
            "show" => NsfwMode::Show,
            _ => NsfwMode::Blur,
        }
    }
}

/// True if any of `tags` is one of the comma-separated `nsfw_tags`.
pub fn has_nsfw_tag(tags: &[String], nsfw_tags: &str) -> bool {
    let set: Vec<String> = nsfw_tags
        .split(',')
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    tags.iter().any(|t| set.contains(&t.trim().to_lowercase()))
}

fn item_from_row(r: &rusqlite::Row) -> rusqlite::Result<FeedItem> {
    let tags: String = r.get(5)?;
    Ok(FeedItem {
        persona: r.get(0)?,
        hash: r.get(1)?,
        preview: r.get(2)?,
        placeholder: r.get::<_, Option<Vec<u8>>>(3)?.unwrap_or_default(),
        title: r.get(4)?,
        tags: tags
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(String::from)
            .collect(),
        width: r.get(6)?,
        height: r.get(7)?,
        size: r.get::<_, i64>(8)? as u64,
        board: r.get(9)?,
        first_seen: r.get(10)?,
    })
}

const COLS: &str = "f.persona, f.hash, f.preview, f.placeholder, f.title, f.tags, f.width, f.height, f.size, f.board, f.first_seen";

impl Catalog {
    /// Replace what we know a peer shares. New pins keep the time they were
    /// first seen; pins the peer no longer shares are dropped. Returns how
    /// many pins are new.
    pub fn sync_feed(&mut self, persona: &str, items: &[FeedItem], now: i64) -> Result<usize> {
        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS feed_keep (h TEXT PRIMARY KEY); DELETE FROM feed_keep;",
        )?;
        let mut new = 0;
        for i in items {
            tx.execute("INSERT OR IGNORE INTO feed_keep (h) VALUES (?1)", [&i.hash])?;
            let n = tx.execute(
                "INSERT INTO feed_items (persona, hash, preview, placeholder, title, tags, width, height, size, board, first_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT (persona, hash) DO UPDATE SET
                    preview = excluded.preview, placeholder = excluded.placeholder,
                    title = excluded.title, tags = excluded.tags, width = excluded.width,
                    height = excluded.height, size = excluded.size, board = excluded.board",
                params![
                    persona,
                    i.hash,
                    i.preview,
                    i.placeholder,
                    i.title,
                    i.tags.join(", "),
                    i.width,
                    i.height,
                    i.size as i64,
                    i.board,
                    now
                ],
            )?;
            // `changes()` is 1 for both insert and update, so check age.
            let fresh: i64 = tx.query_row(
                "SELECT first_seen FROM feed_items WHERE persona = ?1 AND hash = ?2",
                params![persona, i.hash],
                |r| r.get(0),
            )?;
            if n > 0 && fresh == now {
                new += 1;
            }
        }
        tx.execute(
            "DELETE FROM feed_items WHERE persona = ?1 AND hash NOT IN (SELECT h FROM feed_keep)",
            [persona],
        )?;
        tx.execute_batch("DELETE FROM feed_keep;")?;
        tx.commit()?;
        Ok(new)
    }

    /// Newest pins first. `following` limits it to people you follow;
    /// `q` filters by title or tag.
    pub fn feed(
        &self,
        following: bool,
        q: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<FeedItem>> {
        let like = format!("%{}%", q.trim().to_lowercase());
        let sql = format!(
            "SELECT {COLS} FROM feed_items f
             WHERE (?1 = 0 OR f.persona IN (SELECT persona FROM follows))
               AND (?2 = '%%' OR lower(f.title) LIKE ?2 OR lower(f.tags) LIKE ?2 OR lower(f.board) LIKE ?2)
             ORDER BY f.first_seen DESC, f.rowid DESC
             LIMIT ?3 OFFSET ?4"
        );
        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map(
            params![following as i64, like, limit as i64, offset as i64],
            item_from_row,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Just enough of every matching pin to order them (see `rank`).
    pub fn feed_keys(&self, following: bool, q: &str) -> Result<Vec<crate::rank::FeedKey>> {
        let like = format!("%{}%", q.trim().to_lowercase());
        let mut st = self.conn.prepare(
            "SELECT f.rowid, f.persona, f.hash, f.first_seen, f.tags FROM feed_items f
             WHERE (?1 = 0 OR f.persona IN (SELECT persona FROM follows))
               AND (?2 = '%%' OR lower(f.title) LIKE ?2 OR lower(f.tags) LIKE ?2 OR lower(f.board) LIKE ?2)",
        )?;
        let rows = st.query_map(params![following as i64, like], |r| {
            let tags: String = r.get(4)?;
            Ok(crate::rank::FeedKey {
                rowid: r.get(0)?,
                persona: r.get(1)?,
                hash: r.get(2)?,
                first_seen: r.get(3)?,
                tags: tags
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(String::from)
                    .collect(),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The pins with these row ids, in the order given.
    pub fn feed_rows(&self, rowids: &[i64]) -> Result<Vec<FeedItem>> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {COLS} FROM feed_items f WHERE f.rowid = ?1"
        ))?;
        let mut out = Vec::with_capacity(rowids.len());
        for id in rowids {
            if let Some(i) = st.query_row([id], item_from_row).optional()? {
                out.push(i);
            }
        }
        Ok(out)
    }

    /// Hashes of every image in the library.
    pub fn library_hashes(&self) -> Result<std::collections::HashSet<String>> {
        let mut st = self.conn.prepare("SELECT hash FROM images")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn feed_count(&self) -> Result<usize> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM feed_items", [], |r| {
                r.get::<_, i64>(0)
            })? as usize)
    }

    /// One cached pin.
    pub fn feed_item(&self, persona: &str, hash: &str) -> Result<Option<FeedItem>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {COLS} FROM feed_items f WHERE f.persona = ?1 AND f.hash = ?2"),
                params![persona, hash],
                item_from_row,
            )
            .optional()?)
    }

    /// Someone's newest cached pins, leaving one out.
    pub fn feed_from(&self, persona: &str, except: &str, limit: usize) -> Result<Vec<FeedItem>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {COLS} FROM feed_items f WHERE f.persona = ?1 AND f.hash != ?2
             ORDER BY f.first_seen DESC, f.rowid DESC LIMIT ?3"
        ))?;
        let rows = st.query_map(params![persona, except, limit as i64], item_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn forget_feed(&mut self, persona: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM feed_items WHERE persona = ?1", [persona])?;
        self.conn
            .execute("DELETE FROM feed_sources WHERE persona = ?1", [persona])?;
        Ok(())
    }

    pub fn feed_source(&self, persona: &str) -> Result<Option<FeedSource>> {
        Ok(self
            .conn
            .query_row(
                "SELECT fetched_at, heads, error FROM feed_sources WHERE persona = ?1",
                [persona],
                |r| {
                    Ok(FeedSource {
                        fetched_at: r.get(0)?,
                        heads: r.get(1)?,
                        error: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn set_feed_source(&mut self, persona: &str, s: &FeedSource) -> Result<()> {
        self.conn.execute(
            "INSERT INTO feed_sources (persona, fetched_at, heads, error) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (persona) DO UPDATE SET fetched_at = excluded.fetched_at,
                heads = excluded.heads, error = excluded.error",
            params![persona, s.fetched_at, s.heads, s.error],
        )?;
        Ok(())
    }

    // ---------- follows ----------

    pub fn set_follow(&mut self, persona: &str, on: bool, now: i64) -> Result<()> {
        if on {
            self.conn.execute(
                "INSERT OR IGNORE INTO follows (persona, since) VALUES (?1, ?2)",
                params![persona, now],
            )?;
        } else {
            self.conn
                .execute("DELETE FROM follows WHERE persona = ?1", [persona])?;
        }
        Ok(())
    }

    pub fn follows(&self) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT persona FROM follows ORDER BY since")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---------- NSFW list ----------

    /// Add a hash to the local NSFW list. An entry the user set by hand
    /// (marked, or unmarked with `allow`) is never replaced by an
    /// automatic one.
    pub fn nsfw_add(&mut self, hash: &str, source: &str, now: i64) -> Result<()> {
        // The user's own choices always apply; automatic ones don't
        // override them.
        let guard = if source == "manual" || source == "allow" {
            ""
        } else {
            "WHERE nsfw.source NOT IN ('manual', 'allow')"
        };
        self.conn.execute(
            &format!(
                "INSERT INTO nsfw (hash, source, added_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (hash) DO UPDATE SET source = excluded.source,
                 added_at = excluded.added_at {guard}"
            ),
            params![hash, source, now],
        )?;
        Ok(())
    }

    /// Unmark a hash. If a subscribed list still has it, remember that the
    /// user said no, so the image isn't blurred again on the next refresh.
    pub fn nsfw_remove(&mut self, hash: &str, now: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM nsfw WHERE hash = ?1", [hash])?;
        if self.in_shared_nsfw(hash)? {
            self.nsfw_add(hash, "allow", now)?;
        }
        Ok(())
    }

    /// On the user's own list, or on a subscribed list and not allowed.
    pub fn is_nsfw(&self, hash: &str) -> Result<bool> {
        let source: Option<String> = self
            .conn
            .query_row("SELECT source FROM nsfw WHERE hash = ?1", [hash], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(match source.as_deref() {
            Some("allow") => false,
            Some(_) => true,
            None => self.in_shared_nsfw(hash)?,
        })
    }

    /// The user's own list: (hash, source, added_at), newest first.
    pub fn nsfw_list(&self) -> Result<Vec<(String, String, i64)>> {
        let mut st = self.conn.prepare(
            "SELECT hash, source, added_at FROM nsfw WHERE source <> 'allow' ORDER BY added_at DESC",
        )?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
