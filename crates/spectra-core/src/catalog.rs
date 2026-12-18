//! SQLite index of images, tags, boards and settings. It can always be
//! rebuilt from the blob store and manifests; it is never the source of truth
//! for image bytes.

use crate::settings::Settings;
use crate::share::{Share, Trust};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageRecord {
    pub hash: String,
    pub preview: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub size: u64,
    pub title: String,
    pub note: String,
    pub original_name: String,
    pub added_at: i64,
    pub stripped: bool,
    /// ThumbHash placeholder (~25 bytes).
    pub placeholder: Vec<u8>,
    pub share: Share,
    /// Persona (hex) of the peer this was saved from, if any. Never shared.
    pub source: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Board {
    pub id: String,
    pub title: String,
    pub description: String,
    pub created_at: i64,
    pub head: Option<String>,
    pub item_count: u32,
    pub share: Share,
    /// Preview hashes of the first few items, for the board card.
    pub covers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub manifest: String,
    pub created_at: i64,
    pub item_count: u32,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS images (
    hash TEXT PRIMARY KEY,
    preview TEXT NOT NULL,
    mime TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    size INTEGER NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    original_name TEXT NOT NULL DEFAULT '',
    added_at INTEGER NOT NULL,
    stripped INTEGER NOT NULL DEFAULT 1,
    share TEXT NOT NULL DEFAULT 'private'
);
CREATE TABLE IF NOT EXISTS tags (
    image TEXT NOT NULL REFERENCES images(hash) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    PRIMARY KEY (image, tag)
);
CREATE INDEX IF NOT EXISTS tags_by_tag ON tags(tag);
CREATE TABLE IF NOT EXISTS boards (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    head TEXT,
    share TEXT NOT NULL DEFAULT 'private'
);
CREATE TABLE IF NOT EXISTS board_items (
    board TEXT NOT NULL REFERENCES boards(id) ON DELETE CASCADE,
    image TEXT NOT NULL REFERENCES images(hash) ON DELETE CASCADE,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (board, image)
);
CREATE TABLE IF NOT EXISTS board_history (
    board TEXT NOT NULL REFERENCES boards(id) ON DELETE CASCADE,
    manifest TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    item_count INTEGER NOT NULL,
    seq INTEGER PRIMARY KEY AUTOINCREMENT
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS peers (
    persona TEXT PRIMARY KEY,
    network TEXT NOT NULL,
    addr TEXT NOT NULL,
    nickname TEXT NOT NULL DEFAULT '',
    trust TEXT NOT NULL DEFAULT 'known',
    source TEXT NOT NULL DEFAULT 'manual',
    announce_ok INTEGER NOT NULL DEFAULT 0,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER,
    last_error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    peer TEXT NOT NULL,
    outgoing INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    signature BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    state TEXT NOT NULL,
    read INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS messages_by_peer ON messages(peer, id);
CREATE TABLE IF NOT EXISTS published (
    board TEXT NOT NULL REFERENCES boards(id) ON DELETE CASCADE,
    persona TEXT NOT NULL,
    head TEXT NOT NULL,
    PRIMARY KEY (board, persona)
);
CREATE VIRTUAL TABLE IF NOT EXISTS images_fts USING fts5(
    hash UNINDEXED, title, note, tags, name, tokenize = 'unicode61 remove_diacritics 2'
);
"#;

/// Blocked nodes and the import review queue.
const EXTRA_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS blocked (
    key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    persona TEXT NOT NULL DEFAULT '',
    blocked_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS to_review (
    hash TEXT PRIMARY KEY REFERENCES images(hash) ON DELETE CASCADE,
    added_at INTEGER NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0
);
";

/// Normalise user-typed tags: "Brutalist Architecture, #Concrete" ->
/// ["brutalist-architecture", "concrete"].
pub fn parse_tags(input: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in input.split([',', '\n']) {
        let t: String = raw
            .trim()
            .trim_start_matches('#')
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join("-")
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
            .take(40)
            .collect();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// Turn free text into a safe FTS5 query: every word must match as a prefix.
fn fts_query(q: &str) -> Option<String> {
    let words: Vec<String> = q
        .split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '_'))
        .flat_map(|w| w.split('-'))
        .filter(|w| !w.is_empty())
        .map(|w| format!("\"{}\"*", w.replace('"', "")))
        .collect();
    (!words.is_empty()).then(|| words.join(" "))
}

pub struct Catalog {
    pub(crate) conn: Connection,
}

pub(crate) const IMAGE_COLS: &str = "i.hash, i.preview, i.mime, i.width, i.height, i.size, i.title, i.note, i.original_name, i.added_at, i.stripped, i.share, i.source, i.placeholder";

impl Catalog {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        // synchronous = NORMAL: with WAL the catalog still can't be corrupted
        // by a crash, but it no longer waits for the disk after every single
        // change, which on a USB stick or hard disk made imports crawl.
        // temp_store = MEMORY: SQLite's sort and temp files would otherwise go
        // to the system temp folder, outside Spectra's own folder.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY;",
        )?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch(crate::feed::SCHEMA)?;
        conn.execute_batch(crate::discovery::SCHEMA)?;
        // Migrations for libraries created by earlier versions.
        let has_source: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('images') WHERE name = 'source'")?
            .exists([])?;
        if !has_source {
            conn.execute_batch("ALTER TABLE images ADD COLUMN source TEXT")?;
        }
        let has_placeholder: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('images') WHERE name = 'placeholder'")?
            .exists([])?;
        if !has_placeholder {
            conn.execute_batch("ALTER TABLE images ADD COLUMN placeholder BLOB")?;
        }
        let has_age: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('peers') WHERE name = 'age_recipient'")?
            .exists([])?;
        if !has_age {
            conn.execute_batch(
                "ALTER TABLE peers ADD COLUMN age_recipient TEXT NOT NULL DEFAULT ''",
            )?;
        }
        let has_self_copy: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('messages') WHERE name = 'self_copy'")?
            .exists([])?;
        if !has_self_copy {
            conn.execute_batch("ALTER TABLE messages ADD COLUMN self_copy BLOB")?;
        }
        let has_intro: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('peers') WHERE name = 'introduced_by'")?
            .exists([])?;
        if !has_intro {
            conn.execute_batch(
                "ALTER TABLE peers ADD COLUMN introduced_by TEXT NOT NULL DEFAULT ''",
            )?;
        }
        let has_name: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('peers') WHERE name = 'name'")?
            .exists([])?;
        if !has_name {
            conn.execute_batch("ALTER TABLE peers ADD COLUMN name TEXT NOT NULL DEFAULT ''")?;
        }
        conn.execute_batch(EXTRA_SCHEMA)?;
        Ok(Self { conn })
    }

    // ---------- images ----------

    /// Insert a new image. Returns false if it was already in the catalog.
    pub fn insert_image(&mut self, r: &ImageRecord) -> Result<bool> {
        let tx = self.conn.transaction()?;
        let n = tx.execute(
            "INSERT OR IGNORE INTO images (hash, preview, mime, width, height, size, title, note, original_name, added_at, stripped, share, source, placeholder)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![r.hash, r.preview, r.mime, r.width, r.height, r.size as i64, r.title, r.note, r.original_name, r.added_at, r.stripped, r.share.as_str(), r.source, r.placeholder,],
        )?;
        if n == 1 {
            for t in &r.tags {
                tx.execute(
                    "INSERT OR IGNORE INTO tags (image, tag) VALUES (?1, ?2)",
                    params![r.hash, t],
                )?;
            }
            Self::reindex(&tx, &r.hash)?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    fn reindex(conn: &Connection, hash: &str) -> Result<()> {
        conn.execute("DELETE FROM images_fts WHERE hash = ?1", [hash])?;
        conn.execute(
            "INSERT INTO images_fts (hash, title, note, tags, name)
             SELECT i.hash, i.title, i.note,
                    COALESCE((SELECT group_concat(replace(tag, '-', ' '), ' ') FROM tags WHERE image = i.hash), ''),
                    i.original_name
             FROM images i WHERE i.hash = ?1",
            [hash],
        )?;
        Ok(())
    }

    pub(crate) fn row_to_image(row: &rusqlite::Row) -> rusqlite::Result<ImageRecord> {
        Ok(ImageRecord {
            hash: row.get(0)?,
            preview: row.get(1)?,
            mime: row.get(2)?,
            width: row.get(3)?,
            height: row.get(4)?,
            size: row.get::<_, i64>(5)? as u64,
            title: row.get(6)?,
            note: row.get(7)?,
            original_name: row.get(8)?,
            added_at: row.get(9)?,
            stripped: row.get(10)?,
            share: Share::parse(&row.get::<_, String>(11)?),
            source: row.get(12)?,
            placeholder: row.get::<_, Option<Vec<u8>>>(13)?.unwrap_or_default(),
            tags: Vec::new(),
        })
    }

    pub(crate) fn fill_tags(&self, imgs: &mut [ImageRecord]) -> Result<()> {
        let mut st = self
            .conn
            .prepare_cached("SELECT tag FROM tags WHERE image = ?1 ORDER BY tag")?;
        for img in imgs {
            img.tags = st
                .query_map([&img.hash], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
        }
        Ok(())
    }

    pub fn get_image(&self, hash: &str) -> Result<Option<ImageRecord>> {
        let img = self
            .conn
            .query_row(
                &format!("SELECT {IMAGE_COLS} FROM images i WHERE i.hash = ?1"),
                [hash],
                Self::row_to_image,
            )
            .optional()?;
        Ok(match img {
            Some(i) => {
                let mut v = [i];
                self.fill_tags(&mut v)?;
                let [i] = v;
                Some(i)
            }
            None => None,
        })
    }

    pub fn set_image_meta(
        &mut self,
        hash: &str,
        title: &str,
        note: &str,
        tags: &[String],
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE images SET title = ?2, note = ?3 WHERE hash = ?1",
            params![hash, title, note],
        )?;
        tx.execute("DELETE FROM tags WHERE image = ?1", [hash])?;
        for t in tags {
            tx.execute(
                "INSERT OR IGNORE INTO tags (image, tag) VALUES (?1, ?2)",
                params![hash, t],
            )?;
        }
        Self::reindex(&tx, hash)?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_image(&mut self, hash: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM images_fts WHERE hash = ?1", [hash])?;
        tx.execute("DELETE FROM images WHERE hash = ?1", [hash])?;
        tx.commit()?;
        Ok(())
    }

    /// Newest first. With a query, results are ranked by relevance.
    pub fn list_images(
        &self,
        query: Option<&str>,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<ImageRecord>> {
        let mut imgs: Vec<ImageRecord> = match query.and_then(fts_query) {
            Some(q) => {
                let mut st = self.conn.prepare(&format!(
                    "SELECT {IMAGE_COLS} FROM images_fts f JOIN images i ON i.hash = f.hash
                     WHERE images_fts MATCH ?1 ORDER BY bm25(images_fts, 0, 4.0, 1.0, 3.0, 1.0), i.added_at DESC
                     LIMIT ?2 OFFSET ?3"
                ))?;
                st.query_map(params![q, limit, offset], Self::row_to_image)?
                    .collect::<Result<_, _>>()?
            }
            None => {
                let mut st = self.conn.prepare(&format!(
                    "SELECT {IMAGE_COLS} FROM images i ORDER BY i.added_at DESC, i.rowid DESC LIMIT ?1 OFFSET ?2"
                ))?;
                st.query_map(params![limit, offset], Self::row_to_image)?
                    .collect::<Result<_, _>>()?
            }
        };
        self.fill_tags(&mut imgs)?;
        Ok(imgs)
    }

    pub fn image_count(&self) -> Result<u64> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM images", [], |r| r.get::<_, i64>(0))?
            as u64)
    }

    /// All tags with how many images carry each, most used first.
    pub fn tag_counts(&self, limit: u32) -> Result<Vec<(String, u32)>> {
        let mut st = self.conn.prepare(
            "SELECT tag, count(*) c FROM tags GROUP BY tag ORDER BY c DESC, tag LIMIT ?1",
        )?;
        Ok(st
            .query_map([limit], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?)
    }

    // ---------- boards ----------

    pub fn create_board(
        &mut self,
        id: &str,
        title: &str,
        description: &str,
        now: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO boards (id, title, description, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, title, description, now],
        )?;
        Ok(())
    }

    pub fn update_board(&mut self, id: &str, title: &str, description: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE boards SET title = ?2, description = ?3 WHERE id = ?1",
            params![id, title, description],
        )?;
        Ok(())
    }

    pub fn delete_board(&mut self, id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM boards WHERE id = ?1", [id])?;
        Ok(())
    }

    fn row_to_board(row: &rusqlite::Row) -> rusqlite::Result<Board> {
        Ok(Board {
            id: row.get(0)?,
            title: row.get(1)?,
            description: row.get(2)?,
            created_at: row.get(3)?,
            head: row.get(4)?,
            item_count: row.get(5)?,
            share: Share::parse(&row.get::<_, String>(6)?),
            covers: Vec::new(),
        })
    }

    fn fill_covers(&self, boards: &mut [Board]) -> Result<()> {
        let mut st = self.conn.prepare_cached(
            "SELECT i.preview FROM board_items b JOIN images i ON i.hash = b.image
             WHERE b.board = ?1 ORDER BY b.added_at DESC, b.rowid DESC LIMIT 3",
        )?;
        for b in boards {
            b.covers = st
                .query_map([&b.id], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
        }
        Ok(())
    }

    const BOARD_SELECT: &str = "SELECT b.id, b.title, b.description, b.created_at, b.head,
        (SELECT count(*) FROM board_items WHERE board = b.id), b.share FROM boards b";

    pub fn boards(&self) -> Result<Vec<Board>> {
        let mut st = self
            .conn
            .prepare(&format!("{} ORDER BY lower(b.title)", Self::BOARD_SELECT))?;
        let mut v: Vec<Board> = st
            .query_map([], Self::row_to_board)?
            .collect::<Result<_, _>>()?;
        self.fill_covers(&mut v)?;
        Ok(v)
    }

    pub fn board(&self, id: &str) -> Result<Option<Board>> {
        let b = self
            .conn
            .query_row(
                &format!("{} WHERE b.id = ?1", Self::BOARD_SELECT),
                [id],
                Self::row_to_board,
            )
            .optional()?;
        Ok(match b {
            Some(b) => {
                let mut v = [b];
                self.fill_covers(&mut v)?;
                let [b] = v;
                Some(b)
            }
            None => None,
        })
    }

    pub fn board_images(&self, id: &str) -> Result<Vec<ImageRecord>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {IMAGE_COLS} FROM board_items b JOIN images i ON i.hash = b.image
             WHERE b.board = ?1 ORDER BY b.added_at DESC, b.rowid DESC"
        ))?;
        let mut v: Vec<ImageRecord> = st
            .query_map([id], Self::row_to_image)?
            .collect::<Result<_, _>>()?;
        self.fill_tags(&mut v)?;
        Ok(v)
    }

    pub fn add_to_board(&mut self, board: &str, image: &str, now: i64) -> Result<bool> {
        Ok(self.conn.execute(
            "INSERT OR IGNORE INTO board_items (board, image, added_at) VALUES (?1, ?2, ?3)",
            params![board, image, now],
        )? == 1)
    }

    pub fn remove_from_board(&mut self, board: &str, image: &str) -> Result<bool> {
        Ok(self.conn.execute(
            "DELETE FROM board_items WHERE board = ?1 AND image = ?2",
            params![board, image],
        )? == 1)
    }

    pub fn boards_containing(&self, image: &str) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT board FROM board_items WHERE image = ?1")?;
        Ok(st
            .query_map([image], |r| r.get(0))?
            .collect::<Result<_, _>>()?)
    }

    pub fn record_commit(
        &mut self,
        board: &str,
        manifest: &str,
        created_at: i64,
        item_count: u32,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE boards SET head = ?2 WHERE id = ?1",
            params![board, manifest],
        )?;
        tx.execute(
            "INSERT INTO board_history (board, manifest, created_at, item_count) VALUES (?1, ?2, ?3, ?4)",
            params![board, manifest, created_at, item_count],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn history(&self, board: &str) -> Result<Vec<HistoryEntry>> {
        let mut st = self.conn.prepare(
            "SELECT manifest, created_at, item_count FROM board_history WHERE board = ?1 ORDER BY seq DESC",
        )?;
        Ok(st
            .query_map([board], |r| {
                Ok(HistoryEntry {
                    manifest: r.get(0)?,
                    created_at: r.get(1)?,
                    item_count: r.get(2)?,
                })
            })?
            .collect::<Result<_, _>>()?)
    }

    /// Images saved before placeholders existed: (hash, preview hash).
    pub fn missing_placeholders(&self) -> Result<Vec<(String, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT hash, preview FROM images WHERE placeholder IS NULL")?;
        Ok(st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?)
    }

    pub fn set_placeholder(&mut self, hash: &str, placeholder: &[u8]) -> Result<()> {
        self.conn.execute(
            "UPDATE images SET placeholder = ?2 WHERE hash = ?1",
            params![hash, placeholder],
        )?;
        Ok(())
    }

    // ---------- sharing ----------

    pub fn set_image_share(&mut self, hash: &str, share: Share) -> Result<()> {
        self.conn.execute(
            "UPDATE images SET share = ?2 WHERE hash = ?1",
            params![hash, share.as_str()],
        )?;
        Ok(())
    }

    pub fn set_board_share(&mut self, id: &str, share: Share) -> Result<()> {
        self.conn.execute(
            "UPDATE boards SET share = ?2 WHERE id = ?1",
            params![id, share.as_str()],
        )?;
        Ok(())
    }

    /// Boards a peer with this trust level may see.
    pub fn shared_boards(&self, trust: Trust) -> Result<Vec<Board>> {
        let scopes = trust.visible_scopes();
        let mut st = self.conn.prepare(&format!(
            "{} WHERE b.share IN (?1, ?2) ORDER BY lower(b.title)",
            Self::BOARD_SELECT
        ))?;
        let mut v: Vec<Board> = st
            .query_map(params![scopes[0], scopes[1]], Self::row_to_board)?
            .collect::<Result<_, _>>()?;
        self.fill_covers(&mut v)?;
        Ok(v)
    }

    /// Images shared on their own (not through a board).
    pub fn shared_loose_images(&self, trust: Trust) -> Result<Vec<ImageRecord>> {
        let scopes = trust.visible_scopes();
        let mut st = self.conn.prepare(&format!(
            "SELECT {IMAGE_COLS} FROM images i WHERE i.share IN (?1, ?2) ORDER BY i.added_at DESC"
        ))?;
        let mut v: Vec<ImageRecord> = st
            .query_map(params![scopes[0], scopes[1]], Self::row_to_image)?
            .collect::<Result<_, _>>()?;
        self.fill_tags(&mut v)?;
        Ok(v)
    }

    /// An image is visible if it is shared itself, or sits on a shared board.
    pub fn image_visible(&self, hash: &str, trust: Trust) -> Result<bool> {
        let s = trust.visible_scopes();
        Ok(self
            .conn
            .prepare_cached(
                "SELECT 1 FROM images i WHERE i.hash = ?1 AND (i.share IN (?2, ?3) OR EXISTS (
                SELECT 1 FROM board_items bi JOIN boards b ON b.id = bi.board
                WHERE bi.image = i.hash AND b.share IN (?2, ?3)))",
            )?
            .exists(params![hash, s[0], s[1]])?)
    }

    pub fn preview_visible(&self, preview: &str, trust: Trust) -> Result<bool> {
        let s = trust.visible_scopes();
        Ok(self
            .conn
            .prepare_cached(
                "SELECT 1 FROM images i WHERE i.preview = ?1 AND (i.share IN (?2, ?3) OR EXISTS (
                SELECT 1 FROM board_items bi JOIN boards b ON b.id = bi.board
                WHERE bi.image = i.hash AND b.share IN (?2, ?3)))",
            )?
            .exists(params![preview, s[0], s[1]])?)
    }

    pub fn published_head(&self, board: &str, persona: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT head FROM published WHERE board = ?1 AND persona = ?2",
                params![board, persona],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// A manifest may be served if it is this persona's current published
    /// head for a board the peer may see.
    pub fn published_manifest_visible(
        &self,
        manifest: &str,
        persona: &str,
        trust: Trust,
    ) -> Result<bool> {
        let s = trust.visible_scopes();
        Ok(self
            .conn
            .prepare_cached(
                "SELECT 1 FROM published p JOIN boards b ON b.id = p.board
                 WHERE p.head = ?1 AND p.persona = ?2 AND b.share IN (?3, ?4)",
            )?
            .exists(params![manifest, persona, s[0], s[1]])?)
    }

    pub fn set_published_head(&mut self, board: &str, persona: &str, head: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO published (board, persona, head) VALUES (?1, ?2, ?3)
             ON CONFLICT(board, persona) DO UPDATE SET head = excluded.head",
            params![board, persona, head],
        )?;
        Ok(())
    }

    // ---------- peers ----------

    /// Add or refresh a peer. Manual adds and trust upgrades win over gossip.
    pub fn upsert_peer(&mut self, p: &crate::share::PeerRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO peers (persona, network, addr, nickname, trust, source, announce_ok, first_seen, last_seen, name)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(persona) DO UPDATE SET
                name = CASE WHEN excluded.name != '' THEN excluded.name ELSE peers.name END,
                addr = CASE WHEN peers.source = 'manual' AND excluded.source != 'manual' THEN peers.addr ELSE excluded.addr END,
                nickname = CASE WHEN excluded.nickname != '' THEN excluded.nickname ELSE peers.nickname END,
                source = CASE WHEN peers.source = 'manual' THEN 'manual' ELSE excluded.source END,
                last_seen = COALESCE(excluded.last_seen, peers.last_seen)",
            params![p.persona, p.network, p.addr, p.nickname, p.trust.as_str(), p.source, p.announce_ok, p.first_seen, p.last_seen, crate::share::clean_name(&p.name)],
        )?;
        Ok(())
    }

    fn row_to_peer(r: &rusqlite::Row) -> rusqlite::Result<crate::share::PeerRecord> {
        Ok(crate::share::PeerRecord {
            persona: r.get(0)?,
            network: r.get(1)?,
            addr: r.get(2)?,
            nickname: r.get(3)?,
            trust: Trust::parse(&r.get::<_, String>(4)?),
            source: r.get(5)?,
            announce_ok: r.get(6)?,
            first_seen: r.get(7)?,
            last_seen: r.get(8)?,
            last_error: r.get(9)?,
            age_recipient: r.get(10)?,
            name: r.get(11)?,
        })
    }

    const PEER_COLS: &str = "persona, network, addr, nickname, trust, source, announce_ok, first_seen, last_seen, last_error, age_recipient, name";

    pub fn peers(&self) -> Result<Vec<crate::share::PeerRecord>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {} FROM peers ORDER BY trust = 'friend' DESC, last_seen IS NULL, last_seen DESC",
            Self::PEER_COLS
        ))?;
        Ok(st
            .query_map([], Self::row_to_peer)?
            .collect::<Result<_, _>>()?)
    }

    pub fn peer(&self, persona: &str) -> Result<Option<crate::share::PeerRecord>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {} FROM peers WHERE persona = ?1", Self::PEER_COLS),
                [persona],
                Self::row_to_peer,
            )
            .optional()?)
    }

    pub fn set_peer_trust(&mut self, persona: &str, trust: Trust) -> Result<()> {
        self.conn.execute(
            "UPDATE peers SET trust = ?2 WHERE persona = ?1",
            params![persona, trust.as_str()],
        )?;
        Ok(())
    }

    /// Remember which peer introduced this one (peer exchange).
    pub fn set_peer_introducer(&mut self, persona: &str, by: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE peers SET introduced_by = ?2 WHERE persona = ?1",
            params![persona, by],
        )?;
        Ok(())
    }

    /// The peer that introduced this one, if it came from peer exchange.
    pub fn peer_introducer(&self, persona: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT introduced_by FROM peers WHERE persona = ?1",
                [persona],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .filter(|s| !s.is_empty()))
    }

    /// Store the name a peer gave itself (ignored when empty).
    pub fn set_peer_name(&mut self, persona: &str, name: &str) -> Result<()> {
        let name = crate::share::clean_name(name);
        if !name.is_empty() {
            self.conn.execute(
                "UPDATE peers SET name = ?2 WHERE persona = ?1",
                params![persona, name],
            )?;
        }
        Ok(())
    }

    pub fn set_peer_nickname(&mut self, persona: &str, nickname: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE peers SET nickname = ?2 WHERE persona = ?1",
            params![persona, nickname],
        )?;
        Ok(())
    }

    pub fn peer_seen(&mut self, persona: &str, now: i64, announce_ok: Option<bool>) -> Result<()> {
        self.conn.execute(
            "UPDATE peers SET last_seen = ?2, last_error = '', announce_ok = COALESCE(?3, announce_ok) WHERE persona = ?1",
            params![persona, now, announce_ok],
        )?;
        Ok(())
    }

    pub fn peer_failed(&mut self, persona: &str, error: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE peers SET last_error = ?2 WHERE persona = ?1",
            params![persona, error],
        )?;
        Ok(())
    }

    pub fn delete_peer(&mut self, persona: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM peers WHERE persona = ?1", [persona])?;
        Ok(())
    }

    /// Peers we may tell others about: they opted in, were seen in the last
    /// week, and are not friends (friend lists are never gossiped).
    pub fn announceable_peers(
        &self,
        network: &str,
        since: i64,
        limit: u32,
    ) -> Result<Vec<crate::share::PeerRecord>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {} FROM peers WHERE network = ?1 AND announce_ok = 1 AND trust != 'friend'
             AND last_seen >= ?2 ORDER BY last_seen DESC LIMIT ?3",
            Self::PEER_COLS
        ))?;
        Ok(st
            .query_map(params![network, since, limit], Self::row_to_peer)?
            .collect::<Result<_, _>>()?)
    }

    pub fn set_peer_age_recipient(&mut self, persona: &str, recipient: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE peers SET age_recipient = ?2 WHERE persona = ?1",
            params![persona, recipient],
        )?;
        Ok(())
    }

    // ---------- messages ----------

    pub fn add_message(&mut self, m: &crate::share::MessageRecord) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO messages (peer, outgoing, ciphertext, signature, created_at, state, read, self_copy)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                m.peer,
                m.outgoing,
                m.ciphertext,
                m.signature,
                m.created_at,
                m.state.as_str(),
                m.read,
                (!m.self_copy.is_empty()).then_some(&m.self_copy)
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    fn row_to_message(r: &rusqlite::Row) -> rusqlite::Result<crate::share::MessageRecord> {
        Ok(crate::share::MessageRecord {
            id: r.get(0)?,
            peer: r.get(1)?,
            outgoing: r.get(2)?,
            ciphertext: r.get(3)?,
            signature: r.get(4)?,
            created_at: r.get(5)?,
            state: crate::share::MessageState::parse(&r.get::<_, String>(6)?),
            read: r.get(7)?,
            last_error: r.get(8)?,
            self_copy: r.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
        })
    }

    const MSG_COLS: &str =
        "id, peer, outgoing, ciphertext, signature, created_at, state, read, last_error, self_copy";

    pub fn messages_with(
        &self,
        peer: &str,
        limit: u32,
    ) -> Result<Vec<crate::share::MessageRecord>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {} FROM (SELECT {} FROM messages WHERE peer = ?1 ORDER BY id DESC LIMIT ?2) ORDER BY id",
            Self::MSG_COLS,
            Self::MSG_COLS
        ))?;
        Ok(st
            .query_map(params![peer, limit], Self::row_to_message)?
            .collect::<Result<_, _>>()?)
    }

    pub fn queued_messages(&self) -> Result<Vec<crate::share::MessageRecord>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {} FROM messages WHERE state = 'queued' ORDER BY id",
            Self::MSG_COLS
        ))?;
        Ok(st
            .query_map([], Self::row_to_message)?
            .collect::<Result<_, _>>()?)
    }

    pub fn set_message_state(
        &mut self,
        id: i64,
        state: crate::share::MessageState,
        error: &str,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE messages SET state = ?2, last_error = ?3 WHERE id = ?1",
            params![id, state.as_str(), error],
        )?;
        Ok(())
    }

    pub fn mark_read(&mut self, peer: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE messages SET read = 1 WHERE peer = ?1 AND outgoing = 0",
            [peer],
        )?;
        Ok(())
    }

    /// (peer, last message time, unread count), newest first.
    pub fn conversations(&self) -> Result<Vec<(String, i64, u32)>> {
        let mut st = self.conn.prepare(
            "SELECT peer, max(created_at), sum(CASE WHEN outgoing = 0 AND read = 0 THEN 1 ELSE 0 END)
             FROM messages GROUP BY peer ORDER BY max(id) DESC",
        )?;
        Ok(st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?)
    }

    // ---------- settings ----------

    pub fn settings(&self) -> Result<Settings> {
        let mut s = Settings::default();
        // `sam_port` (older versions) first, so `sam_address` wins.
        let mut st = self
            .conn
            .prepare("SELECT key, value FROM settings ORDER BY key = 'sam_port' DESC")?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (k, v) = row?;
            s.apply_pair(&k, &v);
        }
        Ok(s)
    }

    pub fn save_settings(&mut self, s: &Settings) -> Result<()> {
        let tx = self.conn.transaction()?;
        for (k, v) in s.to_pairs() {
            tx.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )?;
        }
        // Replaced by sam_address; a leftover row would override it.
        tx.execute("DELETE FROM settings WHERE key = 'sam_port'", [])?;
        tx.commit()?;
        Ok(())
    }
}
