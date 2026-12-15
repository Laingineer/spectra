//! Finding Spectra nodes through I2P's own address books, and using other
//! people's NSFW lists.
//!
//! I2P names (`something.i2p`) are published in address-book feeds: plain
//! `hosts.txt` files that registrars such as reg.i2p serve. Spectra reads
//! the feeds the user subscribed to, picks out names that look like Spectra
//! nodes, and asks each one over I2P whether it really is one ("probing").
//! The tables here remember the feeds, the probe results, and the NSFW
//! lists the user subscribed to.

use crate::catalog::Catalog;
use anyhow::Result;
use rusqlite::{OptionalExtension, params};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS address_books (
    url TEXT PRIMARY KEY,
    added_at INTEGER NOT NULL,
    last_fetch INTEGER,
    last_ok INTEGER,
    last_error TEXT NOT NULL DEFAULT '',
    names INTEGER NOT NULL DEFAULT 0,
    candidates INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS name_probes (
    b32 TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    probed_at INTEGER NOT NULL,
    persona TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS nsfw_subs (
    persona TEXT PRIMARY KEY,
    since INTEGER NOT NULL,
    fetched_at INTEGER,
    entries INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS nsfw_shared (
    persona TEXT NOT NULL,
    hash TEXT NOT NULL,
    PRIMARY KEY (persona, hash)
);
CREATE INDEX IF NOT EXISTS nsfw_shared_hash ON nsfw_shared (hash);
";

/// Address-book feeds subscribed to on first run when the user agrees.
/// reg.i2p is the registrar i2pd subscribes to by default; the second is
/// the feed i2pd uses to fill a new address book.
pub const DEFAULT_ADDRESS_BOOKS: &[&str] = &[
    "http://reg.i2p/hosts.txt",
    "http://shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p/hosts.txt",
];

/// An address-book feed (`hosts.txt`) the user subscribed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBook {
    pub url: String,
    pub added_at: i64,
    pub last_fetch: Option<i64>,
    pub last_ok: Option<i64>,
    pub last_error: String,
    /// Names in the feed at the last fetch.
    pub names: u32,
    /// Names that looked like Spectra nodes.
    pub candidates: u32,
}

/// Someone's NSFW list the user uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NsfwSubscription {
    pub persona: String,
    pub since: i64,
    pub fetched_at: Option<i64>,
    pub entries: u32,
    pub error: String,
}

/// What the last probe of an I2P address found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub b32: String,
    pub name: String,
    pub probed_at: i64,
    /// The persona that answered; empty if it isn't a Spectra node.
    pub persona: String,
    pub error: String,
}

impl Catalog {
    // ---------- address books ----------

    pub fn address_books(&self) -> Result<Vec<AddressBook>> {
        let mut st = self.conn.prepare(
            "SELECT url, added_at, last_fetch, last_ok, last_error, names, candidates
             FROM address_books ORDER BY added_at, url",
        )?;
        let rows = st.query_map([], |r| {
            Ok(AddressBook {
                url: r.get(0)?,
                added_at: r.get(1)?,
                last_fetch: r.get(2)?,
                last_ok: r.get(3)?,
                last_error: r.get(4)?,
                names: r.get(5)?,
                candidates: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Returns false if it was already there.
    pub fn add_address_book(&mut self, url: &str, now: i64) -> Result<bool> {
        Ok(self.conn.execute(
            "INSERT OR IGNORE INTO address_books (url, added_at) VALUES (?1, ?2)",
            params![url, now],
        )? > 0)
    }

    pub fn remove_address_book(&mut self, url: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM address_books WHERE url = ?1", [url])?;
        Ok(())
    }

    /// Record a fetch: `Ok((names, candidates))` or the error.
    pub fn address_book_fetched(
        &mut self,
        url: &str,
        now: i64,
        result: Result<(u32, u32), &str>,
    ) -> Result<()> {
        match result {
            Ok((names, candidates)) => self.conn.execute(
                "UPDATE address_books SET names = ?2, candidates = ?3, last_fetch = ?4,
                 last_ok = ?4, last_error = '' WHERE url = ?1",
                params![url, names, candidates, now],
            )?,
            Err(e) => self.conn.execute(
                "UPDATE address_books SET last_fetch = ?2, last_error = ?3 WHERE url = ?1",
                params![url, now, e],
            )?,
        };
        Ok(())
    }

    // ---------- probes ----------

    pub fn probe(&self, b32: &str) -> Result<Option<Probe>> {
        Ok(self
            .conn
            .query_row(
                "SELECT b32, name, probed_at, persona, error FROM name_probes WHERE b32 = ?1",
                [b32],
                |r| {
                    Ok(Probe {
                        b32: r.get(0)?,
                        name: r.get(1)?,
                        probed_at: r.get(2)?,
                        persona: r.get(3)?,
                        error: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn record_probe(&mut self, p: &Probe) -> Result<()> {
        self.conn.execute(
            "INSERT INTO name_probes (b32, name, probed_at, persona, error)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (b32) DO UPDATE SET name = excluded.name,
             probed_at = excluded.probed_at, persona = excluded.persona, error = excluded.error",
            params![p.b32, p.name, p.probed_at, p.persona, p.error],
        )?;
        Ok(())
    }

    // ---------- NSFW subscriptions ----------

    pub fn nsfw_subscriptions(&self) -> Result<Vec<NsfwSubscription>> {
        let mut st = self.conn.prepare(
            "SELECT persona, since, fetched_at, entries, error FROM nsfw_subs ORDER BY since",
        )?;
        let rows = st.query_map([], |r| {
            Ok(NsfwSubscription {
                persona: r.get(0)?,
                since: r.get(1)?,
                fetched_at: r.get(2)?,
                entries: r.get(3)?,
                error: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn nsfw_subscription(&self, persona: &str) -> Result<Option<NsfwSubscription>> {
        Ok(self
            .nsfw_subscriptions()?
            .into_iter()
            .find(|s| s.persona == persona))
    }

    pub fn set_nsfw_subscription(&mut self, persona: &str, on: bool, now: i64) -> Result<()> {
        if on {
            self.conn.execute(
                "INSERT OR IGNORE INTO nsfw_subs (persona, since) VALUES (?1, ?2)",
                params![persona, now],
            )?;
        } else {
            self.conn
                .execute("DELETE FROM nsfw_subs WHERE persona = ?1", [persona])?;
            self.conn
                .execute("DELETE FROM nsfw_shared WHERE persona = ?1", [persona])?;
        }
        Ok(())
    }

    /// Replace someone's list with what they serve now.
    pub fn nsfw_subscription_fetched(
        &mut self,
        persona: &str,
        now: i64,
        result: Result<&[String], &str>,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        match result {
            Ok(hashes) => {
                tx.execute("DELETE FROM nsfw_shared WHERE persona = ?1", [persona])?;
                {
                    let mut ins = tx.prepare(
                        "INSERT OR IGNORE INTO nsfw_shared (persona, hash) VALUES (?1, ?2)",
                    )?;
                    for h in hashes {
                        ins.execute(params![persona, h])?;
                    }
                }
                tx.execute(
                    "UPDATE nsfw_subs SET fetched_at = ?2, entries = ?3, error = '' WHERE persona = ?1",
                    params![persona, now, hashes.len() as u32],
                )?;
            }
            Err(e) => {
                tx.execute(
                    "UPDATE nsfw_subs SET fetched_at = ?2, error = ?3 WHERE persona = ?1",
                    params![persona, now, e],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// True if this hash was seen in the feed from someone who isn't a
    /// friend. Only public pins reach non-friends, so those are public.
    pub fn seen_publicly_in_feed(&self, hash: &str) -> Result<bool> {
        Ok(self
            .conn
            .prepare(
                "SELECT 1 FROM feed_items f LEFT JOIN peers p ON p.persona = f.persona
                 WHERE f.hash = ?1 AND COALESCE(p.trust, 'stranger') <> 'friend'",
            )?
            .exists([hash])?)
    }

    /// True if a subscribed list has this hash.
    pub fn in_shared_nsfw(&self, hash: &str) -> Result<bool> {
        Ok(self
            .conn
            .prepare("SELECT 1 FROM nsfw_shared WHERE hash = ?1")?
            .exists([hash])?)
    }
}
