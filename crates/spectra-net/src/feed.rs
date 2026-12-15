//! Keeping the Discover feed fresh, and reusing I2P streams.
//!
//! Opening an I2P stream to a node costs seconds (finding its lease set,
//! building the first messages through tunnels), so sessions to each peer
//! are kept open in a small pool and reused for previews, boards and
//! downloads.
//!
//! In the background Spectra asks known nodes what they share publicly,
//! stores their pins in the local feed cache and prefetches previews, so
//! Discover is full the moment Spectra opens, even before tunnels are up.

use crate::Net;
use crate::client::Session;
use anyhow::{Context, Result};
use spectra_core::feed::FeedSource;
use spectra_core::store::Kind;
use spectra_core::{FeedItem, Trust, is_valid_hash, now_secs};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Sessions idle longer than this may have been closed by the other side
/// (it drops idle streams after five minutes).
const POOL_MAX_IDLE: Duration = Duration::from_secs(240);
const POOL_PER_PEER: usize = 4;
/// Don't ask the same node again sooner than this.
const FEED_MIN_INTERVAL: i64 = 10 * 60;
const FEED_EVERY: Duration = Duration::from_secs(15 * 60);
/// Nodes asked per round, and at the same time.
const FEED_PER_ROUND: usize = 30;
const FEED_PARALLEL: usize = 4;
/// Previews fetched ahead per node per round.
const PREFETCH_PER_PEER: usize = 48;
/// Most pins and boards kept from one node, so a node can't fill the disk
/// or the feed with junk.
const MAX_PINS_PER_PEER: usize = 5_000;
const MAX_BOARDS_PER_PEER: usize = 200;

/// Trim what another node says about a pin to sane sizes.
fn tidy(mut i: FeedItem) -> FeedItem {
    i.title = i.title.chars().take(200).collect();
    i.board = i.board.chars().take(200).collect();
    i.tags = i
        .tags
        .into_iter()
        .map(|t| t.chars().take(64).collect::<String>())
        .filter(|t| !t.trim().is_empty())
        .take(30)
        .collect();
    if i.placeholder.len() > 64 {
        i.placeholder.clear();
    }
    i
}

pub(crate) struct Pooled {
    session: Session,
    since: Instant,
}

pub type SessionFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

impl Net {
    fn take_pooled(&self, persona: &str) -> Option<Session> {
        let mut pool = self.pool.lock().unwrap();
        let v = pool.get_mut(persona)?;
        while let Some(p) = v.pop() {
            if p.since.elapsed() < POOL_MAX_IDLE {
                return Some(p.session);
            }
        }
        None
    }

    fn give_back(&self, session: Session) {
        let mut pool = self.pool.lock().unwrap();
        let v = pool.entry(session.persona_hex()).or_default();
        if v.len() < POOL_PER_PEER {
            v.push(Pooled {
                session,
                since: Instant::now(),
            });
        }
    }

    /// Close pooled sessions to a node (after blocking it).
    pub fn forget_sessions(&self, persona: &str) {
        self.pool.lock().unwrap().remove(persona);
    }

    /// Close every pooled session.
    pub fn forget_all_sessions(&self) {
        self.pool.lock().unwrap().clear();
    }

    /// Run `f` on a session to `persona`, reusing an open one when there is
    /// one. If a reused session turns out to be dead, retry once on a fresh
    /// connection.
    pub async fn with_peer<T, F>(&self, persona: &str, mut f: F) -> Result<T>
    where
        F: for<'a> FnMut(&'a mut Session) -> SessionFuture<'a, T>,
    {
        if let Some(mut s) = self.take_pooled(persona)
            && let Ok(v) = f(&mut s).await
        {
            self.give_back(s);
            return Ok(v);
        }
        let peer = self.node.peer(persona)?.context("unknown peer")?;
        let mut s = self.connect(&peer).await?;
        let v = f(&mut s).await?;
        self.give_back(s);
        Ok(v)
    }

    /// Fetch a peer's preview, using the local copy if we already have it.
    pub async fn remote_preview(&self, persona: &str, hash: &str) -> Result<Vec<u8>> {
        if let Some(b) = self.node.store().get(Kind::Preview, hash)? {
            return Ok(b);
        }
        let h = hash.to_string();
        let bytes = self
            .with_peer(persona, |s| {
                let h = h.clone();
                Box::pin(async move { s.preview(&h).await })
            })
            .await?;
        self.node.store().put(Kind::Preview, &bytes)?;
        Ok(bytes)
    }

    /// Ask one node what it shares and update the feed cache. Unchanged
    /// boards aren't fetched again. Returns how many pins are new.
    pub async fn refresh_feed_from(&self, persona: &str) -> Result<usize> {
        let res = self.refresh_feed_inner(persona).await;
        if let Err(e) = &res {
            let prev = self.node.feed_source(persona)?.unwrap_or_default();
            self.node.set_feed_source(
                persona,
                &FeedSource {
                    fetched_at: now_secs(),
                    heads: prev.heads,
                    error: format!("{e:#}"),
                },
            )?;
        }
        res
    }

    async fn refresh_feed_inner(&self, persona: &str) -> Result<usize> {
        let (boards, loose) = self
            .with_peer(persona, |s| Box::pin(s.list_shared()))
            .await?;
        let mut heads: Vec<String> = boards.iter().map(|b| b.manifest.clone()).collect();
        heads.extend(loose.iter().map(|l| l.hash.clone()));
        heads.sort();
        let heads = heads.join(",");
        let prev = self.node.feed_source(persona)?.unwrap_or_default();
        let mut new = 0;
        if prev.heads != heads || !prev.error.is_empty() || prev.fetched_at == 0 {
            let mut items: Vec<FeedItem> = loose
                .iter()
                .filter(|l| is_valid_hash(&l.hash) && is_valid_hash(&l.preview))
                .map(|l| FeedItem {
                    persona: persona.into(),
                    hash: l.hash.clone(),
                    preview: l.preview.clone(),
                    placeholder: l.placeholder.to_vec(),
                    title: l.title.clone(),
                    tags: l.tags.clone(),
                    width: l.width,
                    height: l.height,
                    size: l.size,
                    board: String::new(),
                    first_seen: 0,
                })
                .take(MAX_PINS_PER_PEER)
                .collect();
            let mut seen: std::collections::HashSet<String> =
                items.iter().map(|i| i.hash.clone()).collect();
            for b in boards.iter().take(MAX_BOARDS_PER_PEER) {
                if items.len() >= MAX_PINS_PER_PEER {
                    break;
                }
                if !is_valid_hash(&b.manifest) {
                    continue;
                }
                let id = b.manifest.clone();
                let m = self
                    .with_peer(persona, |s| {
                        let id = id.clone();
                        Box::pin(async move { s.manifest(&id).await })
                    })
                    .await?;
                for i in m.body.items {
                    if !(is_valid_hash(&i.image) && is_valid_hash(&i.preview)) {
                        continue;
                    }
                    if items.len() >= MAX_PINS_PER_PEER {
                        break;
                    }
                    if !seen.insert(i.image.clone()) {
                        continue;
                    }
                    items.push(FeedItem {
                        persona: persona.into(),
                        hash: i.image,
                        preview: i.preview,
                        placeholder: i.placeholder,
                        title: i.title,
                        tags: i.tags,
                        width: i.width,
                        height: i.height,
                        size: i.size,
                        board: m.body.title.clone(),
                        first_seen: 0,
                    });
                }
            }
            let items: Vec<FeedItem> = items.into_iter().map(tidy).collect();
            new = self.node.sync_feed(persona, &items)?;
        }
        self.node.set_feed_source(
            persona,
            &FeedSource {
                fetched_at: now_secs(),
                heads,
                error: String::new(),
            },
        )?;
        self.prefetch_previews(persona).await;
        Ok(new)
    }

    /// Fetch previews of this node's newest pins that we don't have yet.
    async fn prefetch_previews(&self, persona: &str) {
        let Ok(items) = self.node.feed(false, "", 500, 0) else {
            return;
        };
        let wanted: Vec<String> = items
            .into_iter()
            .filter(|i| i.persona == persona)
            .filter(|i| !self.node.store().has(Kind::Preview, &i.preview))
            .take(PREFETCH_PER_PEER)
            .map(|i| i.preview)
            .collect();
        for h in wanted {
            if self.remote_preview(persona, &h).await.is_err() {
                break;
            }
        }
    }

    /// Nodes to ask this round: people you follow first, then friends and
    /// known peers, then nodes from address books and peer exchange, skipping
    /// any asked in the last few minutes.
    fn feed_candidates(&self) -> Result<Vec<String>> {
        let follows = self.node.follows()?;
        let now = now_secs();
        let mut peers = self.node.peers()?;
        peers.sort_by_key(|p| {
            (
                !follows.contains(&p.persona),
                p.trust == Trust::Stranger,
                std::cmp::Reverse(p.last_seen.unwrap_or(0)),
            )
        });
        let mut out = Vec::new();
        for p in peers {
            if !p.last_error.is_empty()
                && p.last_seen.is_none()
                && self.node.feed_source(&p.persona)?.is_some()
            {
                // Tried before and never reached; leave it for a later round.
                continue;
            }
            let recent = self
                .node
                .feed_source(&p.persona)?
                .is_some_and(|s| now - s.fetched_at < FEED_MIN_INTERVAL);
            if !recent {
                out.push(p.persona);
            }
            if out.len() >= FEED_PER_ROUND {
                break;
            }
        }
        Ok(out)
    }

    /// One round of feed refreshes, a few nodes at a time.
    pub async fn refresh_feed(self: &Arc<Self>) -> Result<usize> {
        let candidates = self.feed_candidates()?;
        let sem = Arc::new(tokio::sync::Semaphore::new(FEED_PARALLEL));
        let mut set = tokio::task::JoinSet::new();
        for p in candidates {
            let net = self.clone();
            let sem = sem.clone();
            set.spawn(async move {
                let _permit = sem.acquire().await;
                net.refresh_feed_from(&p).await.unwrap_or(0)
            });
        }
        let mut new = 0;
        while let Some(r) = set.join_next().await {
            new += r.unwrap_or(0);
        }
        Ok(new)
    }
}

/// Refresh the feed once I2P is up, then every quarter of an hour, and
/// soon after peer introductions turn up new nodes.
pub(crate) async fn feed_loop(net: Arc<Net>) {
    loop {
        let auto = net
            .node
            .settings()
            .map(|s| s.discover_auto)
            .unwrap_or(false);
        if auto && net.is_reachable() && !net.node.is_locked() {
            match net.refresh_feed().await {
                Ok(n) if n > 0 => tracing::info!("discover: {n} new pins"),
                Ok(_) => {}
                Err(e) => tracing::warn!("discover: {e:#}"),
            }
            tokio::select! {
                _ = tokio::time::sleep(FEED_EVERY) => {}
                // New nodes were introduced: show their pins soon. A short
                // pause lets a burst of introductions land first.
                _ = net.feed_kick.notified() => {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        } else {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}
