//! Resumable, verified downloads from a single peer.
//!
//! The peer sends the SHA-256 of every 256 KiB chunk first. Each chunk is
//! checked as it arrives and appended to `tmp/dl/<hash>.part`. If a transfer
//! breaks, the next attempt re-checks the partial file and continues after
//! the last good chunk. When all chunks are in, the whole file is checked
//! against the image's SHA-256 before it enters the library.

use crate::Net;
use crate::proto::CHUNK_SIZE;
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use spectra_core::node::MAX_IMAGE_BYTES;
use spectra_core::{PeerRecord, sha256_hex};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DlState {
    Queued,
    Running,
    Done,
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct DownloadStatus {
    pub hash: String,
    pub title: String,
    pub peer: String,
    pub total: u64,
    pub done: u64,
    pub state: DlState,
}

/// Downloads running at once. "Save all" on a big board queues every
/// image; only this many fetch at a time, so it can't open thousands of
/// I2P streams together.
const PARALLEL_DOWNLOADS: usize = 3;

pub struct Downloads {
    list: Mutex<Vec<DownloadStatus>>,
    slots: tokio::sync::Semaphore,
}

impl Default for Downloads {
    fn default() -> Self {
        Self {
            list: Mutex::new(Vec::new()),
            slots: tokio::sync::Semaphore::new(PARALLEL_DOWNLOADS),
        }
    }
}

impl Downloads {
    pub fn snapshot(&self) -> Vec<DownloadStatus> {
        let mut v = self.list.lock().unwrap().clone();
        v.reverse();
        v
    }

    pub fn active(&self) -> bool {
        self.list
            .lock()
            .unwrap()
            .iter()
            .any(|d| matches!(d.state, DlState::Queued | DlState::Running))
    }

    /// Returns false if this image is already queued or downloading.
    fn begin(&self, hash: &str, title: &str, peer: &str) -> bool {
        let mut l = self.list.lock().unwrap();
        if l.iter()
            .any(|d| d.hash == hash && matches!(d.state, DlState::Queued | DlState::Running))
        {
            return false;
        }
        l.retain(|d| d.hash != hash);
        l.push(DownloadStatus {
            hash: hash.into(),
            title: title.into(),
            peer: peer.into(),
            total: 0,
            done: 0,
            state: DlState::Queued,
        });
        if l.len() > 500 {
            l.remove(0);
        }
        true
    }

    fn update(&self, hash: &str, f: impl FnOnce(&mut DownloadStatus)) {
        if let Some(d) = self
            .list
            .lock()
            .unwrap()
            .iter_mut()
            .find(|d| d.hash == hash)
        {
            f(d);
        }
    }
}

pub struct SaveRequest {
    pub hash: String,
    pub title: String,
    pub tags: Vec<String>,
    /// Pin the saved image to this local board.
    pub board: Option<String>,
}

impl Net {
    /// Queue a download in the background. Progress shows in `downloads`.
    pub fn spawn_download(self: &Arc<Self>, peer: PeerRecord, req: SaveRequest) {
        let label = peer.label();
        if !self.downloads.begin(&req.hash, &req.title, &label) {
            return;
        }
        let net = self.clone();
        tokio::spawn(async move {
            let hash = req.hash.clone();
            let Ok(_slot) = net.downloads.slots.acquire().await else {
                return;
            };
            net.downloads.update(&hash, |d| d.state = DlState::Running);
            let state = match net.download(&peer, &req).await {
                Ok(()) => DlState::Done,
                Err(e) => DlState::Failed(format!("{e:#}")),
            };
            net.downloads.update(&hash, |d| d.state = state);
        });
    }

    fn part_path(&self, hash: &str) -> Result<PathBuf> {
        let dir = self.node.data_dir().join("tmp").join("dl");
        std::fs::create_dir_all(&dir)?;
        if !spectra_core::is_valid_hash(hash) {
            bail!("invalid hash");
        }
        Ok(dir.join(format!("{hash}.part")))
    }

    /// Fetch someone's full-size image just to look at it, without adding
    /// it to the library. Every chunk and the whole file are checked
    /// against their SHA-256. Kept in a small cache (see Settings).
    pub async fn fetch_full(&self, persona: &str, hash: &str) -> Result<Vec<u8>> {
        if let Some(b) = self.node.full_cache_get(hash)? {
            return Ok(b);
        }
        if self.node.image(hash)?.is_some()
            && let Some(b) = self
                .node
                .store()
                .get(spectra_core::store::Kind::Blob, hash)?
        {
            return Ok(b);
        }
        let h = hash.to_string();
        let bytes = self
            .with_peer(persona, |s| {
                let h = h.clone();
                Box::pin(async move {
                    let info = s.blob_info(&h).await?;
                    if info.chunk_size != CHUNK_SIZE
                        || info.size == 0
                        || info.size > MAX_IMAGE_BYTES as u64
                        || info.chunks.len() as u64 != info.size.div_ceil(CHUNK_SIZE)
                    {
                        bail!("the peer described this image oddly");
                    }
                    let mut out = Vec::with_capacity(info.size as usize);
                    for (index, want) in info.chunks.iter().enumerate() {
                        let data = s.chunk(&h, index as u32).await?;
                        let expected = CHUNK_SIZE.min(info.size - index as u64 * CHUNK_SIZE);
                        if data.len() as u64 != expected
                            || <[u8; 32]>::from(Sha256::digest(&data)) != *want
                        {
                            bail!("chunk {index} failed its SHA-256 check");
                        }
                        out.extend_from_slice(&data);
                    }
                    Ok(out)
                })
            })
            .await?;
        if sha256_hex(&bytes) != hash {
            bail!("the image failed its SHA-256 check");
        }
        let node = self.node.clone();
        let b = bytes.clone();
        tokio::task::spawn_blocking(move || node.full_cache_put(&b)).await??;
        Ok(bytes)
    }

    /// Download one image now and add it to the library.
    pub async fn download(&self, peer: &PeerRecord, req: &SaveRequest) -> Result<()> {
        let hash = &req.hash;
        if self.node.image(hash)?.is_none() {
            let mut s = self.connect(peer).await?;
            let info = s.blob_info(hash).await?;
            if info.chunk_size != CHUNK_SIZE {
                bail!("peer uses an unsupported chunk size");
            }
            if info.size == 0 || info.size > MAX_IMAGE_BYTES as u64 {
                bail!("peer reports an image size of {} bytes", info.size);
            }
            if info.chunks.len() as u64 != info.size.div_ceil(CHUNK_SIZE) {
                bail!("peer's chunk list does not match the image size");
            }
            self.downloads.update(hash, |d| d.total = info.size);

            let part = self.part_path(hash)?;
            let start = resume_point(&part, &info.chunks).await?;
            let mut file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&part)
                .await?;
            let mut done = start as u64 * CHUNK_SIZE;
            self.downloads.update(hash, |d| d.done = done);

            for index in start..info.chunks.len() {
                let expected_len = CHUNK_SIZE.min(info.size - index as u64 * CHUNK_SIZE) as usize;
                let data = s.chunk(hash, index as u32).await?;
                if data.len() != expected_len {
                    bail!("chunk {index} has the wrong length");
                }
                if <[u8; 32]>::from(Sha256::digest(&data)) != info.chunks[index] {
                    bail!("chunk {index} failed its SHA-256 check");
                }
                file.write_all(&data).await?;
                done += data.len() as u64;
                self.downloads.update(hash, |d| d.done = done);
            }
            file.sync_all().await?;
            drop(file);

            let bytes = tokio::fs::read(&part).await?;
            if sha256_hex(&bytes) != *hash {
                // A peer can only get here by sending chunk hashes that don't
                // add up to the image it promised. Start over next time.
                let _ = tokio::fs::remove_file(&part).await;
                bail!("the finished file failed its SHA-256 check and was discarded");
            }
            let node = self.node.clone();
            let (h, title, tags, source) = (
                hash.clone(),
                req.title.clone(),
                req.tags.clone(),
                peer.persona.clone(),
            );
            tokio::task::spawn_blocking(move || {
                node.import_from_peer(&bytes, &h, &title, &tags, &source)
            })
            .await??;
            let _ = tokio::fs::remove_file(&part).await;
            let _ = self.node.peer_seen(&peer.persona, None);
        }
        if let Some(board) = &req.board {
            self.node
                .add_to_board(board, hash)
                .context("saved, but could not add it to the board")?;
        }
        Ok(())
    }
}

/// Re-check an existing partial file and return how many leading chunks are
/// good. Anything after the first bad or short chunk is cut off.
async fn resume_point(part: &PathBuf, chunks: &[[u8; 32]]) -> Result<usize> {
    let data = match tokio::fs::read(part).await {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    let mut good = 0;
    for (i, c) in data.chunks(CHUNK_SIZE as usize).enumerate() {
        let full = c.len() as u64 == CHUNK_SIZE || i == chunks.len() - 1;
        if i < chunks.len() && full && <[u8; 32]>::from(Sha256::digest(c)) == chunks[i] {
            good += 1;
        } else {
            break;
        }
    }
    let keep = (good as u64 * CHUNK_SIZE).min(data.len() as u64);
    let f = tokio::fs::OpenOptions::new().write(true).open(part).await?;
    f.set_len(keep).await?;
    Ok(good.min(chunks.len()))
}
