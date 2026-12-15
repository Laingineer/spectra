//! Answering other nodes. Every request is checked against what this peer
//! may see; anything else gets `NotFound`.

use crate::address::Host;
use crate::handshake::handshake;
use crate::proto::{
    BoardSummary, CHUNK_SIZE, LooseImage, PeerAnnouncement, Request, Response, read_frame,
    write_frame,
};
use crate::sam::Sam;
use crate::{BoxConn, Net};
use anyhow::{Context, Result};
use serde_bytes::ByteBuf;
use spectra_core::store::Kind;
use spectra_core::{PeerRecord, Trust, is_valid_hash, now_secs};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
/// I2P streams are slow to open, so keep them a little longer when idle.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Most inbound streams served at once. Past this, new callers are hung up
/// on, so a flood of connections can't exhaust memory or file handles.
const MAX_INBOUND: usize = 128;
static INBOUND: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_INBOUND);

/// Take incoming I2P streams until the session ends.
pub async fn accept_loop(net: Arc<Net>, sam: Arc<Sam>) {
    while sam.is_alive() {
        match sam.accept().await {
            Ok((stream, from_b32)) => {
                let Ok(permit) = INBOUND.try_acquire() else {
                    tracing::debug!("too many inbound streams; dropping one");
                    continue;
                };
                let net = net.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let from = format!("{from_b32}.b32.i2p");
                    if let Err(e) = serve_conn(net, Box::new(stream), from.clone()).await {
                        tracing::debug!("connection from {from:.16} ended: {e:#}");
                    }
                });
            }
            Err(e) => {
                if sam.is_alive() {
                    tracing::debug!("I2P accept: {e:#}");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn serve_conn(net: Arc<Net>, mut stream: BoxConn, vouched: String) -> Result<()> {
    // Plain HTTP (a probe, a list download or a browser) or Spectra?
    let mut first = [0u8; 4];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut first))
        .await
        .context("the caller sent nothing")??;
    if crate::service::looks_like_http(&first) {
        return tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            crate::service::serve_http(&net, &mut stream, first),
        )
        .await
        .context("HTTP request timed out")?;
    }
    if net.node.is_blocked(&vouched).unwrap_or(false) {
        // A blocked address: hang up without a word.
        return Ok(());
    }
    let mut stream: BoxConn = Box::new(crate::service::Prefixed::new(first.to_vec(), stream));
    let key = net.persona()?;
    let node = net.node.clone();
    let refuse = move |p: &[u8; 32]| node.is_blocked(&hex::encode(p)).unwrap_or(false);
    let mut me = net.me(&key)?;
    me.refuse = Some(&refuse);
    let peer = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&mut stream, &me, &vouched))
        .await
        .context("handshake timed out")??;
    let persona = hex::encode(peer.persona);
    let my_persona = hex::encode(key.verifying_key().to_bytes());
    if net.node.is_blocked(&persona)? || net.node.is_blocked(&peer.address)? {
        // Blocked: hang up without a word.
        return Ok(());
    }

    // Remember who connected, so they show up as an active node.
    let trust = match net.node.peer(&persona)? {
        Some(p) => {
            net.node.peer_seen(&persona, Some(peer.announce_ok))?;
            p.trust
        }
        None => {
            if Host::parse(&peer.address).is_ok() {
                net.node.upsert_peer(&PeerRecord {
                    persona: persona.clone(),
                    network: net.network.into(),
                    addr: peer.address.clone(),
                    nickname: String::new(),
                    trust: Trust::Stranger,
                    source: "inbound".into(),
                    announce_ok: peer.announce_ok,
                    first_seen: now_secs(),
                    last_seen: Some(now_secs()),
                    last_error: String::new(),
                    age_recipient: String::new(),
                    name: peer.name.clone(),
                })?;
            }
            Trust::Stranger
        }
    };
    if net.node.peer(&persona)?.is_some() {
        net.node
            .set_peer_age_recipient(&persona, &peer.age_recipient)?;
        net.node.set_peer_name(&persona, &peer.name)?;
    }

    loop {
        let req: Request = match tokio::time::timeout(IDLE_TIMEOUT, read_frame(&mut stream)).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) | Err(_) => return Ok(()), // closed or idle
        };
        let res = match answer(&net, &key, &my_persona, &persona, trust, req).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("request from {persona:.12} failed: {e:#}");
                Response::Error("internal error".into())
            }
        };
        write_frame(&mut stream, &res).await?;
    }
}

async fn answer(
    net: &Arc<Net>,
    key: &ed25519_dalek::SigningKey,
    my_persona: &str,
    peer: &str,
    trust: Trust,
    req: Request,
) -> Result<Response> {
    let node = &net.node;
    Ok(match req {
        Request::Ping => Response::Pong,
        Request::ListShared => {
            let mut boards = Vec::new();
            for b in node.shared_boards(trust)? {
                let manifest = node.publish_board(&b.id, key)?;
                boards.push(BoardSummary {
                    board_id: b.id,
                    manifest,
                    title: b.title,
                    description: b.description,
                    item_count: b.item_count,
                    covers: b.covers,
                });
            }
            let loose = node
                .shared_loose_images(trust)?
                .into_iter()
                .map(|i| LooseImage {
                    hash: i.hash,
                    preview: i.preview,
                    placeholder: ByteBuf::from(i.placeholder),
                    title: i.title,
                    tags: i.tags,
                    width: i.width,
                    height: i.height,
                    size: i.size,
                })
                .collect();
            Response::Shared { boards, loose }
        }
        Request::GetManifest { id } => {
            if is_valid_hash(&id) && node.published_manifest_visible(&id, my_persona, trust)? {
                match node.store().get(Kind::Manifest, &id)? {
                    Some(b) => Response::Manifest(ByteBuf::from(b)),
                    None => Response::NotFound,
                }
            } else {
                Response::NotFound
            }
        }
        Request::GetPreview { hash } => {
            if is_valid_hash(&hash) && node.preview_visible(&hash, trust)? {
                match node.store().get(Kind::Preview, &hash)? {
                    Some(b) => Response::Preview(ByteBuf::from(b)),
                    None => Response::NotFound,
                }
            } else {
                Response::NotFound
            }
        }
        Request::GetBlobInfo { hash } => {
            if !(is_valid_hash(&hash) && node.image_visible(&hash, trust)?) {
                return Ok(Response::NotFound);
            }
            let chunks = net.chunk_hashes(&hash).await?;
            let size = tokio::fs::metadata(node.store().path(Kind::Blob, &hash)?)
                .await?
                .len();
            Response::BlobInfo {
                size,
                chunk_size: CHUNK_SIZE,
                chunks: chunks.iter().map(|c| ByteBuf::from(c.to_vec())).collect(),
            }
        }
        Request::GetChunk { hash, index } => {
            if !(is_valid_hash(&hash) && node.image_visible(&hash, trust)?) {
                return Ok(Response::NotFound);
            }
            let mut f = tokio::fs::File::open(node.store().path(Kind::Blob, &hash)?).await?;
            let len = f.metadata().await?.len();
            let start = index as u64 * CHUNK_SIZE;
            if start >= len {
                return Ok(Response::NotFound);
            }
            f.seek(std::io::SeekFrom::Start(start)).await?;
            let mut buf = vec![0u8; CHUNK_SIZE.min(len - start) as usize];
            f.read_exact(&mut buf).await?;
            Response::Chunk(ByteBuf::from(buf))
        }
        Request::Message {
            ciphertext,
            signature,
        } => {
            // Only friends and known peers can message you; strangers
            // (gossip, unknown inbound) are turned away.
            if trust == Trust::Stranger {
                Response::Refused("this person isn't accepting messages from you".into())
            } else {
                match node.receive_message(net.network, peer, &ciphertext, &signature) {
                    Ok(_) => Response::Delivered,
                    Err(e) => {
                        tracing::debug!("message from {peer:.12} refused: {e:#}");
                        Response::Refused("the message could not be accepted".into())
                    }
                }
            }
        }
        Request::PeerExchange => {
            let peers = node
                .announceable_peers(net.network, 50)?
                .into_iter()
                .filter(|p| p.persona != peer)
                .map(|p| PeerAnnouncement {
                    persona: p.persona,
                    addr: p.addr,
                    name: p.name,
                })
                .collect();
            Response::Peers(peers)
        }
    })
}
