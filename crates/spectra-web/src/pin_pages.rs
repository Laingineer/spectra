//! One pin from someone else, on its own page: a big preview (or the full
//! image), save with your own title, tags and board, follow, NSFW, block,
//! and more pins from the same person and with the same tags.

use crate::AppState;
use crate::discover_pages::{FeedCard, author, card};
use crate::pages::{AppError, R, page};
use crate::peer_pages::valid_persona;
use crate::views::{fingerprint_hex, human_size};
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::IntoResponse;
use serde::Deserialize;
use spectra_core::{Board, FeedItem, NsfwMode, PeerRecord, is_valid_hash};
use std::collections::HashMap;

#[derive(Deserialize)]
pub struct PinQuery {
    /// The board manifest the pin was opened from, when it isn't in the
    /// Discover cache.
    #[serde(default)]
    b: String,
    /// Show the full-size image instead of the preview.
    #[serde(default)]
    full: bool,
}

#[derive(Template)]
#[template(path = "pin.html")]
struct PinPage {
    q: String,
    csrf: String,
    persona: String,
    author: String,
    their_name: String,
    fingerprint: String,
    hash: String,
    preview: String,
    placeholder: String,
    title: String,
    tags: Vec<String>,
    tags_str: String,
    board: String,
    w: u32,
    h: u32,
    width: u32,
    height: u32,
    size: String,
    saved: bool,
    nsfw: bool,
    blur: bool,
    followed: bool,
    full: bool,
    here: String,
    boards: Vec<Board>,
    more: Vec<FeedCard>,
    similar: Vec<FeedCard>,
    back: String,
}

/// Find the pin: in the Discover cache, on the board it was opened from,
/// or among the peer's loose shared images.
async fn find_pin(
    st: &AppState,
    p: &str,
    hash: &str,
    manifest: &str,
) -> Result<FeedItem, AppError> {
    if let Some(i) = st.node.feed_item(p, hash)? {
        return Ok(i);
    }
    let blank = |title: String, board: String| FeedItem {
        persona: p.into(),
        hash: hash.into(),
        preview: String::new(),
        placeholder: vec![],
        title,
        tags: vec![],
        width: 0,
        height: 0,
        size: 0,
        board,
        first_seen: 0,
    };
    if is_valid_hash(manifest) {
        let id = manifest.to_string();
        let m = st
            .net
            .with_peer(p, |s| {
                let id = id.clone();
                Box::pin(async move { s.manifest(&id).await })
            })
            .await
            .map_err(|e| AppError::bad(format!("Couldn't load this pin's board: {e:#}")))?;
        if let Some(i) = m.body.items.into_iter().find(|i| i.image == hash) {
            return Ok(FeedItem {
                preview: i.preview,
                placeholder: i.placeholder,
                tags: i.tags,
                width: i.width,
                height: i.height,
                size: i.size,
                ..blank(i.title, m.body.title)
            });
        }
    }
    let (_, loose) = st
        .net
        .with_peer(p, |s| Box::pin(s.list_shared()))
        .await
        .map_err(|e| AppError::bad(format!("Couldn't reach this person: {e:#}")))?;
    let i = loose
        .into_iter()
        .find(|i| i.hash == hash)
        .ok_or_else(AppError::not_found)?;
    Ok(FeedItem {
        preview: i.preview,
        placeholder: i.placeholder.into_vec(),
        tags: i.tags,
        width: i.width,
        height: i.height,
        size: i.size,
        ..blank(i.title, String::new())
    })
}

pub async fn pin(
    State(st): State<AppState>,
    Path((p, hash)): Path<(String, String)>,
    Query(pq): Query<PinQuery>,
) -> R {
    valid_persona(&p)?;
    if !is_valid_hash(&hash) {
        return Err(AppError::not_found());
    }
    let rec = st.node.peer(&p)?.ok_or_else(AppError::not_found)?;
    let item = find_pin(&st, &p, &hash, &pq.b).await?;
    let settings = st.node.settings()?;
    let peers: HashMap<String, PeerRecord> = st
        .node
        .peers()?
        .into_iter()
        .map(|p| (p.persona.clone(), p))
        .collect();
    let nsfw = st.node.is_nsfw(&hash)?;
    let mini = |i: &FeedItem| -> Result<Option<FeedCard>, AppError> {
        let n = st.node.is_nsfw(&i.hash)?;
        Ok(match (n, settings.nsfw_mode) {
            (true, NsfwMode::Hide) => None,
            (true, NsfwMode::Show) => Some(card(&st, &peers, i, false)),
            _ => Some(card(&st, &peers, i, n)),
        })
    };
    let mut more = Vec::new();
    for i in st.node.feed_from(&p, &hash, 12)? {
        if let Some(c) = mini(&i)? {
            more.push(c);
        }
    }
    let mut similar = Vec::new();
    for i in st.node.feed_similar(&item.tags, &hash, 24)? {
        if i.persona == p && more.iter().any(|m| m.hash == i.hash) {
            continue;
        }
        if let Some(c) = mini(&i)? {
            similar.push(c);
        }
        if similar.len() >= 18 {
            break;
        }
    }
    let pw = spectra_core::preview::PREVIEW_WIDTH;
    let here = if is_valid_hash(&pq.b) {
        format!("/peers/{p}/i/{hash}?b={}", pq.b)
    } else {
        format!("/peers/{p}/i/{hash}")
    };
    page(PinPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        author: author(&peers, &p),
        their_name: rec.name.clone(),
        fingerprint: fingerprint_hex(&p),
        followed: st.node.follows()?.contains(&p),
        saved: st.node.image(&hash)?.is_some(),
        blur: nsfw && settings.nsfw_mode != NsfwMode::Show,
        nsfw,
        full: pq.full,
        boards: st.node.boards()?,
        w: pw,
        h: if item.width == 0 {
            pw
        } else {
            (pw as u64 * item.height as u64 / item.width as u64).max(1) as u32
        },
        width: item.width,
        height: item.height,
        size: if item.size > 0 {
            human_size(item.size)
        } else {
            String::new()
        },
        tags_str: item.tags.join(", "),
        tags: item.tags,
        placeholder: hex::encode(&item.placeholder),
        preview: item.preview,
        title: item.title,
        board: item.board,
        back: here.clone(),
        here,
        persona: p,
        hash,
        more,
        similar,
    })
}

/// The full-size image, fetched from its owner (checked against its
/// SHA-256) and kept in a small cache, without adding it to the library.
pub async fn full(State(st): State<AppState>, Path((p, hash)): Path<(String, String)>) -> R {
    valid_persona(&p)?;
    if !is_valid_hash(&hash) {
        return Err(AppError::not_found());
    }
    st.node.peer(&p)?.ok_or_else(AppError::not_found)?;
    let bytes = st
        .net
        .fetch_full(&p, &hash)
        .await
        .map_err(|e| AppError::bad(format!("Couldn't fetch the full image: {e:#}")))?;
    let mime = spectra_core::strip::detect(&bytes)
        .map(|f| f.mime())
        .ok_or_else(|| AppError::bad("That isn't an image Spectra can show."))?;
    Ok((
        [
            (header::CONTENT_TYPE, mime),
            (header::CACHE_CONTROL, "private, max-age=86400"),
        ],
        bytes,
    )
        .into_response())
}
