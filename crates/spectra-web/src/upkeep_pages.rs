//! Blocking nodes, clearing caches, and reviewing new imports.

use crate::AppState;
use crate::pages::{AppError, R, page, to};
use crate::security::check_csrf;
use crate::views::{ago, human_size};
use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use spectra_core::ClearWhat;

// ---------- blocking ----------

#[derive(Deserialize)]
pub struct BlockForm {
    csrf: String,
    #[serde(default)]
    back: String,
}

/// Block a node you know: forget it and never contact it again.
pub async fn block(
    State(st): State<AppState>,
    Path(p): Path<String>,
    Form(f): Form<BlockForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    if p.len() != 64 || hex::decode(&p).is_err() {
        return Err(AppError::not_found());
    }
    st.node.block_peer(&p, "")?;
    st.net.forget_sessions(&p);
    let label = st
        .node
        .blocked()?
        .into_iter()
        .find(|b| b.key == p)
        .map(|b| b.label)
        .unwrap_or_default();
    let back = match f.back.as_str() {
        "/" | "/following" | "/peers" => f.back.clone(),
        _ => "/peers".into(),
    };
    let sep = if back.contains('?') { '&' } else { '?' };
    to(&format!(
        "{back}{sep}blocked={}",
        crate::discover_pages::urlencode(&label)
    ))
}

#[derive(Deserialize)]
pub struct BlockAddForm {
    csrf: String,
    address: String,
    #[serde(default)]
    label: String,
}

/// Block an address, name or key you typed.
pub async fn block_add(State(st): State<AppState>, Form(f): Form<BlockAddForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let what = st
        .net
        .block_input(&f.address, &f.label)
        .await
        .map_err(|e| AppError::bad(format!("Couldn't block that: {e:#}")))?;
    to(&format!(
        "/peers?blocked={}#blocked",
        crate::discover_pages::urlencode(&what)
    ))
}

#[derive(Deserialize)]
pub struct UnblockForm {
    csrf: String,
    key: String,
}

pub async fn unblock(State(st): State<AppState>, Form(f): Form<UnblockForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    st.node.unblock(&f.key)?;
    to("/peers#blocked")
}

pub struct BlockedView {
    pub key: String,
    pub label: String,
    pub what: String,
    pub when: String,
}

pub fn blocked_views(st: &AppState) -> Vec<BlockedView> {
    st.node
        .blocked()
        .unwrap_or_default()
        .into_iter()
        .map(|b| BlockedView {
            what: if b.kind == "persona" {
                format!("node key {}…", &b.key[..12.min(b.key.len())])
            } else {
                format!("address {}", b.key)
            },
            label: if b.label.is_empty() {
                b.key.clone()
            } else {
                b.label
            },
            when: ago(b.blocked_at),
            key: b.key,
        })
        .collect()
}

// ---------- caches ----------

pub struct CacheView {
    pub pins: usize,
    pub peers: usize,
    pub probes: usize,
    pub thumbnails: usize,
    pub thumbnail_size: String,
    pub other_files: usize,
    pub other_size: String,
}

pub fn cache_view(st: &AppState) -> CacheView {
    let c = st.node.cache_stats().unwrap_or_default();
    CacheView {
        pins: c.pins,
        peers: c.peers,
        probes: c.probes,
        thumbnails: c.thumbnails,
        thumbnail_size: human_size(c.thumbnail_bytes),
        other_files: c.other_files,
        other_size: human_size(c.other_bytes),
    }
}

#[derive(Deserialize)]
pub struct ClearForm {
    csrf: String,
    #[serde(default)]
    pins: String,
    #[serde(default)]
    peers: String,
    #[serde(default)]
    thumbnails: String,
    #[serde(default)]
    other: String,
    #[serde(default)]
    back: String,
}

pub async fn clear(State(st): State<AppState>, Form(f): Form<ClearForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let what = ClearWhat {
        pins: f.pins == "on",
        peers: f.peers == "on",
        thumbnails: f.thumbnails == "on",
        other: f.other == "on",
    };
    if !(what.pins || what.peers || what.thumbnails || what.other) {
        return Err(AppError::bad(
            "Tick at least one thing to clear. Go back and try again.",
        ));
    }
    let node = st.node.clone();
    let c = tokio::task::spawn_blocking(move || node.clear_cache(what)).await??;
    if what.peers {
        // Previews and sessions of forgotten nodes are no use now.
        st.net.forget_all_sessions();
    }
    let mut parts = Vec::new();
    if what.pins {
        parts.push(format!("{} pins", c.pins));
    }
    if what.peers {
        parts.push(format!("{} nodes", c.peers));
    }
    if what.thumbnails {
        parts.push(format!("{} previews", c.thumbnails));
    }
    if what.other {
        parts.push(format!("{} other files", c.other_files));
    }
    let msg = format!(
        "Cleared {}, {} freed",
        parts.join(", "),
        human_size(c.bytes)
    );
    let back = if f.back == "/" || f.back == "/following" {
        f.back.clone()
    } else {
        "/settings".into()
    };
    let anchor = if back == "/settings" { "#cache" } else { "" };
    to(&format!(
        "{back}?cleared={}{anchor}",
        crate::discover_pages::urlencode(&msg)
    ))
}

// ---------- reviewing new imports ----------

/// Images shown per review page.
const REVIEW_PAGE: usize = 20;

pub struct ReviewItem {
    pub i: usize,
    pub hash: String,
    pub preview: String,
    pub title: String,
    pub note: String,
    pub tags: String,
    pub name: String,
    pub w: u32,
    pub h: u32,
}

#[derive(Template)]
#[template(path = "review.html")]
struct ReviewPage {
    q: String,
    csrf: String,
    items: Vec<ReviewItem>,
    total: usize,
    done: usize,
}

#[derive(Deserialize)]
pub struct ReviewQuery {
    /// How many were saved on the previous page, for the message.
    #[serde(default)]
    done: usize,
}

pub async fn review(State(st): State<AppState>, Query(rq): Query<ReviewQuery>) -> R {
    let total = st.node.review_count()?;
    if total == 0 {
        return to(&format!("/library?reviewed={}", rq.done));
    }
    let w = 160u32;
    let items = st
        .node
        .review_queue(REVIEW_PAGE)?
        .into_iter()
        .enumerate()
        .map(|(i, r)| ReviewItem {
            i,
            h: if r.width == 0 {
                w
            } else {
                (w as u64 * r.height as u64 / r.width as u64).clamp(1, 400) as u32
            },
            w,
            hash: r.hash,
            preview: r.preview,
            title: r.title,
            note: r.note,
            tags: r.tags.join(", "),
            name: r.original_name,
        })
        .collect();
    page(ReviewPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        items,
        total,
        done: rq.done,
    })
}

/// Save a page of reviewed images. Fields per image i: `h{i}` (hash),
/// `t{i}` (title), `d{i}` (description), `g{i}` (tags). `action` is
/// "save" or "finish" (clear the rest of the queue too).
pub async fn review_save(State(st): State<AppState>, Form(f): Form<Vec<(String, String)>>) -> R {
    let field = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    check_csrf(&st, field("csrf").unwrap_or_default())?;
    let mut saved = 0;
    for i in 0..REVIEW_PAGE * 2 {
        let Some(hash) = field(&format!("h{i}")) else {
            break;
        };
        if !spectra_core::is_valid_hash(hash) {
            continue;
        }
        st.node.review_save(
            hash,
            field(&format!("t{i}")).unwrap_or_default(),
            field(&format!("d{i}")).unwrap_or_default(),
            field(&format!("g{i}")).unwrap_or_default(),
        )?;
        saved += 1;
    }
    let done = field("done")
        .and_then(|d| d.parse::<usize>().ok())
        .unwrap_or(0)
        + saved;
    if field("action") == Some("finish") {
        st.node.clear_review()?;
        return to(&format!("/library?reviewed={done}"));
    }
    to(&format!("/review?done={done}"))
}
