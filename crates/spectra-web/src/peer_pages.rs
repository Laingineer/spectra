//! Pages for other nodes: the peer list, browsing a peer, saving images.

use crate::AppState;
use crate::pages::{AppError, R, page, to};
use crate::security::check_csrf;
use crate::views::{ago, fingerprint_hex, human_size};
use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::IntoResponse;
use serde::Deserialize;
use spectra_core::{PeerRecord, Trust, is_valid_hash};
use spectra_net::download::{DlState, SaveRequest};

/// A persona key in a URL: 64 lower-case hex characters.
pub(crate) fn valid_persona(p: &str) -> Result<(), AppError> {
    if is_valid_hash(p) {
        Ok(())
    } else {
        Err(AppError::not_found())
    }
}

fn load_peer(st: &AppState, p: &str) -> Result<PeerRecord, AppError> {
    valid_persona(p)?;
    st.node.peer(p)?.ok_or_else(AppError::not_found)
}

pub struct PeerView {
    pub persona: String,
    pub label: String,
    pub nickname: String,
    pub fingerprint: String,
    pub addr: String,
    pub trust: &'static str,
    pub source: String,
    pub status: String,
    pub online: bool,
    pub error: String,
    /// The name they gave themselves, if any.
    pub their_name: String,
}

impl From<&PeerRecord> for PeerView {
    fn from(p: &PeerRecord) -> Self {
        let fp = fingerprint_hex(&p.persona);
        let online = p.error_free_recent();
        PeerView {
            persona: p.persona.clone(),
            label: p.label(),
            nickname: p.nickname.clone(),
            fingerprint: fp,
            addr: p.addr.clone(),
            trust: p.trust.as_str(),
            source: match p.source.as_str() {
                "manual" => "Added by you",
                "inbound" => "Connected to you",
                "exchange" => "Introduced by a peer",
                "addressbook" => "Found in an I2P address book",
                _ => "",
            }
            .into(),
            status: match p.last_seen {
                Some(t) => format!("Last seen {}", ago(t)),
                None => "Never reached".into(),
            },
            online,
            error: p.last_error.clone(),
            their_name: p.name.clone(),
        }
    }
}

trait Recent {
    fn error_free_recent(&self) -> bool;
}

impl Recent for PeerRecord {
    fn error_free_recent(&self) -> bool {
        self.last_error.is_empty()
            && self
                .last_seen
                .map(|t| spectra_core::now_secs() - t < 600)
                .unwrap_or(false)
    }
}

// ---------- peer list ----------

#[derive(Template)]
#[template(path = "peers.html")]
struct PeersPage {
    q: String,
    csrf: String,
    my_address: Option<String>,
    my_fingerprint: String,
    i2p: crate::views::I2pView,
    announce: bool,
    peers: Vec<PeerView>,
    /// Strangers found in address books, shown apart.
    listed: Vec<PeerView>,
    book_count: usize,
    discovery: DiscoveryView,
    blocked: Vec<crate::upkeep_pages::BlockedView>,
    just_blocked: String,
}

/// "Finding people" on the Peers page.
pub struct DiscoveryView {
    pub running: bool,
    pub can_start: bool,
    pub text: String,
    pub detail: String,
    /// Nodes that didn't answer in the last round: (label, why).
    pub failed: Vec<(String, String)>,
}

pub fn discovery_view(st: &AppState) -> DiscoveryView {
    let d = st.net.discovery_status();
    let peers = st.node.peers().unwrap_or_default();
    let label = |persona: &str| {
        peers
            .iter()
            .find(|p| p.persona == persona)
            .map(|p| PeerView::from(p).label)
            .unwrap_or_else(|| spectra_core::word_name(persona))
    };
    let introduced = peers.iter().filter(|p| p.source == "exchange").count();
    let reachable = st.net.is_reachable();
    let text = if d.running {
        let phase = if d.phase.is_empty() {
            "Asking nodes whom they know".into()
        } else {
            d.phase.clone()
        };
        format!(
            "{phase}… {} asked, {} answered, {} new so far.",
            d.asked, d.answered, d.new
        )
    } else if d.finished_at == 0 {
        if reachable {
            "Spectra hasn't asked anyone yet. It starts by itself a few seconds after connecting to I2P.".into()
        } else {
            "Waiting for I2P. Spectra starts asking nodes whom they know once it's connected."
                .into()
        }
    } else {
        format!(
            "Last search {}: asked {} node{}, {} answered, {} new.",
            ago(d.finished_at),
            d.asked,
            if d.asked == 1 { "" } else { "s" },
            d.answered,
            d.new
        )
    };
    let mut detail = format!(
        "Spectra knows {} node{}; {} of them were introduced by other nodes.",
        peers.len(),
        if peers.len() == 1 { "" } else { "s" },
        introduced
    );
    if !d.running && d.next_at > spectra_core::now_secs() {
        let mins = ((d.next_at - spectra_core::now_secs()) as f64 / 60.0).ceil() as i64;
        detail.push_str(&format!(
            " Next automatic search in {} minute{}.",
            mins,
            if mins == 1 { "" } else { "s" }
        ));
    }
    if !d.reseed.is_empty() {
        detail.push_str(&format!(" {}.", d.reseed));
    }
    DiscoveryView {
        running: d.running,
        can_start: reachable && !d.running && !st.node.is_locked(),
        text,
        detail,
        failed: d
            .failed
            .iter()
            .take(20)
            .map(|(p, e)| (label(p), e.clone()))
            .collect(),
    }
}

/// "Find people now": address books, then a round of introductions.
pub async fn discover_now(State(st): State<AppState>, Form(f): Form<CsrfOnly>) -> R {
    check_csrf(&st, &f.csrf)?;
    if !st.net.is_reachable() {
        return Err(AppError::bad("Spectra isn't connected to I2P yet."));
    }
    st.net.force_discovery();
    to("/peers#discovery")
}

/// Progress for the page script while a search runs.
pub async fn discover_status(State(st): State<AppState>) -> R {
    let d = discovery_view(&st);
    Ok(axum::Json(serde_json::json!({
        "running": d.running,
        "text": d.text,
        "detail": d.detail,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct PeersQuery {
    #[serde(default)]
    blocked: String,
}

pub async fn peers(State(st): State<AppState>, Query(pq): Query<PeersQuery>) -> R {
    let (listed, peers): (Vec<PeerRecord>, Vec<PeerRecord>) = st
        .node
        .peers()?
        .into_iter()
        .partition(|p| p.source == "addressbook" && p.trust == Trust::Stranger);
    let all: Vec<&PeerRecord> = peers.iter().chain(listed.iter()).collect();
    let with_intro = |p: &PeerRecord| {
        let mut v = PeerView::from(p);
        if p.source == "exchange"
            && let Ok(Some(by)) = st.node.peer_introducer(&p.persona)
            && let Some(i) = all.iter().find(|q| q.persona == by)
        {
            v.source = format!("Introduced by {}", PeerView::from(*i).label);
        }
        v
    };
    let peers = peers.iter().map(with_intro).collect();
    let listed = listed.iter().map(with_intro).collect();
    page(PeersPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        my_address: st.net.my_address(),
        my_fingerprint: fingerprint_hex(&st.net.persona_hex()?),
        i2p: crate::views::i2p_view(&st.net),
        announce: st.node.settings()?.announce_me,
        peers,
        listed,
        book_count: st.node.address_books()?.len(),
        discovery: discovery_view(&st),
        blocked: crate::upkeep_pages::blocked_views(&st),
        just_blocked: pq.blocked.chars().take(80).collect(),
    })
}

#[derive(Deserialize)]
pub struct AddForm {
    csrf: String,
    address: String,
    #[serde(default)]
    nickname: String,
    #[serde(default)]
    friend: String,
}

pub async fn add(State(st): State<AppState>, Form(f): Form<AddForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let trust = if f.friend == "on" {
        Trust::Friend
    } else {
        Trust::Known
    };
    st.net
        .add_peer_any(&f.address, &f.nickname, trust)
        .await
        .map_err(|e| AppError::bad(format!("Couldn't add that address: {e:#}")))?;
    to("/peers")
}

#[derive(Deserialize)]
pub struct TrustForm {
    csrf: String,
    trust: String,
}

pub async fn trust(
    State(st): State<AppState>,
    Path(p): Path<String>,
    Form(f): Form<TrustForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    load_peer(&st, &p)?;
    st.node.set_peer_trust(&p, Trust::parse(&f.trust))?;
    to("/peers")
}

#[derive(Deserialize)]
pub struct RenameForm {
    csrf: String,
    nickname: String,
}

pub async fn rename(
    State(st): State<AppState>,
    Path(p): Path<String>,
    Form(f): Form<RenameForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    load_peer(&st, &p)?;
    st.node.set_peer_nickname(&p, &f.nickname)?;
    to("/peers")
}

#[derive(Deserialize)]
pub struct CsrfOnly {
    csrf: String,
}

pub async fn delete(
    State(st): State<AppState>,
    Path(p): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    load_peer(&st, &p)?;
    st.node.delete_peer(&p)?;
    to("/peers")
}

/// Ping now; for friends and known peers, also ask who else they know.
pub async fn check(
    State(st): State<AppState>,
    Path(p): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    let peer = load_peer(&st, &p)?;
    if st.net.ping(&p).await.is_ok() && peer.trust != Trust::Stranger {
        let _ = st.net.exchange(&p).await;
    }
    to("/peers")
}

// ---------- browsing a peer ----------

pub struct RemoteBoard {
    manifest: String,
    title: String,
    description: String,
    count: u32,
    covers: Vec<String>,
}

pub struct RemoteCard {
    hash: String,
    preview: String,
    placeholder: String,
    title: String,
    tags: String,
    w: u32,
    h: u32,
    size: String,
    saved: bool,
}

#[allow(clippy::too_many_arguments)]
fn card(
    st: &AppState,
    hash: &str,
    preview: &str,
    placeholder: &[u8],
    title: &str,
    tags: &[String],
    w: u32,
    h: u32,
    size: u64,
) -> RemoteCard {
    let pw = spectra_core::preview::PREVIEW_WIDTH;
    RemoteCard {
        hash: hash.into(),
        preview: preview.into(),
        placeholder: hex::encode(placeholder),
        title: title.into(),
        tags: tags.join(", "),
        w: pw,
        h: if w == 0 {
            pw
        } else {
            (pw as u64 * h as u64 / w as u64).max(1) as u32
        },
        size: human_size(size),
        saved: st.node.image(hash).ok().flatten().is_some(),
    }
}

#[derive(Template)]
#[template(path = "peer.html")]
struct PeerPage {
    q: String,
    csrf: String,
    peer: PeerView,
    error: Option<String>,
    boards: Vec<RemoteBoard>,
    loose: Vec<RemoteCard>,
    back: String,
    load_previews: bool,
    followed: bool,
    /// Using their NSFW list: Some(status).
    nsfw_list: Option<String>,
    pin_q: String,
}

#[derive(Deserialize)]
pub struct LiteQuery {
    /// Placeholders only: fetch no previews (for slow links).
    #[serde(default)]
    lite: bool,
}

pub async fn browse(
    State(st): State<AppState>,
    Path(p): Path<String>,
    Query(lq): Query<LiteQuery>,
) -> R {
    let rec = load_peer(&st, &p)?;
    let result = st.net.with_peer(&p, |s| Box::pin(s.list_shared())).await;
    let rec = st.node.peer(&p)?.unwrap_or(rec);
    let (boards, loose, error) = match result {
        Ok((b, l)) => (b, l, None),
        Err(e) => (vec![], vec![], Some(format!("{e:#}"))),
    };
    page(PeerPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        peer: (&rec).into(),
        back: format!("/peers/{p}"),
        load_previews: !lq.lite,
        followed: st.node.follows()?.contains(&p),
        pin_q: String::new(),
        nsfw_list: st
            .node
            .nsfw_subscription(&p)?
            .map(|s| crate::addressbook_pages::nsfw_sub_status(&s)),
        error,
        boards: boards
            .into_iter()
            .map(|b| RemoteBoard {
                manifest: b.manifest,
                title: b.title,
                description: b.description,
                count: b.item_count,
                covers: b
                    .covers
                    .into_iter()
                    .filter(|c| is_valid_hash(c))
                    .take(3)
                    .collect(),
            })
            .collect(),
        loose: loose
            .iter()
            .map(|i| {
                card(
                    &st,
                    &i.hash,
                    &i.preview,
                    &i.placeholder,
                    &i.title,
                    &i.tags,
                    i.width,
                    i.height,
                    i.size,
                )
            })
            .collect(),
    })
}

#[derive(Template)]
#[template(path = "peer_board.html")]
struct PeerBoardPage {
    q: String,
    csrf: String,
    peer: PeerView,
    manifest: String,
    title: String,
    description: String,
    cards: Vec<RemoteCard>,
    unsaved: usize,
    back: String,
    load_previews: bool,
    pin_q: String,
}

pub async fn board(
    State(st): State<AppState>,
    Path((p, manifest)): Path<(String, String)>,
    Query(lq): Query<LiteQuery>,
) -> R {
    let rec = load_peer(&st, &p)?;
    if !is_valid_hash(&manifest) {
        return Err(AppError::not_found());
    }
    let id = manifest.clone();
    let m = st
        .net
        .with_peer(&p, |s| {
            let id = id.clone();
            Box::pin(async move { s.manifest(&id).await })
        })
        .await
        .map_err(|e| AppError::bad(format!("Couldn't load this board: {e:#}")))?;
    let cards: Vec<RemoteCard> = m
        .body
        .items
        .iter()
        .filter(|i| is_valid_hash(&i.image) && is_valid_hash(&i.preview))
        .map(|i| {
            card(
                &st,
                &i.image,
                &i.preview,
                &i.placeholder,
                &i.title,
                &i.tags,
                i.width,
                i.height,
                i.size,
            )
        })
        .collect();
    page(PeerBoardPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        peer: (&rec).into(),
        unsaved: cards.iter().filter(|c| !c.saved).count(),
        back: format!("/peers/{p}/b/{manifest}"),
        load_previews: !lq.lite,
        pin_q: format!("?b={manifest}"),
        manifest,
        title: m.body.title,
        description: m.body.description,
        cards,
    })
}

#[derive(Deserialize)]
pub struct SaveForm {
    csrf: String,
    hash: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    tags: String,
    #[serde(default)]
    back: String,
    /// Pin page only: a board of yours to put it on, or a new one.
    #[serde(default)]
    board: String,
    #[serde(default)]
    new_board: String,
}

pub async fn save(
    State(st): State<AppState>,
    Path(p): Path<String>,
    headers: axum::http::HeaderMap,
    Form(f): Form<SaveForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    // The page's script saves in place (no reload, no jump to the top) and
    // waits here for the download, so it can say whether it worked.
    let in_place = headers.contains_key("x-spectra-save");
    let rec = load_peer(&st, &p)?;
    if !is_valid_hash(&f.hash) {
        return Err(AppError::bad("Invalid image."));
    }
    let tags = f
        .tags
        .split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    let hash = f.hash.clone();
    let board = if !f.new_board.trim().is_empty() {
        Some(st.node.create_board(f.new_board.trim(), "")?)
    } else if !f.board.is_empty() && st.node.board(&f.board)?.is_some() {
        Some(f.board.clone())
    } else {
        None
    };
    st.net.spawn_download(
        rec,
        SaveRequest {
            hash: f.hash,
            title: f.title,
            tags,
            board,
        },
    );
    if in_place {
        return Ok(axum::Json(wait_for_save(&st, &hash).await).into_response());
    }
    // Without the script: go back to the same page, at the same pin, and
    // say it is being saved.
    let back = if crate::discover_pages::safe_back(&f.back, &p) {
        let sep = if f.back.contains('?') { '&' } else { '?' };
        format!("{}{sep}saved={hash}#pin-{hash}", f.back)
    } else {
        "/downloads".into()
    };
    to(&back)
}

/// Wait (up to two minutes) for a save to finish.
async fn wait_for_save(st: &AppState, hash: &str) -> serde_json::Value {
    use spectra_net::download::DlState;
    let start = std::time::Instant::now();
    loop {
        if st.node.image(hash).ok().flatten().is_some() {
            return serde_json::json!({ "ok": true, "href": format!("/i/{hash}") });
        }
        let state = st
            .net
            .downloads
            .snapshot()
            .into_iter()
            .find(|d| d.hash == hash)
            .map(|d| d.state);
        match state {
            Some(DlState::Done) => {
                return serde_json::json!({ "ok": true, "href": format!("/i/{hash}") });
            }
            Some(DlState::Failed(e)) => return serde_json::json!({ "ok": false, "error": e }),
            _ => {}
        }
        if start.elapsed() > std::time::Duration::from_secs(120) {
            return serde_json::json!({ "ok": false, "pending": true,
                "error": "still downloading; see Downloads" });
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

#[derive(Deserialize)]
pub struct SaveAllForm {
    csrf: String,
    board_title: String,
}

/// Save every image on a peer's board into a new local board.
pub async fn save_all(
    State(st): State<AppState>,
    Path((p, manifest)): Path<(String, String)>,
    Form(f): Form<SaveAllForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    let rec = load_peer(&st, &p)?;
    if !is_valid_hash(&manifest) {
        return Err(AppError::not_found());
    }
    let id = manifest.clone();
    let m = st
        .net
        .with_peer(&p, |s| {
            let id = id.clone();
            Box::pin(async move { s.manifest(&id).await })
        })
        .await
        .map_err(|e| AppError::bad(format!("Couldn't load this board: {e:#}")))?;
    let title = if f.board_title.trim().is_empty() {
        m.body.title.clone()
    } else {
        f.board_title
    };
    let board = st.node.create_board(&title, &m.body.description)?;
    for i in m.body.items {
        if is_valid_hash(&i.image) {
            st.net.spawn_download(
                rec.clone(),
                SaveRequest {
                    hash: i.image,
                    title: i.title,
                    tags: i.tags,
                    board: Some(board.clone()),
                },
            );
        }
    }
    to("/downloads")
}

pub async fn remote_preview(
    State(st): State<AppState>,
    Path((p, hash)): Path<(String, String)>,
) -> R {
    valid_persona(&p)?;
    if !is_valid_hash(&hash) {
        return Err(AppError::not_found());
    }
    let bytes = st
        .net
        .remote_preview(&p, &hash)
        .await
        .map_err(|_| AppError::not_found())?;
    Ok((
        [
            (header::CONTENT_TYPE, "image/jpeg"),
            (
                header::CACHE_CONTROL,
                "private, max-age=31536000, immutable",
            ),
        ],
        bytes,
    )
        .into_response())
}

// ---------- downloads ----------

pub struct DlView {
    hash: String,
    title: String,
    peer: String,
    progress: String,
    pct: u32,
    state: &'static str,
    error: String,
}

#[derive(Template)]
#[template(path = "downloads.html")]
struct DownloadsPage {
    q: String,
    active: bool,
    items: Vec<DlView>,
}

pub async fn downloads(State(st): State<AppState>) -> R {
    let items = st
        .net
        .downloads
        .snapshot()
        .into_iter()
        .map(|d| DlView {
            pct: (d.done * 100).checked_div(d.total).unwrap_or(0) as u32,
            progress: if d.total == 0 {
                String::new()
            } else {
                format!("{} of {}", human_size(d.done), human_size(d.total))
            },
            state: match d.state {
                DlState::Queued => "Waiting",
                DlState::Running => "Downloading",
                DlState::Done => "Saved",
                DlState::Failed(_) => "Failed",
            },
            error: match d.state {
                DlState::Failed(e) => e,
                _ => String::new(),
            },
            hash: d.hash,
            title: if d.title.is_empty() {
                "Untitled".into()
            } else {
                d.title
            },
            peer: d.peer,
        })
        .collect();
    page(DownloadsPage {
        q: String::new(),
        active: st.net.downloads.active(),
        items,
    })
}

/// Draw a ThumbHash placeholder. Works offline: nothing is fetched.
pub async fn placeholder(Path(hex_hash): Path<String>) -> R {
    let bytes = hex::decode(&hex_hash).map_err(|_| AppError::not_found())?;
    let png =
        spectra_core::preview::render_placeholder(&bytes).map_err(|_| AppError::not_found())?;
    Ok((
        [
            (header::CONTENT_TYPE, "image/png"),
            (
                header::CACHE_CONTROL,
                "private, max-age=31536000, immutable",
            ),
        ],
        png,
    )
        .into_response())
}
