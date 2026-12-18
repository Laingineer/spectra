use crate::AppState;
use crate::security::check_csrf;
use crate::views::{Card, I2pView, cards, human_size, human_time, i2p_view};
use askama::Template;
use axum::Form;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use spectra_core::store::Kind;
use spectra_core::{
    Board, ImageRecord, ImportOutcome, PersonaMode, Settings, Share, TimestampPrecision,
    is_valid_hash,
};

const PAGE_SIZE: u32 = 60;

// ---------- errors ----------

pub struct AppError {
    pub(crate) status: StatusCode,
    pub(crate) message: String,
}

impl AppError {
    pub fn forbidden() -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: "This form has expired. Go back, reload the page and try again.".into(),
        }
    }
    pub(crate) fn not_found() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: "That page or image isn't here.".into(),
        }
    }
    pub(crate) fn bad(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }
}

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        let e = e.into();
        tracing::error!("{e:#}");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("Something went wrong: {e}"),
        }
    }
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage {
    q: String,
    message: String,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let body = ErrorPage {
            q: String::new(),
            message: self.message,
        }
        .render()
        .unwrap_or_default();
        (self.status, Html(body)).into_response()
    }
}

pub(crate) type R = Result<Response, AppError>;

pub(crate) fn page<T: Template>(t: T) -> R {
    Ok(Html(t.render().map_err(anyhow::Error::from)?).into_response())
}

/// Redirect within Spectra. Anything that isn't a plain local path (another
/// site, `//host`, control characters that would break the header) goes to
/// the home page instead.
pub(crate) fn to(path: &str) -> R {
    let local = path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && !path.chars().any(|c| c.is_control() || c.is_whitespace());
    Ok(Redirect::to(if local { path } else { "/" }).into_response())
}

// ---------- home & search ----------

#[derive(Deserialize)]
pub struct HomeQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    page: u32,
    /// Just finished reviewing this many new images.
    #[serde(default)]
    reviewed: Option<usize>,
}

#[derive(Template)]
#[template(path = "home.html")]
struct HomePage {
    q: String,
    cards: Vec<Card>,
    total: u64,
    tags: Vec<(String, u32)>,
    next_page: Option<u32>,
    to_review: usize,
    reviewed: Option<usize>,
}

pub async fn library(State(st): State<AppState>, Query(hq): Query<HomeQuery>) -> R {
    if !st.node.settings()?.setup_done {
        return to("/welcome");
    }
    let q = hq.q.trim().to_string();
    let imgs = st.node.images(
        (!q.is_empty()).then_some(q.as_str()),
        PAGE_SIZE + 1,
        hq.page * PAGE_SIZE,
    )?;
    let more = imgs.len() as u32 > PAGE_SIZE;
    let imgs = &imgs[..imgs.len().min(PAGE_SIZE as usize)];
    page(HomePage {
        cards: cards(imgs),
        total: st.node.image_count()?,
        tags: st.node.tag_counts(14)?,
        next_page: more.then_some(hq.page + 1),
        to_review: st.node.review_count()?,
        reviewed: hq.reviewed,
        q,
    })
}

// ---------- first run & settings ----------

#[derive(Deserialize)]
pub struct SettingsForm {
    csrf: String,
    persona_mode: String,
    lan: String,
    timestamps: String,
    strip: String,
    #[serde(default)]
    announce: String,
    #[serde(default)]
    passphrase: String,
    #[serde(default)]
    confirm: String,
    #[serde(default)]
    skip_passphrase: String,
    /// First run only: subscribe to the default I2P address books.
    #[serde(default)]
    address_books: String,
    #[serde(default)]
    hops: String,
    #[serde(default)]
    display_name: String,
    /// The router's SAM bridge, `host:port`. Missing = keep.
    #[serde(default)]
    sam_address: String,
    /// The router's HTTP proxy, `host:port`. Missing = keep.
    #[serde(default)]
    http_proxy: String,
}

/// Check the router addresses before anything is saved.
fn check_addresses(f: &SettingsForm) -> Result<(), AppError> {
    for (v, what) in [
        (&f.sam_address, "I2P router (SAM) address"),
        (&f.http_proxy, "HTTP proxy address"),
    ] {
        if !v.trim().is_empty() {
            spectra_core::parse_host_port(v).map_err(|e| {
                AppError::bad(format!(
                    "The {what} isn't right: {e}. Go back and try again."
                ))
            })?;
        }
    }
    Ok(())
}

fn apply_form(s: &mut Settings, f: &SettingsForm) {
    s.persona_mode = if f.persona_mode == "single" {
        PersonaMode::Single
    } else {
        PersonaMode::Separate
    };
    s.lan_enabled = f.lan == "on";
    s.timestamp_precision = match f.timestamps.as_str() {
        "day" => TimestampPrecision::Day,
        "exact" => TimestampPrecision::Exact,
        _ => TimestampPrecision::Hour,
    };
    s.strip_metadata = f.strip != "off";
    s.announce_me = f.announce == "on";
    s.display_name = spectra_core::clean_name(&f.display_name);
    if let Ok(h) = f.hops.parse::<u8>() {
        s.tunnel_hops = h.min(3);
    }
    if let Ok(a) = spectra_core::parse_host_port(&f.sam_address) {
        s.sam_address = a;
    }
    if let Ok(a) = spectra_core::parse_host_port(&f.http_proxy) {
        s.http_proxy = a;
    }
}

struct SettingsView {
    single: bool,
    lan: bool,
    ts: &'static str,
    strip: bool,
    announce: bool,
    hops: u8,
    display_name: String,
    sam_address: String,
    http_proxy: String,
}

impl From<&Settings> for SettingsView {
    fn from(s: &Settings) -> Self {
        SettingsView {
            single: s.persona_mode == PersonaMode::Single,
            lan: s.lan_enabled,
            ts: match s.timestamp_precision {
                TimestampPrecision::Hour => "hour",
                TimestampPrecision::Day => "day",
                TimestampPrecision::Exact => "exact",
            },
            strip: s.strip_metadata,
            announce: s.announce_me,
            hops: s.tunnel_hops,
            display_name: s.display_name.clone(),
            sam_address: s.sam_address.clone(),
            http_proxy: s.http_proxy.clone(),
        }
    }
}

#[derive(Template)]
#[template(path = "welcome.html")]
struct WelcomePage {
    q: String,
    csrf: String,
    s: SettingsView,
    i2p: I2pView,
    unprotected: bool,
}

pub async fn welcome(State(st): State<AppState>) -> R {
    page(WelcomePage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        s: (&st.node.settings()?).into(),
        i2p: i2p_view(&st.net),
        unprotected: st.node.protection() == spectra_core::identity::Protection::Unprotected,
    })
}

pub async fn welcome_save(State(st): State<AppState>, Form(f): Form<SettingsForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    check_addresses(&f)?;
    if st.node.protection() == spectra_core::identity::Protection::Unprotected {
        if !f.passphrase.is_empty() {
            if f.passphrase != f.confirm {
                return Err(AppError::bad(
                    "The two passphrases don't match. Go back and try again.",
                ));
            }
            let node = st.node.clone();
            let pass = f.passphrase.clone();
            tokio::task::spawn_blocking(move || node.protect_keys(&pass))
                .await?
                .map_err(|e| {
                    AppError::bad(format!(
                        "Couldn't protect your keys: {e:#}. Go back and try again."
                    ))
                })?;
        } else if f.skip_passphrase != "on" {
            return Err(AppError::bad(
                "Choose a passphrase for your keys, or tick “I'll set one later”. Go back and try again.",
            ));
        }
    }
    if f.address_books == "on" {
        for url in spectra_core::discovery::DEFAULT_ADDRESS_BOOKS {
            st.node.add_address_book(url)?;
        }
    }
    let mut s = st.node.settings()?;
    apply_form(&mut s, &f);
    s.setup_done = true;
    st.node.save_settings(&s)?;
    st.net.set_sam_address(&s.sam_address);
    to("/safety?first=true")
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsPage {
    q: String,
    csrf: String,
    s: SettingsView,
    i2p: I2pView,
    data_dir: String,
    saved: bool,
    my_address: Option<String>,
    protected: bool,
    age: AgeView,
    books: Vec<crate::addressbook_pages::BookView>,
    reseed_below: usize,
    live_peers: usize,
    i2p_name: String,
    registration: Option<String>,
    destination: Option<String>,
    share_nsfw: bool,
    nsfw_subs: usize,
    reachable: bool,
    discover_auto: bool,
    nsfw_mode: &'static str,
    nsfw_tags: String,
    nsfw_count: usize,
    cache: crate::upkeep_pages::CacheView,
    cleared: String,
}

pub struct AgeView {
    pub recipient: String,
    pub own: bool,
    pub post_quantum: bool,
    pub retired: usize,
}

#[derive(Deserialize)]
pub struct SavedQuery {
    #[serde(default)]
    saved: bool,
    #[serde(default)]
    cleared: String,
}

pub async fn settings(State(st): State<AppState>, Query(sq): Query<SavedQuery>) -> R {
    page(SettingsPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        s: (&st.node.settings()?).into(),
        i2p: i2p_view(&st.net),
        data_dir: st.node.data_dir().display().to_string(),
        saved: sq.saved,
        my_address: st.net.my_address(),
        protected: st.node.protection() != spectra_core::identity::Protection::Unprotected,
        books: st.node.address_books()?.iter().map(Into::into).collect(),
        reseed_below: spectra_net::addressbook::RESEED_BELOW,
        live_peers: st.net.live_peer_count(),
        i2p_name: st.node.settings()?.i2p_name,
        registration: crate::addressbook_pages::registration_line(&st),
        destination: crate::addressbook_pages::my_destination(&st),
        share_nsfw: st.node.settings()?.share_nsfw_list,
        nsfw_subs: st.node.nsfw_subscriptions()?.len(),
        reachable: st.net.is_reachable(),
        discover_auto: st.node.settings()?.discover_auto,
        nsfw_mode: st.node.settings()?.nsfw_mode.as_str(),
        nsfw_tags: st.node.settings()?.nsfw_tags,
        nsfw_count: st.node.nsfw_list()?.len(),
        cache: crate::upkeep_pages::cache_view(&st),
        cleared: sq.cleared.chars().take(200).collect(),
        age: {
            let i = st.node.age_key_info(st.net.network)?;
            AgeView {
                recipient: i.recipient,
                own: i.own,
                post_quantum: i.post_quantum,
                retired: i.retired,
            }
        },
    })
}

pub async fn settings_save(State(st): State<AppState>, Form(f): Form<SettingsForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    check_addresses(&f)?;
    let mut s = st.node.settings()?;
    apply_form(&mut s, &f);
    st.node.save_settings(&s)?;
    st.net.set_sam_address(&s.sam_address);
    to("/settings?saved=true")
}

// ---------- upload ----------

#[derive(Template)]
#[template(path = "upload.html")]
struct UploadPage {
    q: String,
    csrf: String,
    boards: Vec<Board>,
    preselect: String,
    strip: bool,
}

#[derive(Deserialize)]
pub struct UploadQuery {
    #[serde(default)]
    board: String,
}

pub async fn upload_form(State(st): State<AppState>, Query(uq): Query<UploadQuery>) -> R {
    page(UploadPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        boards: st.node.boards()?,
        preselect: uq.board,
        strip: st.node.settings()?.strip_metadata,
    })
}

struct UploadLine {
    name: String,
    status: String,
    hash: Option<String>,
    ok: bool,
}

#[derive(Template)]
#[template(path = "upload_result.html")]
struct UploadResultPage {
    q: String,
    lines: Vec<UploadLine>,
    board: Option<Board>,
    to_review: usize,
}

pub async fn upload(State(st): State<AppState>, mut mp: Multipart) -> R {
    let mut csrf = String::new();
    let mut tags = String::new();
    let mut board = String::new();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    while let Some(field) = mp
        .next_field()
        .await
        .map_err(|e| AppError::bad(e.to_string()))?
    {
        match field.name().unwrap_or("") {
            "csrf" => {
                csrf = field
                    .text()
                    .await
                    .map_err(|e| AppError::bad(e.to_string()))?
            }
            "tags" => {
                tags = field
                    .text()
                    .await
                    .map_err(|e| AppError::bad(e.to_string()))?
            }
            "board" => {
                board = field
                    .text()
                    .await
                    .map_err(|e| AppError::bad(e.to_string()))?
            }
            "files" => {
                let name = field.file_name().unwrap_or("image").to_string();
                let data = field
                    .bytes()
                    .await
                    .map_err(|e| AppError::bad(e.to_string()))?;
                if !data.is_empty() {
                    files.push((name, data.to_vec()));
                }
            }
            _ => {}
        }
    }
    check_csrf(&st, &csrf)?;
    if files.is_empty() {
        return Err(AppError::bad("Choose at least one image to upload."));
    }
    let node = st.node.clone();
    let board_id = board.clone();
    let lines = tokio::task::spawn_blocking(move || {
        files
            .into_iter()
            .map(
                |(name, data)| match node.import(&data, &name, &tags, Some(&board_id)) {
                    Ok(ImportOutcome::Added(h)) => UploadLine {
                        name,
                        status: "Added".into(),
                        hash: Some(h),
                        ok: true,
                    },
                    Ok(ImportOutcome::AlreadyHad(h)) => UploadLine {
                        name,
                        status: "Already in your library".into(),
                        hash: Some(h),
                        ok: true,
                    },
                    Err(e) => UploadLine {
                        name,
                        status: format!("Skipped: {e}"),
                        hash: None,
                        ok: false,
                    },
                },
            )
            .collect::<Vec<_>>()
    })
    .await?;
    let board = if board.is_empty() {
        None
    } else {
        st.node.board(&board)?
    };
    let to_review = st.node.review_count()?;
    if to_review > 0 && lines.iter().all(|l| l.ok) {
        // Run through the new images: title, description, tags.
        return to("/review");
    }
    page(UploadResultPage {
        q: String::new(),
        lines,
        board,
        to_review,
    })
}

// ---------- images ----------

#[derive(Template)]
#[template(path = "image.html")]
struct ImagePage {
    q: String,
    csrf: String,
    img: ImageRecord,
    size: String,
    added: String,
    tags_str: String,
    pinned: Vec<Board>,
    others: Vec<Board>,
    nsfw: bool,
}

fn valid(hash: &str) -> Result<(), AppError> {
    if is_valid_hash(hash) {
        Ok(())
    } else {
        Err(AppError::not_found())
    }
}

pub async fn image(State(st): State<AppState>, Path(hash): Path<String>) -> R {
    valid(&hash)?;
    let img = st.node.image(&hash)?.ok_or_else(AppError::not_found)?;
    let pinned_ids = st.node.boards_containing(&hash)?;
    let (pinned, others): (Vec<Board>, Vec<Board>) = st
        .node
        .boards()?
        .into_iter()
        .partition(|b| pinned_ids.contains(&b.id));
    page(ImagePage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        size: human_size(img.size),
        added: human_time(img.added_at),
        tags_str: img.tags.join(", "),
        nsfw: st.node.is_nsfw(&hash)?,
        img,
        pinned,
        others,
    })
}

#[derive(Deserialize)]
pub struct ImageEditForm {
    csrf: String,
    title: String,
    note: String,
    tags: String,
}

pub async fn image_edit(
    State(st): State<AppState>,
    Path(hash): Path<String>,
    Form(f): Form<ImageEditForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    valid(&hash)?;
    st.node.update_image(&hash, &f.title, &f.note, &f.tags)?;
    to(&format!("/i/{hash}"))
}

#[derive(Deserialize)]
pub struct PinForm {
    csrf: String,
    #[serde(default)]
    board: String,
    #[serde(default)]
    new_board: String,
}

pub async fn image_pin(
    State(st): State<AppState>,
    Path(hash): Path<String>,
    Form(f): Form<PinForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    valid(&hash)?;
    let board = if !f.new_board.trim().is_empty() {
        st.node.create_board(&f.new_board, "")?
    } else if !f.board.is_empty() {
        f.board
    } else {
        return Err(AppError::bad("Pick a board or type a name for a new one."));
    };
    st.node.add_to_board(&board, &hash)?;
    to(&format!("/i/{hash}"))
}

pub async fn image_unpin(
    State(st): State<AppState>,
    Path(hash): Path<String>,
    Form(f): Form<PinForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    valid(&hash)?;
    st.node.remove_from_board(&f.board, &hash)?;
    to(&format!("/i/{hash}"))
}

#[derive(Deserialize)]
pub struct CsrfForm {
    csrf: String,
}

pub async fn image_delete(
    State(st): State<AppState>,
    Path(hash): Path<String>,
    Form(f): Form<CsrfForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    valid(&hash)?;
    st.node.delete_image(&hash)?;
    to("/")
}

// ---------- boards ----------

#[derive(Template)]
#[template(path = "boards.html")]
struct BoardsPage {
    q: String,
    csrf: String,
    boards: Vec<Board>,
}

pub async fn boards(State(st): State<AppState>) -> R {
    page(BoardsPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        boards: st.node.boards()?,
    })
}

#[derive(Deserialize)]
pub struct BoardForm {
    csrf: String,
    title: String,
    #[serde(default)]
    description: String,
}

pub async fn board_create(State(st): State<AppState>, Form(f): Form<BoardForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    if f.title.trim().is_empty() {
        return Err(AppError::bad("A board needs a title."));
    }
    let id = st.node.create_board(&f.title, &f.description)?;
    to(&format!("/b/{id}"))
}

/// Merge boards: fields `csrf`, `into` (the board that stays) and `from`
/// (repeated, the boards merged into it and then deleted).
pub async fn boards_merge(State(st): State<AppState>, Form(f): Form<Vec<(String, String)>>) -> R {
    let one = |k: &str| {
        f.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    check_csrf(&st, &one("csrf"))?;
    let into = one("into");
    let from: Vec<String> = f
        .iter()
        .filter(|(n, _)| n == "from")
        .map(|(_, v)| v.clone())
        .collect();
    if into.is_empty() || from.iter().all(|b| *b == into) {
        return Err(AppError::bad(
            "Tick the boards to merge, and pick a different board to merge them into. Go back and try again.",
        ));
    }
    st.node.merge_boards(&into, &from)?;
    to(&format!("/b/{into}"))
}

#[derive(Template)]
#[template(path = "board.html")]
struct BoardPage {
    q: String,
    csrf: String,
    board: Board,
    cards: Vec<Card>,
    versions: usize,
}

pub async fn board(State(st): State<AppState>, Path(id): Path<String>) -> R {
    let board = st.node.board(&id)?.ok_or_else(AppError::not_found)?;
    let imgs = st.node.board_images(&id)?;
    page(BoardPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        cards: cards(&imgs),
        versions: st.node.history(&id)?.len(),
        board,
    })
}

pub async fn board_edit(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Form(f): Form<BoardForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    st.node.board(&id)?.ok_or_else(AppError::not_found)?;
    if f.title.trim().is_empty() {
        return Err(AppError::bad("A board needs a title."));
    }
    st.node.update_board(&id, &f.title, &f.description)?;
    to(&format!("/b/{id}"))
}

pub async fn board_delete(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    st.node.delete_board(&id)?;
    to("/boards")
}

struct HistoryLine {
    manifest: String,
    short: String,
    time: String,
    count: u32,
}

#[derive(Template)]
#[template(path = "history.html")]
struct HistoryPage {
    q: String,
    board: Board,
    lines: Vec<HistoryLine>,
}

pub async fn board_history(State(st): State<AppState>, Path(id): Path<String>) -> R {
    let board = st.node.board(&id)?.ok_or_else(AppError::not_found)?;
    let lines = st
        .node
        .history(&id)?
        .into_iter()
        .map(|h| HistoryLine {
            short: h.manifest[..12].to_string(),
            manifest: h.manifest,
            time: human_time(h.created_at),
            count: h.item_count,
        })
        .collect();
    page(HistoryPage {
        q: String::new(),
        board,
        lines,
    })
}

// ---------- files ----------

fn serve_object(st: &AppState, kind: Kind, hash: &str, mime: &str) -> R {
    valid(hash)?;
    let bytes = st
        .node
        .store()
        .get(kind, hash)?
        .ok_or_else(AppError::not_found)?;
    Ok((
        [
            (header::CONTENT_TYPE, mime.to_string()),
            (
                header::CACHE_CONTROL,
                "private, max-age=31536000, immutable".to_string(),
            ),
        ],
        bytes,
    )
        .into_response())
}

pub async fn blob(State(st): State<AppState>, Path(hash): Path<String>) -> R {
    valid(&hash)?;
    let img = st.node.image(&hash)?.ok_or_else(AppError::not_found)?;
    serve_object(&st, Kind::Blob, &hash, &img.mime)
}

pub async fn preview(State(st): State<AppState>, Path(hash): Path<String>) -> R {
    serve_object(&st, Kind::Preview, &hash, "image/jpeg")
}

pub async fn css() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        include_str!("../static/app.css"),
    )
}

pub async fn js() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        include_str!("../static/app.js"),
    )
}

pub async fn logo() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "max-age=86400"),
        ],
        include_str!("../static/logo.svg"),
    )
}

pub async fn loader() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "max-age=86400"),
        ],
        include_str!("../static/loader.svg"),
    )
}

#[derive(Deserialize)]
pub struct ShareForm {
    csrf: String,
    share: String,
}

pub async fn image_share(
    State(st): State<AppState>,
    Path(hash): Path<String>,
    Form(f): Form<ShareForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    valid(&hash)?;
    st.node.set_image_share(&hash, Share::parse(&f.share))?;
    to(&format!("/i/{hash}"))
}

pub async fn board_share(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Form(f): Form<ShareForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    st.node.board(&id)?.ok_or_else(AppError::not_found)?;
    st.node.set_board_share(&id, Share::parse(&f.share))?;
    to(&format!("/b/{id}"))
}
