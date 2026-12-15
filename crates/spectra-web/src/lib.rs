//! The local web UI, served on 127.0.0.1 only.

mod addressbook_pages;
mod discover_pages;
mod import_pages;
mod key_pages;
mod message_pages;
mod pages;
mod peer_pages;
mod pin_pages;
mod security;
mod upkeep_pages;
mod views;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use spectra_core::Spectra;
use spectra_net::Net;
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub node: Arc<Spectra>,
    pub net: Arc<Net>,
    /// Random per-process token every form must echo back.
    pub csrf: Arc<String>,
    /// Host headers we answer to (defends against DNS rebinding).
    pub allowed_hosts: Arc<Vec<String>>,
    /// When set, every request must carry this value in the
    /// `spectra_access` cookie. The Android app uses it because, unlike on a
    /// desktop, other apps on the phone can reach 127.0.0.1 too.
    pub access_token: Option<Arc<String>>,
    /// The Pinterest import running or last run, if any.
    pub import: Arc<std::sync::Mutex<Option<spectra_import::Shared>>>,
    /// What recent Discover views showed, so a reload shows something new.
    pub feed_memory: Arc<std::sync::Mutex<discover_pages::FeedMemory>>,
}

impl AppState {
    pub fn new(net: Arc<Net>, port: u16) -> anyhow::Result<Self> {
        let node = net.node.clone();
        let mut t = [0u8; 24];
        getrandom::fill(&mut t).map_err(|e| anyhow::anyhow!("no system randomness: {e}"))?;
        let allowed_hosts = vec![
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ];
        Ok(Self {
            node,
            net,
            csrf: Arc::new(hex::encode(t)),
            allowed_hosts: Arc::new(allowed_hosts),
            access_token: None,
            import: Arc::new(std::sync::Mutex::new(None)),
            feed_memory: Default::default(),
        })
    }

    /// Require the `spectra_access` cookie to equal `token` on every request.
    pub fn with_access_token(mut self, token: String) -> Self {
        self.access_token = Some(Arc::new(token));
        self
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(discover_pages::discover))
        .route("/following", get(discover_pages::following))
        .route("/library", get(pages::library))
        .route("/discover/refresh", post(discover_pages::refresh))
        .route("/peers/{p}/follow", post(discover_pages::follow))
        .route("/nsfw", post(discover_pages::nsfw))
        .route("/settings/discover", post(discover_pages::settings_save))
        .route("/import", get(import_pages::form).post(import_pages::plan))
        .route("/import/start", post(import_pages::start))
        .route("/welcome", get(pages::welcome).post(pages::welcome_save))
        .route("/settings", get(pages::settings).post(pages::settings_save))
        .route(
            "/upload",
            get(pages::upload_form)
                .post(pages::upload)
                .layer(DefaultBodyLimit::max(1024 * 1024 * 1024)),
        )
        .route("/i/{hash}", get(pages::image))
        .route("/i/{hash}/edit", post(pages::image_edit))
        .route("/i/{hash}/pin", post(pages::image_pin))
        .route("/i/{hash}/unpin", post(pages::image_unpin))
        .route("/i/{hash}/delete", post(pages::image_delete))
        .route("/boards", get(pages::boards).post(pages::board_create))
        .route("/boards/merge", post(pages::boards_merge))
        .route("/b/{id}", get(pages::board))
        .route("/b/{id}/edit", post(pages::board_edit))
        .route("/b/{id}/delete", post(pages::board_delete))
        .route("/b/{id}/history", get(pages::board_history))
        .route("/blob/{hash}", get(pages::blob))
        .route("/preview/{hash}", get(pages::preview))
        .route("/i/{hash}/share", post(pages::image_share))
        .route("/b/{id}/share", post(pages::board_share))
        .route("/peers", get(peer_pages::peers))
        .route("/peers/add", post(peer_pages::add))
        .route("/peers/discover", post(peer_pages::discover_now))
        .route("/peers/discover/status", get(peer_pages::discover_status))
        .route("/peers/{p}", get(peer_pages::browse))
        .route("/peers/{p}/trust", post(peer_pages::trust))
        .route("/peers/{p}/rename", post(peer_pages::rename))
        .route("/peers/{p}/delete", post(peer_pages::delete))
        .route("/peers/{p}/check", post(peer_pages::check))
        .route("/peers/{p}/save", post(peer_pages::save))
        .route("/peers/{p}/b/{manifest}", get(peer_pages::board))
        .route(
            "/peers/{p}/b/{manifest}/save-all",
            post(peer_pages::save_all),
        )
        .route("/rp/{p}/{hash}", get(peer_pages::remote_preview))
        .route("/peers/{p}/i/{hash}", get(pin_pages::pin))
        .route("/rf/{p}/{hash}", get(pin_pages::full))
        .route("/peers/{p}/block", post(upkeep_pages::block))
        .route("/blocked/add", post(upkeep_pages::block_add))
        .route("/blocked/remove", post(upkeep_pages::unblock))
        .route("/cache/clear", post(upkeep_pages::clear))
        .route(
            "/review",
            get(upkeep_pages::review).post(upkeep_pages::review_save),
        )
        .route("/downloads", get(peer_pages::downloads))
        .route("/messages", get(message_pages::messages))
        .route("/messages/new", get(message_pages::pick))
        .route(
            "/messages/{p}",
            get(message_pages::conversation).post(message_pages::send),
        )
        .route("/safety", get(message_pages::safety))
        .route(
            "/unlock",
            get(key_pages::unlock_form).post(key_pages::unlock),
        )
        .route("/lock", post(key_pages::lock))
        .route("/keys/protect", post(key_pages::protect))
        .route("/keys/change", post(key_pages::change))
        .route("/keys/remove", post(key_pages::remove))
        .route("/keys/age", post(key_pages::age_own))
        .route("/keys/age/spectra", post(key_pages::age_derived))
        .route("/keys/age/forget", post(key_pages::age_forget))
        .route("/addressbooks/add", post(addressbook_pages::add))
        .route("/addressbooks/remove", post(addressbook_pages::remove))
        .route("/addressbooks/refresh", post(addressbook_pages::refresh))
        .route("/settings/i2p-name", post(addressbook_pages::name))
        .route("/settings/share-nsfw", post(addressbook_pages::share_nsfw))
        .route(
            "/peers/{p}/nsfw-list",
            post(addressbook_pages::peer_nsfw_list),
        )
        .route("/ph/{hex}", get(peer_pages::placeholder))
        .route("/static/app.css", get(pages::css))
        .route("/static/logo.svg", get(pages::logo))
        .route("/static/loader.svg", get(pages::loader))
        .route("/static/app.js", get(pages::js))
        .route("/favicon.ico", get(pages::logo))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            security::guard,
        ))
        .with_state(state)
}

/// Serve the UI on 127.0.0.1:`port` until the process is stopped.
pub async fn serve(net: Arc<Net>, port: u16) -> anyhow::Result<()> {
    serve_with_token(net, port, None).await
}

/// Like [`serve`], but when `access_token` is given, only requests carrying
/// it in the `spectra_access` cookie are answered.
pub async fn serve_with_token(
    net: Arc<Net>,
    port: u16,
    access_token: Option<String>,
) -> anyhow::Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let mut state = AppState::new(net, listener.local_addr()?.port())?;
    if let Some(t) = access_token {
        state = state.with_access_token(t);
    }
    tracing::info!("Spectra is running at http://{addr}/");
    axum::serve(listener, router(state)).await?;
    Ok(())
}
