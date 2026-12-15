//! Settings for finding nodes through I2P address books, registering an
//! I2P name, and sharing or using NSFW lists.

use crate::AppState;
use crate::pages::{AppError, R, to};
use crate::security::check_csrf;
use crate::views::ago;
use axum::Form;
use axum::extract::{Path, State};
use serde::Deserialize;
use spectra_core::{AddressBook, NsfwSubscription};
use spectra_net::addressbook::FeedUrl;

pub struct BookView {
    pub url: String,
    pub status: String,
    pub error: String,
}

impl From<&AddressBook> for BookView {
    fn from(b: &AddressBook) -> Self {
        BookView {
            url: b.url.clone(),
            status: match (b.last_ok, b.last_fetch) {
                (Some(ok), _) => format!(
                    "{} names, {} look like Spectra · read {}",
                    b.names,
                    b.candidates,
                    ago(ok)
                ),
                (None, Some(_)) => "Never read successfully".into(),
                (None, None) => "Not read yet".into(),
            },
            error: b.last_error.clone(),
        }
    }
}

pub fn nsfw_sub_status(s: &NsfwSubscription) -> String {
    match s.fetched_at {
        None => "Not downloaded yet".into(),
        Some(_) if !s.error.is_empty() => s.error.clone(),
        Some(t) => format!(
            "{} image{} · updated {}",
            s.entries,
            if s.entries == 1 { "" } else { "s" },
            ago(t)
        ),
    }
}

/// The signed line a registrar needs, if a name is set and keys are open.
pub fn registration_line(st: &AppState) -> Option<String> {
    let name = st.node.settings().ok()?.i2p_name;
    if name.is_empty() || st.node.is_locked() {
        return None;
    }
    let (_, private) = st.node.i2p_destination(st.net.network).ok()??;
    spectra_net::sam::registration_line(&private, &name, spectra_core::now_secs()).ok()
}

pub fn my_destination(st: &AppState) -> Option<String> {
    if st.node.is_locked() {
        return None;
    }
    Some(st.node.i2p_destination(st.net.network).ok()??.0)
}

/// Read address books in the background so the page answers at once.
pub fn refresh_soon(st: &AppState) {
    let net = st.net.clone();
    tokio::spawn(async move {
        if let Err(e) = net.refresh_address_books().await {
            tracing::warn!("address books: {e:#}");
        }
    });
}

#[derive(Deserialize)]
pub struct UrlForm {
    csrf: String,
    url: String,
}

pub async fn add(State(st): State<AppState>, Form(f): Form<UrlForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let url = FeedUrl::parse(&f.url)
        .map_err(|e| AppError::bad(format!("Couldn't use that address book: {e:#}.")))?;
    if st.node.add_address_book(&url.to_string())? {
        refresh_soon(&st);
    }
    to("/settings#addressbooks")
}

pub async fn remove(State(st): State<AppState>, Form(f): Form<UrlForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    st.node.remove_address_book(&f.url)?;
    to("/settings#addressbooks")
}

#[derive(Deserialize)]
pub struct CsrfOnly {
    csrf: String,
}

pub async fn refresh(State(st): State<AppState>, Form(f): Form<CsrfOnly>) -> R {
    check_csrf(&st, &f.csrf)?;
    st.net
        .refresh_address_books()
        .await
        .map_err(|e| AppError::bad(format!("{e:#}")))?;
    to("/settings#addressbooks")
}

#[derive(Deserialize)]
pub struct NameForm {
    csrf: String,
    #[serde(default)]
    name: String,
}

pub async fn name(State(st): State<AppState>, Form(f): Form<NameForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let mut name = f.name.trim().to_ascii_lowercase();
    if !name.is_empty() && !name.ends_with(".i2p") {
        name.push_str(".i2p");
    }
    if !name.is_empty() && !spectra_net::sam::is_valid_i2p_name(&name) {
        return Err(AppError::bad(
            "An I2P name uses lowercase letters, digits and dashes and ends in .i2p, like spectra-alice.i2p.",
        ));
    }
    let mut s = st.node.settings()?;
    s.i2p_name = name;
    st.node.save_settings(&s)?;
    to("/settings#i2pname")
}

#[derive(Deserialize)]
pub struct OnForm {
    csrf: String,
    #[serde(default)]
    on: String,
}

pub async fn share_nsfw(State(st): State<AppState>, Form(f): Form<OnForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let mut s = st.node.settings()?;
    s.share_nsfw_list = f.on == "on";
    st.node.save_settings(&s)?;
    to("/settings#discover")
}

/// Use (or stop using) a peer's NSFW list.
pub async fn peer_nsfw_list(
    State(st): State<AppState>,
    Path(p): Path<String>,
    Form(f): Form<OnForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    if st.node.peer(&p)?.is_none() {
        return Err(AppError::not_found());
    }
    let on = f.on == "on";
    st.node.set_nsfw_subscription(&p, on)?;
    if on {
        // Wait for it, so the page can say at once whether they share one.
        let _ = st.net.refresh_nsfw_list(&p).await;
    }
    to(&format!("/peers/{p}"))
}
