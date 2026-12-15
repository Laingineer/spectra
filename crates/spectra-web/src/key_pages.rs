//! Unlocking, locking and managing key passphrases.

use crate::AppState;
use crate::pages::{AppError, R, page, to};
use crate::security::check_csrf;
use askama::Template;
use axum::Form;
use axum::extract::State;
use serde::Deserialize;
use std::time::Duration;

#[derive(Template)]
#[template(path = "unlock.html")]
struct UnlockPage {
    q: String,
    csrf: String,
    error: Option<String>,
}

pub async fn unlock_form(State(st): State<AppState>) -> R {
    if !st.node.is_locked() {
        return to("/");
    }
    page(UnlockPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        error: None,
    })
}

#[derive(Deserialize)]
pub struct UnlockForm {
    csrf: String,
    passphrase: String,
}

pub async fn unlock(State(st): State<AppState>, Form(f): Form<UnlockForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let node = st.node.clone();
    let result = tokio::task::spawn_blocking(move || node.unlock(&f.passphrase)).await?;
    match result {
        Ok(()) => to("/"),
        Err(e) => {
            // Slow down guessing on top of scrypt's own cost.
            tokio::time::sleep(Duration::from_secs(1)).await;
            page(UnlockPage {
                q: String::new(),
                csrf: st.csrf.to_string(),
                error: Some(format!("{e:#}")),
            })
        }
    }
}

#[derive(Deserialize)]
pub struct CsrfOnly {
    csrf: String,
}

pub async fn lock(State(st): State<AppState>, Form(f): Form<CsrfOnly>) -> R {
    check_csrf(&st, &f.csrf)?;
    st.node.lock();
    to("/unlock")
}

#[derive(Deserialize)]
pub struct ProtectForm {
    csrf: String,
    passphrase: String,
    confirm: String,
}

fn same(a: &str, b: &str) -> Result<(), AppError> {
    if a == b {
        Ok(())
    } else {
        Err(AppError::bad("The two passphrases don't match."))
    }
}

pub async fn protect(State(st): State<AppState>, Form(f): Form<ProtectForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    same(&f.passphrase, &f.confirm)?;
    let node = st.node.clone();
    tokio::task::spawn_blocking(move || node.protect_keys(&f.passphrase))
        .await?
        .map_err(|e| AppError::bad(format!("Couldn't protect your keys: {e:#}")))?;
    to("/settings?saved=true")
}

#[derive(Deserialize)]
pub struct ChangeForm {
    csrf: String,
    old: String,
    passphrase: String,
    confirm: String,
}

pub async fn change(State(st): State<AppState>, Form(f): Form<ChangeForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    same(&f.passphrase, &f.confirm)?;
    let node = st.node.clone();
    let r =
        tokio::task::spawn_blocking(move || node.change_passphrase(&f.old, &f.passphrase)).await?;
    if let Err(e) = r {
        tokio::time::sleep(Duration::from_secs(1)).await;
        return Err(AppError::bad(format!(
            "Couldn't change the passphrase: {e:#}"
        )));
    }
    to("/settings?saved=true")
}

#[derive(Deserialize)]
pub struct RemoveForm {
    csrf: String,
    passphrase: String,
}

pub async fn remove(State(st): State<AppState>, Form(f): Form<RemoveForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let node = st.node.clone();
    let r = tokio::task::spawn_blocking(move || node.remove_key_protection(&f.passphrase)).await?;
    if let Err(e) = r {
        tokio::time::sleep(Duration::from_secs(1)).await;
        return Err(AppError::bad(format!("Couldn't remove protection: {e:#}")));
    }
    to("/settings?saved=true")
}

// ---------- own age key ----------

#[derive(Deserialize)]
pub struct AgeForm {
    csrf: String,
    key: String,
}

/// Use an age key the user made themselves.
pub async fn age_own(State(st): State<AppState>, Form(f): Form<AgeForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let key = age::secrecy::SecretString::from(f.key);
    st.node
        .use_own_age_key(
            st.net.network,
            age::secrecy::ExposeSecret::expose_secret(&key),
        )
        .map_err(|e| AppError::bad(format!("Couldn't use that key: {e:#}")))?;
    to("/settings?saved=true#age")
}

pub async fn age_derived(State(st): State<AppState>, Form(f): Form<CsrfOnly>) -> R {
    check_csrf(&st, &f.csrf)?;
    st.node.use_derived_age_key(st.net.network)?;
    to("/settings?saved=true#age")
}

pub async fn age_forget(State(st): State<AppState>, Form(f): Form<CsrfOnly>) -> R {
    check_csrf(&st, &f.csrf)?;
    st.node.forget_retired_age_keys(st.net.network)?;
    to("/settings?saved=true#age")
}
