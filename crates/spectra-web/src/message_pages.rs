//! Encrypted messages and the safety guide.

use crate::AppState;
use crate::pages::{AppError, R, page, to};
use crate::security::check_csrf;
use crate::views::{ago, fingerprint_hex, human_time};
use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use spectra_core::{MessageState, Trust};

fn label(st: &AppState, persona: &str) -> String {
    match st.node.peer(persona).ok().flatten() {
        Some(p) => p.label(),
        None => spectra_core::word_name(persona),
    }
}

pub struct ConvLine {
    persona: String,
    label: String,
    when: String,
    unread: u32,
}

pub struct Contact {
    persona: String,
    label: String,
}

#[derive(Template)]
#[template(path = "messages.html")]
struct MessagesPage {
    q: String,
    convs: Vec<ConvLine>,
    contacts: Vec<Contact>,
}

pub async fn messages(State(st): State<AppState>) -> R {
    let convs = st
        .node
        .conversations()?
        .into_iter()
        .map(|(p, t, unread)| ConvLine {
            label: label(&st, &p),
            persona: p,
            when: ago(t),
            unread,
        })
        .collect();
    let contacts = st
        .node
        .peers()?
        .into_iter()
        .filter(|p| p.trust != Trust::Stranger)
        .map(|p| Contact {
            label: p.label(),
            persona: p.persona,
        })
        .collect();
    page(MessagesPage {
        q: String::new(),
        convs,
        contacts,
    })
}

#[derive(Deserialize)]
pub struct PickForm {
    peer: String,
}

pub async fn pick(Query(f): Query<PickForm>) -> R {
    if f.peer.len() == 64 && f.peer.bytes().all(|b| b.is_ascii_hexdigit()) {
        to(&format!("/messages/{}", f.peer))
    } else {
        to("/messages")
    }
}

pub struct Bubble {
    outgoing: bool,
    text: String,
    broken: bool,
    time: String,
    status: String,
}

#[derive(Template)]
#[template(path = "conversation.html")]
struct ConversationPage {
    q: String,
    csrf: String,
    persona: String,
    label: String,
    fingerprint: String,
    can_send: bool,
    stranger: bool,
    bubbles: Vec<Bubble>,
    queued: usize,
}

pub async fn conversation(State(st): State<AppState>, Path(p): Path<String>) -> R {
    if p.len() != 64 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::not_found());
    }
    let peer = st.node.peer(&p)?;
    let convo = st.node.conversation(st.net.network, &p, 200)?;
    if convo.is_empty() && peer.is_none() {
        return Err(AppError::not_found());
    }
    st.node.mark_read(&p)?;
    // Opportunistically retry anything still waiting.
    let net = st.net.clone();
    tokio::spawn(async move { net.deliver_queued().await });

    let queued = convo
        .iter()
        .filter(|(m, _)| m.state == MessageState::Queued)
        .count();
    let bubbles = convo
        .into_iter()
        .map(|(m, text)| {
            let (text, broken) = match text {
                Ok(t) => (t, false),
                Err(e) => (format!("Can't read this message: {e}"), true),
            };
            Bubble {
                outgoing: m.outgoing,
                text,
                broken,
                time: human_time(m.created_at),
                status: match m.state {
                    MessageState::Queued if m.last_error.is_empty() => "Waiting to send".into(),
                    MessageState::Queued => format!("Waiting to send ({})", m.last_error),
                    MessageState::Sent => "Delivered".into(),
                    MessageState::Received => String::new(),
                },
            }
        })
        .collect();
    page(ConversationPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        label: label(&st, &p),
        fingerprint: fingerprint_hex(&p),
        can_send: peer.as_ref().is_some_and(|x| !x.age_recipient.is_empty()),
        stranger: peer.as_ref().is_none_or(|x| x.trust == Trust::Stranger),
        persona: p,
        bubbles,
        queued,
    })
}

#[derive(Deserialize)]
pub struct SendForm {
    csrf: String,
    text: String,
}

pub async fn send(State(st): State<AppState>, Path(p): Path<String>, Form(f): Form<SendForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    st.node
        .send_message(st.net.network, &p, &f.text)
        .map_err(|e| AppError::bad(format!("Couldn't send: {e:#}")))?;
    let net = st.net.clone();
    // Try right away; if the peer is offline it stays queued and is retried.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(20), net.deliver_queued()).await;
    to(&format!("/messages/{p}"))
}

// ---------- safety guide ----------

#[derive(Template)]
#[template(path = "safety.html")]
struct SafetyPage {
    q: String,
    first: bool,
    fingerprint: String,
    separate: bool,
    announce: bool,
    lan: bool,
    ts: &'static str,
    strip: bool,
    i2p: bool,
    protected: bool,
}

#[derive(Deserialize)]
pub struct FirstQuery {
    #[serde(default)]
    first: bool,
}

pub async fn safety(State(st): State<AppState>, Query(fq): Query<FirstQuery>) -> R {
    let s = st.node.settings()?;
    page(SafetyPage {
        q: String::new(),
        first: fq.first,
        fingerprint: fingerprint_hex(&st.net.persona_hex()?),
        separate: s.persona_mode == spectra_core::PersonaMode::Separate,
        announce: s.announce_me,
        lan: s.lan_enabled,
        ts: match s.timestamp_precision {
            spectra_core::TimestampPrecision::Hour => "rounded to the hour",
            spectra_core::TimestampPrecision::Day => "rounded to the day",
            spectra_core::TimestampPrecision::Exact => "exact",
        },
        strip: s.strip_metadata,
        i2p: st.net.is_reachable(),
        protected: st.node.protection() != spectra_core::identity::Protection::Unprotected,
    })
}
