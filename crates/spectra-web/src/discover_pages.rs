//! Discover and Following: other people's public pins, from the local feed
//! cache, so the page shows something at once even before I2P is up.

use crate::AppState;
use crate::pages::{AppError, R, page, to};
use crate::security::check_csrf;
use crate::views::{I2pView, i2p_view};
use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use spectra_core::{FeedItem, FeedViewQuery, NsfwMode, PeerRecord, Reason, Sort, is_valid_hash};
use std::collections::{HashMap, HashSet};

const PAGE: usize = 60;

pub struct FeedCard {
    pub persona: String,
    pub author: String,
    pub hash: String,
    pub preview: String,
    pub placeholder: String,
    pub title: String,
    pub tags: String,
    pub board: String,
    pub w: u32,
    pub h: u32,
    pub saved: bool,
    pub nsfw: bool,
    /// Relevance only: why this pin is here.
    pub why: String,
}

/// A name for a peer: your nickname for them, the name they chose, or a
/// made-up one from their key.
pub fn author(peers: &HashMap<String, PeerRecord>, persona: &str) -> String {
    match peers.get(persona) {
        Some(p) => p.label(),
        None => spectra_core::word_name(persona),
    }
}

pub(crate) fn card(
    st: &AppState,
    peers: &HashMap<String, PeerRecord>,
    i: &FeedItem,
    nsfw: bool,
) -> FeedCard {
    let pw = spectra_core::preview::PREVIEW_WIDTH;
    FeedCard {
        persona: i.persona.clone(),
        author: author(peers, &i.persona),
        hash: i.hash.clone(),
        preview: i.preview.clone(),
        placeholder: hex::encode(&i.placeholder),
        title: i.title.clone(),
        tags: i.tags.join(", "),
        board: i.board.clone(),
        w: pw,
        h: if i.width == 0 {
            pw
        } else {
            (pw as u64 * i.height as u64 / i.width as u64).max(1) as u32
        },
        saved: st.node.image(&i.hash).ok().flatten().is_some(),
        nsfw,
        why: String::new(),
    }
}

#[derive(Template)]
#[template(path = "discover.html")]
struct DiscoverPage {
    q: String,
    csrf: String,
    following: bool,
    sort: &'static str,
    sorts: Vec<SortLink>,
    cards: Vec<FeedCard>,
    /// Relevance only: pins you might like, after the matches.
    suggest: Vec<FeedCard>,
    taste: Option<TasteView>,
    total: usize,
    people: usize,
    follows: usize,
    hidden: usize,
    i2p: I2pView,
    books: usize,
    auto: bool,
    refreshing: bool,
    just_saved: bool,
    next_page: Option<String>,
    back: String,
    base: &'static str,
    cleared: String,
    blocked: String,
    cache: crate::upkeep_pages::CacheView,
}

pub struct SortLink {
    pub label: &'static str,
    pub href: String,
    pub on: bool,
    pub hint: &'static str,
}

pub struct TasteView {
    pub top: Vec<String>,
    pub related: Vec<String>,
    pub left_out: usize,
    pub has_tags: bool,
}

#[derive(Deserialize)]
pub struct FeedQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    page: usize,
    #[serde(default)]
    refreshing: bool,
    #[serde(default)]
    sort: String,
    /// Which arrangement of Mixed (and tie-breaks elsewhere). Absent on a
    /// fresh visit or reload, so the page reshuffles; kept in paging and
    /// save links so the view doesn't jump around.
    #[serde(default)]
    seed: Option<u64>,
    /// Set after saving a pin without the page script, to show a toast.
    #[serde(default)]
    saved: String,
    /// After clearing the cache or blocking someone: what to say.
    #[serde(default)]
    cleared: String,
    #[serde(default)]
    blocked: String,
}

pub async fn discover(State(st): State<AppState>, Query(fq): Query<FeedQuery>) -> R {
    render(st, fq, false)
}

pub async fn following(State(st): State<AppState>, Query(fq): Query<FeedQuery>) -> R {
    render(st, fq, true)
}

/// Remembers what each Mixed view opened with, so the next reload can put
/// those pins last and show something different.
#[derive(Default)]
pub struct FeedMemory {
    /// First page of the latest fresh view, for Discover and Following.
    last_first: [Vec<String>; 2],
    /// What each recent seed demoted, so its later pages stay consistent.
    seeds: std::collections::VecDeque<(u64, HashSet<String>)>,
}

impl FeedMemory {
    const KEEP: usize = 32;

    fn demote_for(&mut self, seed: Option<u64>, following: bool) -> (u64, HashSet<String>) {
        if let Some(s) = seed {
            let d = self
                .seeds
                .iter()
                .find(|(k, _)| *k == s)
                .map(|(_, d)| d.clone())
                .unwrap_or_default();
            return (s, d);
        }
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        // Keep seeds small enough to read in a URL.
        let s = u64::from_le_bytes(b) >> 16;
        let d: HashSet<String> = self.last_first[following as usize]
            .iter()
            .cloned()
            .collect();
        self.seeds.push_back((s, d.clone()));
        while self.seeds.len() > Self::KEEP {
            self.seeds.pop_front();
        }
        (s, d)
    }
}

fn reason_text(r: &Reason) -> String {
    match r {
        Reason::None => String::new(),
        Reason::Match(tags) => format!(
            "Matches your {}",
            tags.iter()
                .map(|t| format!("#{t}"))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        Reason::Related { tag, via } if via.is_empty() => {
            format!("#{tag} often appears with your tags")
        }
        Reason::Related { tag, via } => format!("#{tag}, often seen with your #{via}"),
        Reason::Person => "From someone whose pins match yours".into(),
    }
}

fn render(st: AppState, fq: FeedQuery, following: bool) -> R {
    let mut settings = st.node.settings()?;
    if !settings.setup_done {
        return to("/welcome");
    }
    let q = fq.q.trim().to_string();
    let saved_sort = if following {
        settings.following_sort
    } else {
        settings.discover_sort
    };
    let sort = Sort::parse(&fq.sort).unwrap_or(saved_sort);
    if sort != saved_sort {
        if following {
            settings.following_sort = sort;
        } else {
            settings.discover_sort = sort;
        }
        st.node.save_settings(&settings)?;
    }
    let (seed, demote) = {
        let mut m = st.feed_memory.lock().unwrap_or_else(|e| e.into_inner());
        let (s, d) = m.demote_for(fq.seed, following);
        (
            s,
            if sort == Sort::Mixed {
                d
            } else {
                HashSet::new()
            },
        )
    };
    let view = st.node.feed_view(
        &FeedViewQuery {
            following,
            q: q.clone(),
            sort,
            seed,
            limit: PAGE,
            offset: fq.page * PAGE,
        },
        &demote,
    )?;
    if sort == Sort::Mixed && fq.page == 0 && fq.seed.is_none() && q.is_empty() {
        let mut m = st.feed_memory.lock().unwrap_or_else(|e| e.into_inner());
        // Only the top of the page is what the user actually looked at.
        m.last_first[following as usize] = view
            .items
            .iter()
            .take(30)
            .map(|(i, _)| i.hash.clone())
            .collect();
    }
    let peers: HashMap<String, PeerRecord> = st
        .node
        .peers()?
        .into_iter()
        .map(|p| (p.persona.clone(), p))
        .collect();
    let mut hidden = 0;
    let mut cards = Vec::new();
    let mut suggest = Vec::new();
    for (i, why) in &view.items {
        let nsfw = st.node.is_nsfw(&i.hash)?;
        let mut c = match (nsfw, settings.nsfw_mode) {
            (true, NsfwMode::Hide) => {
                hidden += 1;
                continue;
            }
            (true, NsfwMode::Show) => card(&st, &peers, i, false),
            _ => card(&st, &peers, i, nsfw),
        };
        c.why = reason_text(why);
        if why.is_suggestion() {
            suggest.push(c)
        } else {
            cards.push(c)
        }
    }
    let mut people: Vec<&str> = view.items.iter().map(|(i, _)| i.persona.as_str()).collect();
    people.sort();
    people.dedup();
    let base = if following { "/following" } else { "/" };
    let qpart = if q.is_empty() {
        String::new()
    } else {
        format!("&q={}", urlencode(&q))
    };
    let sorts = [
        (
            Sort::Mixed,
            "Mixed",
            "A shuffled mix from different people. Reload for a new mix.",
        ),
        (Sort::Newest, "Newest", "Most recently found first"),
        (Sort::Oldest, "Oldest", "First found first"),
        (
            Sort::Relevance,
            "Relevance",
            "Pins that share tags with your own images, then ones you might like",
        ),
    ]
    .into_iter()
    .map(|(s, label, hint)| SortLink {
        label,
        hint,
        on: s == sort,
        href: format!("{base}?sort={}{qpart}", s.as_str()),
    })
    .collect();
    let here = format!("{base}?sort={}&seed={seed}{qpart}", sort.as_str());
    page(DiscoverPage {
        csrf: st.csrf.to_string(),
        following,
        sort: sort.as_str(),
        sorts,
        total: st.node.feed_count()?,
        people: people.len(),
        follows: st.node.follows()?.len(),
        hidden,
        i2p: i2p_view(&st.net),
        books: st.node.address_books()?.len(),
        auto: settings.discover_auto,
        refreshing: fq.refreshing,
        just_saved: is_valid_hash(&fq.saved),
        cleared: fq.cleared.chars().take(200).collect(),
        blocked: fq.blocked.chars().take(60).collect(),
        cache: crate::upkeep_pages::cache_view(&st),
        next_page: view.more.then(|| format!("{here}&page={}", fq.page + 1)),
        back: if fq.page > 0 {
            format!("{here}&page={}", fq.page)
        } else {
            here
        },
        base,
        taste: view.taste.map(|t| TasteView {
            has_tags: !t.top.is_empty(),
            top: t.top,
            related: t.related,
            left_out: t.left_out,
        }),
        q,
        cards,
        suggest,
    })
}

pub(crate) fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Where a form may send the user back to after saving or marking a pin.
pub fn safe_back(back: &str, persona: &str) -> bool {
    if back.contains("//") || back.contains('\\') {
        return false;
    }
    back == "/"
        || back.starts_with("/?")
        || back.starts_with("/following")
        || back.starts_with(&format!("/peers/{persona}"))
        // A pin page (yours or anyone's) after marking something on it.
        || (back.starts_with("/peers/") && back.contains("/i/"))
}

#[derive(Deserialize)]
pub struct CsrfOnly {
    csrf: String,
    #[serde(default)]
    back: String,
}

/// Ask known nodes for new pins now, in the background.
pub async fn refresh(State(st): State<AppState>, Form(f): Form<CsrfOnly>) -> R {
    check_csrf(&st, &f.csrf)?;
    let net = st.net.clone();
    tokio::spawn(async move {
        if let Err(e) = net.refresh_feed().await {
            tracing::warn!("discover refresh: {e:#}");
        }
    });
    let back = if f.back.starts_with("/following") {
        "/following?refreshing=true"
    } else {
        "/?refreshing=true"
    };
    to(back)
}

#[derive(Deserialize)]
pub struct FollowForm {
    csrf: String,
    on: String,
    #[serde(default)]
    back: String,
}

pub async fn follow(
    State(st): State<AppState>,
    Path(p): Path<String>,
    Form(f): Form<FollowForm>,
) -> R {
    check_csrf(&st, &f.csrf)?;
    if st.node.peer(&p)?.is_none() {
        return Err(AppError::not_found());
    }
    let on = f.on == "on";
    st.node.set_follow(&p, on)?;
    if on {
        // Fetch their pins now so Following isn't empty.
        let net = st.net.clone();
        let persona = p.clone();
        tokio::spawn(async move {
            let _ = net.refresh_feed_from(&persona).await;
        });
    }
    to(if safe_back(&f.back, &p) {
        &f.back
    } else {
        "/following"
    })
}

#[derive(Deserialize)]
pub struct NsfwForm {
    csrf: String,
    hash: String,
    on: String,
    #[serde(default)]
    back: String,
}

/// Mark or unmark an image as NSFW on this computer's list.
pub async fn nsfw(State(st): State<AppState>, Form(f): Form<NsfwForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    if !is_valid_hash(&f.hash) {
        return Err(AppError::bad("Invalid image."));
    }
    st.node.set_nsfw(&f.hash, f.on == "on")?;
    let local = format!("/i/{}", f.hash);
    let back = if f.back == local || f.back.starts_with("/library") || safe_back(&f.back, "-") {
        f.back.clone()
    } else {
        "/".into()
    };
    to(&back)
}

#[derive(Deserialize)]
pub struct DiscoverSettingsForm {
    csrf: String,
    #[serde(default)]
    auto: String,
    nsfw_mode: String,
    nsfw_tags: String,
}

pub async fn settings_save(State(st): State<AppState>, Form(f): Form<DiscoverSettingsForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    let mut s = st.node.settings()?;
    s.discover_auto = f.auto == "on";
    s.nsfw_mode = NsfwMode::parse(&f.nsfw_mode);
    let tags: Vec<String> = f
        .nsfw_tags
        .split(',')
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty() && t.len() <= 40)
        .take(50)
        .collect();
    s.nsfw_tags = tags.join(", ");
    st.node.save_settings(&s)?;
    to("/settings?saved=true#discover")
}
