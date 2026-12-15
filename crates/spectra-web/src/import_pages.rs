//! Importing boards from Pinterest: paste links, choose where each board
//! goes (rename it, put everything on one board, or no board at all), then
//! a progress page that refreshes itself until the import is done.

use crate::AppState;
use crate::pages::{AppError, R, page, to};
use crate::security::check_csrf;
use askama::Template;
use axum::Form;
use axum::extract::State;
use serde::Deserialize;
use spectra_import::pinterest::BoardInfo;
use spectra_import::pinterest::I2P_HTTP_PROXY_PORT;
use spectra_import::{BoardProgress, Dest, Pinterest, Plan, Progress, Via, parse_target};
use std::sync::{Arc, Mutex};

#[derive(Template)]
#[template(path = "import.html")]
struct ImportPage {
    q: String,
    csrf: String,
    progress: Option<Progress>,
    boards: Vec<BoardProgress>,
    proxy_port: u16,
    busy: bool,
    to_review: usize,
}

pub async fn form(State(st): State<AppState>) -> R {
    let progress = st
        .import
        .lock()
        .unwrap()
        .as_ref()
        .map(|p| p.lock().unwrap().clone());
    let busy = progress.as_ref().is_some_and(|p| p.running);
    page(ImportPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        boards: progress
            .as_ref()
            .map(|p| p.boards.clone())
            .unwrap_or_default(),
        progress,
        proxy_port: I2P_HTTP_PROXY_PORT,
        busy,
        to_review: st.node.review_count()?,
    })
}

#[derive(Template)]
#[template(path = "import_plan.html")]
struct PlanPage {
    q: String,
    csrf: String,
    via: String,
    boards: Vec<BoardInfo>,
    problems: Vec<String>,
    total: u32,
}

#[derive(Deserialize)]
pub struct LinksForm {
    csrf: String,
    links: String,
    #[serde(default)]
    via: String,
}

fn client(via: &str) -> Result<Pinterest, AppError> {
    Pinterest::new(if via == "i2p" {
        Via::I2pProxy(I2P_HTTP_PROXY_PORT)
    } else {
        Via::Direct
    })
    .map_err(|e| AppError::bad(format!("{e:#}")))
}

fn busy(st: &AppState) -> bool {
    st.import
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|p| p.lock().unwrap().running)
}

/// Step 1: read the boards behind the pasted links and ask where each goes.
pub async fn plan(State(st): State<AppState>, Form(f): Form<LinksForm>) -> R {
    check_csrf(&st, &f.csrf)?;
    if busy(&st) {
        return to("/import");
    }
    let mut targets = Vec::new();
    for line in f
        .links
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|l| !l.is_empty())
    {
        let t = parse_target(line).map_err(|e| {
            AppError::bad(format!("Couldn't use “{line}”: {e}. Go back and fix it."))
        })?;
        if !targets.contains(&t) {
            targets.push(t);
        }
    }
    if targets.is_empty() {
        return Err(AppError::bad(
            "Paste at least one Pinterest board or profile link.",
        ));
    }
    let client = client(&f.via)?;
    let (boards, problems) = spectra_import::list_boards(&client, &targets)
        .await
        .map_err(|e| AppError::bad(format!("Couldn't read those boards from Pinterest: {e:#}")))?;
    page(PlanPage {
        q: String::new(),
        csrf: st.csrf.to_string(),
        via: if f.via == "i2p" {
            "i2p".into()
        } else {
            "direct".into()
        },
        total: boards.iter().map(|b| b.pin_count).sum(),
        boards,
        problems,
    })
}

/// Step 2: start the import with the user's choices. Fields: `mode` (each,
/// one, none), `one_name`, and per board i: `u{i}`, `s{i}`, `n{i}` (new
/// name) and `d{i}` (board, none, skip).
pub async fn start(State(st): State<AppState>, Form(f): Form<Vec<(String, String)>>) -> R {
    let field = |k: &str| {
        f.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.trim().to_string())
    };
    check_csrf(&st, &field("csrf").unwrap_or_default())?;
    if busy(&st) {
        return to("/import");
    }
    let mode = field("mode").unwrap_or_else(|| "each".into());
    let one_name = field("one_name").unwrap_or_default();
    if mode == "one" && one_name.is_empty() {
        return Err(AppError::bad("Give the board a name. Go back and fix it."));
    }
    let mut plans = Vec::new();
    for i in 0..500 {
        let (Some(user), Some(slug)) = (field(&format!("u{i}")), field(&format!("s{i}"))) else {
            break;
        };
        let choice = field(&format!("d{i}")).unwrap_or_else(|| "board".into());
        let dest = match (choice.as_str(), mode.as_str()) {
            ("skip", _) => Dest::Skip,
            (_, "one") => Dest::Board(one_name.clone()),
            (_, "none") | ("none", _) => Dest::NoBoard,
            _ => Dest::Board(field(&format!("n{i}")).unwrap_or_default()),
        };
        plans.push(Plan { user, slug, dest });
    }
    if plans.iter().all(|p| p.dest == Dest::Skip) {
        return Err(AppError::bad(
            "Every board was skipped, so there's nothing to import.",
        ));
    }
    let client = client(&field("via").unwrap_or_default())?;
    let progress = Arc::new(Mutex::new(Progress {
        running: true,
        status: "Starting…".into(),
        ..Default::default()
    }));
    *st.import.lock().unwrap() = Some(progress.clone());
    tokio::spawn(spectra_import::run(
        st.node.clone(),
        client,
        plans,
        progress,
    ));
    to("/import")
}
