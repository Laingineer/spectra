//! Moving a collection into Spectra from Pinterest.
//!
//! The user pastes links to their Pinterest boards (or their profile, for
//! every board). Spectra reads each board the way Pinterest's own web page
//! does, downloads the original image of every pin, and files it on a
//! Spectra board of the same name. Imported images start private, like
//! everything else.
//!
//! This is the one part of Spectra that talks to the normal internet. It
//! goes either straight to Pinterest (fast; Pinterest sees your IP address,
//! as it does when you browse it) or through the I2P router's HTTP proxy
//! (Pinterest sees an I2P outproxy instead; slower, and outproxies can be
//! blocked or down).
//!
//! Pinterest has no public way to read boards without a developer account,
//! so this uses the same JSON endpoints its site uses. They change from
//! time to time; when they do, this module is what needs fixing.

pub mod pinterest;

pub use pinterest::{Feed, Pinterest, Target, Via, parse_target};

use anyhow::Result;
use spectra_core::{ImportOutcome, Spectra};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Download this many images at once (about what a browser does).
const PARALLEL: usize = 8;

#[derive(Clone, Debug, Default)]
pub struct BoardProgress {
    /// Where the pins go: a Spectra board's title, or the library.
    pub name: String,
    /// The Pinterest board they come from.
    pub source: String,
    /// The Spectra board the pins go to.
    pub board_id: String,
    /// Pins Pinterest says the board has (may be off a little).
    pub total: u32,
    pub added: u32,
    /// Already in the library (imported before, or the same image twice).
    pub already: u32,
    /// Videos and pins without an image.
    pub skipped: u32,
    pub failed: u32,
    pub done: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Progress {
    pub running: bool,
    pub boards: Vec<BoardProgress>,
    /// What's happening now, in words.
    pub status: String,
    /// Set if the whole import stopped.
    pub error: Option<String>,
    /// Per-pin problems, first few only.
    pub problems: Vec<String>,
}

impl Progress {
    pub fn added(&self) -> u32 {
        self.boards.iter().map(|b| b.added).sum()
    }
}

pub type Shared = Arc<Mutex<Progress>>;

fn set(p: &Shared, f: impl FnOnce(&mut Progress)) {
    f(&mut p.lock().unwrap());
}

fn problem(p: &Shared, msg: String) {
    set(p, |p| {
        if p.problems.len() < 20 {
            p.problems.push(msg);
        }
    });
}

/// Where one Pinterest board's pins go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dest {
    /// A Spectra board with this title (made if it doesn't exist; an
    /// existing board with the same title is added to).
    Board(String),
    /// Just the library, on no board.
    NoBoard,
    Skip,
}

/// One Pinterest board and what to do with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub user: String,
    pub slug: String,
    pub dest: Dest,
}

/// The boards behind what the user pasted, profiles expanded, with their
/// names and pin counts, so the user can choose where each goes. Boards
/// that can't be read are returned as problems.
pub async fn list_boards(
    client: &Pinterest,
    targets: &[Target],
) -> Result<(Vec<pinterest::BoardInfo>, Vec<String>)> {
    client.warm_up().await?;
    let mut refs = Vec::new();
    for t in targets {
        match t {
            Target::Board { user, slug } => refs.push((user.clone(), slug.clone())),
            Target::Profile { user } => {
                for b in client.profile_boards(user).await? {
                    refs.push((b.user, b.slug));
                }
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    refs.retain(|r| seen.insert(r.clone()));
    let (mut boards, mut problems) = (Vec::new(), Vec::new());
    for (user, slug) in refs {
        match client.board(&user, &slug).await {
            Ok(b) => boards.push(b),
            Err(e) => problems.push(format!("{user}/{slug}: {e:#}")),
        }
    }
    if boards.is_empty() && problems.is_empty() {
        anyhow::bail!("no public boards found there");
    }
    Ok((boards, problems))
}

/// Import each planned board, reporting into `progress`. Running it again
/// adds only new pins: images already in the library are recognised by
/// their hash.
pub async fn run(node: Arc<Spectra>, client: Pinterest, plans: Vec<Plan>, progress: Shared) {
    set(&progress, |p| {
        let problems = std::mem::take(&mut p.problems);
        *p = Progress {
            running: true,
            status: "Connecting to Pinterest…".into(),
            problems,
            ..Default::default()
        }
    });
    let res = run_inner(&node, &client, plans, &progress).await;
    set(&progress, |p| {
        p.running = false;
        match res {
            Ok(()) => p.status = format!("Done: {} images imported.", p.added()),
            Err(e) => {
                p.status = "Stopped.".into();
                p.error = Some(format!("{e:#}"));
            }
        }
    });
}

async fn run_inner(
    node: &Arc<Spectra>,
    client: &Pinterest,
    plans: Vec<Plan>,
    progress: &Shared,
) -> Result<()> {
    client.warm_up().await?;
    for plan in plans {
        let (user, slug) = (plan.user.clone(), plan.slug.clone());
        if plan.dest == Dest::Skip {
            continue;
        }
        set(progress, |p| p.status = format!("Reading {user}/{slug}…"));
        let info = match client.board(&user, &slug).await {
            Ok(i) => i,
            Err(e) => {
                problem(progress, format!("{user}/{slug}: {e:#}"));
                continue;
            }
        };
        let (board_id, label) = match &plan.dest {
            Dest::Board(name) => {
                let name = if name.trim().is_empty() {
                    info.name.clone()
                } else {
                    name.trim().to_string()
                };
                (spectra_board(node, &name, &info.description)?, name)
            }
            _ => (String::new(), "Library (no board)".to_string()),
        };
        let idx = {
            let mut p = progress.lock().unwrap();
            p.boards.push(BoardProgress {
                name: label,
                source: info.name.clone(),
                board_id: board_id.clone(),
                total: info.pin_count,
                ..Default::default()
            });
            p.status = format!("Importing “{}”…", info.name);
            p.boards.len() - 1
        };
        // The board's own pins, then each section's.
        let mut feeds = vec![(Feed::Board(info.clone()), String::new())];
        match client.sections(&info).await {
            Ok(secs) => {
                for sec in secs {
                    set(progress, |p| p.boards[idx].total += sec.pin_count);
                    let tag = sec.title.clone();
                    feeds.push((Feed::Section(sec), tag));
                }
            }
            Err(e) => problem(
                progress,
                format!("“{}”: couldn't list its sections: {e:#}", info.name),
            ),
        }
        let mut seen = std::collections::HashSet::new();
        for (feed, tag) in feeds {
            import_feed(
                node, client, &feed, &tag, &board_id, &info.name, idx, &mut seen, progress,
            )
            .await?;
        }
        set(progress, |p| p.boards[idx].done = true);
    }
    Ok(())
}

/// Page through one feed until Pinterest says it has ended. Empty pages
/// happen (Pinterest is still preparing results); those are retried a
/// few times with a pause before giving up.
#[allow(clippy::too_many_arguments)]
async fn import_feed(
    node: &Arc<Spectra>,
    client: &Pinterest,
    feed: &Feed,
    tag: &str,
    board_id: &str,
    board_name: &str,
    idx: usize,
    seen: &mut std::collections::HashSet<String>,
    progress: &Shared,
) -> Result<()> {
    // One new board version per page of pins, not two per pin.
    let hold = (!board_id.is_empty()).then(|| node.hold_board(board_id));
    let mut bookmarks: Vec<String> = Vec::new();
    let mut empty_in_a_row = 0;
    let mut stale_in_a_row = 0;
    for _page in 0..5000 {
        // Pinterest expects the last few bookmarks, like its own site sends.
        let recent: Vec<String> = bookmarks.iter().rev().take(3).rev().cloned().collect();
        let (pins, returned) = client.feed_page(feed, &recent).await?;
        let ended = returned.iter().any(|b| b == pinterest::END);
        let fresh: Vec<_> = pins
            .into_iter()
            .filter(|p| seen.insert(p.id.clone()))
            .collect();
        if fresh.is_empty() {
            if ended {
                break;
            }
            // Nothing new: wait and ask again, a few times.
            empty_in_a_row += 1;
            if empty_in_a_row > 4 {
                problem(
                    progress,
                    format!(
                        "“{board_name}”: Pinterest stopped sending pins before the end of the board"
                    ),
                );
                break;
            }
            tokio::time::sleep(Duration::from_secs(2 * empty_in_a_row)).await;
        } else {
            empty_in_a_row = 0;
            import_pins(
                node, client, &fresh, tag, board_id, board_name, idx, progress,
            )
            .await;
            if let Some(h) = &hold
                && let Err(e) = h.flush()
            {
                problem(progress, format!("“{board_name}”: {e:#}"));
            }
        }
        let before = bookmarks.len();
        for b in returned {
            if !bookmarks.contains(&b) {
                bookmarks.push(b);
            }
        }
        if ended {
            break;
        }
        if bookmarks.len() == before {
            // Same cursor again; give it a few tries, then stop.
            stale_in_a_row += 1;
            if stale_in_a_row > 4 || bookmarks.is_empty() {
                break;
            }
        } else {
            stale_in_a_row = 0;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn import_pins(
    node: &Arc<Spectra>,
    client: &Pinterest,
    pins: &[pinterest::Pin],
    tag: &str,
    board_id: &str,
    board_name: &str,
    idx: usize,
    progress: &Shared,
) {
    // Downloads run PARALLEL at a time, and each image is saved (decoded,
    // previewed, written) on a blocking thread as soon as it arrives, so
    // saving never holds up the downloads.
    let slots = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut tasks = tokio::task::JoinSet::new();
    for pin in pins {
        let Some(url) = pin.image_url.clone() else {
            set(progress, |p| p.boards[idx].skipped += 1);
            continue;
        };
        let (c, node, slots) = (client.clone(), node.clone(), slots.clone());
        let (pin, tag, board) = (pin.clone(), tag.to_string(), board_id.to_string());
        tasks.spawn(async move {
            let bytes = {
                let _slot = slots.acquire_owned().await;
                c.image(&url).await
            };
            let id = pin.id.clone();
            let outcome = match bytes {
                Ok(b) => tokio::task::spawn_blocking(move || {
                    let board = (!board.is_empty()).then_some(board.as_str());
                    save_pin(&node, board, &pin, &tag, &b)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}"))),
                Err(e) => Err(e),
            };
            (id, outcome)
        });
    }
    while let Some(r) = tasks.join_next().await {
        let Ok((id, outcome)) = r else { continue };
        set(progress, |p| {
            let b = &mut p.boards[idx];
            match &outcome {
                Ok(ImportOutcome::Added(_)) => b.added += 1,
                Ok(ImportOutcome::AlreadyHad(_)) => b.already += 1,
                Err(_) => b.failed += 1,
            }
        });
        if let Err(e) = outcome {
            problem(progress, format!("“{board_name}” pin {id}: {e:#}"));
        }
    }
}

/// The Spectra board with this title, made if it doesn't exist yet.
fn spectra_board(node: &Spectra, title: &str, description: &str) -> Result<String> {
    let title = if title.trim().is_empty() {
        "From Pinterest"
    } else {
        title.trim()
    };
    if let Some(b) = node.boards()?.into_iter().find(|b| b.title == title) {
        return Ok(b.id);
    }
    node.create_board(title, description)
}

fn save_pin(
    node: &Spectra,
    board: Option<&str>,
    pin: &pinterest::Pin,
    tag: &str,
    bytes: &[u8],
) -> Result<ImportOutcome> {
    let name = pin
        .image_url
        .as_deref()
        .and_then(|u| u.rsplit('/').next())
        .unwrap_or("pin.jpg")
        .to_string();
    let out = node.import(bytes, &name, "", board)?;
    if let ImportOutcome::Added(hash) = &out {
        // Only fill in text for new images, never over the user's own edits.
        let mut note = pin.description.trim().to_string();
        let mut source = format!("From Pinterest: https://www.pinterest.com/pin/{}/", pin.id);
        if !pin.link.is_empty() {
            source.push_str(&format!("\nOriginal: {}", pin.link));
        }
        if !note.is_empty() {
            note.push_str("\n\n");
        }
        note.push_str(&source);
        let title = if pin.title.trim().is_empty() {
            String::new()
        } else {
            pin.title.trim().to_string()
        };
        let current = node.image(hash)?.map(|i| i.title).unwrap_or_default();
        node.update_image(
            hash,
            if title.is_empty() { &current } else { &title },
            &note,
            tag,
        )?;
    }
    Ok(out)
}
