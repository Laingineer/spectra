//! Reading public Pinterest boards through the JSON "resource" endpoints
//! Pinterest's own web page uses:
//!
//! - `BoardResource` gives a board's id, name and pin count.
//! - `BoardFeedResource` pages through its pins with a `bookmarks` cursor.
//! - `BoardsResource` lists a profile's boards.
//!
//! Each pin's `images.orig.url` is the full-size image on `i.pinimg.com`.

use anyhow::{Context, Result, bail};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use std::time::Duration;

const BASE: &str = "https://www.pinterest.com";
/// Pinterest answers its resource endpoints only to browser-like clients.
const USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0";
const PAGE_SIZE: u32 = 50;
const MAX_IMAGE: usize = 60 * 1024 * 1024;
/// The I2P router's HTTP proxy (both i2pd and Java I2P).
pub const I2P_HTTP_PROXY_PORT: u16 = 4444;

/// How to reach Pinterest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Direct,
    /// Through the I2P router's HTTP proxy and an outproxy.
    I2pProxy(u16),
}

/// What the user pasted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Board {
        user: String,
        slug: String,
    },
    /// Every board of this profile.
    Profile {
        user: String,
    },
}

/// Parse a Pinterest link: `pinterest.com/<user>/<board>/` or
/// `pinterest.com/<user>/` (any country domain, with or without https).
pub fn parse_target(input: &str) -> Result<Target> {
    let s = input.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let (host, path) = s.split_once('/').unwrap_or((s, ""));
    let host = host.to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let ok_host = host.split('.').next() == Some("pinterest")
        || host.ends_with(".pinterest.com")
        || host == "pin.it";
    if !ok_host {
        bail!("that isn't a Pinterest link");
    }
    if host == "pin.it" {
        bail!("short pin.it links can't be imported; open it and copy the board's full address");
    }
    let path = path.split(['?', '#']).next().unwrap_or("");
    let parts: Vec<String> = path
        .split('/')
        .filter(|p| !p.is_empty())
        .map(|p| {
            percent_encoding::percent_decode_str(p)
                .decode_utf8_lossy()
                .into_owned()
        })
        .collect();
    let valid = |p: &str| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
    };
    match parts.as_slice() {
        [user] if valid(user) && user != "pin" && user != "search" => {
            Ok(Target::Profile { user: user.clone() })
        }
        [user, tab] if valid(user) && (tab == "_saved" || tab == "_created" || tab == "boards") => {
            Ok(Target::Profile { user: user.clone() })
        }
        [user, slug] if valid(user) && valid(slug) && user != "pin" => Ok(Target::Board {
            user: user.clone(),
            slug: slug.clone(),
        }),
        [first, ..] if first == "pin" => {
            bail!("that's a single pin; paste the board's address instead")
        }
        _ => bail!("paste a board address like pinterest.com/yourname/boardname"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardInfo {
    pub id: String,
    pub user: String,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub pin_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub id: String,
    /// The original image; None for pins without one.
    pub image_url: Option<String>,
    pub title: String,
    pub description: String,
    /// Where the pin links to.
    pub link: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub id: String,
    pub title: String,
    pub pin_count: u32,
}

/// A stream of pins: a board's own pins, or one of its sections.
#[derive(Clone, Debug)]
pub enum Feed {
    Board(BoardInfo),
    Section(Section),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardRef {
    pub user: String,
    pub slug: String,
}

#[derive(Clone)]
pub struct Pinterest {
    http: reqwest::Client,
    base: String,
}

fn install_crypto() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // ring builds everywhere Spectra does (Windows, Android) without
        // cmake. Its TLS lacks post-quantum key exchange; that only affects
        // the connection to Pinterest, never Spectra's own traffic.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

impl Pinterest {
    pub fn new(via: Via) -> Result<Pinterest> {
        install_crypto();
        let mut b = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .cookie_store(true)
            .connect_timeout(Duration::from_secs(60))
            .timeout(Duration::from_secs(180))
            // Follow redirects only within Pinterest and its image servers,
            // so a redirect can't send requests to other hosts (or to this
            // computer's own network).
            .redirect(reqwest::redirect::Policy::custom(|a| {
                if a.previous().len() >= 5 {
                    a.error("too many redirects")
                } else if a.url().host_str().is_some_and(allowed_host)
                    && a.url().scheme() == "https"
                {
                    a.follow()
                } else {
                    a.stop()
                }
            }));
        if let Via::I2pProxy(port) = via {
            b = b.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))?);
        }
        Ok(Pinterest {
            http: b.build()?,
            base: BASE.into(),
        })
    }

    /// Visit the home page once, so Pinterest sets the cookies its
    /// endpoints expect.
    pub async fn warm_up(&self) -> Result<()> {
        let r = self
            .http
            .get(format!("{}/", self.base))
            .send()
            .await
            .map_err(explain)?;
        if !r.status().is_success() {
            bail!("Pinterest answered HTTP {}", r.status().as_u16());
        }
        Ok(())
    }

    async fn resource(&self, name: &str, source_url: &str, options: Value) -> Result<Value> {
        // Busy or rate-limited answers are retried with growing pauses.
        let mut wait = Duration::from_secs(2);
        for attempt in 0..4 {
            match self.resource_once(name, source_url, &options).await {
                Err(e) if attempt < 3 && e.to_string().contains("(retry)") => {
                    tokio::time::sleep(wait).await;
                    wait *= 2;
                }
                r => {
                    return r
                        .map_err(|e| anyhow::anyhow!("{}", e.to_string().replace(" (retry)", "")));
                }
            }
        }
        unreachable!()
    }

    async fn resource_once(&self, name: &str, source_url: &str, options: &Value) -> Result<Value> {
        let data = json!({ "options": options, "context": {} }).to_string();
        let url = format!(
            "{}/resource/{name}/get/?source_url={}&data={}",
            self.base,
            utf8_percent_encode(source_url, NON_ALPHANUMERIC),
            utf8_percent_encode(&data, NON_ALPHANUMERIC),
        );
        let r = self
            .http
            .get(url)
            .header("Accept", "application/json, text/javascript, */*; q=0.01")
            .header("X-Requested-With", "XMLHttpRequest")
            // Pinterest's endpoints have required this header since 2025-03.
            .header("X-Pinterest-PWS-Handler", "www/pin/[id].js")
            .send()
            .await
            .map_err(explain)?;
        let status = r.status();
        if status.as_u16() == 404 {
            bail!("Pinterest says that doesn't exist, or it's a secret board");
        }
        if status.as_u16() == 429 || status.is_server_error() {
            bail!("Pinterest answered HTTP {} (retry)", status.as_u16());
        }
        if !status.is_success() {
            bail!("Pinterest answered HTTP {}", status.as_u16());
        }
        let v: Value = r
            .json()
            .await
            .context("Pinterest sent something unexpected")?;
        let rr = v
            .get("resource_response")
            .context("Pinterest sent something unexpected (no resource_response)")?;
        if let Some(e) = rr.get("error").filter(|e| !e.is_null()) {
            let msg = e
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            bail!("Pinterest said: {msg}");
        }
        Ok(v)
    }

    pub async fn board(&self, user: &str, slug: &str) -> Result<BoardInfo> {
        let v = self
            .resource(
                "BoardResource",
                &format!("/{user}/{slug}/"),
                json!({ "username": user, "slug": slug, "field_set_key": "detailed" }),
            )
            .await?;
        parse_board(&v, user, slug)
    }

    /// One page of a board's or section's pins, given the latest
    /// bookmarks (Pinterest wants the last few, not just one). Returns the
    /// pins and the bookmarks Pinterest sent back.
    pub async fn feed_page(
        &self,
        feed: &Feed,
        bookmarks: &[String],
    ) -> Result<(Vec<Pin>, Vec<String>)> {
        let v = match feed {
            Feed::Board(b) => {
                let board_url = format!("/{}/{}/", b.user, b.slug);
                self.resource(
                    "BoardFeedResource",
                    &board_url,
                    json!({
                        "board_id": b.id,
                        "board_url": board_url,
                        "page_size": PAGE_SIZE,
                        "bookmarks": bookmarks,
                        "currentFilter": -1,
                        "field_set_key": "react_grid_pin",
                        // Pins in sections come from the sections themselves.
                        "filter_section_pins": true,
                        "sort": "default",
                        "layout": "default",
                        "redux_normalize_feed": true,
                    }),
                )
                .await?
            }
            Feed::Section(sec) => {
                self.resource(
                    "BoardSectionPinsResource",
                    &format!("/board/section/{}/", sec.id),
                    json!({
                        "section_id": sec.id,
                        "page_size": PAGE_SIZE,
                        "bookmarks": bookmarks,
                        "field_set_key": "react_grid_pin",
                        "redux_normalize_feed": true,
                    }),
                )
                .await?
            }
        };
        Ok(parse_pins(&v))
    }

    /// The board's sections (may be none).
    pub async fn sections(&self, b: &BoardInfo) -> Result<Vec<Section>> {
        let v = self
            .resource(
                "BoardSectionsResource",
                &format!("/{}/{}/", b.user, b.slug),
                json!({ "board_id": b.id }),
            )
            .await?;
        Ok(parse_sections(&v))
    }

    /// Every board of a profile (public ones only without a login).
    pub async fn profile_boards(&self, user: &str) -> Result<Vec<BoardRef>> {
        let mut out = Vec::new();
        let mut bookmark: Option<String> = None;
        for _ in 0..100 {
            let bookmarks: Vec<String> = bookmark.iter().cloned().collect();
            let v = self
                .resource(
                    "BoardsResource",
                    &format!("/{user}/boards/"),
                    json!({
                        "username": user,
                        "page_size": 50,
                        "privacy_filter": "all",
                        "sort": "last_pinned_to",
                        "field_set_key": "profile_grid_item",
                        "include_archived": true,
                        "bookmarks": bookmarks,
                    }),
                )
                .await?;
            let (boards, next) = parse_profile_boards(&v, user);
            out.extend(boards);
            match next {
                Some(n) => bookmark = Some(n),
                None => break,
            }
        }
        Ok(out)
    }

    pub async fn image(&self, url: &str) -> Result<Vec<u8>> {
        if !is_pinimg(url) {
            bail!("refusing to download from outside Pinterest's image servers");
        }
        let mut r = self.http.get(url).send().await.map_err(explain)?;
        if !r.status().is_success() {
            bail!("the image server answered HTTP {}", r.status().as_u16());
        }
        let mut buf = Vec::new();
        while let Some(chunk) = r.chunk().await.map_err(explain)? {
            buf.extend_from_slice(&chunk);
            if buf.len() > MAX_IMAGE {
                bail!("image is too large");
            }
        }
        Ok(buf)
    }
}

fn explain(e: reqwest::Error) -> anyhow::Error {
    if e.is_connect() {
        anyhow::anyhow!(
            "couldn't connect ({e}). If you chose the I2P proxy, check that your router's HTTP proxy is on and has an outproxy"
        )
    } else if e.is_timeout() {
        anyhow::anyhow!("Pinterest didn't answer in time")
    } else {
        anyhow::anyhow!("{e}")
    }
}

/// An `https://` URL on Pinterest's image servers. Parsed properly, so
/// tricks like `https://evil.example#.pinimg.com/` or user-info can't pass.
fn is_pinimg(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else {
        return false;
    };
    u.scheme() == "https"
        && u.username().is_empty()
        && u.password().is_none()
        && u.port().is_none()
        && u.host_str()
            .is_some_and(|h| h == "pinimg.com" || h.ends_with(".pinimg.com"))
}

/// Hosts a request may be redirected to: Pinterest's image servers and its
/// sites, including country ones such as `www.pinterest.co.uk`.
fn allowed_host(h: &str) -> bool {
    if h == "pinimg.com" || h.ends_with(".pinimg.com") {
        return true;
    }
    let labels: Vec<&str> = h.split('.').collect();
    let Some(i) = labels.iter().rposition(|l| *l == "pinterest") else {
        return false;
    };
    let tld = &labels[i + 1..];
    (1..=2).contains(&tld.len()) && tld.iter().all(|l| (2..=3).contains(&l.len()))
}

fn data(v: &Value) -> &Value {
    &v["resource_response"]["data"]
}

/// The bookmarks Pinterest sent back. `-end-` among them means the end.
fn bookmarks_of(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = v["resource"]["options"]["bookmarks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|b| b.as_str().map(str::to_string))
        .filter(|b| !b.is_empty())
        .collect();
    if let Some(b) = v["resource_response"]["bookmark"]
        .as_str()
        .filter(|b| !b.is_empty())
        && !out.iter().any(|x| x == b)
    {
        out.push(b.to_string());
    }
    out
}

pub const END: &str = "-end-";

/// The cursor for the next page, if there is one.
fn next_bookmark(v: &Value) -> Option<String> {
    let b = bookmarks_of(v);
    if b.iter().any(|x| x == END) {
        return None;
    }
    b.last().cloned()
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or("").trim().to_string()
}

pub fn parse_board(v: &Value, user: &str, slug: &str) -> Result<BoardInfo> {
    let d = data(v);
    let id = match &d["id"] {
        Value::String(x) => x.clone(),
        Value::Number(n) => n.to_string(),
        _ => bail!("Pinterest didn't say which board that is"),
    };
    Ok(BoardInfo {
        id,
        user: user.into(),
        slug: slug.into(),
        name: s(&d["name"]),
        description: s(&d["description"]),
        pin_count: d["pin_count"].as_u64().unwrap_or(0) as u32,
    })
}

fn id_of(v: &Value) -> Option<String> {
    match v {
        Value::String(x) if !x.is_empty() => Some(x.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub fn parse_sections(v: &Value) -> Vec<Section> {
    data(v)
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| {
            Some(Section {
                id: id_of(&x["id"])?,
                title: s(&x["title"]),
                pin_count: x["pin_count"].as_u64().unwrap_or(0) as u32,
            })
        })
        .collect()
}

pub fn parse_pins(v: &Value) -> (Vec<Pin>, Vec<String>) {
    let mut pins = Vec::new();
    for item in data(v).as_array().into_iter().flatten() {
        let ty = item["type"].as_str().unwrap_or("pin");
        if ty != "pin" {
            continue; // stories, ads, section headers
        }
        let id = match &item["id"] {
            Value::String(x) => x.clone(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        let image_url = item["images"]["orig"]["url"]
            .as_str()
            .map(str::to_string)
            .filter(|u| !u.is_empty());
        let title = [&item["title"], &item["grid_title"]]
            .into_iter()
            .map(s)
            .find(|t| !t.is_empty())
            .unwrap_or_default();
        let description = [&item["description"], &item["closeup_unified_description"]]
            .into_iter()
            .map(s)
            .find(|t| !t.is_empty())
            .unwrap_or_default();
        pins.push(Pin {
            id,
            image_url,
            title,
            description,
            link: s(&item["link"]),
        });
    }
    (pins, bookmarks_of(v))
}

pub fn parse_profile_boards(v: &Value, user: &str) -> (Vec<BoardRef>, Option<String>) {
    let mut out = Vec::new();
    for b in data(v).as_array().into_iter().flatten() {
        // "url" looks like "/user/slug/".
        let url = s(&b["url"]);
        let parts: Vec<&str> = url.split('/').filter(|p| !p.is_empty()).collect();
        if let [u, slug] = parts.as_slice() {
            out.push(BoardRef {
                user: u.to_string(),
                slug: slug.to_string(),
            });
        } else if let Some(slug) = b["slug"].as_str() {
            out.push(BoardRef {
                user: user.into(),
                slug: slug.into(),
            });
        }
    }
    (out, next_bookmark(v))
}
