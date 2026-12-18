//! Small display helpers so templates stay simple.

use spectra_core::ImageRecord;

pub struct Card {
    pub hash: String,
    pub preview: String,
    pub title: String,
    pub w: u32,
    pub h: u32,
}

impl From<&ImageRecord> for Card {
    fn from(i: &ImageRecord) -> Self {
        let w = spectra_core::preview::PREVIEW_WIDTH;
        let h = if i.width == 0 {
            w
        } else {
            (w as u64 * i.height as u64 / i.width as u64).max(1) as u32
        };
        Card {
            hash: i.hash.clone(),
            preview: i.preview.clone(),
            title: i.title.clone(),
            w,
            h,
        }
    }
}

pub fn cards(imgs: &[ImageRecord]) -> Vec<Card> {
    imgs.iter().map(Card::from).collect()
}

pub fn human_size(n: u64) -> String {
    const U: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// UTC date/time without pulling in a date crate.
pub fn human_time(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// How Spectra is connected to I2P, for the UI.
pub struct I2pView {
    pub online: bool,
    pub starting: bool,
    pub locked: bool,
    /// Why it is offline, if it is.
    pub problem: String,
    /// The SAM bridge, `host:port`.
    pub sam_address: String,
    /// Is it on another computer?
    pub remote: bool,
    /// Given with `--sam`, so Settings can't change it.
    pub pinned: bool,
}

pub fn i2p_view(net: &spectra_net::Net) -> I2pView {
    use spectra_net::LinkState;
    let st = net.link_state();
    I2pView {
        online: st == LinkState::Online,
        starting: st == LinkState::Starting,
        locked: st == LinkState::Locked,
        problem: match st {
            LinkState::Offline(why) => why,
            _ => String::new(),
        },
        remote: !spectra_core::is_loopback(&net.sam_address()),
        sam_address: net.sam_address(),
        pinned: net.sam_address_pinned(),
    }
}

/// "just now", "5 min ago", "3 h ago", "2 days ago".
pub fn ago(secs: i64) -> String {
    let d = (spectra_core::now_secs() - secs).max(0);
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", d / 60),
        3600..=86_399 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86_400),
    }
}

/// Short fingerprint for a hex persona key.
pub fn fingerprint_hex(persona: &str) -> String {
    hex::decode(persona)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .map(|k| spectra_core::identity::fingerprint(&k))
        .unwrap_or_else(|| "invalid".into())
}
