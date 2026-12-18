//! Spectra core: content-addressed storage, catalog, boards and manifests.
//!
//! Everything here works offline. Networking lives in other crates.

/// The version people see: in `--version`, the console and the web UI.
/// Cargo's own version (0.1.35-alpha) has to be semver, so this is kept here.
pub const VERSION: &str = "v0.1.35a";

pub mod catalog;
pub mod crypto;
pub mod discovery;
pub mod feed;
pub mod identity;
pub mod manifest;
pub mod node;
pub mod preview;
pub mod rank;
pub mod settings;
pub mod share;
pub mod store;
pub mod strip;
pub mod upkeep;

pub use catalog::{Board, ImageRecord};
pub use discovery::{AddressBook, NsfwSubscription};
pub use feed::{FeedItem, NsfwMode};
pub use node::{ClearWhat, FeedView, FeedViewQuery, ImportOutcome, Spectra};
pub use rank::{Reason, Sort, Taste};
pub use settings::{
    DEFAULT_HTTP_PROXY, DEFAULT_SAM_ADDRESS, PersonaMode, Settings, TimestampPrecision,
    is_loopback, parse_host_port,
};
pub use share::{MessageRecord, MessageState, PeerRecord, Share, Trust, clean_name, word_name};
pub use store::{is_valid_hash, sha256_hex};
pub use upkeep::{Blocked, CacheStats, Cleared};

/// Current time in whole seconds since the Unix epoch.
pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
