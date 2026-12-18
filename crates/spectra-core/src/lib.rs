//! Spectra core: content-addressed storage, catalog, boards and manifests.
//!
//! Everything here works offline. Networking lives in other crates.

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
pub use node::{BoardHold, ClearWhat, FeedView, FeedViewQuery, ImportOutcome, Spectra};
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
