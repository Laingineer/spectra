//! First-run choices. Every default is the private option.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonaMode {
    /// One persona per network, so activity can't be linked by key (default).
    Separate,
    /// One persona everywhere.
    Single,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimestampPrecision {
    Hour,
    Day,
    Exact,
}

impl TimestampPrecision {
    /// Round a Unix timestamp down to this precision.
    pub fn apply(self, secs: i64) -> i64 {
        match self {
            TimestampPrecision::Hour => secs - secs.rem_euclid(3600),
            TimestampPrecision::Day => secs - secs.rem_euclid(86_400),
            TimestampPrecision::Exact => secs,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub setup_done: bool,
    pub persona_mode: PersonaMode,
    pub lan_enabled: bool,
    pub timestamp_precision: TimestampPrecision,
    pub strip_metadata: bool,
    /// Let peers tell other peers about this node (peer exchange). On by
    /// default since 2026-12-15: automatic introductions only work if
    /// people agree to be introduced. The first-run choices ask.
    pub announce_me: bool,
    /// Port of the I2P router's SAM bridge on 127.0.0.1.
    pub sam_port: u16,
    /// Hops per I2P tunnel (I2P's default is 3). Fewer is faster and less
    /// anonymous.
    pub tunnel_hops: u8,
    /// The I2P name this node registered (or means to), like
    /// `spectra-alice.i2p`. Empty by default.
    pub i2p_name: String,
    /// Let anyone who knows this node's address download its NSFW list
    /// (public images only). On by default: shared lists are how people
    /// avoid NSFW content where nobody can ban it.
    pub share_nsfw_list: bool,
    /// Fetch public boards from known nodes in the background for Discover.
    pub discover_auto: bool,
    /// How images on the NSFW list are shown.
    pub nsfw_mode: crate::feed::NsfwMode,
    /// Comma-separated tags that put an image on the NSFW list.
    pub nsfw_tags: String,
    /// The order last picked on Discover, and on Following.
    pub discover_sort: crate::rank::Sort,
    pub following_sort: crate::rank::Sort,
    /// The name this node gives itself, so others don't see only a key.
    /// Sent to other nodes only while `announce_me` is on. Empty by
    /// default (others then see a made-up name like "amber-otter-4f2a").
    pub display_name: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            setup_done: false,
            persona_mode: PersonaMode::Separate,
            lan_enabled: false,
            timestamp_precision: TimestampPrecision::Hour,
            strip_metadata: true,
            announce_me: true,
            sam_port: 7656,
            tunnel_hops: 3,
            i2p_name: String::new(),
            share_nsfw_list: true,
            discover_auto: true,
            nsfw_mode: crate::feed::NsfwMode::Blur,
            nsfw_tags: crate::feed::DEFAULT_NSFW_TAGS.into(),
            discover_sort: crate::rank::Sort::Mixed,
            following_sort: crate::rank::Sort::Newest,
            display_name: String::new(),
        }
    }
}

impl Settings {
    pub(crate) fn to_pairs(&self) -> Vec<(&'static str, String)> {
        vec![
            ("setup_done", self.setup_done.to_string()),
            (
                "persona_mode",
                match self.persona_mode {
                    PersonaMode::Separate => "separate",
                    PersonaMode::Single => "single",
                }
                .into(),
            ),
            ("lan_enabled", self.lan_enabled.to_string()),
            (
                "timestamp_precision",
                match self.timestamp_precision {
                    TimestampPrecision::Hour => "hour",
                    TimestampPrecision::Day => "day",
                    TimestampPrecision::Exact => "exact",
                }
                .into(),
            ),
            ("strip_metadata", self.strip_metadata.to_string()),
            ("announce_me", self.announce_me.to_string()),
            ("sam_port", self.sam_port.to_string()),
            ("tunnel_hops", self.tunnel_hops.to_string()),
            ("i2p_name", self.i2p_name.clone()),
            ("share_nsfw_list", self.share_nsfw_list.to_string()),
            ("discover_auto", self.discover_auto.to_string()),
            ("nsfw_mode", self.nsfw_mode.as_str().into()),
            ("nsfw_tags", self.nsfw_tags.clone()),
            ("discover_sort", self.discover_sort.as_str().into()),
            ("following_sort", self.following_sort.as_str().into()),
            ("display_name", self.display_name.clone()),
        ]
    }

    pub(crate) fn apply_pair(&mut self, k: &str, v: &str) {
        match k {
            "setup_done" => self.setup_done = v == "true",
            "persona_mode" => {
                self.persona_mode = if v == "single" {
                    PersonaMode::Single
                } else {
                    PersonaMode::Separate
                }
            }
            "lan_enabled" => self.lan_enabled = v == "true",
            "timestamp_precision" => {
                self.timestamp_precision = match v {
                    "day" => TimestampPrecision::Day,
                    "exact" => TimestampPrecision::Exact,
                    _ => TimestampPrecision::Hour,
                }
            }
            "strip_metadata" => self.strip_metadata = v != "false",
            "announce_me" => self.announce_me = v == "true",
            "sam_port" => self.sam_port = v.parse().unwrap_or(7656),
            "tunnel_hops" => self.tunnel_hops = v.parse::<u8>().unwrap_or(3).min(3),
            "i2p_name" => self.i2p_name = v.into(),
            "share_nsfw_list" => self.share_nsfw_list = v != "false",
            "discover_auto" => self.discover_auto = v != "false",
            "nsfw_mode" => self.nsfw_mode = crate::feed::NsfwMode::parse(v),
            "nsfw_tags" => self.nsfw_tags = v.into(),
            "discover_sort" => {
                self.discover_sort = crate::rank::Sort::parse(v).unwrap_or(crate::rank::Sort::Mixed)
            }
            "following_sort" => {
                self.following_sort =
                    crate::rank::Sort::parse(v).unwrap_or(crate::rank::Sort::Newest)
            }
            "display_name" => self.display_name = crate::share::clean_name(v),
            _ => {}
        }
    }

    /// The name to send to other nodes: only when the user agreed to be
    /// passed on to others, and only if they chose one.
    pub fn shared_name(&self) -> String {
        if self.announce_me {
            crate::share::clean_name(&self.display_name)
        } else {
            String::new()
        }
    }
}
