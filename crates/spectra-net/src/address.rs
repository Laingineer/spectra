//! Spectra addresses: `spectra://<52 chars>.b32.i2p/<persona key hex>`.
//!
//! The host part is the node's I2P destination; the persona key says which
//! Spectra persona must answer there.

use anyhow::{Context, Result, bail};

/// Where a node can be reached.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// A `.b32.i2p` destination; holds the 52-character label.
    I2p(String),
}

impl Host {
    pub fn parse(s: &str) -> Result<Host> {
        let s = s.trim().trim_end_matches('/').to_ascii_lowercase();
        if let Some(label) = s.strip_suffix(".b32.i2p") {
            if label.len() != 52
                || !label
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
            {
                bail!("not a valid .b32.i2p address");
            }
            return Ok(Host::I2p(label.to_string()));
        }
        bail!("expected an I2P address ending in .b32.i2p")
    }
}

impl std::fmt::Display for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Host::I2p(l) => write!(f, "{l}.b32.i2p"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub host: Host,
    pub persona: String,
}

impl Address {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim().trim_start_matches("spectra://");
        let (host, key) = s
            .rsplit_once('/')
            .context("address must end with /<persona key>")?;
        let host = Host::parse(host)?;
        let persona = key.trim().to_ascii_lowercase();
        if persona.len() != 64 || hex::decode(&persona).is_err() {
            bail!("persona key must be 64 hex characters");
        }
        Ok(Self { host, persona })
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "spectra://{}/{}", self.host, self.persona)
    }
}
