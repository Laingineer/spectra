//! Wire format: each frame is a 4-byte big-endian length followed by CBOR.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_bytes::ByteBuf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Version 2: Spectra over I2P.
pub const PROTOCOL_VERSION: u32 = 2;
/// Largest frame accepted. A 256 KiB chunk plus overhead fits easily.
pub const MAX_FRAME: usize = 2 * 1024 * 1024;
/// Size of a download chunk. Each chunk has its own SHA-256.
pub const CHUNK_SIZE: u64 = 256 * 1024;

pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> Result<()> {
    let mut buf = Vec::new();
    ciborium::into_writer(msg, &mut buf)?;
    if buf.len() > MAX_FRAME {
        bail!("frame too large");
    }
    w.write_u32(buf.len() as u32).await?;
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> Result<T> {
    let len = r.read_u32().await? as usize;
    if len > MAX_FRAME {
        bail!("peer sent a frame of {len} bytes, over the limit");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(ciborium::from_reader(buf.as_slice())?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub magic: String,
    pub version: u32,
    pub network: String,
    pub persona: ByteBuf,
    pub nonce: ByteBuf,
    /// Where this node accepts connections (`….b32.i2p`), so the other side
    /// can dial back. Empty if it doesn't.
    pub address: String,
    /// Whether this node agrees to be passed on in peer exchange.
    pub announce_ok: bool,
    /// age post-quantum recipient for messages to this persona.
    pub age_recipient: String,
    /// The name this node gives itself, if its owner chose one and agreed
    /// to be passed on. Older nodes don't send it.
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Auth {
    pub signature: ByteBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    Ping,
    /// Boards and loose images this peer may see.
    ListShared,
    GetManifest {
        id: String,
    },
    GetPreview {
        hash: String,
    },
    GetBlobInfo {
        hash: String,
    },
    GetChunk {
        hash: String,
        index: u32,
    },
    PeerExchange,
    /// An age-encrypted message, signed by the sender's persona.
    Message {
        ciphertext: ByteBuf,
        signature: ByteBuf,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardSummary {
    pub board_id: String,
    pub manifest: String,
    pub title: String,
    pub description: String,
    pub item_count: u32,
    pub covers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LooseImage {
    pub hash: String,
    pub preview: String,
    pub placeholder: ByteBuf,
    pub title: String,
    pub tags: Vec<String>,
    pub width: u32,
    pub height: u32,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerAnnouncement {
    pub persona: String,
    pub addr: String,
    /// The name that node gave itself (a hint; the node's own handshake
    /// replaces it).
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Response {
    Pong,
    Shared {
        boards: Vec<BoardSummary>,
        loose: Vec<LooseImage>,
    },
    Manifest(ByteBuf),
    Preview(ByteBuf),
    BlobInfo {
        size: u64,
        chunk_size: u64,
        chunks: Vec<ByteBuf>,
    },
    Chunk(ByteBuf),
    Peers(Vec<PeerAnnouncement>),
    /// Also returned for things that exist but are not shared with this
    /// peer, so peers can't probe for private files.
    NotFound,
    Delivered,
    Refused(String),
    Error(String),
}
