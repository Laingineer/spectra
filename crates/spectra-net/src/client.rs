//! Talking to one peer.

use crate::handshake::Peer;
use crate::proto::{
    BoardSummary, LooseImage, PeerAnnouncement, Request, Response, read_frame, write_frame,
};
use anyhow::{Context, Result, bail};
use spectra_core::manifest::BoardManifest;
use spectra_core::sha256_hex;
use std::time::Duration;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Session {
    pub(crate) stream: crate::BoxConn,
    pub peer: Peer,
}

pub struct BlobInfo {
    pub size: u64,
    pub chunk_size: u64,
    pub chunks: Vec<[u8; 32]>,
}

impl Session {
    pub fn persona_hex(&self) -> String {
        hex::encode(self.peer.persona)
    }

    async fn call(&mut self, req: Request) -> Result<Response> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            write_frame(&mut self.stream, &req).await?;
            read_frame::<_, Response>(&mut self.stream).await
        })
        .await
        .context("peer took too long to answer")?
    }

    pub async fn ping(&mut self) -> Result<()> {
        match self.call(Request::Ping).await? {
            Response::Pong => Ok(()),
            r => bail!("unexpected reply {}", short(&r)),
        }
    }

    pub async fn list_shared(&mut self) -> Result<(Vec<BoardSummary>, Vec<LooseImage>)> {
        match self.call(Request::ListShared).await? {
            Response::Shared { boards, loose } => Ok((boards, loose)),
            r => bail!("unexpected reply {}", short(&r)),
        }
    }

    /// Fetch a manifest and check its hash, signature and author.
    pub async fn manifest(&mut self, id: &str) -> Result<BoardManifest> {
        match self.call(Request::GetManifest { id: id.into() }).await? {
            Response::Manifest(b) => {
                if sha256_hex(&b) != id {
                    bail!("manifest does not match its hash");
                }
                let m = BoardManifest::decode(&b)?;
                if m.body.author != self.peer.persona {
                    bail!("manifest was signed by someone else");
                }
                Ok(m)
            }
            Response::NotFound => bail!("that board is not shared with you"),
            r => bail!("unexpected reply {}", short(&r)),
        }
    }

    pub async fn preview(&mut self, hash: &str) -> Result<Vec<u8>> {
        match self.call(Request::GetPreview { hash: hash.into() }).await? {
            Response::Preview(b) if sha256_hex(&b) == hash => Ok(b.into_vec()),
            Response::Preview(_) => bail!("preview does not match its hash"),
            Response::NotFound => bail!("not shared"),
            r => bail!("unexpected reply {}", short(&r)),
        }
    }

    pub async fn blob_info(&mut self, hash: &str) -> Result<BlobInfo> {
        match self
            .call(Request::GetBlobInfo { hash: hash.into() })
            .await?
        {
            Response::BlobInfo {
                size,
                chunk_size,
                chunks,
            } => {
                let chunks = chunks
                    .iter()
                    .map(|c| <[u8; 32]>::try_from(c.as_slice()).context("bad chunk hash"))
                    .collect::<Result<Vec<_>>>()?;
                Ok(BlobInfo {
                    size,
                    chunk_size,
                    chunks,
                })
            }
            Response::NotFound => bail!("that image is not shared with you"),
            r => bail!("unexpected reply {}", short(&r)),
        }
    }

    pub async fn chunk(&mut self, hash: &str, index: u32) -> Result<Vec<u8>> {
        match self
            .call(Request::GetChunk {
                hash: hash.into(),
                index,
            })
            .await?
        {
            Response::Chunk(b) => Ok(b.into_vec()),
            Response::NotFound => bail!("that image is no longer shared with you"),
            r => bail!("unexpected reply {}", short(&r)),
        }
    }

    pub async fn send_message(&mut self, ciphertext: &[u8], signature: &[u8]) -> Result<()> {
        let req = Request::Message {
            ciphertext: serde_bytes::ByteBuf::from(ciphertext.to_vec()),
            signature: serde_bytes::ByteBuf::from(signature.to_vec()),
        };
        match self.call(req).await? {
            Response::Delivered => Ok(()),
            Response::Refused(why) => bail!("refused: {why}"),
            r => bail!("unexpected reply {}", short(&r)),
        }
    }

    pub async fn peer_exchange(&mut self) -> Result<Vec<PeerAnnouncement>> {
        match self.call(Request::PeerExchange).await? {
            Response::Peers(p) => Ok(p),
            r => bail!("unexpected reply {}", short(&r)),
        }
    }
}

fn short(r: &Response) -> String {
    match r {
        Response::Error(e) => format!("error: {e}"),
        _ => "of the wrong kind".into(),
    }
}
