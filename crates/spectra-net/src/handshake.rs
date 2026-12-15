//! Mutual authentication on top of the transport.
//!
//! I2P already encrypts each stream end to end and authenticates both ends'
//! destinations: the dialer reaches exactly the destination it named, and
//! the router tells the listener which destination called. Each side then
//! proves which *persona* it is by signing both nonces, the other side's
//! persona and its own I2P address. Each side checks that the signed address
//! is the one I2P vouched for, so a node can't relay someone else's
//! handshake (the relayed signature would name the wrong address).

use crate::proto::{Auth, Hello, PROTOCOL_VERSION, read_frame, write_frame};
use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_bytes::ByteBuf;
use sha2::Digest;
use tokio::io::{AsyncRead, AsyncWrite};

const MAGIC: &str = "spectra";
const AUTH_CONTEXT: &[u8] = b"spectra-auth-i2p-v1";

pub struct Peer {
    pub persona: [u8; 32],
    pub age_recipient: String,
    /// Where the peer can be reached: the address I2P vouched for.
    pub address: String,
    pub announce_ok: bool,
    /// The name the peer gives itself, tidied. Empty if it sent none.
    pub name: String,
}

fn auth_message(
    network: &str,
    their_nonce: &[u8],
    my_nonce: &[u8],
    my_address: &str,
    their_persona: &[u8],
    my_age_recipient: &str,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(128);
    m.extend_from_slice(AUTH_CONTEXT);
    m.extend_from_slice(network.as_bytes());
    m.push(0);
    m.extend_from_slice(their_nonce);
    m.extend_from_slice(my_nonce);
    m.extend_from_slice(&sha2::Sha256::digest(my_address.as_bytes()));
    m.extend_from_slice(their_persona);
    m.extend_from_slice(&sha2::Sha256::digest(my_age_recipient.as_bytes()));
    m
}

/// Says whether a persona key is unwelcome.
pub type Refuse = dyn Fn(&[u8; 32]) -> bool + Sync;

pub struct Me<'a> {
    pub key: &'a SigningKey,
    pub network: &'a str,
    /// This node's own address (`….b32.i2p`), or empty if not reachable.
    pub address: String,
    pub announce_ok: bool,
    pub age_recipient: String,
    /// The name to send (empty: none).
    pub name: String,
    /// Hang up before proving who we are if this says the caller's
    /// persona is unwelcome (blocked).
    pub refuse: Option<&'a Refuse>,
}

/// Run the handshake. Both sides do the same steps.
///
/// `their_address` is what I2P vouches for: the address we dialed, or the
/// caller's address as reported by the router. The peer must have signed
/// exactly that address.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    me: &Me<'_>,
    their_address: &str,
) -> Result<Peer> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let my_persona = me.key.verifying_key().to_bytes();
    let hello = Hello {
        magic: MAGIC.into(),
        version: PROTOCOL_VERSION,
        network: me.network.into(),
        persona: ByteBuf::from(my_persona.to_vec()),
        nonce: ByteBuf::from(nonce.to_vec()),
        address: me.address.clone(),
        announce_ok: me.announce_ok,
        age_recipient: me.age_recipient.clone(),
        name: me.name.clone(),
    };
    write_frame(stream, &hello).await?;
    let theirs: Hello = read_frame(stream).await.context("peer did not say hello")?;
    if theirs.magic != MAGIC {
        bail!("not a Spectra node");
    }
    if theirs.version != PROTOCOL_VERSION {
        bail!(
            "peer speaks protocol version {}, we speak {PROTOCOL_VERSION}",
            theirs.version
        );
    }
    if theirs.network != me.network {
        bail!("peer is on network {}, not {}", theirs.network, me.network);
    }
    let their_persona: [u8; 32] = theirs
        .persona
        .as_slice()
        .try_into()
        .context("bad persona key")?;
    if their_persona == my_persona {
        bail!("that address is this node");
    }
    if me.refuse.is_some_and(|f| f(&their_persona)) {
        bail!("refused");
    }
    if theirs.nonce.len() != 32 {
        bail!("bad nonce");
    }
    spectra_core::crypto::parse_recipient(&theirs.age_recipient)
        .context("peer sent a bad encryption key")?;

    if theirs.address != their_address {
        bail!("the node at that address claimed to be somewhere else");
    }
    let sig = me.key.sign(&auth_message(
        me.network,
        &theirs.nonce,
        &nonce,
        &me.address,
        &their_persona,
        &me.age_recipient,
    ));
    write_frame(
        stream,
        &Auth {
            signature: ByteBuf::from(sig.to_bytes().to_vec()),
        },
    )
    .await?;
    let auth: Auth = read_frame(stream)
        .await
        .context("peer did not authenticate")?;
    let sig: [u8; 64] = auth
        .signature
        .as_slice()
        .try_into()
        .context("bad signature")?;
    VerifyingKey::from_bytes(&their_persona)?
        .verify_strict(
            &auth_message(
                me.network,
                &nonce,
                &theirs.nonce,
                &theirs.address,
                &my_persona,
                &theirs.age_recipient,
            ),
            &Signature::from_bytes(&sig),
        )
        .context("peer failed to prove its persona")?;

    Ok(Peer {
        persona: their_persona,
        age_recipient: theirs.age_recipient,
        address: theirs.address,
        announce_ok: theirs.announce_ok,
        name: spectra_core::clean_name(&theirs.name),
    })
}
