//! Signed board manifests: what a peer downloads to see a shared board and
//! check that it is genuine.
//!
//! Only the current manifest of each board is kept; a change replaces it.
//! The manifest id is the SHA-256 of its canonical CBOR encoding.

use anyhow::{Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const MANIFEST_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestItem {
    pub image: String,
    pub title: String,
    #[serde(with = "serde_bytes", default)]
    pub placeholder: Vec<u8>,
    pub preview: String,
    pub size: u64,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub tags: Vec<String>,
    pub note: String,
}

/// Everything that is signed. Field order is fixed by this struct, and only
/// Vecs (never maps) are used, so the CBOR encoding is deterministic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestBody {
    pub version: u32,
    pub board_id: String,
    /// Always None now. Older versions chained manifests like Git commits;
    /// the field stays so their manifests still decode.
    pub parent: Option<String>,
    pub author: [u8; 32],
    pub created_at: i64,
    pub title: String,
    pub description: String,
    pub items: Vec<ManifestItem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardManifest {
    pub body: ManifestBody,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

mod sig_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v: serde_bytes_compat::ByteBuf = Deserialize::deserialize(d)?;
        v.0.try_into()
            .map_err(|_| D::Error::custom("signature must be 64 bytes"))
    }
    mod serde_bytes_compat {
        use serde::de::{Deserialize, Deserializer, SeqAccess, Visitor};
        pub struct ByteBuf(pub Vec<u8>);
        impl<'de> Deserialize<'de> for ByteBuf {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = ByteBuf;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("bytes")
                    }
                    fn visit_bytes<E>(self, v: &[u8]) -> Result<ByteBuf, E> {
                        Ok(ByteBuf(v.to_vec()))
                    }
                    fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<ByteBuf, E> {
                        Ok(ByteBuf(v))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<ByteBuf, A::Error> {
                        let mut out = Vec::new();
                        while let Some(b) = a.next_element()? {
                            out.push(b);
                        }
                        Ok(ByteBuf(out))
                    }
                }
                d.deserialize_bytes(V)
            }
        }
    }
}

fn to_cbor<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out)?;
    Ok(out)
}

impl BoardManifest {
    pub fn sign(body: ManifestBody, key: &SigningKey) -> Result<Self> {
        if body.author != key.verifying_key().to_bytes() {
            bail!("author does not match signing key");
        }
        let sig = key.sign(&to_cbor(&body)?);
        Ok(Self {
            body,
            signature: sig.to_bytes(),
        })
    }

    /// Check the signature against the author key inside the manifest.
    pub fn verify(&self) -> Result<()> {
        let vk = VerifyingKey::from_bytes(&self.body.author)?;
        vk.verify_strict(
            &to_cbor(&self.body)?,
            &Signature::from_bytes(&self.signature),
        )?;
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        to_cbor(self)
    }

    /// Decode and verify. A manifest that fails verification is rejected.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let m: Self = ciborium::from_reader(bytes)?;
        if m.body.version != MANIFEST_VERSION {
            bail!("unsupported manifest version {}", m.body.version);
        }
        m.verify()?;
        Ok(m)
    }
}
