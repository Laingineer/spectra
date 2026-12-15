//! Message encryption with age.
//!
//! By default each persona has an age post-quantum (ML-KEM-768 + X25519)
//! identity derived from its Ed25519 seed, so there is nothing extra to
//! back up. People who would rather not trust a key Spectra made can bring
//! their own: any identity from `age-keygen` (post-quantum `-pq`, or a
//! classic X25519 key for compatibility). Replaced keys are kept as
//! "retired" so older messages stay readable.
//!
//! Peers swap age recipients during the handshake (signed, so they can't be
//! swapped in transit). Each message is encrypted to the recipient only and
//! signed with the sender's persona key, because age on its own does not
//! prove who wrote a message. The sender keeps a separate copy encrypted to
//! itself, so you can re-read what you sent. (age refuses to mix
//! post-quantum and classic recipients in one file, and this also keeps
//! messages smaller on slow links.)

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

const SIG_CONTEXT: &[u8] = b"spectra-msg-v1";
const DERIVE_CONTEXT: &[u8] = b"spectra-age-pq-v1";
/// Largest plaintext message.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;
/// Upper bound on an age recipient string we accept from a peer.
pub const MAX_RECIPIENT_LEN: usize = 4096;
/// Upper bound on pasted identity text.
pub const MAX_IDENTITY_TEXT: usize = 64 * 1024;

/// An age identity Spectra can decrypt with.
#[derive(Clone)]
pub enum AgeIdentity {
    /// Post-quantum hybrid (`AGE-SECRET-KEY-PQ-1…`).
    Pq(age::pq::Identity),
    /// Classic X25519 (`AGE-SECRET-KEY-1…`). Not safe against a future
    /// quantum computer; accepted for people who already have one.
    Classic(age::x25519::Identity),
}

impl AgeIdentity {
    /// Parse pasted text: a bare key or the contents of an age identity
    /// file. Comment lines (`#`) and blank lines are ignored; exactly one
    /// key must remain.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_IDENTITY_TEXT {
            bail!("that is too long to be an age key");
        }
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        let line = match lines.as_slice() {
            [] => bail!("no key found. Paste the line that starts with AGE-SECRET-KEY-"),
            [one] => *one,
            _ => bail!(
                "found {} lines. Paste exactly one AGE-SECRET-KEY- line",
                lines.len()
            ),
        };
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("AGE-PLUGIN-") {
            bail!(
                "plugin keys (hardware tokens and similar) aren't supported yet. Use a key from age-keygen"
            );
        }
        if line.starts_with("age1") {
            bail!(
                "that is a public key (recipient). Spectra needs the secret key, the line that starts with AGE-SECRET-KEY-"
            );
        }
        if upper.starts_with("AGE-SECRET-KEY-PQ-1") {
            return line
                .parse()
                .map(Self::Pq)
                .map_err(|e| anyhow!("not a valid age key: {e}"));
        }
        if upper.starts_with("AGE-SECRET-KEY-1") {
            return line
                .parse()
                .map(Self::Classic)
                .map_err(|e| anyhow!("not a valid age key: {e}"));
        }
        bail!("not an age secret key. It should start with AGE-SECRET-KEY-")
    }

    /// Public recipient (`age1pq1…` or `age1…`).
    pub fn recipient(&self) -> String {
        match self {
            Self::Pq(i) => i.to_public().to_string(),
            Self::Classic(i) => i.to_public().to_string(),
        }
    }

    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::Pq(_))
    }

    /// The secret key in age's text form.
    pub fn to_secret(&self) -> SecretString {
        match self {
            Self::Pq(i) => i.to_string(),
            Self::Classic(i) => i.to_string(),
        }
    }

    fn as_dyn(&self) -> &dyn age::Identity {
        match self {
            Self::Pq(i) => i,
            Self::Classic(i) => i,
        }
    }

    fn to_recipient(&self) -> Box<dyn age::Recipient + Send> {
        match self {
            Self::Pq(i) => Box::new(i.to_public()),
            #[allow(deprecated)]
            Self::Classic(i) => Box::new(i.to_public()),
        }
    }
}

/// The age identity derived from a persona key (the default).
pub fn derived_identity(key: &SigningKey) -> Result<AgeIdentity> {
    let mut h = Sha256::new();
    h.update(DERIVE_CONTEXT);
    h.update(key.to_bytes());
    let seed: [u8; 32] = h.finalize().into();
    let hrp = bech32::Hrp::parse("AGE-SECRET-KEY-PQ-").expect("valid HRP");
    let s = age_core::primitives::bech32_encode(hrp, &seed).to_uppercase();
    s.parse()
        .map(AgeIdentity::Pq)
        .map_err(|e| anyhow!("could not derive age identity: {e}"))
}

/// Recipient of the derived identity.
pub fn age_recipient(key: &SigningKey) -> Result<String> {
    Ok(derived_identity(key)?.recipient())
}

/// Check a recipient string a peer sent us. Post-quantum (`age1pq1…`) and
/// classic (`age1…`) recipients are accepted.
pub fn parse_recipient(s: &str) -> Result<Box<dyn age::Recipient + Send>> {
    if s.len() > MAX_RECIPIENT_LEN {
        bail!("age recipient too long");
    }
    if s.starts_with("age1pq1") {
        let r: age::pq::Recipient = s
            .parse()
            .map_err(|e| anyhow!("invalid age recipient: {e}"))?;
        return Ok(Box::new(r));
    }
    #[allow(deprecated)]
    let r: age::x25519::Recipient = s
        .parse()
        .map_err(|e| anyhow!("invalid age recipient: {e}"))?;
    Ok(Box::new(r))
}

/// The age keys a persona has: an optional own key, and retired keys kept
/// for reading old messages. Stored as text in the keyring.
#[derive(Clone, Default)]
pub struct AgeKeys {
    /// The user's own key, if they brought one. None = derived key.
    pub current: Option<AgeIdentity>,
    pub retired: Vec<AgeIdentity>,
}

impl AgeKeys {
    pub fn decode(s: &SecretString) -> Result<Self> {
        let mut out = Self::default();
        for line in s.expose_secret().lines() {
            let line = line.trim();
            if let Some(k) = line.strip_prefix("current ") {
                out.current = Some(AgeIdentity::parse(k)?);
            } else if let Some(k) = line.strip_prefix("retired ") {
                out.retired.push(AgeIdentity::parse(k)?);
            }
        }
        Ok(out)
    }

    pub fn encode(&self) -> SecretString {
        let mut s = String::new();
        if let Some(c) = &self.current {
            s.push_str("current ");
            s.push_str(c.to_secret().expose_secret());
            s.push('\n');
        }
        for r in &self.retired {
            s.push_str("retired ");
            s.push_str(r.to_secret().expose_secret());
            s.push('\n');
        }
        SecretString::from(s)
    }

    pub fn is_empty(&self) -> bool {
        self.current.is_none() && self.retired.is_empty()
    }

    /// Make `new` (None = derived key) current. The old own key, if any,
    /// is retired rather than thrown away.
    pub fn switch_to(&mut self, new: Option<AgeIdentity>) {
        let new_r = new.as_ref().map(AgeIdentity::recipient);
        if let Some(old) = self.current.take()
            && Some(old.recipient()) != new_r
        {
            self.retired.push(old);
        }
        if let Some(r) = &new_r {
            self.retired.retain(|k| &k.recipient() != r);
        }
        self.current = new;
    }
}

fn signed_bytes(recipient_pk: &[u8; 32], ciphertext: &[u8]) -> Vec<u8> {
    let mut m = SIG_CONTEXT.to_vec();
    m.extend_from_slice(recipient_pk);
    m.extend_from_slice(ciphertext);
    m
}

fn encrypt(to: &dyn age::Recipient, plaintext: &[u8]) -> Result<Vec<u8>> {
    let enc = age::Encryptor::with_recipients(std::iter::once(to))?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out)?;
    w.write_all(plaintext)?;
    w.finish()?;
    Ok(out)
}

pub struct Sealed {
    /// Sent to the peer: encrypted to the recipient only.
    pub ciphertext: Vec<u8>,
    pub signature: [u8; 64],
    /// Kept locally: the same text encrypted to the sender's own key.
    pub self_copy: Vec<u8>,
}

/// Encrypt to the recipient, sign, and make a copy for the sender.
pub fn seal(
    sender: &SigningKey,
    own: &AgeIdentity,
    recipient_pk: &[u8; 32],
    recipient_age: &str,
    plaintext: &[u8],
) -> Result<Sealed> {
    if plaintext.len() > MAX_MESSAGE_BYTES {
        bail!("message is longer than {} KB", MAX_MESSAGE_BYTES / 1024);
    }
    let to_them = parse_recipient(recipient_age)?;
    let ciphertext = encrypt(to_them.as_ref(), plaintext)?;
    let self_copy = encrypt(own.to_recipient().as_ref(), plaintext)?;
    let signature = sender
        .sign(&signed_bytes(recipient_pk, &ciphertext))
        .to_bytes();
    Ok(Sealed {
        ciphertext,
        signature,
        self_copy,
    })
}

/// Check the sender's signature (without decrypting).
pub fn verify(
    sender_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
    ciphertext: &[u8],
    signature: &[u8],
) -> Result<()> {
    let sig: [u8; 64] = signature.try_into().context("bad signature length")?;
    VerifyingKey::from_bytes(sender_pk)?
        .verify_strict(
            &signed_bytes(recipient_pk, ciphertext),
            &Signature::from_bytes(&sig),
        )
        .context("message signature does not match its sender")?;
    Ok(())
}

/// Decrypt with whichever of our identities fits.
pub fn decrypt(ids: &[AgeIdentity], data: &[u8]) -> Result<Vec<u8>> {
    let d = age::Decryptor::new(data)?;
    let mut r = d
        .decrypt(ids.iter().map(AgeIdentity::as_dyn))
        .map_err(|e| match e {
            age::DecryptError::NoMatchingKeys => {
                anyhow!("none of your age keys can open this message")
            }
            e => e.into(),
        })?;
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    Ok(out)
}

/// Verify a message's signature, then decrypt it. `readable` is the copy
/// to decrypt: the self copy for messages we sent (if there is one),
/// otherwise the ciphertext itself.
pub fn open(
    ids: &[AgeIdentity],
    sender_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
    ciphertext: &[u8],
    signature: &[u8],
    readable: &[u8],
) -> Result<Vec<u8>> {
    verify(sender_pk, recipient_pk, ciphertext, signature)?;
    decrypt(ids, readable)
}
