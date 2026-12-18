//! A small SAMv3 client: how Spectra talks to the I2P router the user has
//! installed (i2pd or Java I2P, SAM bridge on 127.0.0.1:7656 by default, or on
//! another computer in the LAN).
//!
//! SAM is a line-based text protocol. A *session* is opened on a control
//! socket that must stay open for as long as the session lives. Every
//! stream (outgoing `STREAM CONNECT` or incoming `STREAM ACCEPT`) uses a
//! fresh TCP socket to the bridge; after the bridge says OK, that socket
//! carries the stream's bytes, already encrypted end to end by I2P.
//!
//! Spec: <https://geti2p.net/en/docs/api/samv3>.

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Ed25519 destinations.
const SIGNATURE_TYPE: u8 = 7;
/// Building the first tunnels can take a minute or two on a fresh router.
const SESSION_TIMEOUT: Duration = Duration::from_secs(300);
const LINE_MAX: usize = 16 * 1024;

/// I2P's base64 alphabet: `+` and `/` become `-` and `~`.
fn i2p_b64() -> base64::engine::GeneralPurpose {
    let alphabet = base64::alphabet::Alphabet::new(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~",
    )
    .expect("valid alphabet");
    base64::engine::GeneralPurpose::new(&alphabet, base64::engine::general_purpose::PAD)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    i2p_b64()
        .decode(s.trim())
        .map_err(|_| anyhow!("not an I2P destination"))
}

pub fn b64_encode(b: &[u8]) -> String {
    i2p_b64().encode(b)
}

/// RFC 4648 base32, lower case, no padding (as I2P uses for `.b32.i2p`).
pub fn base32(data: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The 52-character `.b32.i2p` label of a full base64 destination.
pub fn b32_of(destination_b64: &str) -> Result<String> {
    Ok(base32(&Sha256::digest(b64_decode(destination_b64)?)))
}

/// Tunnel settings sent with SESSION CREATE.
#[derive(Clone, Debug)]
pub struct TunnelOptions {
    /// Hops per tunnel, 0 to 3. I2P's default is 3.
    pub hops: u8,
    pub quantity: u8,
}

impl Default for TunnelOptions {
    fn default() -> Self {
        Self {
            hops: 3,
            quantity: 3,
        }
    }
}

/// Read one `\n`-terminated line, one byte at a time, so nothing after the
/// line (stream data) is swallowed.
async fn read_line(s: &mut TcpStream) -> Result<String> {
    let mut line = Vec::new();
    loop {
        let b = s
            .read_u8()
            .await
            .context("the I2P router closed the connection")?;
        if b == b'\n' {
            break;
        }
        line.push(b);
        if line.len() > LINE_MAX {
            bail!("the I2P router sent an over-long line");
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).context("the I2P router sent non-text")
}

/// `KEY=VALUE` pairs of a reply line (values may be quoted).
pub fn parse_reply(line: &str) -> (Vec<String>, HashMap<String, String>) {
    let mut words = Vec::new();
    let mut kv = HashMap::new();
    let mut rest = line.trim();
    while !rest.is_empty() {
        let (tok, next) = if let Some(eq) = rest
            .find('=')
            .filter(|&i| rest[..i].find(char::is_whitespace).is_none())
        {
            let key = &rest[..eq];
            let after = &rest[eq + 1..];
            if let Some(q) = after.strip_prefix('"') {
                let end = q.find('"').unwrap_or(q.len());
                kv.insert(key.to_string(), q[..end].to_string());
                ("", q.get(end + 1..).unwrap_or(""))
            } else {
                let end = after.find(char::is_whitespace).unwrap_or(after.len());
                kv.insert(key.to_string(), after[..end].to_string());
                ("", &after[end..])
            }
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            (&rest[..end], &rest[end..])
        };
        if !tok.is_empty() {
            words.push(tok.to_string());
        }
        rest = next.trim_start();
    }
    (words, kv)
}

fn check_ok(line: &str, what: &str) -> Result<HashMap<String, String>> {
    let (_, kv) = parse_reply(line);
    match kv.get("RESULT").map(String::as_str) {
        Some("OK") => Ok(kv),
        Some(code) => {
            let msg = kv.get("MESSAGE").cloned().unwrap_or_default();
            Err(anyhow!("{}", explain(code, &msg, what)))
        }
        None => bail!("unexpected answer from the I2P router: {line}"),
    }
}

fn explain(code: &str, msg: &str, what: &str) -> String {
    let base = match code {
        "CANT_REACH_PEER" => "the other node can't be reached over I2P right now (offline, or its tunnels aren't up yet)".to_string(),
        "TIMEOUT" => "I2P timed out reaching the other node".to_string(),
        "PEER_NOT_FOUND" => "I2P couldn't find that address (the node may be offline)".to_string(),
        "INVALID_KEY" => "the I2P router rejected the address or key".to_string(),
        "DUPLICATED_ID" | "DUPLICATED_DEST" => {
            "the I2P router already has a session with this name; restart Spectra or the router".to_string()
        }
        "I2P_ERROR" => "the I2P router reported an error".to_string(),
        "NOVERSION" => "the I2P router's SAM bridge is too old (needs SAM 3.1 or newer)".to_string(),
        other => format!("the I2P router answered {other}"),
    };
    if msg.is_empty() {
        format!("{what}: {base}")
    } else {
        format!("{what}: {base} ({msg})")
    }
}

/// How long to wait for the SAM bridge to accept a connection. A router
/// on another computer that is switched off would otherwise hang for the
/// OS's full TCP timeout.
const BRIDGE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

async fn connect_bridge(addr: &str) -> Result<(TcpStream, String)> {
    let hint = if spectra_core::is_loopback(addr) {
        "Install i2pd or Java I2P and turn on its SAM bridge"
    } else {
        "Check that the other computer is on, its router's SAM bridge listens on the network \
         (not only 127.0.0.1), and its firewall lets this computer in"
    };
    let mut s = match tokio::time::timeout(BRIDGE_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => bail!("no I2P router answered on {addr} ({e}). {hint}"),
        Err(_) => bail!("no I2P router answered on {addr} in time. {hint}"),
    };
    s.set_nodelay(true)?;
    s.write_all(b"HELLO VERSION MIN=3.1 MAX=3.3\n").await?;
    let line = read_line(&mut s).await?;
    let kv = check_ok(&line, "connecting to the I2P router")?;
    Ok((
        s,
        kv.get("VERSION").cloned().unwrap_or_else(|| "3.1".into()),
    ))
}

/// Ask the router for a fresh Ed25519 destination: (public, private), both
/// base64. The private part is a secret; it *is* the node's I2P identity.
pub async fn generate_destination(addr: &str) -> Result<(String, String)> {
    let (mut s, _) = connect_bridge(addr).await?;
    s.write_all(format!("DEST GENERATE SIGNATURE_TYPE={SIGNATURE_TYPE}\n").as_bytes())
        .await?;
    let line = read_line(&mut s).await?;
    let (words, kv) = parse_reply(&line);
    if words.first().map(String::as_str) != Some("DEST") {
        bail!("unexpected answer from the I2P router: {line}");
    }
    match (kv.get("PUB"), kv.get("PRIV")) {
        (Some(p), Some(k)) => Ok((p.clone(), k.clone())),
        _ => bail!("the I2P router did not return a destination"),
    }
}

/// Ask the router's address book what an I2P name points to. Returns the
/// base64 destination. `name` is like `reg.i2p`.
pub async fn lookup(addr: &str, name: &str) -> Result<String> {
    if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace() || b == b'=') {
        bail!("not an I2P name: {name:?}");
    }
    let (mut s, _) = connect_bridge(addr).await?;
    s.write_all(format!("NAMING LOOKUP NAME={name}\n").as_bytes())
        .await?;
    let line = read_line(&mut s).await?;
    let kv = check_ok(&line, &format!("looking up {name}"))?;
    let v = kv
        .get("VALUE")
        .context("the I2P router did not return a destination")?;
    b64_decode(v).context("the I2P router returned a malformed destination")?;
    Ok(v.clone())
}

/// The parts of a SAM private key (`PRIV=`) that registration needs.
struct EdKeys {
    destination: Vec<u8>,
    signing: ed25519_dalek::SigningKey,
}

/// Split `PRIV` = destination || encryption private key || signing
/// private key, for an Ed25519 destination with an ElGamal (type 0)
/// encryption key, which is what `DEST GENERATE SIGNATURE_TYPE=7` makes.
fn split_private(private_b64: &str) -> Result<EdKeys> {
    let p = b64_decode(private_b64)?;
    if p.len() < 387 {
        bail!("private key too short");
    }
    let cert_type = p[384];
    let cert_len = u16::from_be_bytes([p[385], p[386]]) as usize;
    let dest_len = 387 + cert_len;
    if cert_type != 5 || cert_len < 4 || p.len() < dest_len {
        bail!("not an Ed25519 destination");
    }
    let sig_type = u16::from_be_bytes([p[387], p[388]]);
    let crypto_type = u16::from_be_bytes([p[389], p[390]]);
    if sig_type != SIGNATURE_TYPE as u16 || crypto_type != 0 {
        bail!("unsupported key types {sig_type}/{crypto_type}");
    }
    if p.len() != dest_len + 256 + 32 {
        bail!("unexpected private key layout");
    }
    let seed: [u8; 32] = p[dest_len + 256..].try_into().unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    // The signing public key sits at the end of its 128-byte field.
    if signing.verifying_key().as_bytes()[..] != p[352..384] {
        bail!("the signing key doesn't match the destination");
    }
    Ok(EdKeys {
        destination: p[..dest_len].to_vec(),
        signing,
    })
}

/// A signed registration line for an I2P registrar such as reg.i2p:
/// `name=dest#!date=…#sig=…`, as in I2P's address-book subscription spec.
/// Registrars use it to check that whoever asks for a name holds the
/// destination's key.
pub fn registration_line(private_b64: &str, name: &str, now: i64) -> Result<String> {
    let name = name.trim().to_ascii_lowercase();
    if !is_valid_i2p_name(&name) {
        bail!("an I2P name looks like spectra-yourname.i2p (letters, digits and dashes)");
    }
    let k = split_private(private_b64)?;
    use ed25519_dalek::Signer;
    let msg = format!("{name}={}#!date={now}", b64_encode(&k.destination));
    let sig = k.signing.sign(msg.as_bytes());
    Ok(format!("{msg}#sig={}", b64_encode(&sig.to_bytes())))
}

/// A hostname registrars accept: lowercase labels of letters, digits and
/// dashes, ending in `.i2p`, not a `.b32.i2p` address.
pub fn is_valid_i2p_name(name: &str) -> bool {
    let Some(base) = name.strip_suffix(".i2p") else {
        return false;
    };
    if base.is_empty() || name.len() > 67 || name.ends_with(".b32.i2p") {
        return false;
    }
    base.split('.').all(|l| {
        !l.is_empty()
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    })
}

/// An open SAM stream session. Dropping it closes the control socket,
/// which ends the session on the router.
pub struct Sam {
    addr: String,
    id: String,
    version: String,
    /// Full base64 destination.
    pub destination: String,
    /// 52-character base32 label (without `.b32.i2p`).
    pub b32: String,
    alive: Arc<AtomicBool>,
    closed: Arc<tokio::sync::Notify>,
    keepalive: tokio::task::JoinHandle<()>,
}

impl Sam {
    /// Open a stream session for `private_key`. Returns once the router has
    /// built tunnels, which can take a while on a fresh router.
    pub async fn create(
        addr: &str,
        public: &str,
        private_key: &str,
        tunnels: &TunnelOptions,
    ) -> Result<Arc<Sam>> {
        let (mut ctl, version) = connect_bridge(addr).await?;
        let mut nonce = [0u8; 6];
        getrandom::fill(&mut nonce).map_err(|e| anyhow!("no randomness: {e}"))?;
        let id = format!("spectra-{}", hex::encode(nonce));
        let hops = tunnels.hops.min(3);
        let q = tunnels.quantity.clamp(1, 6);
        let cmd = format!(
            "SESSION CREATE STYLE=STREAM ID={id} DESTINATION={private_key} \
             SIGNATURE_TYPE={SIGNATURE_TYPE} i2cp.leaseSetEncType=4,0 \
             inbound.length={hops} outbound.length={hops} \
             inbound.quantity={q} outbound.quantity={q}\n"
        );
        ctl.write_all(cmd.as_bytes()).await?;
        let line = tokio::time::timeout(SESSION_TIMEOUT, read_line(&mut ctl))
            .await
            .context("the I2P router took too long to build tunnels")??;
        check_ok(&line, "starting the I2P session")?;
        let b32 = b32_of(public)?;
        let alive = Arc::new(AtomicBool::new(true));
        let closed = Arc::new(tokio::sync::Notify::new());
        let (ka_alive, ka_closed) = (alive.clone(), closed.clone());
        // Answer the bridge's PINGs and notice when the session ends.
        let keepalive = tokio::spawn(async move {
            loop {
                match read_line(&mut ctl).await {
                    Ok(l) if l.starts_with("PING") => {
                        let reply = format!("PONG{}\n", &l[4..]);
                        if ctl.write_all(reply.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            ka_alive.store(false, Ordering::SeqCst);
            ka_closed.notify_waiters();
        });
        Ok(Arc::new(Sam {
            addr: addr.to_string(),
            id,
            version,
            destination: public.to_string(),
            b32,
            alive,
            closed,
            keepalive,
        }))
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// End the session now, even while streams or accept loops still hold
    /// it (used when switching to another router).
    pub fn close(&self) {
        self.keepalive.abort();
        self.alive.store(false, Ordering::SeqCst);
        self.closed.notify_waiters();
    }

    /// Wait until the router ends the session (router restarted or quit).
    pub async fn closed(&self) {
        let notified = self.closed.notified();
        if !self.is_alive() {
            return;
        }
        notified.await;
    }

    /// How many accepts may wait at once. SAM 3.1 allows only one.
    pub fn parallel_accepts(&self) -> usize {
        if self.version.as_str() >= "3.2" { 4 } else { 1 }
    }

    /// Open a stream to `dest` (a `.b32.i2p` name or a base64 destination).
    pub async fn connect(&self, dest: &str) -> Result<TcpStream> {
        // The destination goes into a SAM command line; anything that could
        // end the line or add options is refused.
        if dest.is_empty()
            || dest
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            bail!("not an I2P address");
        }
        let (mut s, _) = connect_bridge(&self.addr).await?;
        s.write_all(
            format!(
                "STREAM CONNECT ID={} DESTINATION={dest} SILENT=false\n",
                self.id
            )
            .as_bytes(),
        )
        .await?;
        let line = read_line(&mut s).await?;
        check_ok(&line, "connecting over I2P")?;
        Ok(s)
    }

    /// Wait for one incoming stream. Returns it and the caller's base32
    /// label, which I2P guarantees: nobody can connect as someone else.
    pub async fn accept(&self) -> Result<(TcpStream, String)> {
        let (mut s, _) = connect_bridge(&self.addr).await?;
        s.write_all(format!("STREAM ACCEPT ID={} SILENT=false\n", self.id).as_bytes())
            .await?;
        let line = read_line(&mut s).await?;
        check_ok(&line, "waiting for I2P connections")?;
        let from = read_line(&mut s).await?;
        let dest = from
            .split_whitespace()
            .next()
            .context("the I2P router sent an empty caller address")?;
        Ok((s, b32_of(dest)?))
    }
}

impl Drop for Sam {
    fn drop(&mut self) {
        // Closing the control socket ends the session on the router.
        self.keepalive.abort();
    }
}
