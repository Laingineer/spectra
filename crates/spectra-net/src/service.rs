//! What a Spectra node says to plain HTTP visitors on its I2P address.
//!
//! A node's destination speaks the Spectra protocol, but if the first bytes
//! of a stream are an HTTP request it answers as a tiny web site instead:
//!
//! - `/` is a short page saying this is a Spectra node (for people who open
//!   the address in an I2P browser, and for registrars that check a name's
//!   site is up).
//! - `/.well-known/spectra` says, in signed text, which persona runs here.
//!   That is how other nodes tell a Spectra node apart from any other site
//!   in an I2P address book ("probing"), without saying who is asking.
//! - `/nsfw.txt` is the node's signed NSFW hash list, if the user shares it.
//!
//! Spectra frames start with a 4-byte length under 2 MiB, so they never
//! look like `GET ` or `HEAD`.

use crate::Net;
use crate::proto::PROTOCOL_VERSION;
use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::pin::Pin;
use std::task::{Context as TaskCx, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const WHOAMI_PATH: &str = "/.well-known/spectra";
pub const NSFW_PATH: &str = "/nsfw.txt";
const WHOAMI_CONTEXT: &[u8] = b"spectra-whoami-v1\n";
const NSFW_CONTEXT: &[u8] = b"spectra-nsfw-v1\n";
/// About 60,000 hashes.
pub const MAX_NSFW_LIST: usize = 4 * 1024 * 1024;

/// True if a stream's first four bytes start an HTTP request.
pub fn looks_like_http(first: &[u8; 4]) -> bool {
    first == b"GET " || first == b"HEAD"
}

/// `body` followed by `sig: <hex>` over `context || body`.
fn sign_text(key: &SigningKey, context: &[u8], body: &str) -> String {
    let mut m = context.to_vec();
    m.extend_from_slice(body.as_bytes());
    format!("{body}sig: {}\n", hex::encode(key.sign(&m).to_bytes()))
}

/// Check a text made by `sign_text` and return its body lines.
fn verify_text<'a>(context: &[u8], text: &'a str, key_hex: &str) -> Result<Vec<&'a str>> {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let (body, sig) = text
        .rsplit_once("\nsig: ")
        .context("the text is not signed")?;
    let body_nl = &text[..body.len() + 1];
    let sig: [u8; 64] = hex::decode(sig.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .context("malformed signature")?;
    let key: [u8; 32] = hex::decode(key_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .context("malformed persona key")?;
    let mut m = context.to_vec();
    m.extend_from_slice(body_nl.as_bytes());
    VerifyingKey::from_bytes(&key)?
        .verify_strict(&m, &Signature::from_bytes(&sig))
        .context("the signature doesn't match")?;
    Ok(body.lines().collect())
}

fn field<'a>(lines: &[&'a str], name: &str) -> Option<&'a str> {
    lines
        .iter()
        .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(": ")))
}

/// Who runs a node, as its `/.well-known/spectra` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhoAmI {
    pub persona: String,
    pub address: String,
    /// The I2P name the node says it registered; only a hint.
    pub name: String,
    /// The name the node gives itself (see `Settings::display_name`).
    pub display_name: String,
    pub version: u32,
}

pub fn whoami_text(
    key: &SigningKey,
    network: &str,
    address: &str,
    name: &str,
    display_name: &str,
) -> String {
    let mut body = format!(
        "spectra {PROTOCOL_VERSION}\nnetwork: {network}\naddress: {address}\npersona: {}\nname: {}\n",
        hex::encode(key.verifying_key().to_bytes()),
        name.replace(['\n', '\r'], " "),
    );
    let display_name = spectra_core::clean_name(display_name);
    if !display_name.is_empty() {
        body.push_str(&format!("display-name: {display_name}\n"));
    }
    sign_text(key, WHOAMI_CONTEXT, &body)
}

/// Check a probe answer. `dialed` is the address we connected to; the node
/// must have signed exactly that, so nobody can pass off another node's
/// answer as their own.
pub fn parse_whoami(text: &str, network: &str, dialed: &str) -> Result<WhoAmI> {
    let first = text.lines().next().unwrap_or("");
    let version: u32 = first
        .strip_prefix("spectra ")
        .and_then(|v| v.trim().parse().ok())
        .context("this is not a Spectra node")?;
    let persona = text
        .lines()
        .find_map(|l| l.strip_prefix("persona: "))
        .context("no persona in the answer")?
        .trim()
        .to_ascii_lowercase();
    let lines = verify_text(WHOAMI_CONTEXT, text, &persona)?;
    if field(&lines, "network") != Some(network) {
        bail!("that node is on another network");
    }
    if field(&lines, "address") != Some(dialed) {
        bail!("that node answered for a different address");
    }
    if version != PROTOCOL_VERSION {
        bail!("that Spectra node speaks protocol {version}, we speak {PROTOCOL_VERSION}");
    }
    Ok(WhoAmI {
        persona,
        address: dialed.into(),
        name: field(&lines, "name")
            .unwrap_or("")
            .chars()
            .take(80)
            .collect(),
        display_name: spectra_core::clean_name(field(&lines, "display-name").unwrap_or("")),
        version,
    })
}

/// A shareable NSFW list. `updated` is rounded to the hour by the caller.
pub fn nsfw_list_text(key: &SigningKey, hashes: &[String], updated: i64) -> String {
    let mut body = format!(
        "spectra-nsfw 1\npersona: {}\nupdated: {updated}\n",
        hex::encode(key.verifying_key().to_bytes())
    );
    for h in hashes {
        body.push_str(h);
        body.push('\n');
    }
    sign_text(key, NSFW_CONTEXT, &body)
}

/// Check a list fetched from `persona` and return its hashes.
pub fn parse_nsfw_list(text: &str, persona: &str) -> Result<Vec<String>> {
    if !text.starts_with("spectra-nsfw 1\n") {
        bail!("that isn't a Spectra NSFW list");
    }
    let lines = verify_text(NSFW_CONTEXT, text, persona)?;
    if field(&lines, "persona") != Some(persona) {
        bail!("the list belongs to someone else");
    }
    Ok(lines
        .iter()
        .skip(3)
        .filter(|l| spectra_core::is_valid_hash(l))
        .map(|l| l.to_string())
        .collect())
}

/// Answer one HTTP request whose first four bytes were already read.
pub(crate) async fn serve_http<S: AsyncRead + AsyncWrite + Unpin>(
    net: &Net,
    stream: &mut S,
    first: [u8; 4],
) -> Result<()> {
    let mut head = first.to_vec();
    while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
        if head.len() > 8192 {
            bail!("request too large");
        }
        head.push(stream.read_u8().await?);
    }
    let line = String::from_utf8_lossy(&head);
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let (status, ctype, body) = match http_answer(net, path) {
        Ok(Some((ctype, body))) => ("200 OK", ctype, body),
        Ok(None) => ("404 Not Found", "text/plain", "not found\n".to_string()),
        Err(e) => {
            tracing::debug!("HTTP {path}: {e:#}");
            (
                "503 Service Unavailable",
                "text/plain",
                "not available right now\n".into(),
            )
        }
    };
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if method != "HEAD" {
        out.push_str(&body);
    }
    stream.write_all(out.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn http_answer(net: &Net, path: &str) -> Result<Option<(&'static str, String)>> {
    let path = path.split('?').next().unwrap_or("/");
    match path {
        "/" | "/index.html" => Ok(Some(("text/html", landing_page()))),
        WHOAMI_PATH => {
            let key = net.persona()?;
            let address = net.my_host().context("not reachable")?.to_string();
            let settings = net.node.settings()?;
            Ok(Some((
                "text/plain",
                whoami_text(
                    &key,
                    net.network,
                    &address,
                    &settings.i2p_name,
                    &settings.shared_name(),
                ),
            )))
        }
        NSFW_PATH => {
            if !net.node.settings()?.share_nsfw_list {
                return Ok(None);
            }
            let key = net.persona()?;
            let now = spectra_core::now_secs();
            let updated = now - now.rem_euclid(3600);
            Ok(Some((
                "text/plain",
                nsfw_list_text(&key, &net.node.own_nsfw_hashes()?, updated),
            )))
        }
        _ => Ok(None),
    }
}

fn landing_page() -> String {
    "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Spectra node</title></head>\
     <body style=\"font-family:sans-serif;max-width:36em;margin:4em auto;line-height:1.5\">\
     <h1>This is a Spectra node</h1>\
     <p>Spectra is a self-hosted image collection that people browse over I2P. \
     This address is someone's Spectra node, not a web site.</p>\
     <p>To see what they share, install Spectra and add this address on its Peers page.</p>\
     </body></html>\n"
        .into()
}

/// A stream with some bytes already read off its front, given back first.
pub(crate) struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Prefixed {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCx<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
