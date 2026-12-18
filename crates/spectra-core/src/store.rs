//! Content-addressed file store. Every object lives at `<kind>/ab/cd/<sha256>`.

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Full image bytes (after metadata stripping).
    Blob,
    /// Small JPEG preview used by grids.
    Preview,
    /// Signed board manifest (CBOR).
    Manifest,
}

impl Kind {
    fn dir(self) -> &'static str {
        match self {
            Kind::Blob => "blobs",
            Kind::Preview => "previews",
            Kind::Manifest => "manifests",
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A hash is exactly 64 lowercase hex characters. Checked before any hash is
/// turned into a path, so a hash can never escape the store directory.
pub fn is_valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    pub fn open(root: &Path) -> Result<Self> {
        for d in ["blobs", "previews", "manifests", "tmp"] {
            fs::create_dir_all(root.join(d)).with_context(|| format!("creating {d}"))?;
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn path(&self, kind: Kind, hash: &str) -> Result<PathBuf> {
        if !is_valid_hash(hash) {
            bail!("invalid hash");
        }
        Ok(self
            .root
            .join(kind.dir())
            .join(&hash[0..2])
            .join(&hash[2..4])
            .join(hash))
    }

    /// Store bytes, returning their SHA-256. Writing the same bytes twice is a no-op.
    pub fn put(&self, kind: Kind, bytes: &[u8]) -> Result<String> {
        let hash = sha256_hex(bytes);
        let dest = self.path(kind, &hash)?;
        if dest.exists() {
            return Ok(hash);
        }
        fs::create_dir_all(dest.parent().unwrap())?;
        // Write to tmp then rename, so a crash never leaves a half-written object.
        let tmp = self
            .root
            .join("tmp")
            .join(format!("{hash}.{}", uuid::Uuid::new_v4()));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &dest)?;
        Ok(hash)
    }

    /// Read an object and check it still matches its hash.
    pub fn get(&self, kind: Kind, hash: &str) -> Result<Option<Vec<u8>>> {
        let p = self.path(kind, hash)?;
        match fs::read(&p) {
            Ok(b) => {
                if sha256_hex(&b) != hash {
                    bail!("{} {hash} is corrupt on disk", kind.dir());
                }
                Ok(Some(b))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn has(&self, kind: Kind, hash: &str) -> bool {
        self.path(kind, hash).map(|p| p.exists()).unwrap_or(false)
    }

    /// Every stored object of this kind, by hash.
    pub fn list(&self, kind: Kind) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let base = self.root.join(kind.dir());
        for a in fs::read_dir(&base)?.flatten() {
            let Ok(level2) = fs::read_dir(a.path()) else { continue };
            for b in level2.flatten() {
                let Ok(files) = fs::read_dir(b.path()) else { continue };
                for f in files.flatten() {
                    let name = f.file_name().to_string_lossy().into_owned();
                    if is_valid_hash(&name) {
                        out.push(name);
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn remove(&self, kind: Kind, hash: &str) -> Result<()> {
        match fs::remove_file(self.path(kind, hash)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}
