//! Keys: the local history key and one persona key per network.
//!
//! Keys can be protected with a passphrase. Protection uses age throughout:
//!
//! * A random **vault key** (an age post-quantum (ML-KEM-768 + X25519) identity) is encrypted with the
//!   passphrase (age's scrypt mode) into `identity/vault.age`. Its public
//!   half is in `identity/vault.pub`.
//! * Every signing key is encrypted to the vault key as `<name>.key.age`.
//!
//! * Other secrets (such as a user's own age key) are text, encrypted to the
//!   vault key as `<name>.secret.age` (plain: `<name>.secret`).
//!
//! Unlocking runs scrypt once, then decrypts each key quickly. Changing the
//! passphrase only re-encrypts the vault. Decrypted keys live only in
//! memory and are wiped when locked or dropped.

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::SigningKey;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Shortest passphrase accepted.
pub const MIN_PASSPHRASE_CHARS: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// Keys are stored in plain files.
    Unprotected,
    /// Keys are encrypted and not yet unlocked this session.
    Locked,
    /// Keys are encrypted and available in memory.
    Unlocked,
}

#[derive(Debug, thiserror::Error)]
#[error("Spectra is locked. Unlock it with your passphrase first.")]
pub struct LockedError;

enum State {
    Plain,
    Locked,
    Unlocked {
        vault: age::pq::Identity,
        keys: HashMap<String, SigningKey>,
        secrets: HashMap<String, SecretString>,
    },
}

pub struct Keyring {
    dir: PathBuf,
    state: Mutex<State>,
}

/// Short, readable fingerprint of a persona key, e.g. `3fa2-91c0-77de-0b14`.
pub fn fingerprint(pubkey: &[u8; 32]) -> String {
    let h = crate::sha256_hex(pubkey);
    format!("{}-{}-{}-{}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

/// File name of the persona key for a network.
pub fn persona_name(network: &str, mode: crate::PersonaMode) -> String {
    match mode {
        crate::PersonaMode::Separate => format!("persona-{network}"),
        crate::PersonaMode::Single => "persona-main".to_string(),
    }
}

pub fn check_passphrase(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSPHRASE_CHARS {
        bail!(
            "use at least {MIN_PASSPHRASE_CHARS} characters. Four or more random words work well"
        );
    }
    Ok(())
}

impl Keyring {
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        restrict_dir(dir);
        let state = if dir.join("vault.age").exists() {
            State::Locked
        } else {
            State::Plain
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            state: Mutex::new(state),
        })
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn protection(&self) -> Protection {
        match &*self.lock_state() {
            State::Plain => Protection::Unprotected,
            State::Locked => Protection::Locked,
            State::Unlocked { .. } => Protection::Unlocked,
        }
    }

    fn plain_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.key"))
    }

    fn sealed_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.key.age"))
    }

    fn secret_plain_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.secret"))
    }

    fn secret_sealed_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.secret.age"))
    }

    /// Read a stored text secret, if there is one.
    pub fn get_secret(&self, name: &str) -> Result<Option<SecretString>> {
        check_name(name)?;
        match &*self.lock_state() {
            State::Locked => Err(LockedError.into()),
            State::Plain => {
                let path = self.secret_plain_path(name);
                if !path.exists() {
                    return Ok(None);
                }
                let s = String::from_utf8(fs::read(&path)?).context("secret file is damaged")?;
                Ok(Some(SecretString::from(s)))
            }
            State::Unlocked { secrets, .. } => Ok(secrets.get(name).cloned()),
        }
    }

    /// Store (or with None, delete) a text secret. When keys are protected
    /// it is encrypted to the vault like every key.
    pub fn set_secret(&self, name: &str, value: Option<&SecretString>) -> Result<()> {
        check_name(name)?;
        let mut st = self.lock_state();
        match &mut *st {
            State::Locked => Err(LockedError.into()),
            State::Plain => {
                let path = self.secret_plain_path(name);
                if path.exists() {
                    shred(&path)?;
                }
                if let Some(v) = value {
                    write_private(&path, v.expose_secret().as_bytes())?;
                }
                Ok(())
            }
            State::Unlocked { vault, secrets, .. } => {
                let path = self.secret_sealed_path(name);
                match value {
                    Some(v) => {
                        write_atomic(
                            &path,
                            &encrypt_to(&vault.to_public(), v.expose_secret().as_bytes())?,
                        )?;
                        secrets.insert(name.to_string(), v.clone());
                    }
                    None => {
                        if path.exists() {
                            fs::remove_file(&path)?;
                        }
                        secrets.remove(name);
                    }
                }
                Ok(())
            }
        }
    }

    /// Get a key by name, creating it if it doesn't exist yet.
    pub fn get(&self, name: &str) -> Result<SigningKey> {
        check_name(name)?;
        let mut st = self.lock_state();
        match &mut *st {
            State::Locked => Err(LockedError.into()),
            State::Plain => load_or_create_plain(&self.plain_path(name)),
            State::Unlocked { vault, keys, .. } => {
                if let Some(k) = keys.get(name) {
                    return Ok(k.clone());
                }
                let path = self.sealed_path(name);
                let key = if path.exists() {
                    decrypt_key(vault, &path)?
                } else {
                    let key = SigningKey::from_bytes(&random32()?);
                    write_atomic(&path, &encrypt_to(&vault.to_public(), &key.to_bytes())?)?;
                    key
                };
                keys.insert(name.to_string(), key.clone());
                Ok(key)
            }
        }
    }

    /// Unlock with the passphrase. Every key is decrypted now, so a damaged
    /// key file shows up here rather than later.
    pub fn unlock(&self, passphrase: &str) -> Result<()> {
        let mut st = self.lock_state();
        if !matches!(*st, State::Locked) {
            return Ok(());
        }
        let vault = self.open_vault(passphrase)?;
        let mut keys = HashMap::new();
        for (name, path) in self.sealed_files()? {
            keys.insert(name, decrypt_key(&vault, &path)?);
        }
        let mut secrets = HashMap::new();
        for (name, path) in self.files_with_suffix(".secret.age")? {
            secrets.insert(name, decrypt_secret(&vault, &path)?);
        }
        *st = State::Unlocked {
            vault,
            keys,
            secrets,
        };
        Ok(())
    }

    /// Forget the decrypted keys. Does nothing if keys are unprotected.
    pub fn lock(&self) {
        let mut st = self.lock_state();
        if matches!(*st, State::Unlocked { .. }) {
            *st = State::Locked; // SigningKey zeroizes on drop
        }
    }

    /// Encrypt every plain key file and securely delete the originals.
    pub fn protect(&self, passphrase: &str) -> Result<()> {
        check_passphrase(passphrase)?;
        let mut st = self.lock_state();
        if !matches!(*st, State::Plain) {
            bail!("keys are already protected");
        }
        let vault = age::pq::Identity::generate();
        let recipient = vault.to_public();
        let mut keys = HashMap::new();
        let plain: Vec<(String, PathBuf)> = self.plain_files()?;
        // Write every encrypted copy first, then the vault, then delete the
        // plain files, so a crash part-way never loses a key.
        for (name, path) in &plain {
            let key = load_plain(path)?;
            write_atomic(
                &self.sealed_path(name),
                &encrypt_to(&recipient, &key.to_bytes())?,
            )?;
            keys.insert(name.clone(), key);
        }
        let plain_secrets = self.files_with_suffix(".secret")?;
        let mut secrets = HashMap::new();
        for (name, path) in &plain_secrets {
            let s = String::from_utf8(fs::read(path)?).context("secret file is damaged")?;
            write_atomic(
                &self.secret_sealed_path(name),
                &encrypt_to(&recipient, s.as_bytes())?,
            )?;
            secrets.insert(name.clone(), SecretString::from(s));
        }
        self.write_vault(&vault, passphrase)?;
        for (_, path) in plain.iter().chain(&plain_secrets) {
            shred(path)?;
        }
        *st = State::Unlocked {
            vault,
            keys,
            secrets,
        };
        Ok(())
    }

    /// Re-encrypt the vault with a new passphrase. Key files don't change.
    pub fn change_passphrase(&self, old: &str, new: &str) -> Result<()> {
        check_passphrase(new)?;
        let _st = self.lock_state();
        let vault = self.open_vault(old)?;
        self.write_vault(&vault, new)
    }

    /// Turn protection off: write plain key files and delete the vault.
    pub fn remove_protection(&self, passphrase: &str) -> Result<()> {
        let mut st = self.lock_state();
        if matches!(*st, State::Plain) {
            return Ok(());
        }
        let vault = self.open_vault(passphrase)?;
        let sealed = self.sealed_files()?;
        for (name, path) in &sealed {
            let key = decrypt_key(&vault, path)?;
            write_private(&self.plain_path(name), &key.to_bytes())?;
        }
        let sealed_secrets = self.files_with_suffix(".secret.age")?;
        for (name, path) in &sealed_secrets {
            let s = decrypt_secret(&vault, path)?;
            write_private(&self.secret_plain_path(name), s.expose_secret().as_bytes())?;
        }
        for (_, path) in sealed.iter().chain(&sealed_secrets) {
            fs::remove_file(path)?;
        }
        fs::remove_file(self.dir.join("vault.age"))?;
        let _ = fs::remove_file(self.dir.join("vault.pub"));
        *st = State::Plain;
        Ok(())
    }

    fn open_vault(&self, passphrase: &str) -> Result<age::pq::Identity> {
        let data = fs::read(self.dir.join("vault.age")).context("reading the key vault")?;
        let mut id = age::scrypt::Identity::new(SecretString::from(passphrase.to_string()));
        id.set_max_work_factor(24);
        let plain = age::decrypt(&id, &data).map_err(|e| match e {
            age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys => {
                anyhow!("wrong passphrase")
            }
            e => anyhow!("could not open the key vault: {e}"),
        })?;
        let s = String::from_utf8(plain).context("vault is damaged")?;
        s.trim()
            .parse()
            .map_err(|e| anyhow!("vault is damaged: {e}"))
    }

    fn write_vault(&self, vault: &age::pq::Identity, passphrase: &str) -> Result<()> {
        let r = age::scrypt::Recipient::new(SecretString::from(passphrase.to_string()));
        let secret = vault.to_string();
        let ct = age::encrypt(&r, secret.expose_secret().as_bytes())?;
        write_atomic(&self.dir.join("vault.age"), &ct)?;
        write_atomic(
            &self.dir.join("vault.pub"),
            vault.to_public().to_string().as_bytes(),
        )?;
        Ok(())
    }

    fn files_with_suffix(&self, suffix: &str) -> Result<Vec<(String, PathBuf)>> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir)? {
            let p = e?.path();
            let Some(f) = p.file_name().and_then(|f| f.to_str()) else {
                continue;
            };
            if let Some(name) = f.strip_suffix(suffix)
                && !name.is_empty()
                && !name.contains('.')
            {
                out.push((name.to_string(), p.clone()));
            }
        }
        out.sort();
        Ok(out)
    }

    fn plain_files(&self) -> Result<Vec<(String, PathBuf)>> {
        self.files_with_suffix(".key")
    }

    fn sealed_files(&self) -> Result<Vec<(String, PathBuf)>> {
        self.files_with_suffix(".key.age")
    }
}

fn random32() -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow!("no system randomness: {e}"))?;
    Ok(b)
}

fn encrypt_to(r: &age::pq::Recipient, data: &[u8]) -> Result<Vec<u8>> {
    Ok(age::encrypt(r, data)?)
}

fn decrypt_key(vault: &age::pq::Identity, path: &Path) -> Result<SigningKey> {
    let data = fs::read(path)?;
    let mut plain = age::decrypt(vault, &data)
        .with_context(|| format!("could not decrypt {}", path.display()))?;
    let arr: Result<[u8; 32], _> = plain.as_slice().try_into();
    let key = arr.map(|a| SigningKey::from_bytes(&a));
    zeroize_vec(&mut plain);
    key.map_err(|_| anyhow!("{} is damaged", path.display()))
}

fn decrypt_secret(vault: &age::pq::Identity, path: &Path) -> Result<SecretString> {
    let data = fs::read(path)?;
    let plain = age::decrypt(vault, &data)
        .with_context(|| format!("could not decrypt {}", path.display()))?;
    let s = String::from_utf8(plain).map_err(|e| {
        let mut b = e.into_bytes();
        zeroize_vec(&mut b);
        anyhow!("{} is damaged", path.display())
    })?;
    Ok(SecretString::from(s))
}

fn check_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("invalid key name");
    }
    Ok(())
}

fn zeroize_vec(v: &mut [u8]) {
    for b in v.iter_mut() {
        // Volatile write so the compiler can't skip it.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

fn load_plain(path: &Path) -> Result<SigningKey> {
    let bytes = fs::read(path).context("reading key")?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .ok()
        .context("key file is corrupt")?;
    Ok(SigningKey::from_bytes(&arr))
}

fn load_or_create_plain(path: &Path) -> Result<SigningKey> {
    if path.exists() {
        return load_plain(path);
    }
    let seed = random32()?;
    write_private(path, &seed)?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Overwrite a file with zeros, then delete it. On SSDs and copy-on-write
/// file systems the old blocks may survive; the safety guide says so.
fn shred(path: &Path) -> Result<()> {
    let len = fs::metadata(path)?.len() as usize;
    {
        let mut f = fs::OpenOptions::new().write(true).open(path)?;
        f.write_all(&vec![0u8; len])?;
        f.sync_all()?;
    }
    fs::remove_file(path)?;
    Ok(())
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp{}", uuid::Uuid::new_v4().simple()));
    write_private(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn restrict_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) {}
