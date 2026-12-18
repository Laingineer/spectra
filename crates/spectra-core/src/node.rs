//! `Spectra` ties the store, catalog and key together into the operations the
//! UI (and later the network layer) uses.

use crate::catalog::{Board, Catalog, HistoryEntry, ImageRecord, parse_tags};
use crate::manifest::{BoardManifest, MANIFEST_VERSION, ManifestBody, ManifestItem};
use crate::settings::Settings;
use crate::share::{MessageRecord, MessageState, PeerRecord, Share, Trust};
use crate::store::{BlobStore, Kind, is_valid_hash};
use crate::{crypto, identity, now_secs, preview, strip};
use anyhow::{Context, Result, bail};
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// Largest image accepted on import.
pub const MAX_IMAGE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportOutcome {
    Added(String),
    AlreadyHad(String),
}

impl ImportOutcome {
    pub fn hash(&self) -> &str {
        match self {
            ImportOutcome::Added(h) | ImportOutcome::AlreadyHad(h) => h,
        }
    }
}

/// What the settings page shows about a persona's age key.
pub struct AgeKeyInfo {
    pub recipient: String,
    /// True if the user brought their own key.
    pub own: bool,
    pub post_quantum: bool,
    /// Older keys kept to read earlier messages.
    pub retired: usize,
}

/// Which page of the feed to show, and how.
#[derive(Clone, Debug, Default)]
pub struct FeedViewQuery {
    pub following: bool,
    pub q: String,
    pub sort: crate::rank::Sort,
    pub seed: u64,
    pub limit: usize,
    pub offset: usize,
}

/// A page of the feed.
pub struct FeedView {
    pub items: Vec<(crate::FeedItem, crate::rank::Reason)>,
    /// More pins follow this page.
    pub more: bool,
    /// Pins matching the filter, in any order.
    pub matching: usize,
    /// For Relevance: what it was based on.
    pub taste: Option<crate::rank::Taste>,
}

fn plain(order: Vec<usize>) -> Vec<crate::rank::Placed> {
    order
        .into_iter()
        .map(|index| crate::rank::Placed {
            index,
            reason: crate::rank::Reason::None,
        })
        .collect()
}

pub struct Spectra {
    root: PathBuf,
    store: BlobStore,
    catalog: Mutex<Catalog>,
    keys: identity::Keyring,
    /// Boards whose new versions are held back while many images go in
    /// (see [`Spectra::hold_board`]): board id to (holders, changed).
    held: Mutex<std::collections::HashMap<String, (usize, bool)>>,
}

/// While alive, changes to a board are not recorded as new versions one by
/// one; one version is recorded when the last hold ends. See
/// [`Spectra::hold_board`].
pub struct BoardHold<'a> {
    node: &'a Spectra,
    board: String,
}

impl BoardHold<'_> {
    /// Record a version now if the board changed, and keep holding.
    pub fn flush(&self) -> Result<()> {
        let changed = {
            let mut held = self.node.held.lock().unwrap_or_else(|e| e.into_inner());
            match held.get_mut(&self.board) {
                Some(e) => std::mem::take(&mut e.1),
                None => false,
            }
        };
        if changed {
            self.node.commit_board_now(&self.board)?;
        }
        Ok(())
    }
}

impl Drop for BoardHold<'_> {
    fn drop(&mut self) {
        let changed = {
            let mut held = self.node.held.lock().unwrap_or_else(|e| e.into_inner());
            match held.get_mut(&self.board) {
                Some(e) if e.0 > 1 => {
                    e.0 -= 1;
                    false
                }
                Some(_) => held.remove(&self.board).is_some_and(|e| e.1),
                None => false,
            }
        };
        if changed && let Err(e) = self.node.commit_board_now(&self.board) {
            // The images are saved either way; the next change to the
            // board records a version that includes them.
            eprintln!("recording board {}: {e:#}", self.board);
        }
    }
}

impl Spectra {
    pub fn open(root: &Path) -> Result<Self> {
        std::fs::create_dir_all(root)
            .with_context(|| format!("creating data dir {}", root.display()))?;
        let store = BlobStore::open(root)?;
        let catalog = Catalog::open(&root.join("catalog.sqlite"))?;
        let keys = identity::Keyring::open(&root.join("identity"))?;
        // Backfill placeholders for images saved by older versions.
        let mut catalog = catalog;
        for (hash, preview_hash) in catalog.missing_placeholders()? {
            let ph = store
                .get(Kind::Preview, &preview_hash)
                .ok()
                .flatten()
                .and_then(|b| preview::placeholder_from_bytes(&b).ok())
                .unwrap_or_default();
            catalog.set_placeholder(&hash, &ph)?;
        }
        Ok(Self {
            root: root.to_path_buf(),
            store,
            catalog: Mutex::new(catalog),
            keys,
            held: Mutex::new(Default::default()),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.root
    }

    fn db(&self) -> MutexGuard<'_, Catalog> {
        self.catalog.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn store(&self) -> &BlobStore {
        &self.store
    }

    // ---------- settings ----------

    pub fn settings(&self) -> Result<Settings> {
        self.db().settings()
    }

    pub fn save_settings(&self, s: &Settings) -> Result<()> {
        self.db().save_settings(s)
    }

    // ---------- Discover feed, follows, NSFW list ----------

    /// Put an image on the NSFW list if one of its tags says so.
    fn auto_nsfw(&self, hash: &str, tags: &[String]) -> Result<()> {
        if crate::feed::has_nsfw_tag(tags, &self.settings()?.nsfw_tags) {
            self.db().nsfw_add(hash, "tag", now_secs())?;
        }
        Ok(())
    }

    /// Record what a peer shares publicly. Pins tagged NSFW go on the
    /// local NSFW list. Returns how many pins are new.
    pub fn sync_feed(&self, persona: &str, items: &[crate::FeedItem]) -> Result<usize> {
        for i in items {
            self.auto_nsfw(&i.hash, &i.tags)?;
        }
        self.db().sync_feed(persona, items, now_secs())
    }

    pub fn feed(
        &self,
        following: bool,
        q: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<crate::FeedItem>> {
        self.db().feed(following, q, limit, offset)
    }

    /// One page of the cached feed in the chosen order. `seed` picks the
    /// arrangement for Mixed (and breaks ties elsewhere); `demote` lists
    /// pins to put last in Mixed.
    pub fn feed_view(
        &self,
        v: &FeedViewQuery,
        demote: &std::collections::HashSet<String>,
    ) -> Result<FeedView> {
        use crate::rank;
        let db = self.db();
        let keys = db.feed_keys(v.following, &v.q)?;
        let matching = keys.len();
        let (placed, taste) = match v.sort {
            rank::Sort::Newest => (plain(rank::newest(&keys)), None),
            rank::Sort::Oldest => (plain(rank::oldest(&keys)), None),
            rank::Sort::Mixed => (plain(rank::mixed(&keys, v.seed, demote)), None),
            rank::Sort::Relevance => {
                let mine = db.tag_counts(u32::MAX)?;
                let saved = db.library_hashes()?;
                let (p, t) = rank::relevance(&keys, &mine, &saved, v.seed);
                (p, Some(t))
            }
        };
        let ranked = placed.len();
        let page: Vec<&rank::Placed> = placed.iter().skip(v.offset).take(v.limit).collect();
        let ids: Vec<i64> = page.iter().map(|p| keys[p.index].rowid).collect();
        let rows = db.feed_rows(&ids)?;
        let mut items = Vec::with_capacity(rows.len());
        let mut reasons: std::collections::HashMap<i64, rank::Reason> = page
            .iter()
            .map(|p| (keys[p.index].rowid, p.reason.clone()))
            .collect();
        for (id, item) in ids.iter().zip(rows) {
            items.push((item, reasons.remove(id).unwrap_or(rank::Reason::None)));
        }
        Ok(FeedView {
            items,
            more: v.offset + v.limit < ranked,
            matching,
            taste,
        })
    }

    pub fn feed_count(&self) -> Result<usize> {
        self.db().feed_count()
    }

    pub fn feed_source(&self, persona: &str) -> Result<Option<crate::feed::FeedSource>> {
        self.db().feed_source(persona)
    }

    pub fn set_feed_source(&self, persona: &str, s: &crate::feed::FeedSource) -> Result<()> {
        self.db().set_feed_source(persona, s)
    }

    pub fn set_follow(&self, persona: &str, on: bool) -> Result<()> {
        self.db().set_follow(persona, on, now_secs())
    }

    pub fn follows(&self) -> Result<Vec<String>> {
        self.db().follows()
    }

    pub fn set_nsfw(&self, hash: &str, on: bool) -> Result<()> {
        if !is_valid_hash(hash) {
            bail!("not an image hash");
        }
        let mut db = self.db();
        if on {
            db.nsfw_add(hash, "manual", now_secs())
        } else {
            db.nsfw_remove(hash, now_secs())
        }
    }

    pub fn is_nsfw(&self, hash: &str) -> Result<bool> {
        self.db().is_nsfw(hash)
    }

    pub fn nsfw_list(&self) -> Result<Vec<(String, String, i64)>> {
        self.db().nsfw_list()
    }

    // ---------- images ----------

    /// Import an image: verify it is a real image, strip metadata, hash,
    /// store, make a preview and index it. Optionally pin it to a board.
    pub fn import(
        &self,
        bytes: &[u8],
        original_name: &str,
        tags: &str,
        board: Option<&str>,
    ) -> Result<ImportOutcome> {
        if bytes.len() > MAX_IMAGE_BYTES {
            bail!("image is larger than {} MB", MAX_IMAGE_BYTES / 1024 / 1024);
        }
        let format =
            strip::detect(bytes).context("not a supported image (JPEG, PNG, GIF or WebP)")?;
        let settings = self.settings()?;
        let (data, stripped) = if settings.strip_metadata && format != strip::Format::Gif {
            (strip::strip_metadata(bytes, format)?, true)
        } else {
            (bytes.to_vec(), false)
        };
        let pv = preview::make_preview(&data).context("could not decode image")?;
        let hash = self.store.put(Kind::Blob, &data)?;
        let preview_hash = self.store.put(Kind::Preview, &pv.jpeg)?;

        // Keep only the base name, never a client-supplied path.
        let name = Path::new(original_name)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let title = Path::new(&name)
            .file_stem()
            .map(|s| s.to_string_lossy().replace(['_', '-'], " "))
            .unwrap_or_default();

        let rec = ImageRecord {
            hash: hash.clone(),
            preview: preview_hash,
            mime: format.mime().into(),
            width: pv.width,
            height: pv.height,
            size: data.len() as u64,
            title,
            note: String::new(),
            original_name: name,
            added_at: now_secs(),
            stripped,
            placeholder: pv.placeholder,
            share: Share::Private,
            source: None,
            tags: parse_tags(tags),
        };
        let added = self.db().insert_image(&rec)?;
        if added {
            // New uploads and imports wait for the user to give them a
            // title, description and tags (see the review page).
            self.db().queue_review(&hash, now_secs())?;
        }
        self.auto_nsfw(&hash, &rec.tags)?;
        if let Some(b) = board.filter(|b| !b.is_empty()) {
            self.add_to_board(b, &hash)?;
        }
        Ok(if added {
            ImportOutcome::Added(hash)
        } else {
            ImportOutcome::AlreadyHad(hash)
        })
    }

    pub fn image(&self, hash: &str) -> Result<Option<ImageRecord>> {
        if !is_valid_hash(hash) {
            return Ok(None);
        }
        self.db().get_image(hash)
    }

    pub fn images(&self, query: Option<&str>, limit: u32, offset: u32) -> Result<Vec<ImageRecord>> {
        self.db().list_images(query, limit, offset)
    }

    pub fn image_count(&self) -> Result<u64> {
        self.db().image_count()
    }

    pub fn tag_counts(&self, limit: u32) -> Result<Vec<(String, u32)>> {
        self.db().tag_counts(limit)
    }

    pub fn update_image(&self, hash: &str, title: &str, note: &str, tags: &str) -> Result<()> {
        let boards = {
            let mut db = self.db();
            if db.get_image(hash)?.is_none() {
                bail!("no such image");
            }
            db.set_image_meta(hash, title.trim(), note.trim(), &parse_tags(tags))?;
            db.boards_containing(hash)?
        };
        self.auto_nsfw(hash, &parse_tags(tags))?;
        // Tags and notes are part of each board's manifest, so record new versions.
        for b in boards {
            self.commit_board(&b)?;
        }
        Ok(())
    }

    /// Delete an image everywhere. Old board versions keep its hash, like Git
    /// history, but the bytes are removed from this node.
    pub fn delete_image(&self, hash: &str) -> Result<()> {
        let Some(img) = self.image(hash)? else {
            bail!("no such image")
        };
        let boards = self.db().boards_containing(hash)?;
        for b in &boards {
            self.db().remove_from_board(b, hash)?;
            self.commit_board(b)?;
        }
        self.db().delete_image(hash)?;
        self.store.remove(Kind::Blob, &img.hash)?;
        self.store.remove(Kind::Preview, &img.preview)?;
        Ok(())
    }

    // ---------- boards ----------

    pub fn create_board(&self, title: &str, description: &str) -> Result<String> {
        let title = title.trim();
        if title.is_empty() {
            bail!("a board needs a title");
        }
        let id = uuid::Uuid::new_v4().to_string();
        self.db()
            .create_board(&id, title, description.trim(), now_secs())?;
        self.commit_board(&id)?;
        Ok(id)
    }

    pub fn update_board(&self, id: &str, title: &str, description: &str) -> Result<()> {
        if title.trim().is_empty() {
            bail!("a board needs a title");
        }
        self.db()
            .update_board(id, title.trim(), description.trim())?;
        self.commit_board(id)?;
        Ok(())
    }

    pub fn delete_board(&self, id: &str) -> Result<()> {
        let history = self.db().history(id)?;
        self.db().delete_board(id)?;
        for h in history {
            self.store.remove(Kind::Manifest, &h.manifest)?;
        }
        Ok(())
    }

    pub fn boards(&self) -> Result<Vec<Board>> {
        self.db().boards()
    }

    pub fn board(&self, id: &str) -> Result<Option<Board>> {
        self.db().board(id)
    }

    pub fn board_images(&self, id: &str) -> Result<Vec<ImageRecord>> {
        self.db().board_images(id)
    }

    pub fn boards_containing(&self, image: &str) -> Result<Vec<String>> {
        self.db().boards_containing(image)
    }

    /// Move every image of `sources` onto `target` and delete the source
    /// boards. The target keeps its title and sharing setting. Returns how
    /// many images were new to the target.
    pub fn merge_boards(&self, target: &str, sources: &[String]) -> Result<usize> {
        let sources: Vec<&String> = sources.iter().filter(|s| s.as_str() != target).collect();
        if sources.is_empty() {
            bail!("pick at least one other board to merge in");
        }
        let added = {
            let mut db = self.db();
            if db.board(target)?.is_none() {
                bail!("no such board");
            }
            for s in &sources {
                if db.board(s)?.is_none() {
                    bail!("no such board");
                }
            }
            let now = now_secs();
            let mut added = 0;
            for s in &sources {
                for img in db.board_images(s)? {
                    if db.add_to_board(target, &img.hash, now)? {
                        added += 1;
                    }
                }
            }
            added
        };
        if added > 0 {
            self.commit_board(target)?;
        }
        for s in sources {
            self.delete_board(s)?;
        }
        Ok(added)
    }

    pub fn add_to_board(&self, board: &str, image: &str) -> Result<()> {
        let changed = {
            let mut db = self.db();
            if db.board(board)?.is_none() {
                bail!("no such board");
            }
            if db.get_image(image)?.is_none() {
                bail!("no such image");
            }
            db.add_to_board(board, image, now_secs())?
        };
        if changed {
            self.commit_board(board)?;
        }
        Ok(())
    }

    pub fn remove_from_board(&self, board: &str, image: &str) -> Result<()> {
        if self.db().remove_from_board(board, image)? {
            self.commit_board(board)?;
        }
        Ok(())
    }

    pub fn history(&self, board: &str) -> Result<Vec<HistoryEntry>> {
        self.db().history(board)
    }

    pub fn manifest(&self, hash: &str) -> Result<Option<BoardManifest>> {
        match self.store.get(Kind::Manifest, hash)? {
            Some(b) => Ok(Some(BoardManifest::decode(&b)?)),
            None => Ok(None),
        }
    }

    /// Build the signed manifest for a board's current state, chained onto
    /// `parent`. Returns None if the parent already describes this state.
    fn build_manifest(
        &self,
        id: &str,
        key: &SigningKey,
        parent: Option<String>,
    ) -> Result<Option<BoardManifest>> {
        let settings = self.settings()?;
        let (board, items) = {
            let db = self.db();
            let Some(board) = db.board(id)? else {
                bail!("no such board")
            };
            (board, db.board_images(id)?)
        };
        let items: Vec<ManifestItem> = items
            .into_iter()
            .map(|i| ManifestItem {
                image: i.hash,
                title: i.title,
                placeholder: i.placeholder,
                preview: i.preview,
                size: i.size,
                mime: i.mime,
                width: i.width,
                height: i.height,
                tags: i.tags,
                note: i.note,
            })
            .collect();

        if let Some(head) = &parent
            && let Some(prev) = self.manifest(head).ok().flatten()
            && prev.body.title == board.title
            && prev.body.description == board.description
            && prev.body.items == items
        {
            return Ok(None);
        }

        let body = ManifestBody {
            version: MANIFEST_VERSION,
            board_id: board.id.clone(),
            parent,
            author: key.verifying_key().to_bytes(),
            created_at: settings.timestamp_precision.apply(now_secs()),
            title: board.title.clone(),
            description: board.description.clone(),
            items,
        };
        Ok(Some(BoardManifest::sign(body, key)?))
    }

    /// Record the board's current state in its local history (signed with
    /// the local key, never shared). Does nothing if nothing changed.
    /// Hold back new versions of a board while adding many images to it.
    /// Each change otherwise records a whole new signed manifest, which for
    /// a big board is slow and fills the disk with near-identical versions.
    pub fn hold_board(&self, id: &str) -> BoardHold<'_> {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(id.to_string())
            .or_insert((0, false))
            .0 += 1;
        BoardHold {
            node: self,
            board: id.to_string(),
        }
    }

    fn commit_board(&self, id: &str) -> Result<Option<String>> {
        if let Some(e) = self
            .held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(id)
        {
            e.1 = true;
            return Ok(None);
        }
        self.commit_board_now(id)
    }

    fn commit_board_now(&self, id: &str) -> Result<Option<String>> {
        let head = self.db().board(id)?.and_then(|b| b.head);
        let local = self.keys.get("local")?;
        let Some(manifest) = self.build_manifest(id, &local, head)? else {
            return Ok(None);
        };
        let hash = self.store.put(Kind::Manifest, &manifest.encode()?)?;
        self.db().record_commit(
            id,
            &hash,
            manifest.body.created_at,
            manifest.body.items.len() as u32,
        )?;
        Ok(Some(hash))
    }

    /// The manifest a network persona publishes for a shared board. Each
    /// persona keeps its own chain, so personas can't be linked through a
    /// shared history. Re-signed only when the board changed.
    pub fn publish_board(&self, id: &str, persona: &SigningKey) -> Result<String> {
        let pk = hex::encode(persona.verifying_key().to_bytes());
        let parent = self.db().published_head(id, &pk)?;
        match self.build_manifest(id, persona, parent.clone())? {
            Some(manifest) => {
                let hash = self.store.put(Kind::Manifest, &manifest.encode()?)?;
                self.db().set_published_head(id, &pk, &hash)?;
                Ok(hash)
            }
            None => parent.context("unchanged board without a published head"),
        }
    }

    // ---------- personas, sharing, peers ----------

    pub fn persona(&self, network: &str) -> Result<SigningKey> {
        self.keys.get(&identity::persona_name(
            network,
            self.settings()?.persona_mode,
        ))
    }

    /// This persona's I2P destination: (public, private), base64. The private
    /// part is kept with the other secrets, so the passphrase protects it.
    pub fn i2p_destination(&self, network: &str) -> Result<Option<(String, String)>> {
        use age::secrecy::ExposeSecret;
        let name = self.i2p_key_name(network)?;
        Ok(self.keys.get_secret(&name)?.and_then(|s| {
            let (p, k) = s.expose_secret().split_once('\n')?;
            Some((p.to_string(), k.trim().to_string()))
        }))
    }

    pub fn set_i2p_destination(&self, network: &str, public: &str, private: &str) -> Result<()> {
        let name = self.i2p_key_name(network)?;
        let v = age::secrecy::SecretString::from(format!("{public}\n{private}"));
        self.keys.set_secret(&name, Some(&v))
    }

    fn i2p_key_name(&self, network: &str) -> Result<String> {
        Ok(format!(
            "i2p-{}",
            identity::persona_name(network, self.settings()?.persona_mode)
        ))
    }

    // ---------- key protection ----------

    pub fn protection(&self) -> identity::Protection {
        self.keys.protection()
    }

    pub fn is_locked(&self) -> bool {
        self.keys.protection() == identity::Protection::Locked
    }

    pub fn unlock(&self, passphrase: &str) -> Result<()> {
        self.keys.unlock(passphrase)
    }

    pub fn lock(&self) {
        self.keys.lock()
    }

    pub fn protect_keys(&self, passphrase: &str) -> Result<()> {
        // Make sure the local key exists so it gets protected too.
        self.keys.get("local")?;
        self.keys.protect(passphrase)
    }

    pub fn change_passphrase(&self, old: &str, new: &str) -> Result<()> {
        self.keys.change_passphrase(old, new)
    }

    pub fn remove_key_protection(&self, passphrase: &str) -> Result<()> {
        self.keys.remove_protection(passphrase)
    }

    // ---------- age keys ----------

    fn age_key_name(&self, network: &str) -> Result<String> {
        Ok(format!(
            "age-{}",
            identity::persona_name(network, self.settings()?.persona_mode)
        ))
    }

    fn age_keys(&self, network: &str) -> Result<crypto::AgeKeys> {
        match self.keys.get_secret(&self.age_key_name(network)?)? {
            Some(s) => crypto::AgeKeys::decode(&s),
            None => Ok(crypto::AgeKeys::default()),
        }
    }

    fn save_age_keys(&self, network: &str, keys: &crypto::AgeKeys) -> Result<()> {
        let name = self.age_key_name(network)?;
        if keys.is_empty() {
            self.keys.set_secret(&name, None)
        } else {
            self.keys.set_secret(&name, Some(&keys.encode()))
        }
    }

    /// The age identity messages to this persona are encrypted to: the
    /// user's own key if they brought one, otherwise the derived key.
    pub fn age_identity(&self, network: &str) -> Result<crypto::AgeIdentity> {
        match self.age_keys(network)?.current {
            Some(k) => Ok(k),
            None => crypto::derived_identity(&self.persona(network)?),
        }
    }

    /// Public age recipient that peers encrypt messages to.
    pub fn age_recipient(&self, network: &str) -> Result<String> {
        Ok(self.age_identity(network)?.recipient())
    }

    /// Every identity that may open an old message: current, retired, and
    /// the derived key.
    fn age_identities(&self, network: &str) -> Result<Vec<crypto::AgeIdentity>> {
        let keys = self.age_keys(network)?;
        let mut ids: Vec<_> = keys.current.into_iter().chain(keys.retired).collect();
        ids.push(crypto::derived_identity(&self.persona(network)?)?);
        Ok(ids)
    }

    pub fn age_key_info(&self, network: &str) -> Result<AgeKeyInfo> {
        let keys = self.age_keys(network)?;
        let current = self.age_identity(network)?;
        Ok(AgeKeyInfo {
            recipient: current.recipient(),
            own: keys.current.is_some(),
            post_quantum: current.is_post_quantum(),
            retired: keys.retired.len(),
        })
    }

    /// Use the user's own age key from now on. The previous own key (if
    /// any) is kept to read older messages. Peers learn the new public key
    /// the next time they connect.
    pub fn use_own_age_key(&self, network: &str, text: &str) -> Result<crypto::AgeIdentity> {
        let id = crypto::AgeIdentity::parse(text)?;
        let derived = crypto::derived_identity(&self.persona(network)?)?;
        if id.recipient() == derived.recipient() {
            bail!("that is the key Spectra made for you, so nothing changes");
        }
        let mut keys = self.age_keys(network)?;
        keys.switch_to(Some(id.clone()));
        self.save_age_keys(network, &keys)?;
        Ok(id)
    }

    /// Go back to the key Spectra derives from the persona.
    pub fn use_derived_age_key(&self, network: &str) -> Result<()> {
        let mut keys = self.age_keys(network)?;
        keys.switch_to(None);
        self.save_age_keys(network, &keys)
    }

    /// Delete retired keys. Messages only they could open become unreadable.
    pub fn forget_retired_age_keys(&self, network: &str) -> Result<()> {
        let mut keys = self.age_keys(network)?;
        keys.retired.clear();
        self.save_age_keys(network, &keys)
    }

    pub fn set_image_share(&self, hash: &str, share: Share) -> Result<()> {
        self.db().set_image_share(hash, share)
    }

    pub fn set_board_share(&self, id: &str, share: Share) -> Result<()> {
        self.db().set_board_share(id, share)
    }

    pub fn shared_boards(&self, trust: Trust) -> Result<Vec<Board>> {
        self.db().shared_boards(trust)
    }

    pub fn shared_loose_images(&self, trust: Trust) -> Result<Vec<ImageRecord>> {
        self.db().shared_loose_images(trust)
    }

    pub fn image_visible(&self, hash: &str, trust: Trust) -> Result<bool> {
        self.db().image_visible(hash, trust)
    }

    pub fn preview_visible(&self, preview: &str, trust: Trust) -> Result<bool> {
        self.db().preview_visible(preview, trust)
    }

    pub fn published_manifest_visible(
        &self,
        manifest: &str,
        persona: &str,
        trust: Trust,
    ) -> Result<bool> {
        self.db()
            .published_manifest_visible(manifest, persona, trust)
    }

    pub fn peers(&self) -> Result<Vec<PeerRecord>> {
        self.db().peers()
    }

    pub fn peer(&self, persona: &str) -> Result<Option<PeerRecord>> {
        self.db().peer(persona)
    }

    pub fn upsert_peer(&self, p: &PeerRecord) -> Result<()> {
        self.db().upsert_peer(p)
    }

    pub fn set_peer_trust(&self, persona: &str, trust: Trust) -> Result<()> {
        self.db().set_peer_trust(persona, trust)
    }

    pub fn set_peer_introducer(&self, persona: &str, by: &str) -> Result<()> {
        self.db().set_peer_introducer(persona, by)
    }

    pub fn peer_introducer(&self, persona: &str) -> Result<Option<String>> {
        self.db().peer_introducer(persona)
    }

    pub fn set_peer_nickname(&self, persona: &str, nickname: &str) -> Result<()> {
        self.db().set_peer_nickname(persona, nickname.trim())
    }

    pub fn peer_seen(&self, persona: &str, announce_ok: Option<bool>) -> Result<()> {
        self.db().peer_seen(persona, now_secs(), announce_ok)
    }

    pub fn peer_failed(&self, persona: &str, error: &str) -> Result<()> {
        self.db().peer_failed(persona, error)
    }

    pub fn delete_peer(&self, persona: &str) -> Result<()> {
        let mut db = self.db();
        db.forget_feed(persona)?;
        db.set_follow(persona, false, 0)?;
        db.set_nsfw_subscription(persona, false, 0)?;
        db.delete_peer(persona)
    }

    // ---------- address books and NSFW subscriptions (discovery.rs) ----------

    pub fn address_books(&self) -> Result<Vec<crate::AddressBook>> {
        self.db().address_books()
    }

    pub fn add_address_book(&self, url: &str) -> Result<bool> {
        self.db().add_address_book(url, now_secs())
    }

    pub fn remove_address_book(&self, url: &str) -> Result<()> {
        self.db().remove_address_book(url)
    }

    pub fn address_book_fetched(&self, url: &str, result: Result<(u32, u32), &str>) -> Result<()> {
        self.db().address_book_fetched(url, now_secs(), result)
    }

    pub fn probe(&self, b32: &str) -> Result<Option<crate::discovery::Probe>> {
        self.db().probe(b32)
    }

    pub fn record_probe(&self, p: &crate::discovery::Probe) -> Result<()> {
        self.db().record_probe(p)
    }

    pub fn nsfw_subscriptions(&self) -> Result<Vec<crate::NsfwSubscription>> {
        self.db().nsfw_subscriptions()
    }

    pub fn nsfw_subscription(&self, persona: &str) -> Result<Option<crate::NsfwSubscription>> {
        self.db().nsfw_subscription(persona)
    }

    pub fn set_nsfw_subscription(&self, persona: &str, on: bool) -> Result<()> {
        self.db().set_nsfw_subscription(persona, on, now_secs())
    }

    pub fn nsfw_subscription_fetched(
        &self,
        persona: &str,
        result: Result<&[String], &str>,
    ) -> Result<()> {
        self.db()
            .nsfw_subscription_fetched(persona, now_secs(), result)
    }

    /// The hashes this node publishes as its NSFW list: the user's own
    /// marks (by hand or by tag), never entries from other people's lists,
    /// and only for images that are public anyway. Images in this library
    /// count only if they are shared publicly; images seen elsewhere only
    /// if they reached us as public pins. Private and friends-only images
    /// stay out, because sharing them took trust.
    pub fn own_nsfw_hashes(&self) -> Result<Vec<String>> {
        let db = self.db();
        let mut v = Vec::new();
        for (h, src, _) in db.nsfw_list()? {
            if src != "manual" && src != "tag" {
                continue;
            }
            let public = if db.get_image(&h)?.is_some() {
                db.image_visible(&h, crate::Trust::Stranger)?
            } else {
                db.seen_publicly_in_feed(&h)?
            };
            if public {
                v.push(h);
            }
        }
        v.sort();
        Ok(v)
    }

    pub fn set_peer_age_recipient(&self, persona: &str, recipient: &str) -> Result<()> {
        crypto::parse_recipient(recipient)?;
        self.db().set_peer_age_recipient(persona, recipient)
    }

    // ---------- messages ----------

    /// Encrypt a message to a peer and queue it for delivery.
    pub fn send_message(&self, network: &str, peer: &str, text: &str) -> Result<i64> {
        let text = text.trim();
        if text.is_empty() {
            bail!("the message is empty");
        }
        let p = self.peer(peer)?.context("unknown peer")?;
        if p.age_recipient.is_empty() {
            bail!(
                "you haven't connected to this peer yet, so its encryption key is unknown. Press Check on the Peers page first"
            );
        }
        let pk: [u8; 32] = hex::decode(peer)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad persona"))?;
        let sealed = crypto::seal(
            &self.persona(network)?,
            &self.age_identity(network)?,
            &pk,
            &p.age_recipient,
            text.as_bytes(),
        )?;
        self.db().add_message(&MessageRecord {
            id: 0,
            peer: peer.into(),
            outgoing: true,
            ciphertext: sealed.ciphertext,
            signature: sealed.signature.to_vec(),
            self_copy: sealed.self_copy,
            created_at: now_secs(),
            state: MessageState::Queued,
            read: true,
            last_error: String::new(),
        })
    }

    /// Store a message a peer delivered, after checking its signature.
    pub fn receive_message(
        &self,
        network: &str,
        from: &str,
        ciphertext: &[u8],
        signature: &[u8],
    ) -> Result<i64> {
        if ciphertext.len() > crypto::MAX_MESSAGE_BYTES * 2 + 8192 {
            bail!("message too large");
        }
        let sender: [u8; 32] = hex::decode(from)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad persona"))?;
        let me = self.persona(network)?.verifying_key().to_bytes();
        crypto::verify(&sender, &me, ciphertext, signature)?;
        self.db().add_message(&MessageRecord {
            id: 0,
            peer: from.into(),
            outgoing: false,
            ciphertext: ciphertext.to_vec(),
            signature: signature.to_vec(),
            self_copy: Vec::new(),
            created_at: now_secs(),
            state: MessageState::Received,
            read: false,
            last_error: String::new(),
        })
    }

    /// Decrypt a conversation for display. Undecryptable messages come back
    /// as errors instead of failing the whole page.
    pub fn conversation(
        &self,
        network: &str,
        peer: &str,
        limit: u32,
    ) -> Result<Vec<(MessageRecord, Result<String>)>> {
        let ids = self.age_identities(network)?;
        let me = self.persona(network)?.verifying_key().to_bytes();
        let them: [u8; 32] = hex::decode(peer)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad persona"))?;
        let msgs = self.db().messages_with(peer, limit)?;
        Ok(msgs
            .into_iter()
            .map(|m| {
                let (from, to) = if m.outgoing { (me, them) } else { (them, me) };
                let readable = if m.self_copy.is_empty() {
                    &m.ciphertext
                } else {
                    &m.self_copy
                };
                let text = crypto::open(&ids, &from, &to, &m.ciphertext, &m.signature, readable)
                    .and_then(|b| String::from_utf8(b).map_err(Into::into));
                (m, text)
            })
            .collect())
    }

    pub fn queued_messages(&self) -> Result<Vec<MessageRecord>> {
        self.db().queued_messages()
    }

    pub fn set_message_state(&self, id: i64, state: MessageState, error: &str) -> Result<()> {
        self.db().set_message_state(id, state, error)
    }

    pub fn mark_read(&self, peer: &str) -> Result<()> {
        self.db().mark_read(peer)
    }

    pub fn conversations(&self) -> Result<Vec<(String, i64, u32)>> {
        self.db().conversations()
    }

    pub fn announceable_peers(&self, network: &str, limit: u32) -> Result<Vec<PeerRecord>> {
        self.db()
            .announceable_peers(network, now_secs() - 7 * 86_400, limit)
    }

    /// Store bytes downloaded from a peer. The caller has already verified
    /// them; the hash is checked again here before anything is written.
    pub fn import_from_peer(
        &self,
        bytes: &[u8],
        expected_hash: &str,
        title: &str,
        tags: &[String],
        source_persona: &str,
    ) -> Result<ImportOutcome> {
        if crate::sha256_hex(bytes) != expected_hash {
            bail!("downloaded file does not match its SHA-256");
        }
        if let Some(existing) = self.image(expected_hash)? {
            return Ok(ImportOutcome::AlreadyHad(existing.hash));
        }
        let format =
            strip::detect(bytes).context("peer sent something that is not a supported image")?;
        // Keep the bytes exactly as sent so the hash still matches the peer's
        // board, but record whether they carry metadata.
        let clean = format != strip::Format::Gif
            && strip::strip_metadata(bytes, format)
                .map(|s| s == bytes)
                .unwrap_or(false);
        let pv = preview::make_preview(bytes).context("could not decode downloaded image")?;
        let hash = self.store.put(Kind::Blob, bytes)?;
        let preview_hash = self.store.put(Kind::Preview, &pv.jpeg)?;
        let rec = ImageRecord {
            hash: hash.clone(),
            preview: preview_hash,
            mime: format.mime().into(),
            width: pv.width,
            height: pv.height,
            size: bytes.len() as u64,
            title: title.chars().take(200).collect(),
            note: String::new(),
            original_name: String::new(),
            added_at: now_secs(),
            stripped: clean,
            placeholder: pv.placeholder,
            share: Share::Private,
            source: Some(source_persona.to_string()),
            tags: tags.iter().flat_map(|t| parse_tags(t)).take(50).collect(),
        };
        self.db().insert_image(&rec)?;
        Ok(ImportOutcome::Added(hash))
    }
}

/// What to clear (see [`Spectra::clear_cache`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct ClearWhat {
    /// Cached pins from other people.
    pub pins: bool,
    /// Strangers you never added, and checked address-book names.
    pub peers: bool,
    /// Previews of other people's images (your own images' stay).
    pub thumbnails: bool,
    /// Full-size images viewed but not saved, and stale partial downloads.
    pub other: bool,
}

/// Full-size images viewed but not saved are kept up to this much.
const FULL_CACHE_MAX: u64 = 256 * 1024 * 1024;

fn walk_files(dir: &Path, out: &mut Vec<(PathBuf, u64, std::time::SystemTime)>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let Ok(md) = e.metadata() else { continue };
        if md.is_dir() {
            walk_files(&e.path(), out);
        } else {
            out.push((
                e.path(),
                md.len(),
                md.modified().unwrap_or(std::time::UNIX_EPOCH),
            ));
        }
    }
}

impl Spectra {
    // ---------- blocking ----------

    /// Block a node by persona: it is forgotten and never contacted again.
    pub fn block_peer(&self, persona: &str, label: &str) -> Result<()> {
        if persona.len() != 64 || hex::decode(persona).is_err() {
            bail!("that isn't a node key");
        }
        let rec = self.peer(persona)?;
        let label = if label.trim().is_empty() {
            rec.as_ref()
                .map(|p| p.label())
                .unwrap_or_else(|| crate::share::word_name(persona))
        } else {
            crate::share::clean_name(label)
        };
        let addr = rec.map(|p| p.addr).unwrap_or_default();
        self.db().block(persona, &addr, &label, now_secs())
    }

    /// Block an address (`….b32.i2p`) whoever answers there.
    pub fn block_address(&self, addr: &str, label: &str) -> Result<()> {
        self.db()
            .block("", addr, &crate::share::clean_name(label), now_secs())
    }

    pub fn unblock(&self, key: &str) -> Result<()> {
        self.db().unblock(key)
    }

    /// Is this persona or address blocked?
    pub fn is_blocked(&self, key: &str) -> Result<bool> {
        self.db().is_blocked(key)
    }

    pub fn blocked(&self) -> Result<Vec<crate::Blocked>> {
        self.db().blocked()
    }

    pub fn set_peer_name(&self, persona: &str, name: &str) -> Result<()> {
        self.db().set_peer_name(persona, name)
    }

    // ---------- review of new imports ----------

    pub fn review_queue(&self, limit: usize) -> Result<Vec<ImageRecord>> {
        self.db().review_queue(limit)
    }

    pub fn review_count(&self) -> Result<usize> {
        self.db().review_count()
    }

    /// Save what the user typed for a new image and take it off the queue.
    pub fn review_save(&self, hash: &str, title: &str, note: &str, tags: &str) -> Result<()> {
        if let Some(img) = self.image(hash)? {
            let old_tags = img.tags.join(", ");
            if img.title != title.trim()
                || img.note != note.trim()
                || parse_tags(tags) != parse_tags(&old_tags)
            {
                self.update_image(hash, title, note, tags)?;
            }
        }
        self.db().reviewed(hash)
    }

    pub fn clear_review(&self) -> Result<usize> {
        self.db().clear_review()
    }

    // ---------- the Discover cache: single pins ----------

    pub fn feed_item(&self, persona: &str, hash: &str) -> Result<Option<crate::FeedItem>> {
        self.db().feed_item(persona, hash)
    }

    pub fn feed_from(
        &self,
        persona: &str,
        except: &str,
        limit: usize,
    ) -> Result<Vec<crate::FeedItem>> {
        self.db().feed_from(persona, except, limit)
    }

    /// Cached pins that share the most tags with `tags`, from anyone.
    pub fn feed_similar(
        &self,
        tags: &[String],
        except: &str,
        limit: usize,
    ) -> Result<Vec<crate::FeedItem>> {
        if tags.is_empty() {
            return Ok(vec![]);
        }
        let db = self.db();
        let keys = db.feed_keys(false, "")?;
        let mut scored: Vec<(usize, i64, i64)> = keys
            .iter()
            .filter(|k| k.hash != except)
            .filter_map(|k| {
                let n = k.tags.iter().filter(|t| tags.contains(t)).count();
                (n > 0).then_some((n, k.first_seen, k.rowid))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
        let mut seen = std::collections::HashSet::new();
        let ids: Vec<i64> = scored.iter().map(|s| s.2).collect();
        let rows = db.feed_rows(&ids[..ids.len().min(limit * 3)])?;
        Ok(rows
            .into_iter()
            .filter(|r| seen.insert(r.hash.clone()))
            .take(limit)
            .collect())
    }

    // ---------- full-size images viewed but not saved ----------

    fn full_cache_dir(&self) -> PathBuf {
        self.root.join("cache").join("full")
    }

    /// A full-size image fetched for viewing, if still cached and intact.
    pub fn full_cache_get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        if !is_valid_hash(hash) {
            bail!("invalid hash");
        }
        match std::fs::read(self.full_cache_dir().join(hash)) {
            Ok(b) if crate::sha256_hex(&b) == hash => Ok(Some(b)),
            Ok(_) => {
                let _ = std::fs::remove_file(self.full_cache_dir().join(hash));
                Ok(None)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Keep a verified full-size image for viewing; the oldest go first
    /// once the cache passes 256 MB.
    pub fn full_cache_put(&self, bytes: &[u8]) -> Result<String> {
        let dir = self.full_cache_dir();
        std::fs::create_dir_all(&dir)?;
        let hash = crate::sha256_hex(bytes);
        let tmp = dir.join(format!(".{hash}.tmp"));
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, dir.join(&hash))?;
        let mut files = Vec::new();
        walk_files(&dir, &mut files);
        let mut total: u64 = files.iter().map(|f| f.1).sum();
        files.sort_by_key(|f| f.2);
        for (p, len, _) in files {
            if total <= FULL_CACHE_MAX {
                break;
            }
            if p.file_name().and_then(|n| n.to_str()) != Some(hash.as_str()) {
                let _ = std::fs::remove_file(&p);
                total -= len;
            }
        }
        Ok(hash)
    }

    // ---------- clearing caches ----------

    fn other_previews(&self) -> Result<Vec<(PathBuf, u64)>> {
        let keep = self.db().library_previews()?;
        let mut files = Vec::new();
        walk_files(&self.root.join("previews"), &mut files);
        Ok(files
            .into_iter()
            .filter(|(p, _, _)| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !keep.contains(n))
            })
            .map(|(p, l, _)| (p, l))
            .collect())
    }

    /// Partial downloads untouched for an hour, and viewed full-size images.
    fn other_files(&self) -> Vec<(PathBuf, u64)> {
        let mut files = Vec::new();
        walk_files(&self.full_cache_dir(), &mut files);
        let mut parts = Vec::new();
        walk_files(&self.root.join("tmp").join("dl"), &mut parts);
        let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        files.extend(parts.into_iter().filter(|p| p.2 < hour_ago));
        files.into_iter().map(|(p, l, _)| (p, l)).collect()
    }

    pub fn cache_stats(&self) -> Result<crate::CacheStats> {
        let thumbs = self.other_previews()?;
        let other = self.other_files();
        let db = self.db();
        Ok(crate::CacheStats {
            pins: db.feed_count()?,
            peers: db.stranger_count()?,
            probes: db.probe_count()?,
            thumbnails: thumbs.len(),
            thumbnail_bytes: thumbs.iter().map(|t| t.1).sum(),
            other_files: other.len(),
            other_bytes: other.iter().map(|t| t.1).sum(),
        })
    }

    /// Clear cached data. Your own images, boards, friends, known peers,
    /// follows, messages and NSFW lists are never touched.
    pub fn clear_cache(&self, what: ClearWhat) -> Result<crate::Cleared> {
        let mut c = crate::Cleared::default();
        if what.peers {
            c.peers = self.db().clear_strangers()?;
        }
        if what.pins {
            c.pins = self.db().clear_feed_cache()?;
        }
        if what.thumbnails {
            for (p, len) in self.other_previews()? {
                if std::fs::remove_file(&p).is_ok() {
                    c.thumbnails += 1;
                    c.bytes += len;
                }
            }
        }
        if what.other {
            for (p, len) in self.other_files() {
                if std::fs::remove_file(&p).is_ok() {
                    c.other_files += 1;
                    c.bytes += len;
                }
            }
        }
        Ok(c)
    }
}
