# Spectra

Self-hosted, peer-to-peer image curation over **I2P**. Open Spectra and you land on **Discover**: a Pinterest-style feed of other people's public pins, shown from a local cache straight away and refreshed in the background. Your own library, boards and messages are still there, one click away.

## What works

- **I2P networking.** Spectra runs on top of an I2P router you install (i2pd or Java I2P) and talks to it through the router's SAM bridge. Each persona has its own I2P destination, which is your Spectra address: `spectra://<52 characters>.b32.i2p/<persona key>`. Nobody learns your IP address.
- **Discover and Following.** Spectra asks known nodes (from I2P address books, peer exchange and people you've added) what they share publicly, caches their pins and fetches previews ahead, so the feed opens instantly and stays viewable offline. Follow someone to see their pins under Following. Search filters the feed by title, tag or board.
- **Finding nodes through I2P address books.** Spectra reads `hosts.txt` feeds from I2P registrars (reg.i2p by default, if you agree on first run) and picks out names that say they're Spectra nodes: a `spectra` label (`spectra-alice.i2p`, `alice.spectra.i2p`) or a `#!spectra=` property. Each candidate is then probed: Spectra asks it for `/.well-known/spectra` and keeps it only if a Spectra persona signed an answer for exactly that address. You can also add someone by I2P name alone.
- **A throwaway address for strangers.** Address-book reads, probes and NSFW-list downloads go out through a second I2P session with a fresh destination every start, so registrars and probed nodes can't link them to your node.
- **Registering your own name.** Settings makes the signed registration line (`name=dest#!date=…#sig=…`, I2P's subscription format) for `spectra-yourname.i2p`, so you can register at reg.i2p or stats.i2p without exporting keys. Your node answers plain HTTP visitors with a page saying it's a Spectra node.
- **NSFW list.** A local list of image hashes. Images tagged `nsfw` (or any tag you list in Settings) are added automatically; you can mark or unmark any image. Listed images are blurred until selected, hidden, or shown, as you choose. Feed images are never blurred otherwise. Your list is shared by default at `/nsfw.txt`, signed by your persona, but only for public images: private and friends-only images never appear in it and use other people's lists from their peer page. Unmarking an image overrides their lists.
- **Merge boards** from the Boards page: tick the boards to merge and the one to keep.
- **Import from Pinterest.** Paste your Pinterest profile link (every public board) or board links on the Import page. Before importing you choose where each board goes: a Spectra board (same name or renamed), one board for everything, or straight into the library with no board. Images come over full size, with titles, descriptions and source links; images start private. Choose a direct connection or your I2P router's HTTP proxy. This is Spectra's only clearnet connection, and it uses the same JSON endpoints as Pinterest's website, so a Pinterest change can break it.
- **Reused connections.** Opening an I2P stream takes seconds, so sessions to each node are pooled and reused.
- Also: metadata stripping, SHA-256 content addressing, full-text search, boards shared as signed manifests (only the current version is kept), per-board and per-image sharing (private by default), resumable downloads with every 256 KiB chunk verified, age post-quantum messaging, passphrase-protected keys.

Not yet: LAN sharing and an Android build. Address books and name registration haven't been tried against a real router or registrar yet.

## Build

You need Rust 1.88 or newer (https://rustup.rs) and a C compiler. SQLite is built in; there is no JavaScript toolchain.

```sh
cargo build --release
```

## Run

1. Install an I2P router and make sure its SAM bridge is on (port 7656):
   - **i2pd**: `sudo apt install i2pd` on Debian or Ubuntu. SAM is on by default.
   - **Java I2P** (geti2p.net): turn on "SAM application bridge" in the router console under Clients.
2. Start Spectra and open http://127.0.0.1:7878/:

```sh
./target/release/spectra
```

The first connection can take a minute or two while the router builds tunnels; Discover shows what you've seen before in the meantime. Your address appears on the Peers page once you're on I2P.

Options:

- `--sam-port 7656` if your router's SAM bridge is on another port.
- `--port 8080` serves the UI on another port (always 127.0.0.1 only).
- `--data-dir /path/to/library` stores the library somewhere else.


### Portable: everything lives next to the program

By default Spectra keeps all its data (library, keys, feed cache, settings) in a `spectra-data` folder beside the program itself. Copy `spectra` (or `spectra.exe`) to a USB stick or any drive and that drive becomes your Spectra drive; move the program and its `spectra-data` folder together. Nothing goes to your home folder, AppData or the system temp folder. Your I2P router keeps its own data wherever it was installed.

If the program's folder can't be written (for example a system-wide install in `/usr/bin` or Program Files), Spectra falls back to your user data folder and says so. Libraries made by older versions live in that user data folder: Spectra prints where, so you can move them into `spectra-data` or point `--data-dir` at them.

## Sorting Discover

Cached pins can be sorted four ways (the choice is remembered per tab):

- **Mixed** (Discover's default): a shuffle that takes turns between people, so one big board never fills the page. Every reload gives a new mix and puts what the last view opened with at the back. Paging and saving keep the current mix.
- **Newest** (Following's default) and **Oldest**: by when Spectra first saw a pin.
- **Relevance**: your own algorithm, worked out on your computer from the tags on your library's images. Pins that share your tags come first (tags you use a lot, and that are rare in the feed, count most), spread across people. Then **You might like**: pins without your tags that carry tags which keep showing up next to yours, or come from people whose pins often match yours. Each pin says why it's there. Pins you already saved are left out.

### Two nodes on one computer

Run two Spectras against the same I2P router, each with its own `--data-dir` and `--port`. In one, make a board Public and copy the address from Peers; add it on the other's Peers page, then press "Check for new pins" on Discover.

## Layout

| Crate | What it does |
|---|---|
| `spectra-core` | Blob store, metadata stripping, previews, SQLite catalog, boards, signed manifests, feed cache, NSFW list |
| `spectra-net` | SAM client, wire protocol, handshake, serving, session pool, feed refresh, downloads, peer tracking, address books, probes, NSFW-list sharing |
| `spectra-import` | Pinterest importer (reqwest + rustls with ring) |
| `spectra-web` | axum server, askama templates, CSS and one small script (no build step) |
| `spectra` | The binary |

## License

MIT. See [LICENSE](LICENSE).
