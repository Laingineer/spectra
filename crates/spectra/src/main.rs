//! `spectra`: run a Spectra node and its local web UI.

use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "spectra",
    version,
    about = "Self-hosted, peer-to-peer image curation"
)]
struct Args {
    /// Where your library is stored. Defaults to a `spectra-data` folder
    /// next to this program, so Spectra is portable: copy the program to
    /// any drive and that drive holds everything.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Port for the local web UI. It only listens on 127.0.0.1.
    #[arg(long, default_value_t = 7878)]
    port: u16,

    /// Port of your I2P router's SAM bridge. Defaults to the one in
    /// Settings (7656).
    #[arg(long)]
    sam_port: Option<u16>,
}

/// Name of the data folder that sits next to the program.
const PORTABLE_DIR: &str = "spectra-data";

/// `spectra-data` next to the executable, so everything Spectra stores
/// stays on the drive it runs from. Only if that folder can't be written
/// (say the program was installed system-wide, in /usr/bin or Program
/// Files) does it fall back to the OS's per-user app data folder.
fn default_data_dir() -> Result<PathBuf> {
    let os_dir =
        directories::ProjectDirs::from("", "", "Spectra").map(|d| d.data_dir().to_path_buf());
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok().or(Some(p)))
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    if let Some(exe_dir) = exe_dir {
        let portable = exe_dir.join(PORTABLE_DIR);
        if portable.is_dir() || writable(&exe_dir) {
            if let Some(old) = os_dir
                .as_ref()
                .filter(|d| !portable.exists() && d.join("catalog.sqlite").exists())
            {
                println!(
                    "Note: an older Spectra library exists at {}.\n\
                     Spectra now keeps its data next to the program, in {}.\n\
                     To keep using the old library, quit and move that folder's contents into {}, \
                     or start with --data-dir \"{}\".",
                    old.display(),
                    portable.display(),
                    portable.display(),
                    old.display()
                );
            }
            return Ok(portable);
        }
        eprintln!(
            "Can't write next to the program ({}), so using your user data folder instead.",
            exe_dir.display()
        );
    }
    os_dir.context("could not find a place for the library; pass --data-dir")
}

/// Can we create files in `dir`?
fn writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(format!(".spectra-write-test-{}", std::process::id()));
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let dir = match args.data_dir {
        Some(d) => d,
        None => default_data_dir()?,
    };
    let node = Arc::new(spectra_core::Spectra::open(&dir)?);
    println!("Library: {}", dir.display());
    println!(
        "Open http://127.0.0.1:{}/ in your browser. Press Ctrl+C to stop.",
        args.port
    );
    let net = spectra_net::Net::start(
        node,
        spectra_net::NetConfig {
            sam_port: args.sam_port,
            maintenance: true,
        },
    )
    .await;
    if net.node.is_locked() {
        println!(
            "Your keys are locked. Open the page above and enter your passphrase to start sharing."
        );
    } else {
        println!(
            "Connecting to your I2P router (SAM port {}). Your address appears on the Peers page once tunnels are up.",
            net.sam_port
        );
    }
    spectra_web::serve(net, args.port).await
}
