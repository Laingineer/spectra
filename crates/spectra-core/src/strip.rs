//! Detect image types and strip identifying metadata without re-encoding.

use anyhow::{Result, bail};
use img_parts::{Bytes, ImageEXIF};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Jpeg,
    Png,
    Gif,
    WebP,
}

impl Format {
    pub fn mime(self) -> &'static str {
        match self {
            Format::Jpeg => "image/jpeg",
            Format::Png => "image/png",
            Format::Gif => "image/gif",
            Format::WebP => "image/webp",
        }
    }
}

/// Identify a file by its magic bytes. File names and declared types are ignored.
pub fn detect(bytes: &[u8]) -> Option<Format> {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(Format::Jpeg)
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(Format::Png)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(Format::Gif)
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(Format::WebP)
    } else {
        None
    }
}

/// Remove EXIF, XMP, IPTC, comments and text chunks. Colour profiles are kept
/// so images still look right. Pixel data is untouched.
pub fn strip_metadata(bytes: &[u8], format: Format) -> Result<Vec<u8>> {
    let b = Bytes::copy_from_slice(bytes);
    let out = match format {
        Format::Jpeg => {
            let mut j = img_parts::jpeg::Jpeg::from_bytes(b)?;
            // Keep APP0 (JFIF), APP2 (ICC profile) and APP14 (Adobe colour
            // transform). Drop every other APPn (EXIF, XMP, IPTC, maker notes)
            // and COM comments.
            j.segments_mut().retain(|s| {
                let m = s.marker();
                let app = (0xE0..=0xEF).contains(&m);
                !(m == 0xFE || (app && !matches!(m, 0xE0 | 0xE2 | 0xEE)))
            });
            j.encoder().bytes()
        }
        Format::Png => {
            let mut p = img_parts::png::Png::from_bytes(b)?;
            p.chunks_mut()
                .retain(|c| !matches!(&c.kind(), b"eXIf" | b"tEXt" | b"iTXt" | b"zTXt" | b"tIME"));
            p.encoder().bytes()
        }
        Format::WebP => {
            let mut w = img_parts::webp::WebP::from_bytes(b)?;
            w.set_exif(None);
            w.remove_chunks_by_id(img_parts::webp::CHUNK_XMP);
            w.encoder().bytes()
        }
        // GIF has no standard EXIF. Comment and XMP extensions are rare; the
        // prototype keeps GIFs as-is and the UI says so.
        Format::Gif => b,
    };
    if detect(&out) != Some(format) {
        bail!("metadata stripping produced an invalid file");
    }
    Ok(out.to_vec())
}
