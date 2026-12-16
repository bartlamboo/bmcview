//! Pictures of the console as PNG files, and the names such files get.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use bmcview_core::timefmt;

/// The picture as a PNG file: eight bits per channel, as it is, no scaling.
pub(super) fn png_bytes(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 || rgba.len() != width as usize * height as usize * 4 {
        return Err("no picture".to_owned());
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
    writer.write_image_data(rgba).map_err(|e| e.to_string())?;
    writer.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

/// `20261125T101500Z`: sorts by time and holds no sign a file system
/// refuses.
pub(super) fn stamp(at: SystemTime) -> String {
    timefmt::to_rfc3339(at)
        .chars()
        .take(19)
        .filter(|c| c.is_ascii_alphanumeric())
        .chain(['Z'])
        .collect()
}

/// A name as part of a file name: letters, digits, `-`, `_` and `.` stay.
pub(super) fn safe_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches(['.', '_']).to_owned();
    if cleaned.is_empty() {
        "console".to_owned()
    } else {
        cleaned
    }
}

/// `<stem>.<extension>` in `dir`, or `<stem>-2.<extension>` and so on: a
/// file that is there is never written over.
pub(super) fn unused_path(dir: &Path, stem: &str, extension: &str) -> PathBuf {
    let mut n = 1u32;
    loop {
        let mut name = stem.to_owned();
        if n > 1 {
            name.push('-');
            name.push_str(&n.to_string());
        }
        name.push('.');
        name.push_str(extension);
        let path = dir.join(name);
        if !path.exists() || n > 9999 {
            return path;
        }
        n += 1;
    }
}

/// Writes a new file; an existing one is an error, never replaced.
pub(super) fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file: File = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Saves a picture as `<name>-<UTC>.png` in `dir`.
pub(super) fn save_png(
    dir: &Path,
    name: &str,
    at: SystemTime,
    width: u32,
    height: u32,
    rgba: &[u8],
) -> Result<PathBuf, String> {
    let bytes = png_bytes(width, height, rgba)?;
    let mut stem = safe_name(name);
    stem.push('-');
    stem.push_str(&stamp(at));
    let path = unused_path(dir, &stem, "png");
    write_new(&path, &bytes).map_err(|e| e.to_string())?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_stamp_is_utc_without_signs() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_601_700);
        assert_eq!(stamp(at), "20261125T101500Z");
    }

    #[test]
    fn names_lose_what_a_file_system_refuses() {
        assert_eq!(safe_name("rack 3 / node:7"), "rack_3___node_7");
        assert_eq!(safe_name("../.."), "console");
        assert_eq!(safe_name(""), "console");
    }

    #[test]
    fn an_existing_file_is_never_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let at = SystemTime::UNIX_EPOCH;
        let a = save_png(dir.path(), "n", at, 1, 1, &[1, 2, 3, 255]).unwrap();
        let b = save_png(dir.path(), "n", at, 1, 1, &[9, 9, 9, 255]).unwrap();
        assert_ne!(a, b);
        assert!(b.to_string_lossy().ends_with("-2.png"));
        assert!(write_new(&a, b"x").is_err());
        assert_ne!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
    }
}
