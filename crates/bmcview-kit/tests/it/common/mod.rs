//! Deterministic test images, identical to the ones the fixture recorder
//! (`tests/fixtures/scsi/record_carlo_replies.py`) builds.
#![allow(dead_code)]

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const SECTOR: u64 = 2048;

/// Byte `i` of sector `n` is `(n*251 + i*7 + (i>>8)*13 + 0x5A) & 0xFF`.
pub fn sector_bytes(n: u64) -> Vec<u8> {
    (0..SECTOR)
        .map(|i| (n * 251 + i * 7 + (i >> 8) * 13 + 0x5A) as u8)
        .collect()
}

/// `count` consecutive patterned sectors.
pub fn sectors_bytes(lba: u64, count: u64) -> Vec<u8> {
    (lba..lba + count).flat_map(sector_bytes).collect()
}

/// Writes an image of `size` bytes. `patterned`: the sectors that carry the
/// pattern (`None` = all of them); every other byte is zero (a hole).
pub fn write_image(path: &Path, size: u64, patterned: Option<&[u64]>) {
    let mut file = File::create(path).unwrap();
    file.set_len(size).unwrap();
    let all: Vec<u64>;
    let sectors = match patterned {
        Some(list) => list,
        None => {
            all = (0..size.div_ceil(SECTOR)).collect();
            &all
        }
    };
    for &n in sectors {
        let start = n * SECTOR;
        if start >= size {
            continue;
        }
        let keep = (size - start).min(SECTOR) as usize;
        file.seek(SeekFrom::Start(start)).unwrap();
        file.write_all(&sector_bytes(n)[..keep]).unwrap();
    }
    file.flush().unwrap();
}

/// A fully patterned image in `dir`.
pub fn image_file(dir: &Path, name: &str, size: u64) -> PathBuf {
    let path = dir.join(name);
    write_image(&path, size, None);
    path
}
