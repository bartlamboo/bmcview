//! Recording a console: a lossless stream of timestamped changed rectangles.
//!
//! The file is `MAGIC`, then one record per changed picture, each complete
//! in itself (appended and flushed, so a recording that was cut short reads
//! up to its last whole record):
//!
//! ```text
//! u64 milliseconds since the recording began
//! u32 picture width, u32 picture height
//! u32 x, u32 y, u32 width, u32 height   the rectangle that changed
//! u32 length of the data
//! u32 check: FNV-1a (32 bit) over the pixels of the rectangle
//! data: the RGBA pixels of the rectangle, row by row, as one zstd frame
//! ```
//!
//! All numbers little-endian. A picture of another size than the one before
//! is stored whole. No video codec: replay gives back every pixel.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

pub const MAGIC: &[u8; 14] = b"bmcview-rec 1\n";
/// File name ending of a recording.
pub const EXTENSION: &str = "bmcrec";
/// No picture is larger than this on a side; a file that says so is damaged.
const MAX_SIDE: u32 = 16_384;

#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{0} is not a console recording")]
    NotARecording(PathBuf),
    #[error("record {index} is damaged: {what}")]
    Damaged { index: usize, what: &'static str },
    #[error("a picture of {width}x{height} needs {expected} bytes, got {got}")]
    WrongSize {
        width: u32,
        height: u32,
        expected: usize,
        got: usize,
    },
}

type Picture = (u32, u32, Vec<u8>);

/// Bytes of a record before its data.
const HEAD: usize = 40;

/// FNV-1a, 32 bit: enough to tell a damaged record from a whole one.
fn check(pixels: &[u8]) -> u32 {
    pixels.iter().fold(0x811C_9DC5u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

/// The smallest rectangle (x, y, width, height) that holds every pixel in
/// which two pictures of the same size differ.
pub fn changed_rect(width: u32, height: u32, a: &[u8], b: &[u8]) -> Option<(u32, u32, u32, u32)> {
    let stride = width as usize * 4;
    if stride == 0 {
        return None;
    }
    let differs = |row: usize| a[row * stride..][..stride] != b[row * stride..][..stride];
    let top = (0..height as usize).find(|r| differs(*r))?;
    let bottom = (top..height as usize).rev().find(|r| differs(*r))?;
    let (mut left, mut right) = (width as usize, 0);
    for row in top..=bottom {
        let (ra, rb) = (&a[row * stride..][..stride], &b[row * stride..][..stride]);
        let pixel = |x: usize| ra[x * 4..x * 4 + 4] != rb[x * 4..x * 4 + 4];
        if let Some(first) = (0..left).find(|x| pixel(*x)) {
            left = first;
        }
        if let Some(last) = (right..width as usize).rev().find(|x| pixel(*x)) {
            right = right.max(last);
        }
    }
    Some((
        left as u32,
        top as u32,
        (right - left + 1) as u32,
        (bottom - top + 1) as u32,
    ))
}

/// Writes a recording. Nothing exists on disk before [`Recorder::create`].
pub struct Recorder {
    path: PathBuf,
    file: File,
    last: Option<Picture>,
    records: u64,
}

impl Recorder {
    /// Starts a new file; an existing one is never overwritten.
    pub fn create(path: &Path) -> Result<Self, RecordError> {
        let io = |source| RecordError::Io {
            path: path.to_owned(),
            source,
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(io)?;
        file.write_all(MAGIC).map_err(io)?;
        file.flush().map_err(io)?;
        Ok(Self {
            path: path.to_owned(),
            file,
            last: None,
            records: 0,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// How many records were written.
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Takes the picture as it is `at` after the start. Writes a record when
    /// it differs from the one before and says whether it did.
    pub fn frame(
        &mut self,
        at: Duration,
        width: u32,
        height: u32,
        rgba: &[u8],
    ) -> Result<bool, RecordError> {
        let expected = width as usize * height as usize * 4;
        if rgba.len() != expected || width == 0 || height == 0 {
            return Err(RecordError::WrongSize {
                width,
                height,
                expected,
                got: rgba.len(),
            });
        }
        let rect = match &self.last {
            Some((w, h, old)) if (*w, *h) == (width, height) => {
                match changed_rect(width, height, old, rgba) {
                    Some(rect) => rect,
                    None => return Ok(false),
                }
            }
            _ => (0, 0, width, height),
        };
        let (x, y, w, h) = rect;
        let mut pixels = Vec::with_capacity(w as usize * h as usize * 4);
        for row in y..y + h {
            let from = (row as usize * width as usize + x as usize) * 4;
            pixels.extend_from_slice(&rgba[from..from + w as usize * 4]);
        }
        let data = compress_to_vec(&pixels[..], CompressionLevel::Fastest);
        let mut record = Vec::with_capacity(HEAD + data.len());
        record.extend_from_slice(&(at.as_millis() as u64).to_le_bytes());
        for n in [width, height, x, y, w, h, data.len() as u32, check(&pixels)] {
            record.extend_from_slice(&n.to_le_bytes());
        }
        record.extend_from_slice(&data);
        let io = |source| RecordError::Io {
            path: self.path.clone(),
            source,
        };
        self.file.write_all(&record).map_err(io)?;
        self.file.flush().map_err(io)?;
        self.last = Some((width, height, rgba.to_vec()));
        self.records += 1;
        Ok(true)
    }
}

struct Record {
    at: Duration,
    size: (u32, u32),
    rect: (u32, u32, u32, u32),
    check: u32,
    data: Vec<u8>,
}

/// A recording read back.
pub struct Recording {
    records: Vec<Record>,
    /// The file ended inside a record: what came before is shown.
    pub cut_short: bool,
}

impl Recording {
    pub fn open(path: &Path) -> Result<Self, RecordError> {
        let io = |source| RecordError::Io {
            path: path.to_owned(),
            source,
        };
        let mut file = BufReader::new(File::open(path).map_err(io)?);
        let mut magic = [0u8; MAGIC.len()];
        if file.read_exact(&mut magic).is_err() || &magic != MAGIC {
            return Err(RecordError::NotARecording(path.to_owned()));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(io)?;
        let mut records = Vec::new();
        let mut rest = &bytes[..];
        let mut cut_short = false;
        while !rest.is_empty() {
            let index = records.len();
            let damaged = |what| RecordError::Damaged { index, what };
            let Some((head, tail)) = rest.split_at_checked(HEAD) else {
                cut_short = true;
                break;
            };
            let at = u64::from_le_bytes(head[..8].try_into().unwrap_or_default());
            let (numbers, _) = head[8..].as_chunks::<4>();
            let n: Vec<u32> = numbers.iter().map(|c| u32::from_le_bytes(*c)).collect();
            let (width, height, x, y, w, h, length) = (n[0], n[1], n[2], n[3], n[4], n[5], n[6]);
            if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
                return Err(damaged("impossible picture size"));
            }
            if w == 0 || h == 0 || x + w > width || y + h > height {
                return Err(damaged("rectangle outside the picture"));
            }
            let Some((data, tail)) = tail.split_at_checked(length as usize) else {
                cut_short = true;
                break;
            };
            records.push(Record {
                at: Duration::from_millis(at),
                size: (width, height),
                rect: (x, y, w, h),
                check: n[7],
                data: data.to_vec(),
            });
            rest = tail;
        }
        Ok(Self { records, cut_short })
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// When record `index` was taken, counted from the start.
    pub fn at(&self, index: usize) -> Option<Duration> {
        self.records.get(index).map(|r| r.at)
    }

    /// Time of the last record.
    pub fn duration(&self) -> Duration {
        self.records.last().map_or(Duration::ZERO, |r| r.at)
    }
}

/// Replays a recording. Going forward applies only what is new; going back
/// starts over.
pub struct Player {
    recording: Recording,
    /// Records applied so far.
    applied: usize,
    picture: Picture,
}

impl Player {
    pub fn new(recording: Recording) -> Self {
        Self {
            recording,
            applied: 0,
            picture: (0, 0, Vec::new()),
        }
    }

    pub fn recording(&self) -> &Recording {
        &self.recording
    }

    /// The picture as it was after record `index`: (width, height, RGBA).
    pub fn picture(&mut self, index: usize) -> Result<&Picture, RecordError> {
        if index >= self.recording.len() {
            return Err(RecordError::Damaged {
                index,
                what: "no such record",
            });
        }
        if index + 1 < self.applied {
            self.applied = 0;
            self.picture = (0, 0, Vec::new());
        }
        while self.applied <= index {
            let record = &self.recording.records[self.applied];
            let damaged = |what| RecordError::Damaged {
                index: self.applied,
                what,
            };
            let (x, y, w, h) = record.rect;
            let (width, height) = record.size;
            let mut pixels = Vec::with_capacity(w as usize * h as usize * 4);
            let mut decoder = StreamingDecoder::new(&record.data[..])
                .map_err(|_| damaged("the data does not decompress"))?;
            // One more byte than expected would show a record that is too
            // long.
            let limit = w as u64 * h as u64 * 4 + 1;
            (&mut decoder)
                .take(limit)
                .read_to_end(&mut pixels)
                .map_err(|_| damaged("the data does not decompress"))?;
            if pixels.len() != w as usize * h as usize * 4 {
                return Err(damaged("the data has the wrong length"));
            }
            if check(&pixels) != record.check {
                return Err(damaged("the pixels do not match their check"));
            }
            if (self.picture.0, self.picture.1) != (width, height) {
                if (x, y, w, h) != (0, 0, width, height) {
                    return Err(damaged("a new size without a whole picture"));
                }
                self.picture = (width, height, pixels);
            } else {
                for row in 0..h as usize {
                    let to = ((y as usize + row) * width as usize + x as usize) * 4;
                    self.picture.2[to..to + w as usize * 4]
                        .copy_from_slice(&pixels[row * w as usize * 4..][..w as usize * 4]);
                }
            }
            self.applied += 1;
        }
        Ok(&self.picture)
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    /// A made-up session: pictures that change a little, stay, and change
    /// size once.
    fn session() -> Vec<(Duration, u32, u32, Vec<u8>)> {
        let mut seed = 0x2545_F491u32;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        let mut out = Vec::new();
        let (mut w, mut h) = (64u32, 48u32);
        let mut picture = vec![0u8; (w * h * 4) as usize];
        for step in 0..60u64 {
            if step == 30 {
                (w, h) = (80, 25);
                picture = vec![7u8; (w * h * 4) as usize];
            }
            // Every third step nothing changes.
            if step % 3 != 2 {
                let (rw, rh) = (1 + next() % 9, 1 + next() % 7);
                let (x, y) = (next() % (w - rw + 1), next() % (h - rh + 1));
                for row in y..y + rh {
                    for column in x..x + rw {
                        let at = ((row * w + column) * 4) as usize;
                        picture[at..at + 4].copy_from_slice(&next().to_le_bytes());
                    }
                }
            }
            out.push((Duration::from_millis(step * 40), w, h, picture.clone()));
        }
        out
    }

    fn hash(width: u32, height: u32, rgba: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(width.to_le_bytes());
        h.update(height.to_le_bytes());
        h.update(rgba);
        h.finalize().into()
    }

    #[test]
    fn replay_gives_the_live_picture_at_every_recorded_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.bmcrec");
        let live = session();
        let mut recorder = Recorder::create(&path).unwrap();
        // Hash of the live picture at the time of each record.
        let mut expected = Vec::new();
        for (at, w, h, rgba) in &live {
            if recorder.frame(*at, *w, *h, rgba).unwrap() {
                expected.push((*at, hash(*w, *h, rgba)));
            }
        }
        // 60 pictures, every third unchanged.
        assert_eq!(expected.len(), 40);
        assert_eq!(recorder.records(), 40);
        drop(recorder);

        let mut player = Player::new(Recording::open(&path).unwrap());
        assert_eq!(player.recording().len(), 40);
        assert!(!player.recording().cut_short);
        for (index, (at, want)) in expected.iter().enumerate() {
            assert_eq!(player.recording().at(index), Some(*at));
            let (w, h, rgba) = player.picture(index).unwrap();
            assert_eq!(hash(*w, *h, rgba), *want, "record {index}");
        }
        // Backwards and jumping about gives the same pictures.
        for index in [39, 0, 25, 3, 31, 30, 29] {
            let (w, h, rgba) = player.picture(index).unwrap();
            assert_eq!(hash(*w, *h, rgba), expected[index].1, "record {index}");
        }
        assert!(player.picture(40).is_err());
    }

    #[test]
    fn a_small_change_is_stored_as_a_small_rectangle() {
        let mut a = vec![0u8; 100 * 50 * 4];
        let b = a.clone();
        assert_eq!(changed_rect(100, 50, &a, &b), None);
        for (x, y) in [(10usize, 5usize), (12, 9), (11, 7)] {
            a[(y * 100 + x) * 4 + 1] = 9;
        }
        assert_eq!(changed_rect(100, 50, &a, &b), Some((10, 5, 3, 5)));
        a[3] = 1;
        a[(49 * 100 + 99) * 4] = 1;
        assert_eq!(changed_rect(100, 50, &a, &b), Some((0, 0, 100, 50)));
    }

    #[test]
    fn a_file_cut_short_reads_up_to_its_last_whole_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.bmcrec");
        let live = session();
        let mut recorder = Recorder::create(&path).unwrap();
        for (at, w, h, rgba) in &live[..6] {
            recorder.frame(*at, *w, *h, rgba).unwrap();
        }
        drop(recorder);
        let whole = std::fs::read(&path).unwrap();
        std::fs::write(&path, &whole[..whole.len() - 5]).unwrap();
        let recording = Recording::open(&path).unwrap();
        assert!(recording.cut_short);
        assert_eq!(recording.len(), 3);
        let mut player = Player::new(recording);
        let (w, h, rgba) = player.picture(2).unwrap();
        assert_eq!(hash(*w, *h, rgba), hash(live[3].1, live[3].2, &live[3].3));
    }

    #[test]
    fn what_is_no_recording_or_damaged_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.bmcrec");
        std::fs::write(&path, b"something else entirely").unwrap();
        assert!(matches!(
            Recording::open(&path),
            Err(RecordError::NotARecording(_))
        ));

        let good = dir.path().join("b.bmcrec");
        let mut recorder = Recorder::create(&good).unwrap();
        // Pixels that do not compress, so that a changed byte in the file is
        // a changed pixel and only the check can tell.
        let noise: Vec<u8> = (0..64u32).map(|n| (n * 37 + n * n * 11) as u8).collect();
        recorder.frame(Duration::ZERO, 4, 4, &noise).unwrap();
        // An existing file is never overwritten.
        assert!(Recorder::create(&good).is_err());
        // A picture whose bytes do not fit its size is not written.
        assert!(matches!(
            recorder.frame(Duration::ZERO, 4, 4, &[3u8; 60]),
            Err(RecordError::WrongSize { .. })
        ));
        drop(recorder);
        let mut bytes = std::fs::read(&good).unwrap();
        // The rectangle is moved outside the picture.
        bytes[MAGIC.len() + 16] = 3;
        std::fs::write(&good, &bytes).unwrap();
        assert!(matches!(
            Recording::open(&good),
            Err(RecordError::Damaged { index: 0, .. })
        ));
        // The compressed data is spoilt: opening works, the picture does not.
        bytes[MAGIC.len() + 16] = 0;
        std::fs::write(&good, &bytes).unwrap();
        let mut player = Player::new(Recording::open(&good).unwrap());
        assert_eq!(player.picture(0).unwrap().2, noise);
        let middle = MAGIC.len() + HEAD + (bytes.len() - MAGIC.len() - HEAD) / 2;
        bytes[middle] ^= 0x01;
        std::fs::write(&good, &bytes).unwrap();
        let mut player = Player::new(Recording::open(&good).unwrap());
        assert!(matches!(
            player.picture(0),
            Err(RecordError::Damaged { index: 0, .. })
        ));
    }
}
