//! A read-only ISO 9660 image file as a block device of 2048-byte sectors.
//!
//! This is the backing store of the virtual CD-ROM ([`crate::scsi::ScsiCd`]).
//! Like carlo's `IsoImage` it does not parse or validate ISO 9660: any regular
//! file is served as a disc.
//!
//! * The sector count is the file size rounded **up** to whole sectors; the
//!   missing tail of a final partial sector reads as zeros.
//! * An empty file is accepted and is a disc of 0 sectors (carlo does the
//!   same; the SCSI target then reports last LBA 0 and serves no data).
//! * The size is taken once, at [`IsoImage::open`]. A file that shrinks
//!   afterwards reads as zeros beyond its new end.
//!
//! Reads are positional (`pread`-style), so they need only `&self`, never move
//! a shared file cursor and work for offsets beyond 4 GiB.

use std::fmt;
use std::fs::File;
use std::io;
use std::path::Path;

/// Bytes per CD-ROM data sector.
pub const SECTOR_SIZE: usize = 2048;

const SECTOR_SIZE_U64: u64 = SECTOR_SIZE as u64;

/// Why an image could not be opened.
#[derive(Debug)]
pub enum IsoError {
    /// The file could not be opened or inspected.
    Io(io::Error),
    /// The path is not a regular file (a directory, a device, ...).
    NotAFile,
    /// More sectors than a 32-bit LBA can address (over 8 TiB).
    TooLarge { len: u64 },
}

impl fmt::Display for IsoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IsoError::Io(e) => write!(f, "cannot open image: {e}"),
            IsoError::NotAFile => write!(f, "image is not a regular file"),
            IsoError::TooLarge { len } => {
                write!(f, "image of {len} bytes is too large for a CD-ROM target")
            }
        }
    }
}

impl std::error::Error for IsoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            IsoError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for IsoError {
    fn from(e: io::Error) -> Self {
        IsoError::Io(e)
    }
}

/// An open image file. Dropping it closes the file.
#[derive(Debug)]
pub struct IsoImage {
    file: File,
    len: u64,
    sectors: u32,
}

impl IsoImage {
    /// Opens `path` read-only. See the module documentation for what is
    /// accepted (anything that is a regular file of at most 8 TiB).
    pub fn open(path: &Path) -> Result<Self, IsoError> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(IsoError::NotAFile);
        }
        let len = meta.len();
        let sectors =
            u32::try_from(len.div_ceil(SECTOR_SIZE_U64)).map_err(|_| IsoError::TooLarge { len })?;
        Ok(Self { file, len, sectors })
    }

    /// Number of 2048-byte sectors (file size rounded up).
    pub fn sectors(&self) -> u32 {
        self.sectors
    }

    /// File size in bytes, as measured when the image was opened.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// True for an empty file (a disc of 0 sectors).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The largest single read. Far above what any BMC asks for at once.
    pub const MAX_READ_BYTES: u64 = 64 * 1024 * 1024;

    /// Returns exactly `count` sectors starting at `lba`.
    ///
    /// Whatever lies beyond the end of the file is zero-filled, so the result
    /// is always `count * 2048` bytes; callers that must not serve sectors
    /// beyond the medium check against [`IsoImage::sectors`] first (the SCSI
    /// target does). A request too large to allocate is an error, not an
    /// abort.
    pub fn read(&self, lba: u32, count: u32) -> io::Result<Vec<u8>> {
        let want = u64::from(count) * SECTOR_SIZE_U64;
        // An explicit bound: whether an absurd allocation fails is up to the
        // operating system (macOS grants 8 TiB and kills the process later).
        if want > Self::MAX_READ_BYTES {
            return Err(too_large());
        }
        let want = usize::try_from(want).map_err(|_| too_large())?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(want).map_err(|_| too_large())?;
        buf.resize(want, 0);

        let mut offset = u64::from(lba) * SECTOR_SIZE_U64;
        let mut filled = 0;
        while filled < want && offset < self.len {
            match read_at(&self.file, &mut buf[filled..], offset) {
                Ok(0) => break, // file became shorter: the rest stays zero
                Ok(n) => {
                    filled += n;
                    offset += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(buf)
    }
}

fn too_large() -> io::Error {
    io::Error::new(
        io::ErrorKind::OutOfMemory,
        "read request too large to buffer",
    )
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    // Moves the handle's cursor as a side effect; nothing here ever uses the
    // cursor, every read names its own offset.
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}
