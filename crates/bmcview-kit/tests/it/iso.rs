use crate::common;

use bmcview_kit::iso::{IsoError, IsoImage, SECTOR_SIZE};
use common::{SECTOR, image_file, sectors_bytes, write_image};

#[test]
fn sectors_len_and_read() {
    let dir = tempfile::tempdir().unwrap();
    let iso = IsoImage::open(&image_file(dir.path(), "a.iso", 26 * SECTOR)).unwrap();
    assert_eq!(SECTOR_SIZE, 2048);
    assert_eq!(iso.len(), 26 * 2048);
    assert_eq!(iso.sectors(), 26);
    assert!(!iso.is_empty());
    assert_eq!(iso.read(2, 1).unwrap(), sectors_bytes(2, 1));
    assert_eq!(iso.read(0, 26).unwrap(), sectors_bytes(0, 26));
    assert_eq!(iso.read(7, 0).unwrap(), Vec::<u8>::new());
    // Sectors differ from each other, so a wrong offset cannot pass.
    assert_ne!(iso.read(2, 1).unwrap(), iso.read(3, 1).unwrap());
}

#[test]
fn partial_last_sector_rounds_up_and_is_zero_filled() {
    let dir = tempfile::tempdir().unwrap();
    let iso = IsoImage::open(&image_file(dir.path(), "p.iso", 4 * SECTOR + 700)).unwrap();
    assert_eq!(iso.sectors(), 5);
    assert_eq!(iso.len(), 4 * 2048 + 700);
    let last = iso.read(4, 1).unwrap();
    assert_eq!(last.len(), 2048);
    assert_eq!(last[..700], sectors_bytes(4, 1)[..700]);
    assert!(last[700..].iter().all(|&b| b == 0));
}

#[test]
fn reads_beyond_the_end_are_zero_filled() {
    let dir = tempfile::tempdir().unwrap();
    let iso = IsoImage::open(&image_file(dir.path(), "z.iso", 3 * SECTOR)).unwrap();
    let data = iso.read(2, 3).unwrap();
    assert_eq!(data.len(), 3 * 2048);
    assert_eq!(data[..2048], sectors_bytes(2, 1)[..]);
    assert!(data[2048..].iter().all(|&b| b == 0));
    assert_eq!(iso.read(u32::MAX, 2).unwrap(), vec![0u8; 4096]);
}

#[test]
fn absurd_read_is_an_error_not_an_abort() {
    let dir = tempfile::tempdir().unwrap();
    let iso = IsoImage::open(&image_file(dir.path(), "h.iso", SECTOR)).unwrap();
    // 8 TiB of zeros cannot be buffered.
    assert!(iso.read(0, u32::MAX).is_err());
    // The bound itself, not the allocator, decides.
    let most = (IsoImage::MAX_READ_BYTES / 2048) as u32;
    assert_eq!(
        iso.read(0, most).unwrap().len() as u64,
        IsoImage::MAX_READ_BYTES
    );
    assert!(iso.read(0, most + 1).is_err());
}

#[test]
fn empty_file_is_a_disc_of_zero_sectors() {
    let dir = tempfile::tempdir().unwrap();
    let iso = IsoImage::open(&image_file(dir.path(), "e.iso", 0)).unwrap();
    assert_eq!((iso.sectors(), iso.len()), (0, 0));
    assert!(iso.is_empty());
    assert_eq!(iso.read(0, 1).unwrap(), vec![0u8; 2048]);
}

#[test]
fn open_errors() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        IsoImage::open(&dir.path().join("missing.iso")),
        Err(IsoError::Io(_))
    ));
    // A directory: NotAFile where it can be opened at all (unix), Io elsewhere.
    match IsoImage::open(dir.path()) {
        Err(IsoError::NotAFile) | Err(IsoError::Io(_)) => {}
        other => panic!("directory accepted: {other:?}"),
    }
}

#[test]
fn concurrent_reads_through_a_shared_reference() {
    let dir = tempfile::tempdir().unwrap();
    let iso = IsoImage::open(&image_file(dir.path(), "c.iso", 64 * SECTOR)).unwrap();
    std::thread::scope(|scope| {
        for t in 0..4u32 {
            let iso = &iso;
            scope.spawn(move || {
                for round in 0..200u32 {
                    let lba = (t * 17 + round * 5) % 62;
                    assert_eq!(iso.read(lba, 2).unwrap(), sectors_bytes(lba.into(), 2));
                }
            });
        }
    });
}

/// 4.2 GiB sparse image: offsets beyond 32 bits. Not on Windows, where
/// writing at the end of a fresh file makes NTFS zero everything before it.
#[test]
#[cfg_attr(windows, ignore = "would write 4 GiB of zeros on NTFS")]
fn image_larger_than_4_gib() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.iso");
    let sectors = 2_200_000u64;
    write_image(&path, sectors * SECTOR, Some(&[5, 2_097_152, 2_199_999]));
    let iso = IsoImage::open(&path).unwrap();
    assert_eq!(iso.sectors(), 2_200_000);
    assert_eq!(iso.len(), 4_505_600_000);
    assert_eq!(iso.read(5, 1).unwrap(), sectors_bytes(5, 1));
    // LBA 2^21 is byte offset 2^32 exactly; a 32-bit offset would land on
    // sector 0 (a hole) instead.
    assert_eq!(iso.read(2_097_152, 1).unwrap(), sectors_bytes(2_097_152, 1));
    assert_eq!(iso.read(2_097_151, 1).unwrap(), vec![0u8; 2048]);
    let tail = iso.read(2_199_999, 2).unwrap();
    assert_eq!(tail[..2048], sectors_bytes(2_199_999, 1)[..]);
    assert!(tail[2048..].iter().all(|&b| b == 0));
}

/// A real ISO 9660 image, named by `BMCVIEW_TEST_ISO`:
/// `BMCVIEW_TEST_ISO=/path/x.iso cargo test -p bmcview-kit -- --ignored real_iso`
#[test]
#[ignore = "needs BMCVIEW_TEST_ISO"]
fn real_iso_has_volume_descriptor_at_sector_16() {
    use bmcview_kit::scsi::{Quirks, ScsiCd, Status};
    let path = std::env::var_os("BMCVIEW_TEST_ISO").expect("BMCVIEW_TEST_ISO not set");
    let path = std::path::Path::new(&path);
    let size = std::fs::metadata(path).unwrap().len();
    assert_eq!(size % 2048, 0, "ISO images are whole sectors");
    let mut cd = ScsiCd::new(IsoImage::open(path).unwrap(), Quirks::STANDARD);

    let capacity = cd.handle(&[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(capacity.status, Status::Good);
    let last = u32::from_be_bytes(capacity.data[..4].try_into().unwrap());
    let block = u32::from_be_bytes(capacity.data[4..].try_into().unwrap());
    assert_eq!(u64::from(last) + 1, size / 2048);
    assert_eq!(block, 2048);

    let pvd = cd.handle(&[0x28, 0, 0, 0, 0, 16, 0, 0, 1, 0]);
    assert_eq!(pvd.status, Status::Good);
    assert_eq!(pvd.data.len(), 2048);
    assert_eq!(pvd.data[0], 1, "primary volume descriptor");
    assert_eq!(&pvd.data[1..6], b"CD001");
}
