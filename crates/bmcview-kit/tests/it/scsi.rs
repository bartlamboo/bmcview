//! The SCSI CD-ROM target: carlo's unit tests (`test_bmc_vmedia_scsi.py`)
//! ported, the `Quirks::STANDARD` behaviour where it differs, and robustness
//! against garbage CDBs. carlo's `test_iso_sectors_and_read` lives in
//! `tests/it/iso.rs` (`sectors_len_and_read`).

use crate::common;

use bmcview_kit::iso::IsoImage;
use bmcview_kit::scsi::{Identity, Quirks, Reply, ScsiCd, Sense, Stats, Status};
use common::{SECTOR, image_file, sectors_bytes};

/// Sectors in the test image: more than the 0x40 read cap, like carlo's is not.
const N: u32 = 100;

fn drive(quirks: Quirks) -> (tempfile::TempDir, ScsiCd) {
    drive_of(quirks, u64::from(N) * SECTOR)
}

fn drive_of(quirks: Quirks, size: u64) -> (tempfile::TempDir, ScsiCd) {
    let dir = tempfile::tempdir().unwrap();
    let image = IsoImage::open(&image_file(dir.path(), "t.iso", size)).unwrap();
    let identity = Identity::new("CARLO", "Virtual CD-ROM", "1.0");
    (dir, ScsiCd::with_identity(image, quirks, identity))
}

fn read10(lba: u32, count: u16) -> Vec<u8> {
    let mut cdb = vec![0x28, 0];
    cdb.extend(lba.to_be_bytes());
    cdb.push(0);
    cdb.extend(count.to_be_bytes());
    cdb.push(0);
    cdb
}

fn read12(lba: u32, raw_count: [u8; 4]) -> Vec<u8> {
    let mut cdb = vec![0xa8, 0];
    cdb.extend(lba.to_be_bytes());
    cdb.extend(raw_count);
    cdb.extend([0, 0]);
    cdb
}

fn good(reply: Reply) -> Vec<u8> {
    assert_eq!(reply.status, Status::Good);
    reply.data
}

fn refused(cd: &mut ScsiCd, cdb: &[u8], sense: Sense) {
    let reply = cd.handle(cdb);
    assert_eq!(reply.status, Status::CheckCondition, "cdb {cdb:02x?}");
    assert!(reply.data.is_empty());
    assert_eq!(cd.sense(), sense, "cdb {cdb:02x?}");
}

const REQUEST_SENSE: [u8; 6] = [0x03, 0, 0, 0, 18, 0];
const TEST_UNIT_READY: [u8; 6] = [0; 6];

// ---- carlo's test cases, with carlo's behaviour (Quirks::LENIENT) ----------

#[test]
fn inquiry() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    let data = good(cd.handle(&[0x12, 0, 0, 0, 36, 0]));
    assert_eq!(data[0], 0x05); // CD-ROM peripheral type
    assert_ne!(data[1] & 0x80, 0); // removable
    assert_eq!(&data[8..13], b"CARLO");
    assert_eq!(
        data,
        b"\x05\x80\x00\x21\x1f\x00\x00\x00CARLO   Virtual CD-ROM  1.0 "
    );
}

#[test]
fn read_capacity_matches_iso() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    let data = good(cd.handle(&[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    assert_eq!(data, [0, 0, 0, 99, 0, 0, 8, 0]);
    assert_eq!(cd.image().sectors() - 1, 99);
}

#[test]
fn read10_returns_sector_data() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    let data = good(cd.handle(&read10(0, 4)));
    assert_eq!(data.len(), 4 * 2048);
    assert_eq!(data, sectors_bytes(0, 4));
    assert_eq!(good(cd.handle(&read10(37, 3))), sectors_bytes(37, 3));
}

#[test]
fn read10_out_of_range_returns_empty_good() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    assert!(good(cd.handle(&read10(10_000_000, 1))).is_empty());
    assert!(good(cd.handle(&read10(N, 1))).is_empty());
    // Running over the end: the sectors that exist.
    assert_eq!(good(cd.handle(&read10(N - 2, 5))), sectors_bytes(98, 2));
}

#[test]
fn read12_length_is_little_endian_and_capped() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    let data = good(cd.handle(&read12(0, 8u32.to_le_bytes())));
    assert_eq!(data, sectors_bytes(0, 8));
    // A huge count is served capped to 0x40 sectors, not as a whole disc.
    let data = good(cd.handle(&read12(0, (1u32 << 20).to_le_bytes())));
    assert_eq!(data.len(), 0x40 * 2048);
    assert_eq!(data, sectors_bytes(0, 0x40));
    // READ(10) is capped as well.
    assert_eq!(good(cd.handle(&read10(1, 65))), sectors_bytes(1, 0x40));
}

#[test]
fn test_unit_ready_and_unknown_op() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    // First TEST UNIT READY reports a media change, then ready.
    refused(&mut cd, &TEST_UNIT_READY, Sense::MEDIUM_CHANGED);
    assert_eq!(cd.handle(&TEST_UNIT_READY).status, Status::Good);
    refused(&mut cd, &[0xff, 0, 0, 0, 0, 0], Sense::INVALID_FIELD_IN_CDB);
}

#[test]
fn read_toc_and_get_configuration_ok() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    let toc = good(cd.handle(&[0x43, 0, 0, 0, 0, 0, 0, 1, 0, 0]));
    assert_eq!(
        toc,
        [
            0, 18, 1, 1, 0, 0x14, 1, 0, 0, 0, 0, 0, 0, 0x14, 0xaa, 0, 0, 0, 0, 100
        ]
    );
    let cfg = good(cd.handle(&[0x46, 0, 0, 0, 0, 0, 0, 1, 0, 0]));
    assert_eq!(cfg[6..8], [0x00, 0x08]); // CD-ROM profile
}

// ---- state: sense register, one-shot events --------------------------------

#[test]
fn request_sense_reports_then_clears() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    refused(&mut cd, &TEST_UNIT_READY, Sense::MEDIUM_CHANGED);
    let sense = good(cd.handle(&REQUEST_SENSE));
    assert_eq!(sense.len(), 18);
    assert_eq!((sense[0], sense[7]), (0x70, 10));
    assert_eq!((sense[2], sense[12], sense[13]), (0x06, 0x28, 0x00));
    // REQUEST SENSE is itself a successful command: sense is gone.
    assert_eq!(cd.sense(), Sense::NONE);
    let sense = good(cd.handle(&REQUEST_SENSE));
    assert_eq!((sense[2], sense[12], sense[13]), (0, 0, 0));
    // Any successful command clears a pending sense.
    refused(&mut cd, &[0xbe; 12], Sense::INVALID_FIELD_IN_CDB);
    good(cd.handle(&read10(0, 1)));
    assert_eq!(cd.sense(), Sense::NONE);
}

#[test]
fn new_media_event_is_reported_once() {
    let poll = [0x4a, 1, 0, 0, 0x10, 0, 0, 0, 8, 0];
    for quirks in [Quirks::LENIENT, Quirks::STANDARD] {
        let (_dir, mut cd) = drive(quirks);
        assert_eq!(good(cd.handle(&poll)), [0, 6, 4, 0x5e, 0x02, 2, 0, 0]);
        assert_eq!(good(cd.handle(&poll)), [0, 6, 4, 0x5e, 0x00, 2, 0, 0]);
        assert_eq!(good(cd.handle(&poll)), [0, 6, 4, 0x5e, 0x00, 2, 0, 0]);
    }
    let quiet = Quirks {
        new_media_event_on_first_poll: false,
        ..Quirks::STANDARD
    };
    let (_dir, mut cd) = drive(quiet);
    assert_eq!(good(cd.handle(&poll)), [0, 6, 4, 0x5e, 0x00, 2, 0, 0]);
}

#[test]
fn read_toc_msf_and_minute_wrap() {
    // carlo's spec example: 1000 sectors.
    let (_dir, mut cd) = drive_of(Quirks::LENIENT, 1000 * SECTOR);
    let toc = good(cd.handle(&[0x43, 0x02, 0, 0, 0, 0, 0, 0, 0, 0]));
    assert_eq!(
        toc,
        [
            0, 0x12, 1, 1, 0, 0x14, 1, 0, 0, 0, 2, 0, 0, 0x14, 0xaa, 0, 0, 0, 0x0f, 0x19
        ]
    );
}

// ---- Quirks::STANDARD where it differs --------------------------------------

#[test]
fn standard_read12_length_is_big_endian() {
    let (_dir, mut cd) = drive(Quirks::STANDARD);
    assert_eq!(
        good(cd.handle(&read12(3, 8u32.to_be_bytes()))),
        sectors_bytes(3, 8)
    );
    // The same bytes read little-endian would be 0x0800_0000 sectors.
    let (_dir, mut lenient) = drive(Quirks::LENIENT);
    assert_eq!(
        good(lenient.handle(&read12(3, 8u32.to_be_bytes()))),
        sectors_bytes(3, 0x40)
    );
}

#[test]
fn standard_read_is_not_capped() {
    let (_dir, mut cd) = drive(Quirks::STANDARD);
    assert_eq!(good(cd.handle(&read10(0, 100))), sectors_bytes(0, 100));
    assert_eq!(
        good(cd.handle(&read12(1, 99u32.to_be_bytes()))),
        sectors_bytes(1, 99)
    );
}

#[test]
fn standard_out_of_range_read_is_lba_out_of_range() {
    let (_dir, mut cd) = drive(Quirks::STANDARD);
    refused(&mut cd, &read10(N, 1), Sense::LBA_OUT_OF_RANGE);
    refused(&mut cd, &read10(10_000_000, 1), Sense::LBA_OUT_OF_RANGE);
    // Starts inside, runs over the end: refused as a whole.
    refused(&mut cd, &read10(N - 1, 2), Sense::LBA_OUT_OF_RANGE);
    refused(
        &mut cd,
        &read12(0, u32::MAX.to_be_bytes()),
        Sense::LBA_OUT_OF_RANGE,
    );
    refused(
        &mut cd,
        &read12(u32::MAX, 2u32.to_be_bytes()),
        Sense::LBA_OUT_OF_RANGE,
    );
    let sense = good(cd.handle(&REQUEST_SENSE));
    assert_eq!((sense[2], sense[12], sense[13]), (0x05, 0x21, 0x00));
    // The last sector itself is fine, and a zero-length read is always GOOD.
    assert_eq!(good(cd.handle(&read10(N - 1, 1))), sectors_bytes(99, 1));
    assert!(good(cd.handle(&read10(10_000_000, 0))).is_empty());
}

#[test]
fn standard_drive_is_ready_at_once() {
    let (_dir, mut cd) = drive(Quirks::STANDARD);
    assert_eq!(cd.handle(&TEST_UNIT_READY).status, Status::Good);
    assert_eq!(cd.sense(), Sense::NONE);
}

#[test]
fn standard_unknown_opcode_is_invalid_opcode() {
    let (_dir, mut cd) = drive(Quirks::STANDARD);
    refused(&mut cd, &[0xff, 0, 0, 0, 0, 0], Sense::INVALID_OPCODE);
    let sense = good(cd.handle(&REQUEST_SENSE));
    assert_eq!((sense[2], sense[12], sense[13]), (0x05, 0x20, 0x00));
}

#[test]
fn standard_zero_allocation_length_returns_nothing() {
    let (_dir, mut cd) = drive(Quirks::STANDARD);
    let (_dir2, mut lenient) = drive(Quirks::LENIENT);
    let zero_alloc: [&[u8]; 9] = [
        &[0x03, 0, 0, 0, 0, 0],
        &[0x12, 0, 0, 0, 0, 0],
        &[0x12, 1, 0x80, 0, 0, 0],
        &[0x1a, 0, 0x3f, 0, 0, 0],
        &[0x5a, 0, 0x3f, 0, 0, 0, 0, 0, 0, 0],
        &[0x23, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        &[0x43, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        &[0x46, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        &[0x51, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    for cdb in zero_alloc {
        assert!(good(cd.handle(cdb)).is_empty(), "cdb {cdb:02x?}");
        assert!(!good(lenient.handle(cdb)).is_empty(), "cdb {cdb:02x?}");
    }
    // A non-zero allocation length cuts the reply the same way in both.
    assert_eq!(
        good(cd.handle(&[0x12, 0, 0, 0, 5, 0])),
        [5, 0x80, 0, 0x21, 31]
    );
    assert_eq!(good(cd.handle(&[0x12, 0, 0, 0, 200, 0])).len(), 36);
}

// ---- remaining quirk fields, robustness, counters ---------------------------

#[test]
fn read_cap_is_independent_of_the_range_check() {
    let capped = Quirks {
        max_read_sectors: Some(4),
        ..Quirks::STANDARD
    };
    let (_dir, mut cd) = drive(capped);
    assert_eq!(good(cd.handle(&read10(10, 9))), sectors_bytes(10, 4));
    // The range check sees the requested count, not the capped one.
    refused(&mut cd, &read10(N - 2, 9), Sense::LBA_OUT_OF_RANGE);

    let zero = Quirks {
        max_read_sectors: Some(0),
        ..Quirks::STANDARD
    };
    let (_dir, mut cd) = drive(zero);
    assert_eq!(good(cd.handle(&read10(10, 9))), sectors_bytes(10, 1));
}

#[test]
fn short_cdbs_are_refused_not_misread() {
    for quirks in [Quirks::LENIENT, Quirks::STANDARD] {
        let (_dir, mut cd) = drive(quirks);
        refused(&mut cd, &[], Sense::INVALID_FIELD_IN_CDB);
        for (opcode, needed) in [
            (0x03u8, 5usize),
            (0x12, 5),
            (0x1a, 5),
            (0x23, 9),
            (0x28, 9),
            (0x43, 9),
            (0x46, 9),
            (0x4a, 9),
            (0x51, 9),
            (0x52, 9),
            (0x5a, 9),
            (0xa8, 10),
        ] {
            // LBA 1; allocation length / count 1 where the opcode has one.
            let mut cdb = vec![opcode, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0];
            if opcode == 0xa8 {
                let count = if quirks.read12_length_little_endian {
                    1u32.to_le_bytes()
                } else {
                    1u32.to_be_bytes()
                };
                cdb[6..10].copy_from_slice(&count);
            }
            for len in 1..needed {
                refused(&mut cd, &cdb[..len], Sense::INVALID_FIELD_IN_CDB);
            }
            assert_eq!(
                cd.handle(&cdb[..needed]).status,
                Status::Good,
                "opcode {opcode:#04x} at its minimum length"
            );
        }
        // A short GET EVENT STATUS did not consume the NewMedia event.
        let event = good(cd.handle(&[0x4a, 1, 0, 0, 0x10, 0, 0, 0, 8, 0]));
        assert_eq!(event[4], 0x00, "consumed by the 9-byte poll above");
    }
}

#[test]
fn short_poll_keeps_the_new_media_event() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    refused(&mut cd, &[0x4a, 1, 0, 0, 0x10], Sense::INVALID_FIELD_IN_CDB);
    assert_eq!(
        good(cd.handle(&[0x4a, 1, 0, 0, 0x10, 0, 0, 0, 8, 0]))[4],
        0x02
    );
}

/// Every opcode at every length 0..=16 with arbitrary bytes, plus a long
/// pseudo-random run: no panic, and the reply invariants hold.
#[test]
fn garbage_never_panics() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
    };
    for quirks in [Quirks::LENIENT, Quirks::STANDARD] {
        // 300 sectors at most per READ(10)-sized reply keeps this quick.
        let quirks = Quirks {
            max_read_sectors: Some(8),
            ..quirks
        };
        for size in [0, 700, 5 * SECTOR, 100 * SECTOR + 1] {
            let (_dir, mut cd) = drive_of(quirks, size);
            let mut cdbs: Vec<Vec<u8>> = Vec::new();
            for opcode in 0..=255u8 {
                for len in 0..=16usize {
                    for fill in [0x00, 0xff] {
                        let mut cdb = vec![fill; len];
                        if let Some(first) = cdb.first_mut() {
                            *first = opcode;
                        }
                        cdbs.push(cdb);
                    }
                    let mut cdb: Vec<u8> = (0..len).map(|_| next()).collect();
                    if let Some(first) = cdb.first_mut() {
                        *first = opcode;
                    }
                    cdbs.push(cdb);
                }
            }
            for _ in 0..3000 {
                let len = usize::from(next() % 20);
                cdbs.push((0..len).map(|_| next()).collect());
            }
            let total = cdbs.len() as u64;
            for cdb in cdbs {
                let reply = cd.handle(&cdb);
                match reply.status {
                    Status::Good => assert_eq!(cd.sense(), Sense::NONE),
                    Status::CheckCondition => {
                        assert!(reply.data.is_empty());
                        assert_ne!(cd.sense(), Sense::NONE);
                    }
                }
                assert!(reply.data.len() <= 8 * 2048, "cdb {cdb:02x?}");
            }
            assert_eq!(cd.stats().commands, total);
            assert_eq!(cd.stats().read_errors, 0);
        }
    }
}

#[test]
fn stats_count_commands_reads_and_bytes() {
    let (_dir, mut cd) = drive(Quirks::LENIENT);
    assert_eq!(cd.stats(), Stats::default());
    cd.handle(&TEST_UNIT_READY); // unit attention
    cd.handle(&TEST_UNIT_READY);
    cd.handle(&read10(0, 3));
    cd.handle(&read12(4, 200u32.to_le_bytes())); // capped to 0x40
    cd.handle(&read10(5000, 1)); // beyond the end: a read of 0 bytes
    cd.handle(&[0xee]);
    cd.handle(&[]);
    assert_eq!(
        cd.stats(),
        Stats {
            commands: 7,
            reads: 3,
            bytes_read: (3 + 0x40) * 2048,
            check_conditions: 3,
            read_errors: 0,
        }
    );
}

#[test]
fn status_codes_and_default_identity() {
    assert_eq!(Status::Good.code(), 0x00);
    assert_eq!(Status::CheckCondition.code(), 0x02);
    assert_eq!(Quirks::lenient(), Quirks::LENIENT);
    assert_ne!(Quirks::LENIENT, Quirks::STANDARD);

    let dir = tempfile::tempdir().unwrap();
    let image = IsoImage::open(&image_file(dir.path(), "i.iso", SECTOR)).unwrap();
    let mut cd = ScsiCd::new(image, Quirks::STANDARD);
    let data = good(cd.handle(&[0x12, 0, 0, 0, 36, 0]));
    assert_eq!(&data[8..36], b"BMCVIEW Virtual CD-ROM  1.0 ");

    let image = IsoImage::open(&image_file(dir.path(), "j.iso", SECTOR)).unwrap();
    let long = Identity::new("TOO-LONG-VENDOR", "p\u{e9}", "");
    let mut cd = ScsiCd::with_identity(image, Quirks::STANDARD, long);
    let data = good(cd.handle(&[0x12, 0, 0, 0, 36, 0]));
    assert_eq!(&data[8..36], b"TOO-LONGp??             \x20\x20\x20\x20");
}
