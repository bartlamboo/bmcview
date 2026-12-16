//! Byte-for-byte equivalence with carlo's `ScsiCd`.
//!
//! `tests/fixtures/scsi/carlo_replies.json` holds (CDB, status, reply) lists
//! recorded from carlo's Python implementation by `record_carlo_replies.py`
//! in the same directory. Each session is one fresh target (one mount). The
//! images are rebuilt here from the description in the fixture.
//!
//! Where carlo raised an exception (CDB shorter than the fields its handler
//! reads; only in the `short` session) there is no reply to compare: the
//! port must answer CHECK CONDITION, ILLEGAL REQUEST / INVALID FIELD IN CDB.

use crate::common;

use bmcview_kit::iso::IsoImage;
use bmcview_kit::scsi::{Identity, Quirks, ScsiCd, Sense, Status};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

const FIXTURE: &str = include_str!("../../../../tests/fixtures/scsi/carlo_replies.json");

/// The one image too large to build on every platform.
const BIG: &str = "big";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).unwrap()
}

fn carlo_identity(doc: &Value) -> Identity {
    let id = &doc["identity"];
    Identity::new(
        id["vendor"].as_str().unwrap(),
        id["product"].as_str().unwrap(),
        id["revision"].as_str().unwrap(),
    )
}

fn build_image(doc: &Value, name: &str, dir: &Path) -> IsoImage {
    let spec = &doc["images"][name];
    let size = spec["size"].as_u64().unwrap();
    let list: Option<Vec<u64>> = match &spec["patterned_sectors"] {
        Value::String(all) => {
            assert_eq!(all, "all");
            None
        }
        Value::Array(items) => Some(items.iter().map(|v| v.as_u64().unwrap()).collect()),
        other => panic!("bad patterned_sectors: {other}"),
    };
    let path = dir.join(format!("{name}.iso"));
    common::write_image(&path, size, list.as_deref());
    IsoImage::open(&path).unwrap()
}

/// Replays the sessions selected by `want_big` and returns a description of
/// every step whose reply differs from carlo's, plus the number of steps.
fn replay(quirks: Quirks, identity: Option<Identity>, want_big: bool) -> (Vec<String>, usize) {
    let doc = fixture();
    let identity = identity.unwrap_or_else(|| carlo_identity(&doc));
    let dir = tempfile::tempdir().unwrap();
    let mut differences = Vec::new();
    let mut steps_run = 0;

    for session in doc["sessions"].as_array().unwrap() {
        let name = session["name"].as_str().unwrap();
        let image = session["image"].as_str().unwrap();
        if (image == BIG) != want_big {
            continue;
        }
        let mut cd = ScsiCd::with_identity(build_image(&doc, image, dir.path()), quirks, identity);
        for (index, step) in session["steps"].as_array().unwrap().iter().enumerate() {
            steps_run += 1;
            let cdb_hex = step["cdb"].as_str().unwrap();
            let reply = cd.handle(&unhex(cdb_hex));
            let mut differ = |what: String| {
                differences.push(format!("{name}[{index}] cdb {cdb_hex}: {what}"));
            };

            if step.get("raises").is_some() {
                if reply.status != Status::CheckCondition
                    || !reply.data.is_empty()
                    || cd.sense() != Sense::INVALID_FIELD_IN_CDB
                {
                    differ(format!(
                        "carlo raised; got {:?} {:?}",
                        reply.status,
                        cd.sense()
                    ));
                }
                continue;
            }

            let status = step["status"].as_u64().unwrap();
            if u64::from(reply.status.code()) != status {
                differ(format!("status {} != carlo {status}", reply.status.code()));
                continue;
            }
            let len = step["len"].as_u64().unwrap();
            if reply.data.len() as u64 != len {
                differ(format!("{} bytes != carlo {len}", reply.data.len()));
                continue;
            }
            match (step.get("data"), step.get("sha256")) {
                (Some(data), None) => {
                    let data = data.as_str().unwrap();
                    assert_eq!(data.len() as u64, len * 2, "fixture self-consistency");
                    if hex(&reply.data) != data {
                        differ(format!("data {} != carlo {data}", hex(&reply.data)));
                    }
                }
                (None, Some(digest)) => {
                    if hex(&Sha256::digest(&reply.data)) != digest.as_str().unwrap() {
                        differ(format!("sha256 of {len} bytes differs"));
                    }
                }
                _ => panic!("{name}[{index}]: step needs exactly one of data / sha256"),
            }
        }
    }
    (differences, steps_run)
}

fn assert_identical(want_big: bool, at_least_steps: usize) {
    let (differences, steps) = replay(Quirks::LENIENT, None, want_big);
    assert!(
        differences.is_empty(),
        "{} of {steps} replies differ from carlo, first ones:\n{}",
        differences.len(),
        differences[..differences.len().min(20)].join("\n")
    );
    assert!(steps >= at_least_steps, "only {steps} steps replayed");
}

#[test]
fn lenient_quirks_reproduce_carlo() {
    assert_identical(false, 5000);
}

/// The 4.2 GiB sparse image: offsets over 32 bits and the MSF minute wrap.
/// Not on Windows, where writing at the end of a fresh file makes NTFS zero
/// everything before it.
#[test]
#[cfg_attr(windows, ignore = "would write 4 GiB of zeros on NTFS")]
fn lenient_quirks_reproduce_carlo_on_an_image_over_4_gib() {
    assert_identical(true, 40);
}

/// Negative control, and proof that the fixture exercises every quirk: with
/// any single field of `Quirks::LENIENT` changed, or another identity, the
/// replay must report differences.
#[test]
fn any_other_quirk_set_is_detected() {
    let l = Quirks::LENIENT;
    let variants = [
        (
            "read12_length_little_endian",
            Quirks {
                read12_length_little_endian: false,
                ..l
            },
        ),
        (
            "max_read_sectors none",
            Quirks {
                max_read_sectors: None,
                ..l
            },
        ),
        (
            "max_read_sectors 0x41",
            Quirks {
                max_read_sectors: Some(0x41),
                ..l
            },
        ),
        (
            "max_read_sectors 0x3f",
            Quirks {
                max_read_sectors: Some(0x3f),
                ..l
            },
        ),
        (
            "out_of_range_read_is_empty_good",
            Quirks {
                out_of_range_read_is_empty_good: false,
                ..l
            },
        ),
        (
            "unit_attention_on_first_test_unit_ready",
            Quirks {
                unit_attention_on_first_test_unit_ready: false,
                ..l
            },
        ),
        (
            "new_media_event_on_first_poll",
            Quirks {
                new_media_event_on_first_poll: false,
                ..l
            },
        ),
        (
            "zero_allocation_length_is_unlimited",
            Quirks {
                zero_allocation_length_is_unlimited: false,
                ..l
            },
        ),
        (
            "unknown_opcode_is_invalid_field",
            Quirks {
                unknown_opcode_is_invalid_field: false,
                ..l
            },
        ),
        ("STANDARD", Quirks::STANDARD),
    ];
    for (name, quirks) in variants {
        let (differences, _) = replay(quirks, None, false);
        assert!(!differences.is_empty(), "{name}: change went unnoticed");
    }
    let (differences, _) = replay(l, Some(Identity::default()), false);
    assert!(!differences.is_empty(), "identity: change went unnoticed");
}
