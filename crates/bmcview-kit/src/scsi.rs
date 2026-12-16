//! SCSI/MMC CD-ROM target: answers command descriptor blocks from an ISO image.
//!
//! A BMC that redirects virtual media presents a USB CD-ROM to the host and
//! forwards the host's SCSI command descriptor blocks (CDBs) to the client.
//! [`ScsiCd`] is that client-side drive, independent of how the CDBs travel:
//! a media transport hands each CDB to [`ScsiCd::handle`] and frames the
//! returned data and status on its own wire. One `ScsiCd` lives for one mount.
//!
//! It is a port of carlo's `ScsiCd` (`server/app/core/bmc_vmedia/scsi.py`),
//! which was validated against real BMCs. carlo has one behaviour for every
//! transport, including several deviations from the SCSI standards that one
//! or the other BMC needs. Here each deviation is a named field of [`Quirks`]
//! and the driver chooses: [`Quirks::LENIENT`] is carlo's behaviour byte for
//! byte, [`Quirks::STANDARD`] switches every deviation off.
//!
//! Implemented commands: TEST UNIT READY, REQUEST SENSE, INQUIRY, MODE
//! SELECT(6/10), MODE SENSE(6/10), START STOP UNIT, PREVENT ALLOW MEDIUM
//! REMOVAL, READ FORMAT CAPACITIES, READ CAPACITY(10), READ(10), READ(12),
//! SYNCHRONIZE CACHE, READ TOC, GET CONFIGURATION, GET EVENT STATUS
//! NOTIFICATION, READ DISC INFORMATION, READ TRACK INFORMATION. Everything
//! else is refused with CHECK CONDITION / ILLEGAL REQUEST, which initiators
//! tolerate.
//!
//! Not quirks, but worth knowing (identical under every `Quirks` value, kept
//! from carlo because they are what was validated live):
//! * the replies are minimal: MODE SENSE returns a header without pages,
//!   GET CONFIGURATION a header without feature descriptors, READ TOC always
//!   the format-0 table of one data track; page codes, TOC format and similar
//!   selector fields in the CDB are ignored;
//! * standard INQUIRY byte 3 is `0x21`;
//! * a CDB too short to hold the fields its opcode needs is refused with
//!   ILLEGAL REQUEST / INVALID FIELD IN CDB (carlo raises an exception there).

use crate::iso::{IsoImage, SECTOR_SIZE};

/// Vendor-dependent deviations from standard SCSI behaviour.
///
/// The kit does not know which BMC needs what; each driver passes the set its
/// transport was validated with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quirks {
    /// Parse the READ(12) transfer length (CDB bytes 6..10) little-endian
    /// instead of big-endian.
    ///
    /// Needed by the AMI `/cd-server` (IUSB) transport: that gadget delivers
    /// the field little-endian (the BMC's own media client reads it so).
    /// Parsed big-endian, a count of 8 became 0x0800_0000 sectors, the reply
    /// was the rest of the disc and the BMC reset the socket. Not verified
    /// for any other transport; SCSI says big-endian.
    pub read12_length_little_endian: bool,

    /// Serve at most this many sectors per READ; a larger request is answered
    /// short (GOOD, fewer bytes) and the host reads the rest again. `None`
    /// serves what was asked. `Some(0)` is treated as `Some(1)`.
    ///
    /// Needed by the AMI `/cd-server` transport: its own media client never
    /// puts more than 0x40 sectors (128 KiB) in one reply, and an oversized
    /// reply resets the socket. A transport that truncates data-in to the
    /// host's transfer length and reports the residue is unaffected by it.
    pub max_read_sectors: Option<u32>,

    /// Answer a READ that starts at or beyond the end of the medium with GOOD
    /// and no data, and one that runs over the end with the sectors that
    /// exist, instead of CHECK CONDITION / ILLEGAL REQUEST / LBA OUT OF RANGE
    /// (05/21/00).
    ///
    /// Needed by the AMI `/cd-server` transport: the BMC's own media client
    /// simply slices the image file, and an error reply to the host's
    /// end-of-disc probe makes the gadget reset the socket.
    pub out_of_range_read_is_empty_good: bool,

    /// Fail the first TEST UNIT READY of the mount with CHECK CONDITION /
    /// UNIT ATTENTION / NOT READY TO READY CHANGE, MEDIUM MAY HAVE CHANGED
    /// (06/28/00); only TEST UNIT READY raises it, and only once.
    ///
    /// Needed by the AMI `/cd-server` transport: the gadget does not start
    /// forwarding data READs until it has seen this media change (the BMC's
    /// own media client does the same). carlo sends it on every transport.
    /// Off, the drive is ready from the first command on.
    pub unit_attention_on_first_test_unit_ready: bool,

    /// Report a NewMedia event in the first GET EVENT STATUS NOTIFICATION of
    /// the mount (NoChange afterwards). Off, every poll reports NoChange.
    ///
    /// Needed by the ATEN TCP :623 (USB-BOT) transport: that gadget does not
    /// enumerate the drive unless the first poll announces the medium. This
    /// is what a real drive does after a disc was inserted, so it is on in
    /// [`Quirks::STANDARD`] as well.
    pub new_media_event_on_first_poll: bool,

    /// Treat an allocation length of 0 as "no limit" and return the whole
    /// reply, instead of no data as SPC defines it.
    ///
    /// carlo behaves this way on every transport (validated live on ATEN and
    /// AMI); no BMC is known to depend on it.
    pub zero_allocation_length_is_unlimited: bool,

    /// Refuse an unimplemented opcode with additional sense INVALID FIELD IN
    /// CDB (24/00) instead of INVALID COMMAND OPERATION CODE (20/00). The
    /// sense key is ILLEGAL REQUEST either way.
    ///
    /// carlo behaves this way on every transport; no BMC is known to depend
    /// on it.
    pub unknown_opcode_is_invalid_field: bool,
}

impl Quirks {
    /// As SCSI-conformant as this minimal target gets: every deviation off.
    pub const STANDARD: Quirks = Quirks {
        read12_length_little_endian: false,
        max_read_sectors: None,
        out_of_range_read_is_empty_good: false,
        unit_attention_on_first_test_unit_ready: false,
        new_media_event_on_first_poll: true,
        zero_allocation_length_is_unlimited: false,
        unknown_opcode_is_invalid_field: false,
    };

    /// Every leniency on: exactly the behaviour of carlo's `ScsiCd`, which
    /// served both the AMI `/cd-server` and the ATEN :623 transport.
    pub const LENIENT: Quirks = Quirks {
        read12_length_little_endian: true,
        max_read_sectors: Some(0x40),
        out_of_range_read_is_empty_good: true,
        unit_attention_on_first_test_unit_ready: true,
        new_media_event_on_first_poll: true,
        zero_allocation_length_is_unlimited: true,
        unknown_opcode_is_invalid_field: true,
    };

    /// Same as [`Quirks::LENIENT`], for call sites that read better with a
    /// constructor.
    pub const fn lenient() -> Quirks {
        Quirks::LENIENT
    }
}

/// The strings a standard INQUIRY reports. ASCII; each is space-padded or
/// cut to its field width (8, 16 and 4 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    vendor: [u8; 8],
    product: [u8; 16],
    revision: [u8; 4],
}

impl Identity {
    pub fn new(vendor: &str, product: &str, revision: &str) -> Self {
        Self {
            vendor: padded(vendor),
            product: padded(product),
            revision: padded(revision),
        }
    }
}

impl Default for Identity {
    /// `BMCVIEW` / `Virtual CD-ROM` / `1.0`.
    fn default() -> Self {
        Self::new("BMCVIEW", "Virtual CD-ROM", "1.0")
    }
}

fn padded<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [b' '; N];
    for (dst, src) in out.iter_mut().zip(text.bytes()) {
        *dst = if src.is_ascii_graphic() || src == b' ' {
            src
        } else {
            b'?'
        };
    }
    out
}

/// SCSI status of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    CheckCondition,
}

impl Status {
    /// The SCSI status byte: `0x00` GOOD, `0x02` CHECK CONDITION.
    pub const fn code(self) -> u8 {
        match self {
            Status::Good => 0x00,
            Status::CheckCondition => 0x02,
        }
    }
}

/// Answer to one CDB: the data-in bytes for the initiator and the status.
/// `data` is empty whenever `status` is [`Status::CheckCondition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub data: Vec<u8>,
    pub status: Status,
}

/// Sense data of the most recent command, as REQUEST SENSE would report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sense {
    pub key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl Sense {
    pub const NONE: Sense = Sense::new(0x00, 0x00, 0x00);
    /// ILLEGAL REQUEST, INVALID COMMAND OPERATION CODE.
    pub const INVALID_OPCODE: Sense = Sense::new(0x05, 0x20, 0x00);
    /// ILLEGAL REQUEST, LOGICAL BLOCK ADDRESS OUT OF RANGE.
    pub const LBA_OUT_OF_RANGE: Sense = Sense::new(0x05, 0x21, 0x00);
    /// ILLEGAL REQUEST, INVALID FIELD IN CDB.
    pub const INVALID_FIELD_IN_CDB: Sense = Sense::new(0x05, 0x24, 0x00);
    /// UNIT ATTENTION, NOT READY TO READY CHANGE, MEDIUM MAY HAVE CHANGED.
    pub const MEDIUM_CHANGED: Sense = Sense::new(0x06, 0x28, 0x00);
    /// MEDIUM ERROR, UNRECOVERED READ ERROR (the image file could not be read).
    pub const UNRECOVERED_READ_ERROR: Sense = Sense::new(0x03, 0x11, 0x00);

    const fn new(key: u8, asc: u8, ascq: u8) -> Self {
        Self { key, asc, ascq }
    }
}

/// Counters since the target was created.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// CDBs handled, of any kind (including refused ones).
    pub commands: u64,
    /// READ(10)/READ(12) commands among them.
    pub reads: u64,
    /// Image bytes returned by those reads.
    pub bytes_read: u64,
    /// Commands answered with CHECK CONDITION.
    pub check_conditions: u64,
    /// Reads that failed because the image file could not be read.
    pub read_errors: u64,
}

/// A read-only CD-ROM drive with one data track: the image.
#[derive(Debug)]
pub struct ScsiCd {
    image: IsoImage,
    quirks: Quirks,
    identity: Identity,
    sense: Sense,
    media_event_pending: bool,
    first_test_unit_ready: bool,
    stats: Stats,
}

impl ScsiCd {
    /// A drive holding `image`, with the default [`Identity`].
    pub fn new(image: IsoImage, quirks: Quirks) -> Self {
        Self::with_identity(image, quirks, Identity::default())
    }

    pub fn with_identity(image: IsoImage, quirks: Quirks, identity: Identity) -> Self {
        Self {
            image,
            quirks,
            identity,
            sense: Sense::NONE,
            media_event_pending: quirks.new_media_event_on_first_poll,
            first_test_unit_ready: quirks.unit_attention_on_first_test_unit_ready,
            stats: Stats::default(),
        }
    }

    pub fn image(&self) -> &IsoImage {
        &self.image
    }

    pub fn quirks(&self) -> Quirks {
        self.quirks
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Sense data left by the most recent command, without consuming it.
    ///
    /// Every successful command resets it to [`Sense::NONE`], every failed
    /// one sets it. A transport that must deliver sense together with a
    /// failed status can read it here instead of issuing a REQUEST SENSE of
    /// its own (which, being a successful command, clears it).
    pub fn sense(&self) -> Sense {
        self.sense
    }

    /// Processes one CDB. Never panics: an empty, short or unknown CDB is
    /// answered with CHECK CONDITION.
    pub fn handle(&mut self, cdb: &[u8]) -> Reply {
        self.stats.commands += 1;
        let reply = self.dispatch(cdb);
        if reply.status == Status::CheckCondition {
            self.stats.check_conditions += 1;
        }
        reply
    }

    fn dispatch(&mut self, cdb: &[u8]) -> Reply {
        let Some(&opcode) = cdb.first() else {
            return self.fail(Sense::INVALID_FIELD_IN_CDB);
        };
        // Bytes of the CDB each command looks at.
        let needed = match opcode {
            0x00 | 0x15 | 0x1b | 0x1e | 0x25 | 0x35 | 0x55 => 1,
            0x03 | 0x12 | 0x1a => 5,
            0x23 | 0x28 | 0x43 | 0x46 | 0x4a | 0x51 | 0x52 | 0x5a => 9,
            0xa8 => 10,
            _ => {
                return self.fail(if self.quirks.unknown_opcode_is_invalid_field {
                    Sense::INVALID_FIELD_IN_CDB
                } else {
                    Sense::INVALID_OPCODE
                });
            }
        };
        if cdb.len() < needed {
            return self.fail(Sense::INVALID_FIELD_IN_CDB);
        }
        // From here on every index below `needed` is in bounds.
        let alloc6 = if needed >= 5 { usize::from(cdb[4]) } else { 0 };
        let alloc10 = if needed >= 9 { be16(cdb, 7) } else { 0 };

        match opcode {
            0x00 => self.test_unit_ready(),
            0x03 => self.request_sense(alloc6),
            0x12 => self.inquiry(cdb[1] & 0x01 != 0, cdb[2], be16(cdb, 3)),
            0x1a => self.data(&[0x03, 0x05, 0x80, 0x00], alloc6),
            0x5a => self.data(&[0x00, 0x06, 0x05, 0x80, 0, 0, 0, 0], alloc10),
            0x23 => self.read_format_capacities(alloc10),
            0x25 => self.read_capacity(),
            0x28 => self.read(be32(cdb, 2), u32::from(be16u(cdb, 7))),
            0xa8 => {
                let raw = [cdb[6], cdb[7], cdb[8], cdb[9]];
                let count = if self.quirks.read12_length_little_endian {
                    u32::from_le_bytes(raw)
                } else {
                    u32::from_be_bytes(raw)
                };
                self.read(be32(cdb, 2), count)
            }
            0x43 => self.read_toc(cdb[1] & 0x02 != 0, alloc10),
            // Feature header: data length 4, current profile 0x0008 CD-ROM.
            0x46 => self.data(&[0, 0, 0, 4, 0, 0, 0x00, 0x08], alloc10),
            0x4a => self.get_event_status(alloc10),
            0x51 => self.read_disc_information(alloc10),
            0x52 => self.read_track_information(alloc10),
            // MODE SELECT, START STOP UNIT, PREVENT ALLOW MEDIUM REMOVAL,
            // SYNCHRONIZE CACHE: accepted, nothing to do.
            _ => self.good(Vec::new()),
        }
    }

    fn fail(&mut self, sense: Sense) -> Reply {
        self.sense = sense;
        Reply {
            data: Vec::new(),
            status: Status::CheckCondition,
        }
    }

    fn good(&mut self, data: Vec<u8>) -> Reply {
        self.sense = Sense::NONE;
        Reply {
            data,
            status: Status::Good,
        }
    }

    /// GOOD with `full` cut to the allocation length of the CDB.
    fn data(&mut self, full: &[u8], alloc: usize) -> Reply {
        let len = if alloc == 0 && self.quirks.zero_allocation_length_is_unlimited {
            full.len()
        } else {
            alloc.min(full.len())
        };
        self.good(full[..len].to_vec())
    }

    fn test_unit_ready(&mut self) -> Reply {
        if self.first_test_unit_ready {
            self.first_test_unit_ready = false;
            return self.fail(Sense::MEDIUM_CHANGED);
        }
        self.good(Vec::new())
    }

    fn request_sense(&mut self, alloc: usize) -> Reply {
        let mut sense = [0u8; 18];
        sense[0] = 0x70; // current error, fixed format
        sense[2] = self.sense.key;
        sense[7] = 10; // additional sense length
        sense[12] = self.sense.asc;
        sense[13] = self.sense.ascq;
        self.data(&sense, alloc)
    }

    fn inquiry(&mut self, evpd: bool, page: u8, alloc: usize) -> Reply {
        if evpd {
            // No vital product data: an empty page, whichever was asked for.
            return self.data(&[0x05, page, 0x00, 0x00], alloc);
        }
        let mut buf = [0u8; 36];
        buf[0] = 0x05; // peripheral device type: CD/DVD
        buf[1] = 0x80; // removable medium
        buf[3] = 0x21; // as validated live by carlo
        buf[4] = 31; // additional length
        buf[8..16].copy_from_slice(&self.identity.vendor);
        buf[16..32].copy_from_slice(&self.identity.product);
        buf[32..36].copy_from_slice(&self.identity.revision);
        self.data(&buf, alloc)
    }

    fn read_capacity(&mut self) -> Reply {
        let last = self.image.sectors().saturating_sub(1);
        let mut buf = [0u8; 8];
        buf[..4].copy_from_slice(&last.to_be_bytes());
        buf[4..].copy_from_slice(&(SECTOR_SIZE as u32).to_be_bytes());
        self.good(buf.to_vec())
    }

    fn read_format_capacities(&mut self, alloc: usize) -> Reply {
        // Capacity list header + one descriptor: blocks, "formatted media",
        // block length as 24 bits.
        let mut buf = [0, 0, 0, 8, 0, 0, 0, 0, 0x02, 0, 0, 0];
        buf[4..8].copy_from_slice(&self.image.sectors().to_be_bytes());
        buf[9..12].copy_from_slice(&(SECTOR_SIZE as u32).to_be_bytes()[1..]);
        self.data(&buf, alloc)
    }

    fn read(&mut self, lba: u32, count: u32) -> Reply {
        self.stats.reads += 1;
        let sectors = self.image.sectors();
        if count == 0 {
            return self.good(Vec::new());
        }
        let mut count = count;
        if self.quirks.out_of_range_read_is_empty_good {
            if lba >= sectors {
                return self.good(Vec::new());
            }
            count = count.min(sectors - lba);
        } else if lba >= sectors || count > sectors - lba {
            return self.fail(Sense::LBA_OUT_OF_RANGE);
        }
        if let Some(max) = self.quirks.max_read_sectors {
            count = count.min(max.max(1));
        }
        match self.image.read(lba, count) {
            Ok(data) => {
                self.stats.bytes_read += data.len() as u64;
                self.good(data)
            }
            Err(_) => {
                self.stats.read_errors += 1;
                self.fail(Sense::UNRECOVERED_READ_ERROR)
            }
        }
    }

    fn read_toc(&mut self, msf: bool, alloc: usize) -> Reply {
        // Length, first track 1, last track 1, then the descriptors of
        // track 1 (at LBA 0) and of the lead-out (track 0xAA, at the end).
        // 0x14: Q sub-channel carries position, data track.
        let mut buf = [0u8; 20];
        buf[1] = 18;
        buf[2] = 1;
        buf[3] = 1;
        for (at, track, lba) in [(4, 0x01, 0), (12, 0xaa, self.image.sectors())] {
            buf[at + 1] = 0x14;
            buf[at + 2] = track;
            let address = if msf {
                lba_to_msf(lba)
            } else {
                lba.to_be_bytes()
            };
            buf[at + 4..at + 8].copy_from_slice(&address);
        }
        self.data(&buf, alloc)
    }

    fn get_event_status(&mut self, alloc: usize) -> Reply {
        // Media class event: NewMedia (2) once, NoChange (0) afterwards. The
        // event is consumed even when the allocation length cuts it off.
        let event = if self.media_event_pending { 0x02 } else { 0x00 };
        self.media_event_pending = false;
        // Descriptor length 6, class 4 (media), supported classes, event,
        // media present, start slot, end slot.
        self.data(&[0x00, 0x06, 0x04, 0x5e, event, 0x02, 0x00, 0x00], alloc)
    }

    fn read_disc_information(&mut self, alloc: usize) -> Reply {
        let mut buf = [0u8; 34];
        buf[1] = 32; // data length
        buf[2] = 0x0e; // last session complete, disc complete
        buf[3] = 1; // first track
        buf[4] = 1; // sessions
        buf[5] = 1; // first track in last session
        buf[6] = 1; // last track in last session
        self.data(&buf, alloc)
    }

    fn read_track_information(&mut self, alloc: usize) -> Reply {
        let mut buf = [0u8; 36];
        buf[1] = 34; // data length
        buf[2] = 1; // track number
        buf[3] = 1; // session number
        buf[5] = 0x04; // track mode: data
        buf[6] = 0x01; // data mode 1
        // Track start (bytes 8..12) is 0; track size in sectors:
        buf[24..28].copy_from_slice(&self.image.sectors().to_be_bytes());
        self.data(&buf, alloc)
    }
}

fn be16u(cdb: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([cdb[at], cdb[at + 1]])
}

fn be16(cdb: &[u8], at: usize) -> usize {
    usize::from(be16u(cdb, at))
}

fn be32(cdb: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([cdb[at], cdb[at + 1], cdb[at + 2], cdb[at + 3]])
}

/// `00 M S F` of an LBA (75 frames per second, 2 seconds of lead-in). The
/// minute wraps at 256, as in carlo: MSF cannot express a disc over ~2.3 GiB.
fn lba_to_msf(lba: u32) -> [u8; 4] {
    let frames = u64::from(lba) + 150;
    let minutes = frames / (75 * 60);
    let rest = frames % (75 * 60);
    [0, minutes as u8, (rest / 75) as u8, (rest % 75) as u8]
}
