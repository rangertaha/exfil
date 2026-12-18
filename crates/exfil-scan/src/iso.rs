//! ISO 9660 disc-image expansion: a [`FileTask`] that turns a `.iso`'s
//! directory tree into [`VirtualFile`](exfil_core::VirtualFile)s. Same `Bytes -> Files` edge as
//! [`ArchiveExpander`](crate::ArchiveExpander) and
//! [`SqliteExpander`](crate::SqliteExpander).
//!
//! Hand-written reader: the format is small and stable, and the existing
//! crates are C bindings or have licences that don't fit GPL-3.0. Layout:
//!
//! ```text
//!   byte 0x8000 ── volume descriptors, one per 2048-byte sector
//!     │  type 1 = primary, "CD001" magic
//!     │  offset 156: the root directory record (34 bytes)
//!     ▼
//!   root directory extent ── a run of directory records
//!     │  each: length, extent LBA, data length, flags, identifier
//!     │  flags bit 1 set ⇒ it is a directory, so recurse
//!     ▼
//!   files ── emitted as `image.iso!path/within/disc`
//! ```
//!
//! # Safety
//!
//! Detected by magic, not extension. Every offset is bounds-checked,
//! recursion is depth- and visit-capped (so cyclic extents can't loop), and
//! [`Limits`] bounds the output. A malformed image yields whatever files could
//! be read, not an error.

use std::collections::HashSet;
use std::path::Path;

use anyhow::Result;

use exfil_task::{Artifact, ArtifactKind, Expanded, FileTask};

/// ISO 9660 logical sector size. Fixed by the standard.
const SECTOR: usize = 2048;

/// Volume descriptors begin here (sector 16).
const VOLUME_DESCRIPTOR_START: usize = 16 * SECTOR;

/// The magic every volume descriptor carries at offset 1.
const MAGIC: &[u8; 5] = b"CD001";

/// Offset of the root directory record within a primary volume descriptor.
const ROOT_RECORD_OFFSET: usize = 156;

/// Directory-record flag bit marking an entry as a directory.
const FLAG_DIRECTORY: u8 = 0x02;

/// Offset of the escape sequences in a supplementary volume descriptor
/// (these mark a Joliet tree).
const ESCAPE_SEQUENCE_OFFSET: usize = 88;

/// The three UCS-2 escape sequences Joliet may use (levels 1, 2 and 3).
const JOLIET_ESCAPES: [&[u8]; 3] = [b"%/@", b"%/C", b"%/E"];

/// Caps that bound the work one image can cause.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Largest image this task will look at.
    pub max_input_bytes: usize,
    /// Most files emitted from one image.
    pub max_files: usize,
    /// Largest single file emitted; longer ones are truncated.
    pub max_file_bytes: usize,
    /// Total bytes emitted across all files.
    pub max_total_bytes: usize,
    /// Deepest directory nesting followed.
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 2 << 30, // 2 GiB
            max_files: 10_000,
            max_file_bytes: 8 << 20, // 8 MiB
            max_total_bytes: 256 << 20,
            max_depth: 16,
        }
    }
}

impl Limits {
    /// The shared container bounds, for the
    /// [`Emitter`](crate::container::Emitter). Excludes
    /// [`max_depth`](Self::max_depth).
    fn shared(&self) -> crate::container::Limits {
        crate::container::Limits {
            max_input_bytes: self.max_input_bytes,
            max_files: self.max_files,
            max_file_bytes: self.max_file_bytes,
            max_total_bytes: self.max_total_bytes,
        }
    }
}

/// Expands ISO 9660 disc images into the files they contain.
#[derive(Debug, Clone, Default)]
pub struct IsoExpander {
    /// Bounds on the work one image may cause.
    pub limits: Limits,
}

impl IsoExpander {
    /// Whether the path looks like a disc image by name. [`is_iso`] makes the
    /// real decision.
    fn has_iso_extension(path: &Path) -> bool {
        matches!(
            path.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .as_deref(),
            Some("iso" | "img" | "udf")
        )
    }
}

/// Whether `bytes` is an ISO 9660 image, by the `CD001` magic. `.img` is used
/// by many unrelated formats, so names aren't trusted.
pub fn is_iso(bytes: &[u8]) -> bool {
    volume_descriptors(bytes).any(|(kind, _)| kind == 1)
}

/// Iterate the volume descriptors as `(type, sector)` pairs, stopping at the
/// terminator (type 255) or the first sector that isn't one.
fn volume_descriptors(bytes: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    (0..).map_while(move |i| {
        let start = VOLUME_DESCRIPTOR_START + i * SECTOR;
        let sector = bytes.get(start..start + SECTOR)?;
        if &sector[1..6] != MAGIC || sector[0] == 255 {
            return None;
        }
        Some((sector[0], sector))
    })
}

/// One parsed directory record.
struct Record {
    /// Bytes this record occupies, for advancing to the next one.
    len: usize,
    /// Starting sector of the entry's data.
    extent: u32,
    /// Size of the entry's data in bytes.
    size: u32,
    /// Whether the entry is a directory.
    is_dir: bool,
    /// The entry's name, cleaned of the `;1` version suffix.
    name: String,
}

/// Read a little-endian u32 at `off`, or `None` past the end.
fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// Parse one directory record from the front of `b`. `None` for a
/// zero-length record (end of the sector's records).
fn parse_record(b: &[u8], ucs2: bool) -> Option<Record> {
    let len = *b.first()? as usize;
    if len < 33 || len > b.len() {
        return None;
    }
    // Both-endian fields: the little-endian half comes first.
    let extent = le_u32(b, 2)?;
    let size = le_u32(b, 10)?;
    let flags = *b.get(25)?;
    let name_len = *b.get(32)? as usize;
    let raw = b.get(33..33 + name_len)?;

    // Identifiers 0x00 and 0x01 are "." and "..": never emitted or followed.
    if raw == [0x00] || raw == [0x01] {
        return Some(Record {
            len,
            extent,
            size,
            is_dir: true,
            name: String::new(),
        });
    }
    let decoded = if ucs2 {
        decode_ucs2(raw)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    // Strip the `;1` version suffix ISO 9660 appends to file identifiers, and
    // the bare trailing dot it gives extensionless names.
    let name = decoded
        .split(';')
        .next()
        .unwrap_or(&decoded)
        .trim_end_matches('.')
        .to_string();

    Some(Record {
        len,
        extent,
        size,
        is_dir: flags & FLAG_DIRECTORY != 0,
        name,
    })
}

/// Decode a Joliet identifier (UCS-2 big-endian). Unpaired surrogates are
/// replaced, so a bad name doesn't lose the file.
fn decode_ucs2(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes(*p))
        .collect();
    String::from_utf16_lossy(&units)
}

/// The bytes of an extent, bounds-checked against the image.
fn extent_bytes(image: &[u8], extent: u32, size: u32) -> Option<&[u8]> {
    let start = (extent as usize).checked_mul(SECTOR)?;
    let end = start.checked_add(size as usize)?;
    image.get(start..end)
}

/// Accumulator threaded through the recursive walk.
struct Walk<'a> {
    image: &'a [u8],
    /// Output accounting, shared with every other container expander.
    out: crate::container::Emitter,
    /// Deepest directory nesting to follow.
    max_depth: usize,
    /// Whether identifiers in this tree are Joliet UCS-2 rather than ASCII.
    ucs2: bool,
    /// Extents already visited, so cyclic images can't loop.
    seen: HashSet<u32>,
    /// File data already read, as (extent, size): the Joliet and primary
    /// trees normally point at the same data, so walking both reads it once.
    files: HashSet<(u32, u32)>,
}

impl Walk<'_> {
    fn descend(&mut self, extent: u32, size: u32, prefix: &str, depth: usize) {
        // A revisited extent is a cycle, already walked; anything else that
        // stops here leaves files unread.
        if !self.seen.insert(extent) {
            return;
        }
        if depth > self.max_depth || self.out.is_full() {
            self.out.left_out();
            return;
        }
        let Some(dir) = extent_bytes(self.image, extent, size) else {
            self.out.left_out();
            return;
        };

        // Records never straddle sectors (the rest is zero-padded), so walk
        // each sector from its start.
        for sector in dir.chunks(SECTOR) {
            let mut off = 0usize;
            while off < sector.len() {
                let Some(rec) = parse_record(&sector[off..], self.ucs2) else {
                    break; // zero length: rest of this sector is padding
                };
                off += rec.len;
                if rec.name.is_empty() {
                    continue; // "." or ".."
                }
                if self.out.is_full() {
                    self.out.left_out();
                    return;
                }
                let child = if prefix.is_empty() {
                    rec.name.clone()
                } else {
                    format!("{prefix}/{}", rec.name)
                };
                if rec.is_dir {
                    self.descend(rec.extent, rec.size, &child, depth + 1);
                } else if !self.files.insert((rec.extent, rec.size)) {
                    continue;
                } else if let Some(data) = extent_bytes(self.image, rec.extent, rec.size) {
                    // Clamped, not skipped: members are uncompressed, so a
                    // prefix is still readable. Copy only the prefix: records
                    // can all point at one huge extent.
                    let keep = data.len().min(self.out.limits().max_file_bytes);
                    if keep < data.len() {
                        self.out.left_out();
                    }
                    self.out.push_clamped(&child, data[..keep].to_vec());
                } else {
                    self.out.left_out();
                }
            }
        }
    }
}

/// Whether a supplementary volume descriptor is a Joliet tree.
fn is_joliet(svd: &[u8]) -> bool {
    svd.get(ESCAPE_SEQUENCE_OFFSET..ESCAPE_SEQUENCE_OFFSET + 3)
        .is_some_and(|esc| JOLIET_ESCAPES.contains(&esc))
}

/// Expand every file in an ISO 9660 image, as `container!path/within/disc`.
///
/// The Joliet tree comes first when there is one, for its real names: plain
/// ISO 9660 folds them to uppercase 8.3 (`package.json` -> `PACKAGE.JSO`),
/// which breaks scanners that match on file names. The primary tree is
/// walked too, for files the Joliet tree doesn't list: a disc can carry a
/// decoy Joliet tree, while Linux mounts the primary one.
pub fn expand(image: &[u8], container: &str, limits: Limits) -> Expanded {
    if image.len() > limits.max_input_bytes {
        return Expanded::unreadable();
    }
    let root_of = |d: &[u8]| {
        d.get(ROOT_RECORD_OFFSET..ROOT_RECORD_OFFSET + 34)
            .and_then(|r| parse_record(r, false))
    };
    let joliet = volume_descriptors(image)
        .find(|(kind, d)| *kind == 2 && is_joliet(d))
        .and_then(|(_, d)| root_of(d));
    let primary = volume_descriptors(image)
        .find(|(k, _)| *k == 1)
        .and_then(|(_, d)| root_of(d));
    if joliet.is_none() && primary.is_none() {
        return Expanded::unreadable();
    }

    let mut walk = Walk {
        image,
        out: crate::container::Emitter::new(container, limits.shared()),
        max_depth: limits.max_depth,
        ucs2: true,
        seen: HashSet::new(),
        files: HashSet::new(),
    };
    if let Some(root) = joliet {
        walk.descend(root.extent, root.size, "", 0);
    }
    if let Some(root) = primary {
        walk.ucs2 = false;
        walk.descend(root.extent, root.size, "", 0);
    }
    walk.out.finish()
}

impl FileTask for IsoExpander {
    fn name(&self) -> &str {
        "iso-expand"
    }

    fn needs(&self) -> ArtifactKind {
        ArtifactKind::Bytes
    }

    fn provides(&self) -> ArtifactKind {
        ArtifactKind::Files
    }

    fn applies(&self, path: &Path) -> bool {
        Self::has_iso_extension(path)
    }

    /// Disc images are binary.
    fn binary_safe(&self) -> bool {
        true
    }

    fn run(&self, path: &Path, input: &Artifact) -> Result<Artifact> {
        let Artifact::Bytes(bytes) = input else {
            anyhow::bail!("iso-expand: expected Bytes input");
        };
        // A name match only means: check the magic.
        if !is_iso(bytes) {
            return Ok(Artifact::Files(Expanded::all(Vec::new())));
        }
        Ok(Artifact::Files(expand(
            bytes,
            &path.display().to_string(),
            self.limits,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal but valid ISO 9660 image: a primary volume descriptor,
    /// a root directory holding one file and one subdirectory, and that
    /// subdirectory holding a second file.
    ///
    /// Hand-built so the test needs no `genisoimage`.
    fn build_iso() -> Vec<u8> {
        const ROOT_LBA: u32 = 20;
        const SUB_LBA: u32 = 21;
        const FILE_A_LBA: u32 = 22;
        const FILE_B_LBA: u32 = 23;
        let file_a = b"AWS_ACCESS_KEY_ID=AKIA0123456789ABCDEF\n";
        let file_b = b"nothing interesting here\n";

        let mut img = vec![0u8; 24 * SECTOR];

        // primary volume descriptor at sector 16
        let pvd = VOLUME_DESCRIPTOR_START;
        img[pvd] = 1;
        img[pvd + 1..pvd + 6].copy_from_slice(MAGIC);
        img[pvd + 6] = 1;
        let root = record(ROOT_LBA, SECTOR as u32, true, &[0x00]);
        img[pvd + ROOT_RECORD_OFFSET..pvd + ROOT_RECORD_OFFSET + root.len()].copy_from_slice(&root);

        // terminator so the descriptor scan stops
        let term = VOLUME_DESCRIPTOR_START + SECTOR;
        img[term] = 255;
        img[term + 1..term + 6].copy_from_slice(MAGIC);

        // root directory
        let mut dir = Vec::new();
        dir.extend(record(ROOT_LBA, SECTOR as u32, true, &[0x00]));
        dir.extend(record(ROOT_LBA, SECTOR as u32, true, &[0x01]));
        dir.extend(record(FILE_A_LBA, file_a.len() as u32, false, b"KEY.ENV;1"));
        dir.extend(record(SUB_LBA, SECTOR as u32, true, b"SUB"));
        img[ROOT_LBA as usize * SECTOR..ROOT_LBA as usize * SECTOR + dir.len()]
            .copy_from_slice(&dir);

        // subdirectory
        let mut sub = Vec::new();
        sub.extend(record(SUB_LBA, SECTOR as u32, true, &[0x00]));
        sub.extend(record(ROOT_LBA, SECTOR as u32, true, &[0x01]));
        sub.extend(record(
            FILE_B_LBA,
            file_b.len() as u32,
            false,
            b"NOTES.TXT;1",
        ));
        img[SUB_LBA as usize * SECTOR..SUB_LBA as usize * SECTOR + sub.len()].copy_from_slice(&sub);

        // file contents
        img[FILE_A_LBA as usize * SECTOR..FILE_A_LBA as usize * SECTOR + file_a.len()]
            .copy_from_slice(file_a);
        img[FILE_B_LBA as usize * SECTOR..FILE_B_LBA as usize * SECTOR + file_b.len()]
            .copy_from_slice(file_b);
        img
    }

    /// One directory record with the both-endian fields the format requires.
    fn record(extent: u32, size: u32, is_dir: bool, name: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; 33 + name.len()];
        r[0] = r.len() as u8;
        r[2..6].copy_from_slice(&extent.to_le_bytes());
        r[6..10].copy_from_slice(&extent.to_be_bytes());
        r[10..14].copy_from_slice(&size.to_le_bytes());
        r[14..18].copy_from_slice(&size.to_be_bytes());
        r[25] = if is_dir { FLAG_DIRECTORY } else { 0 };
        r[32] = name.len() as u8;
        r[33..].copy_from_slice(name);
        // Records are padded to an even length.
        if r.len() % 2 == 1 {
            r.push(0);
            let n = r.len() as u8;
            r[0] = n;
        }
        r
    }

    #[test]
    fn a_decoy_joliet_tree_hides_nothing() {
        // build_iso's primary tree, plus a Joliet descriptor whose root is
        // empty: Linux mounts the primary tree, so its files must still be read.
        let mut img = build_iso();
        const DECOY_ROOT_LBA: u32 = 24;
        img.resize(25 * SECTOR, 0);
        let svd = VOLUME_DESCRIPTOR_START + SECTOR;
        img[svd..svd + SECTOR].fill(0);
        img[svd] = 2;
        img[svd + 1..svd + 6].copy_from_slice(MAGIC);
        img[svd + 6] = 1;
        img[svd + ESCAPE_SEQUENCE_OFFSET..svd + ESCAPE_SEQUENCE_OFFSET + 3]
            .copy_from_slice(JOLIET_ESCAPES[0]);
        let root = record(DECOY_ROOT_LBA, SECTOR as u32, true, &[0x00]);
        img[svd + ROOT_RECORD_OFFSET..svd + ROOT_RECORD_OFFSET + root.len()].copy_from_slice(&root);
        let term = svd + SECTOR;
        img[term] = 255;
        img[term + 1..term + 6].copy_from_slice(MAGIC);
        let mut dir = Vec::new();
        dir.extend(record(DECOY_ROOT_LBA, SECTOR as u32, true, &[0x00]));
        dir.extend(record(DECOY_ROOT_LBA, SECTOR as u32, true, &[0x01]));
        let at = DECOY_ROOT_LBA as usize * SECTOR;
        img[at..at + dir.len()].copy_from_slice(&dir);

        let out = expand(&img, "disc.iso", Limits::default());
        let names: Vec<&str> = out.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.iter().any(|n| n.contains("KEY.ENV")), "{names:?}");
    }

    #[test]
    fn expands_files_and_recurses_into_directories() {
        let out = expand(&build_iso(), "disc.iso", Limits::default());
        assert!(out.complete);
        let files = out.files;
        let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"disc.iso!KEY.ENV"), "{paths:?}");
        assert!(paths.contains(&"disc.iso!SUB/NOTES.TXT"), "{paths:?}");
        assert_eq!(files.len(), 2, "only real files, no . or .. entries");

        let key = files.iter().find(|f| f.path.ends_with("KEY.ENV")).unwrap();
        assert!(String::from_utf8_lossy(&key.content).contains("AKIA0123456789ABCDEF"));
    }

    #[test]
    fn a_non_iso_is_rejected_by_magic_not_trusted_by_name() {
        // `.img` names half a dozen formats; content decides.
        assert!(!is_iso(b"not a disc image at all"));
        assert!(!is_iso(&vec![0u8; 64 * SECTOR]));
        assert!(is_iso(&build_iso()));
        assert!(expand(b"junk", "x.iso", Limits::default()).files.is_empty());
    }

    #[test]
    fn truncated_and_malformed_images_yield_what_they_can() {
        let full = build_iso();
        // Cut the image short: parsing must not panic or read out of bounds.
        for cut in [SECTOR, 17 * SECTOR, 21 * SECTOR, full.len() - 1] {
            let files = expand(&full[..cut], "disc.iso", Limits::default()).files;
            assert!(files.len() <= 2, "cut at {cut} produced {}", files.len());
        }
        // A record claiming an extent past the end is skipped, not fatal, and
        // the image no longer counts as fully read.
        let mut bad = full.clone();
        let off = ROOT_LBA_OFFSET + 34 + 34 + 2; // KEY.ENV's extent, after . and ..
        bad[off..off + 4].copy_from_slice(&9_999_999u32.to_le_bytes());
        let out = expand(&bad, "disc.iso", Limits::default());
        assert!(out.files.iter().all(|f| !f.path.ends_with("KEY.ENV")));
        assert!(!out.complete);
    }

    /// Sector 20 (the root directory), third record, is the KEY.ENV entry.
    const ROOT_LBA_OFFSET: usize = 20 * SECTOR;

    #[test]
    fn a_cyclic_image_cannot_loop_forever() {
        let mut img = build_iso();
        // Point SUB's extent back at the root.
        let sub_rec = ROOT_LBA_OFFSET + 34 + 34 + (33 + 9 + 1); // ., .., KEY.ENV
        img[sub_rec + 2..sub_rec + 6].copy_from_slice(&20u32.to_le_bytes());
        let files = expand(&img, "disc.iso", Limits::default()).files;
        assert!(files.len() < 100, "cycle produced {} files", files.len());
    }

    #[test]
    fn limits_bound_the_output() {
        let iso = build_iso();
        let capped = Limits {
            max_files: 1,
            ..Limits::default()
        };
        let out = expand(&iso, "disc.iso", capped);
        assert_eq!(out.files.len(), 1);
        assert!(!out.complete, "the second file was never read");

        let tiny = Limits {
            max_file_bytes: 4,
            ..Limits::default()
        };
        let out = expand(&iso, "disc.iso", tiny);
        assert!(out.files.iter().all(|f| f.content.len() <= 4));
        assert!(!out.complete, "the files were cut short");

        // An image larger than the input cap is not read at all.
        let strict = Limits {
            max_input_bytes: 10,
            ..Limits::default()
        };
        let out = expand(&iso, "disc.iso", strict);
        assert!(out.files.is_empty());
        assert!(!out.complete);

        let shallow = Limits {
            max_depth: 0,
            ..Limits::default()
        };
        // Depth 0 still reads the root, but does not descend into SUB.
        let out = expand(&iso, "disc.iso", shallow);
        assert!(
            out.files.iter().all(|f| !f.path.contains("SUB/")),
            "{:?}",
            out.files
        );
        assert!(!out.complete, "SUB was never read");
    }

    #[test]
    fn the_task_gates_on_extension_and_is_binary_safe() {
        let t = IsoExpander::default();
        assert!(t.applies(Path::new("a.iso")));
        assert!(t.applies(Path::new("A.ISO")));
        assert!(t.applies(Path::new("b.img")));
        assert!(!t.applies(Path::new("c.txt")));
        assert!(t.binary_safe(), "a disc image is binary by nature");
        assert_eq!(t.needs(), ArtifactKind::Bytes);
        assert_eq!(t.provides(), ArtifactKind::Files);

        // A non-ISO with an ISO name yields no files rather than an error.
        let out = t
            .run(Path::new("x.iso"), &Artifact::Bytes(b"nope".to_vec()))
            .unwrap();
        assert!(matches!(out, Artifact::Files(f) if f.files.is_empty() && f.complete));
    }
}

#[cfg(test)]
mod real_image_tests {
    use super::*;

    /// Checks the parser against a real `genisoimage` image, when the tool is
    /// available.
    #[test]
    fn parses_an_image_written_by_genisoimage() {
        let Ok(out) = std::process::Command::new("genisoimage")
            .args(["-quiet", "-o", "-", "-r"])
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))
            .output()
        else {
            eprintln!("genisoimage unavailable; skipping real-image check");
            return;
        };
        if !out.status.success() || out.stdout.len() < 32 * SECTOR {
            eprintln!("genisoimage produced nothing usable; skipping");
            return;
        }
        assert!(is_iso(&out.stdout), "genisoimage output not recognised");

        let files = expand(&out.stdout, "src.iso", Limits::default()).files;
        assert!(!files.is_empty(), "no files extracted from a real image");

        // The crate's sources are on the disc; check one round-tripped.
        let iso_rs = files
            .iter()
            .find(|f| f.path.to_ascii_lowercase().contains("iso.rs"))
            .expect("iso.rs should be on the image");
        let text = String::from_utf8_lossy(&iso_rs.content);
        assert!(
            text.contains("ISO 9660"),
            "extracted content does not look like iso.rs"
        );
    }
}
