//! Archive expansion: a [`FileTask`] that turns an archive's bytes into the
//! [`VirtualFile`](exfil_core::VirtualFile)s inside it.
//!
//! This is the `Bytes -> Files` edge. The engine feeds the files back through
//! the pipeline (with a depth cap), and each gets a `contained_in` edge to the
//! archive.
//!
//! Supported: zip (`.zip`, `.jar`, `.war`), tar (`.tar`), gzipped tar
//! (`.tar.gz`, `.tgz`), and single-member gzip (`.gz`).
//!
//! # Safety
//!
//! Bounded by [`container::Limits`](crate::container::Limits) (per-file,
//! total, and file-count caps) against decompression bombs. Unreadable
//! archives yield no files rather than failing the scan, and whatever a cap
//! or an error leaves out marks the archive as not fully examined.
//!
//! The caps bound output, not how much of the archive is inspected, so
//! padding can't push a payload out of reach.

use std::io::Read;
use std::path::Path;

use anyhow::Result;

use exfil_task::{Artifact, ArtifactKind, Expanded, FileTask};

use crate::container::{Emitter, Limits};

/// Expands supported archives into their contained files.
#[derive(Debug, Default)]
pub struct ArchiveExpander {
    limits: Limits,
}

impl ArchiveExpander {
    /// An expander with custom limits.
    pub fn with_limits(limits: Limits) -> Self {
        Self { limits }
    }

    /// The archive flavor a filename implies, if any.
    fn kind_of(path: &Path) -> Option<Kind> {
        let name = exfil_core::leaf_name(path)?.to_ascii_lowercase();
        if name.ends_with(".zip") || name.ends_with(".jar") || name.ends_with(".war") {
            Some(Kind::Zip)
        } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            Some(Kind::TarGz)
        } else if name.ends_with(".tar") {
            Some(Kind::Tar)
        } else if name.ends_with(".gz") {
            Some(Kind::Gz)
        } else {
            None
        }
    }
}

/// The recognized archive flavors.
enum Kind {
    Zip,
    Tar,
    TarGz,
    Gz,
}

impl FileTask for ArchiveExpander {
    fn name(&self) -> &str {
        "archive-expand"
    }

    fn needs(&self) -> ArtifactKind {
        ArtifactKind::Bytes
    }

    fn provides(&self) -> ArtifactKind {
        ArtifactKind::Files
    }

    fn applies(&self, path: &Path) -> bool {
        Self::kind_of(path).is_some()
    }

    /// Archives are binary.
    fn binary_safe(&self) -> bool {
        true
    }

    fn run(&self, path: &Path, input: &Artifact) -> Result<Artifact> {
        let Artifact::Bytes(bytes) = input else {
            anyhow::bail!("archive-expand: expected Bytes input");
        };
        let container = path.to_string_lossy();
        let expanded = match Self::kind_of(path) {
            Some(Kind::Zip) => expand_zip(&container, bytes, &self.limits),
            Some(Kind::Tar) => expand_tar(&container, bytes, &self.limits),
            Some(Kind::TarGz) if !bytes.starts_with(GZIP_MAGIC) => Expanded::all(Vec::new()),
            Some(Kind::TarGz) => {
                let (decoded, whole) = gunzip(bytes, self.limits.max_total_bytes);
                let mut expanded = expand_tar(&container, &decoded, &self.limits);
                expanded.complete &= whole;
                expanded
            }
            Some(Kind::Gz) => expand_gz(path, &container, bytes, &self.limits),
            None => Expanded::all(Vec::new()),
        };
        Ok(Artifact::Files(expanded))
    }
}

const GZIP_MAGIC: &[u8] = &[0x1f, 0x8b];

/// A file named like an archive that couldn't be opened. Broken if it has the
/// format's magic, so part of it went unread; otherwise it just isn't an
/// archive, and the other tasks already scanned its bytes.
fn not_read(has_magic: bool) -> Expanded {
    if has_magic {
        Expanded::unreadable()
    } else {
        Expanded::all(Vec::new())
    }
}

/// Decompress a gzip stream, every member of it, up to `cap` bytes. The flag
/// is false when the stream was corrupt or went past the cap.
fn gunzip(bytes: &[u8], cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let decoder = flate2::read::MultiGzDecoder::new(bytes);
    // One byte over the cap tells a stream that ends at the cap from one
    // that keeps going.
    let read = decoder.take(cap as u64 + 1).read_to_end(&mut out);
    let whole = read.is_ok() && out.len() <= cap;
    out.truncate(cap);
    (out, whole)
}

/// Expand a zip archive, skipping directories and oversize entries.
///
/// Walks the whole central directory; only entries that yield a file spend
/// budget, so padding with empty entries can't hide what follows.
fn expand_zip(container: &str, bytes: &[u8], limits: &Limits) -> Expanded {
    let reader = std::io::Cursor::new(bytes);
    let Ok(mut archive) = zip::ZipArchive::new(reader) else {
        return not_read(bytes.starts_with(b"PK"));
    };
    let mut out = Emitter::new(container, *limits);
    for i in 0..archive.len() {
        let Ok(entry) = archive.by_index(i) else {
            out.left_out();
            continue;
        };
        if !entry.is_file() {
            continue;
        }
        if out.is_full() {
            out.left_out();
            break;
        }
        // Refuse on the declared size before decompressing.
        if entry.size() as usize > limits.max_file_bytes {
            out.left_out();
            continue;
        }
        // Skip names that aren't valid UTF-8 rather than guess an encoding.
        let Ok(name) = entry.name().map(|n| n.to_string()) else {
            out.left_out();
            continue;
        };
        let mut buf = Vec::new();
        if entry
            .take(limits.max_file_bytes as u64 + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            out.left_out();
            continue;
        }
        // Oversize entries are dropped, not clamped: half a deflate stream is
        // useless. The declared size can lie, so this checks again.
        out.push(&name, buf);
    }
    out.finish()
}

/// Expand a (already-decompressed) tar archive.
fn expand_tar(container: &str, bytes: &[u8], limits: &Limits) -> Expanded {
    let mut archive = tar::Archive::new(std::io::Cursor::new(bytes));
    let Ok(entries) = archive.entries() else {
        return Expanded::unreadable();
    };
    let mut out = Emitter::new(container, *limits);
    for (i, entry) in entries.enumerate() {
        // A broken header ends the walk: the reader can't find the next one.
        let Ok(entry) = entry else {
            // Plain tar has no magic before ustar, so a bad first header
            // most likely means this isn't a tar at all.
            if i == 0 && bytes.get(257..262) != Some(b"ustar".as_slice()) {
                return Expanded::all(Vec::new());
            }
            out.left_out();
            break;
        };
        // Contiguous and sparse entries are files too: tar extracts both as
        // regular files, and the entry reader fills a sparse one's holes.
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse()) {
            continue;
        }
        if out.is_full() {
            out.left_out();
            break;
        }
        // Skipped whole, like zip: a tar entry cut at the cap would be
        // scanned as if it were the whole file.
        if entry.size() > limits.max_file_bytes as u64 {
            out.left_out();
            continue;
        }
        let name = entry
            .path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "?".into());
        let mut buf = Vec::new();
        if entry
            .take(limits.max_file_bytes as u64 + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            out.left_out();
            continue;
        }
        out.push(&name, buf);
    }
    out.finish()
}

/// Expand a single-member gzip file (`foo.txt.gz` -> `foo.txt`).
fn expand_gz(path: &Path, container: &str, bytes: &[u8], limits: &Limits) -> Expanded {
    if !bytes.starts_with(GZIP_MAGIC) {
        return Expanded::all(Vec::new());
    }
    let (decoded, whole) = gunzip(bytes, limits.max_file_bytes);
    // `strip_suffix`, not `trim_end_matches`, so `archive.gz.gz` becomes
    // `archive.gz`.
    let inner = exfil_core::leaf_name(path)
        .map(|n| n.strip_suffix(".gz").unwrap_or(n).to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "content".into());
    let mut out = Emitter::new(container, *limits);
    if !decoded.is_empty() {
        // Plain text decompresses in order, so the part read is still worth
        // scanning when the rest is past the cap.
        out.push_clamped(&inner, decoded);
    }
    if !whole {
        out.left_out();
    }
    out.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use exfil_core::VirtualFile;
    use std::io::Write;

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in entries {
                w.start_file(*name, opts).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        buf
    }

    fn run(path: &str, bytes: Vec<u8>) -> Vec<VirtualFile> {
        expand(ArchiveExpander::default(), path, bytes).files
    }

    fn expand(exp: ArchiveExpander, path: &str, bytes: Vec<u8>) -> Expanded {
        assert!(exp.applies(Path::new(path)), "should apply to {path}");
        let Artifact::Files(out) = exp.run(Path::new(path), &Artifact::Bytes(bytes)).unwrap()
        else {
            panic!("expander must produce Files");
        };
        out
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut gz = Vec::new();
        let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap();
        gz
    }

    fn small(max_file_bytes: usize, max_total_bytes: usize) -> ArchiveExpander {
        ArchiveExpander::with_limits(Limits {
            max_file_bytes,
            max_total_bytes,
            max_files: 100,
            ..Limits::default()
        })
    }

    #[test]
    fn an_oversize_tar_entry_is_skipped_not_truncated() {
        let big = vec![b'a'; 2048];
        let out = expand(
            small(1024, 1 << 20),
            "t.tar",
            tar_of(&[("big.txt", &big), ("small.txt", b"ok")]),
        );
        let paths: Vec<&str> = out.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            ["t.tar!small.txt"],
            "no 1024-byte stand-in for big.txt"
        );
        assert!(!out.complete, "big.txt was never searched");
    }

    #[test]
    fn a_tar_gz_past_the_total_cap_is_incomplete() {
        let data = vec![b'x'; 600];
        let tar = tar_of(&[("a", &data), ("b", &data)]);
        let out = expand(small(1 << 20, 1000), "t.tgz", gzip(&tar));
        assert!(!out.complete);
    }

    #[test]
    fn a_gz_past_the_file_cap_keeps_its_prefix_and_is_incomplete() {
        let out = expand(small(16, 1 << 20), "notes.txt.gz", gzip(&[b'k'; 64]));
        assert_eq!(out.files.len(), 1);
        assert_eq!(out.files[0].content.len(), 16);
        assert!(!out.complete);
    }

    #[test]
    fn a_whole_archive_is_complete() {
        let out = expand(
            ArchiveExpander::default(),
            "t.tgz",
            gzip(&tar_of(&[("a", b"one"), ("b", b"two")])),
        );
        assert_eq!(out.files.len(), 2);
        assert!(out.complete);
    }

    #[test]
    fn a_broken_archive_is_incomplete() {
        let mut zip = zip_of(&[("a", b"one")]);
        zip.truncate(zip.len() / 2);
        let out = expand(ArchiveExpander::default(), "broken.zip", zip);
        assert!(out.files.is_empty());
        assert!(!out.complete);

        let mut gz = gzip(&[b'x'; 4096]);
        gz.truncate(gz.len() / 2);
        assert!(!expand(ArchiveExpander::default(), "broken.gz", gz).complete);
    }

    #[test]
    fn a_file_merely_named_like_an_archive_is_not_partial() {
        for name in ["notes.zip", "notes.tar", "notes.tgz", "notes.gz"] {
            let out = expand(
                ArchiveExpander::default(),
                name,
                b"just some text\n".to_vec(),
            );
            assert!(out.files.is_empty(), "{name}");
            assert!(out.complete, "{name}");
        }
    }

    #[test]
    fn a_full_archive_with_more_files_is_incomplete() {
        let e = b"x".as_slice();
        let exp = ArchiveExpander::with_limits(Limits {
            max_files: 2,
            ..Limits::default()
        });
        let out = expand(exp, "z.zip", zip_of(&[("a", e), ("b", e), ("c", e)]));
        assert_eq!(out.files.len(), 2);
        assert!(!out.complete, "c was never read");
    }

    #[test]
    fn expands_zip_entries_with_container_paths() {
        let bytes = zip_of(&[
            ("app/.env", b"AWS=AKIA0123456789ABCDEF"),
            ("readme.md", b"hello"),
        ]);
        let files = run("dist.zip", bytes);
        assert_eq!(files.len(), 2);
        assert!(files.iter().any(|f| f.path == "dist.zip!app/.env"));
        assert!(files
            .iter()
            .find(|f| f.path.ends_with(".env"))
            .is_some_and(|f| f.content.starts_with(b"AWS=")));
    }

    #[test]
    fn jar_is_treated_as_zip() {
        let files = run("lib.jar", zip_of(&[("META-INF/x", b"data")]));
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "lib.jar!META-INF/x");
    }

    /// Concatenated gzip members are one file to `gunzip`, so read them all.
    #[test]
    fn every_gzip_member_is_expanded() {
        let mut gz = Vec::new();
        for part in [&b"benign\n"[..], &b"second member\n"[..]] {
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            enc.write_all(part).unwrap();
            enc.finish().unwrap();
        }
        let files = run("x.txt.gz", gz);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].content, b"benign\nsecond member\n");
    }

    #[test]
    fn single_gzip_yields_one_file_without_gz_suffix() {
        let mut gz = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            enc.write_all(b"key = AKIA0123456789ABCDEF\n").unwrap();
            enc.finish().unwrap();
        }
        let files = run("secrets.txt.gz", gz);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "secrets.txt.gz!secrets.txt");
        assert!(files[0].content.starts_with(b"key = "));
    }

    #[test]
    fn per_entry_cap_skips_oversize_entries() {
        let big = vec![b'a'; 2048];
        let bytes = zip_of(&[("big.txt", &big), ("small.txt", b"ok")]);
        let exp = ArchiveExpander::with_limits(Limits {
            max_file_bytes: 1024,
            max_total_bytes: 1 << 20,
            max_files: 100,
            ..Limits::default()
        });
        let Artifact::Files(out) = exp
            .run(Path::new("a.zip"), &Artifact::Bytes(bytes))
            .unwrap()
        else {
            unreachable!()
        };
        let files = out.files;
        assert_eq!(files.len(), 1, "oversize entry dropped");
        assert_eq!(files[0].path, "a.zip!small.txt");
    }

    #[test]
    fn does_not_apply_to_plain_files() {
        let exp = ArchiveExpander::default();
        assert!(!exp.applies(Path::new("main.rs")));
        assert!(!exp.applies(Path::new("archive.txt")));
    }

    #[test]
    fn corrupt_archive_yields_no_files() {
        let files = run("broken.zip", b"not a real zip".to_vec());
        assert!(files.is_empty());
    }

    /// Build a tar archive of `(name, bytes)` entries.
    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    #[test]
    fn a_contiguous_tar_entry_is_read_like_a_file() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Continuous);
        header.set_size(8);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "secret.env", &b"secret=1"[..])
            .unwrap();
        let files = run("bundle.tar", builder.into_inner().unwrap());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "bundle.tar!secret.env");
    }

    #[test]
    fn expands_tar_entries() {
        let files = run(
            "bundle.tar",
            tar_of(&[("etc/app.conf", b"secret=1"), ("readme", b"hi")]),
        );
        assert_eq!(files.len(), 2);
        assert!(files.iter().any(|f| f.path == "bundle.tar!etc/app.conf"));
    }

    #[test]
    fn expands_tar_gz_and_tgz() {
        let tar = tar_of(&[("inner.txt", b"AKIA0123456789ABCDEF")]);
        let mut gz = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            enc.write_all(&tar).unwrap();
            enc.finish().unwrap();
        }
        for name in ["release.tar.gz", "release.tgz"] {
            let files = run(name, gz.clone());
            assert_eq!(files.len(), 1, "{name}");
            assert_eq!(files[0].path, format!("{name}!inner.txt"));
            assert!(files[0].content.starts_with(b"AKIA"));
        }
    }

    #[test]
    fn total_cap_stops_expansion() {
        // Three 400-byte entries with a 900-byte total budget: the third
        // pushes past the cap and is dropped.
        let e = vec![b'x'; 400];
        let bytes = zip_of(&[("a", &e), ("b", &e), ("c", &e)]);
        let exp = ArchiveExpander::with_limits(Limits {
            max_file_bytes: 1 << 20,
            max_total_bytes: 900,
            max_files: 100,
            ..Limits::default()
        });
        let Artifact::Files(out) = exp
            .run(Path::new("z.zip"), &Artifact::Bytes(bytes))
            .unwrap()
        else {
            unreachable!()
        };
        let files = out.files;
        assert_eq!(files.len(), 2, "third entry exceeds total cap");
    }

    #[test]
    fn max_entries_cap_limits_count() {
        let e = b"x".as_slice();
        let bytes = tar_of(&[("a", e), ("b", e), ("c", e)]);
        let exp = ArchiveExpander::with_limits(Limits {
            max_file_bytes: 1 << 20,
            max_total_bytes: 1 << 20,
            max_files: 2,
            ..Limits::default()
        });
        let Artifact::Files(out) = exp
            .run(Path::new("z.tar"), &Artifact::Bytes(bytes))
            .unwrap()
        else {
            unreachable!()
        };
        let files = out.files;
        assert_eq!(files.len(), 2, "capped at max_entries");
    }

    /// Regression: the zip walk stopped at index `max_entries`, so empty
    /// directory entries used up the budget and hid what came after.
    #[test]
    fn directory_padding_cannot_hide_a_later_entry() {
        let mut buf = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            for i in 0..12 {
                w.add_directory(format!("pad{i:05}"), opts).unwrap();
            }
            w.start_file("payload.env", opts).unwrap();
            w.write_all(b"AWS=AKIA0123456789ABCDEF\n").unwrap();
            w.finish().unwrap();
        }
        // Budget smaller than the padding.
        let exp = ArchiveExpander::with_limits(Limits {
            max_files: 4,
            ..Limits::default()
        });
        let Artifact::Files(out) = exp
            .run(Path::new("evade.zip"), &Artifact::Bytes(buf))
            .unwrap()
        else {
            unreachable!()
        };
        let files = out.files;
        assert_eq!(files.len(), 1, "directories must not spend the budget");
        assert_eq!(files[0].path, "evade.zip!payload.env");
    }

    #[test]
    fn gz_suffix_is_stripped_once_not_repeatedly() {
        let mut gz = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            enc.write_all(b"data").unwrap();
            enc.finish().unwrap();
        }
        // `trim_end_matches` would strip both suffixes and yield `backup`.
        let files = run("backup.gz.gz", gz);
        assert_eq!(files[0].path, "backup.gz.gz!backup.gz");
    }

    #[test]
    fn empty_gzip_yields_nothing() {
        let mut gz = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            enc.write_all(b"").unwrap();
            enc.finish().unwrap();
        }
        assert!(run("empty.gz", gz).is_empty());
    }

    #[test]
    fn non_archive_run_returns_no_files() {
        // A path the expander doesn't recognize produces an empty Files set.
        let exp = ArchiveExpander::default();
        let Artifact::Files(out) = exp
            .run(Path::new("plain.txt"), &Artifact::Bytes(b"data".to_vec()))
            .unwrap()
        else {
            unreachable!()
        };
        let files = out.files;
        assert!(files.is_empty());
    }

    #[test]
    fn wrong_artifact_input_errors() {
        let exp = ArchiveExpander::default();
        let err = exp
            .run(Path::new("a.zip"), &Artifact::Matches(vec![]))
            .unwrap_err();
        assert!(err.to_string().contains("expected Bytes"), "{err}");
    }
}
