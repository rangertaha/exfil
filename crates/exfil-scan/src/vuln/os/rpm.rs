//! rpm's package databases: `rpmdb.sqlite` (RHEL 9 family and newer),
//! BerkeleyDB `Packages` (RHEL/CentOS 7 and 8, Amazon Linux 2) and NDB
//! `Packages.db` (SUSE).
//!
//! Each package is one rpm header blob: big-endian
//! `il` (entry count) and `dl` (data length), `il` 16-byte index entries
//! `(tag, type, offset, count)`, then `dl` bytes of data.

use anyhow::{bail, Context, Result};

use super::OsPackage;

/// Installed packages in an `rpmdb.sqlite` file's bytes.
pub fn parse_sqlite(content: &[u8]) -> Result<Vec<OsPackage>> {
    // rusqlite opens files, not buffers: the bytes go to a private temp file.
    let mut file = tempfile::NamedTempFile::new().context("create temp rpmdb")?;
    std::io::Write::write_all(&mut file, content).context("write temp rpmdb")?;
    let conn = rusqlite::Connection::open_with_flags(
        file.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .context("open rpmdb.sqlite")?;
    let mut stmt = conn
        .prepare("SELECT blob FROM Packages")
        .context("rpmdb.sqlite has no Packages table")?;
    let blobs = stmt
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .context("read rpm headers")?;
    let (mut out, mut rows, mut bad) = (Vec::new(), 0usize, 0usize);
    for blob in blobs {
        rows += 1;
        match blob.ok().as_deref().and_then(decode) {
            Some(Some(p)) => out.push(p),
            Some(None) => {} // gpg-pubkey pseudo-package
            None => bad += 1,
        }
    }
    if rows > 0 && bad == rows {
        bail!("no rpm header in rpmdb.sqlite could be decoded");
    }
    Ok(out)
}

/// Installed packages in a BerkeleyDB hash `Packages` file's bytes. Each
/// value is a header blob, stored on a chain of overflow pages.
pub fn parse_bdb(content: &[u8]) -> Result<Vec<OsPackage>> {
    const HASH_MAGIC: u32 = 0x0006_1561;
    const P_HASH_UNSORTED: u8 = 2;
    const P_OVERFLOW: u8 = 7;
    const P_HASHMETA: u8 = 8;
    const P_HASH: u8 = 13;
    const H_OFFPAGE: u8 = 3;
    const PAGE_HEADER: usize = 26;

    let raw = |at: usize| -> Option<[u8; 4]> { content.get(at..at + 4)?.try_into().ok() };
    // The file is in the byte order of the machine that wrote it.
    let big = match raw(12) {
        Some(b) if u32::from_le_bytes(b) == HASH_MAGIC => false,
        Some(b) if u32::from_be_bytes(b) == HASH_MAGIC => true,
        _ => bail!("not a BerkeleyDB hash database"),
    };
    let u32_at = |page: &[u8], at: usize| -> Option<u32> {
        let b: [u8; 4] = page.get(at..at + 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let u16_at = |page: &[u8], at: usize| -> Option<usize> {
        let b: [u8; 2] = page.get(at..at + 2)?.try_into().ok()?;
        Some(if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        } as usize)
    };
    if content.get(25) != Some(&P_HASHMETA) {
        bail!("BerkeleyDB file is not a hash database");
    }
    let page_size = u32_at(content, 20).context("BerkeleyDB page size")? as usize;
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        bail!("BerkeleyDB page size {page_size} is not valid");
    }
    let pages = content.len() / page_size;
    let page = |n: usize| content.get(n * page_size..(n + 1) * page_size);

    let (mut out, mut values, mut bad) = (Vec::new(), 0usize, 0usize);
    for n in 1..pages {
        let Some(p) = page(n) else { break };
        if p[25] != P_HASH && p[25] != P_HASH_UNSORTED {
            continue;
        }
        let entries = u16_at(p, 20).unwrap_or(0);
        // Entries alternate key, value; the value is what's wanted.
        for i in (1..entries).step_by(2) {
            let Some(at) = u16_at(p, PAGE_HEADER + 2 * i) else {
                break;
            };
            if p.get(at) != Some(&H_OFFPAGE) {
                continue;
            }
            let (Some(mut next), Some(len)) = (u32_at(p, at + 4), u32_at(p, at + 8)) else {
                continue;
            };
            let len = len as usize;
            let mut blob = Vec::with_capacity(len.min(content.len()));
            // Bounded by the page count, so a cycle can't spin forever.
            for _ in 0..pages {
                let Some(o) = page(next as usize).filter(|o| o[25] == P_OVERFLOW) else {
                    break;
                };
                let used = u16_at(o, 22).unwrap_or(0).min(page_size - PAGE_HEADER);
                blob.extend_from_slice(&o[PAGE_HEADER..PAGE_HEADER + used]);
                next = u32_at(o, 16).unwrap_or(0);
                if next == 0 || blob.len() >= len {
                    break;
                }
            }
            values += 1;
            blob.truncate(len);
            match decode(&blob) {
                Some(Some(p)) => out.push(p),
                Some(None) => {}
                None => bad += 1,
            }
        }
    }
    if values > 0 && bad == values {
        bail!("no rpm header in the BerkeleyDB Packages file could be decoded");
    }
    Ok(out)
}

/// Installed packages in an NDB `Packages.db` file's bytes: a slot table
/// pointing at header blobs, all little-endian.
pub fn parse_ndb(content: &[u8]) -> Result<Vec<OsPackage>> {
    const SLOT_SIZE: usize = 16;
    const SLOTS_PER_PAGE: usize = 4096 / SLOT_SIZE;
    const BLOCK: usize = 16;
    let le = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            content.get(at..at + 4)?.try_into().ok()?,
        ))
    };
    if content.get(..4) != Some(b"RpmP".as_slice()) {
        bail!("not an NDB Packages.db");
    }
    let npages = le(12).context("NDB page count")? as usize;
    // The header takes the first two slots.
    let slots = npages
        .saturating_mul(SLOTS_PER_PAGE)
        .min(content.len() / SLOT_SIZE);
    let (mut out, mut values, mut bad) = (Vec::new(), 0usize, 0usize);
    for i in 2..slots {
        let at = i * SLOT_SIZE;
        if content.get(at..at + 4) != Some(b"Slot".as_slice()) {
            continue;
        }
        let (Some(index), Some(offset)) = (le(at + 4), le(at + 8)) else {
            continue;
        };
        if index == 0 {
            continue; // a free slot
        }
        let blob_at = offset as usize * BLOCK;
        if content.get(blob_at..blob_at + 4) != Some(b"BlbS".as_slice())
            || le(blob_at + 4) != Some(index)
        {
            bad += 1;
            values += 1;
            continue;
        }
        let Some(len) = le(blob_at + 12) else {
            continue;
        };
        let start = blob_at + 16;
        values += 1;
        match content
            .get(start..start.saturating_add(len as usize))
            .and_then(decode)
        {
            Some(Some(p)) => out.push(p),
            Some(None) => {}
            None => bad += 1,
        }
    }
    if values > 0 && bad == values {
        bail!("no rpm header in Packages.db could be decoded");
    }
    Ok(out)
}

const TAG_NAME: u32 = 1000;
const TAG_VERSION: u32 = 1001;
const TAG_RELEASE: u32 = 1002;
const TAG_EPOCH: u32 = 1003;
const TAG_LICENSE: u32 = 1014;
const TAG_SOURCERPM: u32 = 1044;
const TYPE_INT32: u32 = 4;
const TYPE_STRING: u32 = 6;

/// Decode one header blob: `None` when it is malformed, `Some(None)` for the
/// `gpg-pubkey` entries rpm stores keys as.
fn decode(blob: &[u8]) -> Option<Option<OsPackage>> {
    let be = |at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(blob.get(at..at + 4)?.try_into().ok()?))
    };
    let il = be(0)? as usize;
    let dl = be(4)? as usize;
    let data_start = 8usize.checked_add(il.checked_mul(16)?)?;
    let data = blob.get(data_start..data_start.checked_add(dl)?)?;
    let mut tags = std::collections::HashMap::new();
    for k in 0..il {
        let at = 8 + k * 16;
        let (tag, ty, off) = (be(at)?, be(at + 4)?, be(at + 8)? as usize);
        tags.insert(tag, (ty, off));
    }
    let string = |tag: u32| -> Option<String> {
        let &(ty, off) = tags.get(&tag)?;
        if ty != TYPE_STRING {
            return None;
        }
        let rest = data.get(off..)?;
        let end = rest.iter().position(|b| *b == 0)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    };
    let name = string(TAG_NAME)?;
    let version = string(TAG_VERSION)?;
    let release = string(TAG_RELEASE)?;
    if name == "gpg-pubkey" {
        return Some(None);
    }
    let epoch = tags.get(&TAG_EPOCH).and_then(|&(ty, off)| {
        (ty == TYPE_INT32)
            .then(|| data.get(off..off + 4))?
            .map(|b| u32::from_be_bytes(b.try_into().unwrap_or_default()))
    });
    let evr = match epoch {
        Some(e) if e > 0 => format!("{e}:{version}-{release}"),
        _ => format!("{version}-{release}"),
    };
    // `openssl-3.0.7-24.el9.src.rpm` → `openssl`: strip `.src.rpm`, then the
    // release and version (the last two `-` fields).
    let source = string(TAG_SOURCERPM)
        .and_then(|s| {
            let s = s.strip_suffix(".src.rpm")?.to_string();
            let (rest, _rel) = s.rsplit_once('-')?;
            let (name, _ver) = rest.rsplit_once('-')?;
            Some(name.to_string())
        })
        .unwrap_or_else(|| name.clone());
    Some(Some(OsPackage {
        name,
        version: evr.clone(),
        source,
        source_version: evr,
        line: 0,
        license: string(TAG_LICENSE).filter(|l| !l.trim().is_empty()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    enum Value {
        Str(&'static str),
        Int(u32),
    }

    /// Encode an rpm header blob (the database form: no lead, no magic).
    fn header(tags: &[(u32, Value)]) -> Vec<u8> {
        let mut index = Vec::new();
        let mut data = Vec::new();
        for (tag, v) in tags {
            let (ty, bytes): (u32, Vec<u8>) = match v {
                Value::Str(s) => (6, [s.as_bytes(), &[0]].concat()),
                Value::Int(n) => {
                    while data.len() % 4 != 0 {
                        data.push(0);
                    }
                    (4, n.to_be_bytes().to_vec())
                }
            };
            index.extend(tag.to_be_bytes());
            index.extend(ty.to_be_bytes());
            index.extend((data.len() as u32).to_be_bytes());
            index.extend(1u32.to_be_bytes());
            data.extend(bytes);
        }
        let mut out = Vec::new();
        out.extend((tags.len() as u32).to_be_bytes());
        out.extend((data.len() as u32).to_be_bytes());
        out.extend(index);
        out.extend(data);
        out
    }

    fn db(blobs: &[Vec<u8>]) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rpmdb.sqlite");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)",
            [],
        )
        .unwrap();
        for b in blobs {
            conn.execute("INSERT INTO Packages (blob) VALUES (?1)", [b])
                .unwrap();
        }
        drop(conn);
        std::fs::read(&path).unwrap()
    }

    #[test]
    fn packages_decode_from_header_blobs() {
        let ssl = header(&[
            (1000, Value::Str("openssl-libs")),
            (1001, Value::Str("3.0.7")),
            (1002, Value::Str("24.el9")),
            (1003, Value::Int(1)),
            (1044, Value::Str("openssl-3.0.7-24.el9.src.rpm")),
        ]);
        let key = header(&[
            (1000, Value::Str("gpg-pubkey")),
            (1001, Value::Str("fd431d51")),
            (1002, Value::Str("4ae0493b")),
        ]);
        let bash = header(&[
            (1000, Value::Str("bash")),
            (1001, Value::Str("5.1.8")),
            (1002, Value::Str("9.el9")),
            (1044, Value::Str("bash-5.1.8-9.el9.src.rpm")),
        ]);
        let p = parse_sqlite(&db(&[ssl, key, bash, vec![1, 2, 3]])).unwrap();
        assert_eq!(p.len(), 2, "{p:?}");
        assert_eq!(
            (
                p[0].name.as_str(),
                p[0].version.as_str(),
                p[0].source.as_str()
            ),
            ("openssl-libs", "1:3.0.7-24.el9", "openssl")
        );
        assert_eq!(
            (p[1].version.as_str(), p[1].source.as_str()),
            ("5.1.8-9.el9", "bash")
        );
    }

    #[test]
    fn a_database_of_only_garbage_is_an_error() {
        assert!(parse_sqlite(&db(&[vec![9, 9, 9]])).is_err());
        assert!(parse_sqlite(b"not sqlite").is_err());
    }

    fn bash() -> Vec<u8> {
        header(&[
            (1000, Value::Str("bash")),
            (1001, Value::Str("4.2.46")),
            (1002, Value::Str("34.el7")),
            (1014, Value::Str("GPLv3+")),
            (1044, Value::Str("bash-4.2.46-34.el7.src.rpm")),
        ])
    }

    /// A BerkeleyDB hash file holding `blob` as one value, spread over
    /// overflow pages of `page` bytes, in either byte order.
    fn bdb(blob: &[u8], page: usize, big: bool) -> Vec<u8> {
        let put32 = |buf: &mut Vec<u8>, at: usize, v: u32| {
            let b = if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            };
            buf[at..at + 4].copy_from_slice(&b);
        };
        let put16 = |buf: &mut Vec<u8>, at: usize, v: u16| {
            let b = if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            };
            buf[at..at + 2].copy_from_slice(&b);
        };
        let room = page - 26;
        let chunks: Vec<&[u8]> = blob.chunks(room).collect();
        let total = 2 + chunks.len();
        let mut f = vec![0u8; total * page];
        // Meta page.
        put32(&mut f, 12, 0x0006_1561);
        put32(&mut f, 20, page as u32);
        f[25] = 8;
        put32(&mut f, 32, (total - 1) as u32);
        // Page 1: a hash page with a key and an off-page value.
        let p1 = page;
        f[p1 + 25] = 13;
        put16(&mut f, p1 + 20, 2);
        let key_at = page - 8;
        let val_at = page - 20;
        put16(&mut f, p1 + 26, key_at as u16);
        put16(&mut f, p1 + 28, val_at as u16);
        f[p1 + key_at] = 1;
        f[p1 + val_at] = 3;
        put32(&mut f, p1 + val_at + 4, 2);
        put32(&mut f, p1 + val_at + 8, blob.len() as u32);
        // The overflow chain.
        for (n, chunk) in chunks.iter().enumerate() {
            let at = (2 + n) * page;
            f[at + 25] = 7;
            put16(&mut f, at + 22, chunk.len() as u16);
            let next = if n + 1 < chunks.len() {
                (3 + n) as u32
            } else {
                0
            };
            put32(&mut f, at + 16, next);
            f[at + 26..at + 26 + chunk.len()].copy_from_slice(chunk);
        }
        f
    }

    #[test]
    fn berkeleydb_packages_are_read_in_either_byte_order() {
        for big in [false, true] {
            let pkgs = parse_bdb(&bdb(&bash(), 512, big)).unwrap();
            assert_eq!(pkgs.len(), 1, "big-endian: {big}");
            assert_eq!(pkgs[0].name, "bash");
            assert_eq!(pkgs[0].version, "4.2.46-34.el7");
            assert_eq!(pkgs[0].license.as_deref(), Some("GPLv3+"));
        }
        assert!(parse_bdb(b"not a database at all, not at all").is_err());
    }

    #[test]
    fn ndb_packages_are_read_from_their_slots() {
        let blob = bash();
        let mut f = vec![0u8; 4096 + 16 + blob.len()];
        f[..4].copy_from_slice(b"RpmP");
        f[12..16].copy_from_slice(&1u32.to_le_bytes());
        // Slot 2: package 7, its blob at block 256 (byte 4096).
        f[32..36].copy_from_slice(b"Slot");
        f[36..40].copy_from_slice(&7u32.to_le_bytes());
        f[40..44].copy_from_slice(&256u32.to_le_bytes());
        // Slot 3 is free.
        f[48..52].copy_from_slice(b"Slot");
        f[4096..4100].copy_from_slice(b"BlbS");
        f[4100..4104].copy_from_slice(&7u32.to_le_bytes());
        f[4108..4112].copy_from_slice(&(blob.len() as u32).to_le_bytes());
        f[4112..].copy_from_slice(&blob);
        let pkgs = parse_ndb(&f).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].source, "bash");
        assert!(parse_ndb(b"RpmQ").is_err());
    }
}
