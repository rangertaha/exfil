//! rpm's sqlite package database (`rpmdb.sqlite`, RHEL 9 family and newer).
//!
//! Each row of the `Packages` table is one rpm header blob: big-endian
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
}
