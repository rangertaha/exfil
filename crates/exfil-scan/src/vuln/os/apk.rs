//! apk's `installed` database.

use super::OsPackage;

/// Installed packages in an apk `installed` file.
pub fn parse(text: &str) -> Vec<OsPackage> {
    let mut out = Vec::new();
    let mut cur: Option<OsPackage> = None;
    let finish = |p: Option<OsPackage>, out: &mut Vec<OsPackage>| {
        if let Some(mut p) = p {
            if !p.name.is_empty() && !p.version.is_empty() {
                if p.source.is_empty() {
                    p.source = p.name.clone();
                }
                p.source_version = p.version.clone();
                out.push(p);
            }
        }
    };
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            finish(cur.take(), &mut out);
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let p = cur.get_or_insert_with(|| OsPackage {
            name: String::new(),
            version: String::new(),
            source: String::new(),
            source_version: String::new(),
            line: i as u32 + 1,
            license: None,
        });
        match key {
            "P" => {
                p.name = value.to_string();
                p.line = i as u32 + 1;
            }
            "V" => p.version = value.to_string(),
            "o" => p.source = value.to_string(),
            "L" if !value.trim().is_empty() => p.license = Some(value.trim().to_string()),
            _ => {}
        }
    }
    finish(cur, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_with_their_origin() {
        let db = "C:Q1abc=\nP:libcrypto3\nV:3.3.2-r0\nA:x86_64\no:openssl\n\nC:Q1def=\nP:musl\nV:1.2.5-r0\no:musl\n";
        let p = parse(db);
        assert_eq!(p.len(), 2);
        assert_eq!(
            (
                p[0].name.as_str(),
                p[0].version.as_str(),
                p[0].source.as_str(),
                p[0].source_version.as_str(),
                p[0].line
            ),
            ("libcrypto3", "3.3.2-r0", "openssl", "3.3.2-r0", 2)
        );
        assert_eq!((p[1].source.as_str(), p[1].line), ("musl", 8));
    }
}
