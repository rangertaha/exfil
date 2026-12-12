//! dpkg's `status` database (and distroless `status.d/` files).

use super::OsPackage;

/// Installed packages in a dpkg status file.
pub fn parse(text: &str) -> Vec<OsPackage> {
    let mut out = Vec::new();
    let mut cur: Option<Stanza> = None;
    for (i, line) in text.lines().enumerate() {
        let n = i as u32 + 1;
        if line.trim().is_empty() {
            if let Some(s) = cur.take() {
                s.finish(&mut out);
            }
            continue;
        }
        if line.starts_with([' ', '\t']) {
            continue; // continuation of a multi-line field
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let s = cur.get_or_insert_with(|| Stanza {
            line: n,
            ..Stanza::default()
        });
        let value = value.trim().to_string();
        match key {
            "Package" => {
                s.name = value;
                s.line = n;
            }
            "Version" => s.version = value,
            "Status" => s.status = Some(value),
            "Source" => s.source = Some(value),
            _ => {}
        }
    }
    if let Some(s) = cur {
        s.finish(&mut out);
    }
    out
}

#[derive(Default)]
struct Stanza {
    name: String,
    version: String,
    status: Option<String>,
    source: Option<String>,
    line: u32,
}

impl Stanza {
    fn finish(self, out: &mut Vec<OsPackage>) {
        // Distroless `status.d/` files carry no Status: present means installed.
        let installed = self
            .status
            .as_deref()
            .is_none_or(|s| s.split_whitespace().last() == Some("installed"));
        if !installed || self.name.is_empty() || self.version.is_empty() {
            return;
        }
        // `Source: name (version)` when the source version differs from the
        // binary's, `Source: name` when only the name does.
        let (source, source_version) = match self.source.as_deref() {
            Some(src) => match src.split_once('(') {
                Some((name, ver)) => (
                    name.trim().to_string(),
                    ver.trim_end_matches(')').trim().to_string(),
                ),
                None => (src.trim().to_string(), self.version.clone()),
            },
            None => (self.name.clone(), self.version.clone()),
        };
        out.push(OsPackage {
            name: self.name,
            version: self.version,
            source,
            source_version,
            line: self.line,
            // dpkg keeps licenses in /usr/share/doc/<pkg>/copyright instead.
            license: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl (3.0.11-1~deb12u1)
Version: 3.0.11-1~deb12u1+b1

Package: bash
Status: install ok installed
Version: 5.2.15-2+b2
Description: GNU Bourne Again SHell
 multi-line description

Package: oldpkg
Status: deinstall ok config-files
Version: 1.0

Package: libc6
Status: install ok installed
Source: glibc
Version: 2.36-9+deb12u4
";

    #[test]
    fn installed_packages_with_their_source() {
        let p = parse(STATUS);
        let names: Vec<_> = p.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["libssl3", "bash", "libc6"]);
        assert_eq!(p[0].source, "openssl");
        assert_eq!(p[0].source_version, "3.0.11-1~deb12u1");
        assert_eq!(p[0].version, "3.0.11-1~deb12u1+b1");
        assert_eq!(p[0].line, 1);
        assert_eq!(
            (p[1].source.as_str(), p[1].source_version.as_str()),
            ("bash", "5.2.15-2+b2")
        );
        assert_eq!(p[1].line, 7);
        assert_eq!(
            (p[2].source.as_str(), p[2].source_version.as_str()),
            ("glibc", "2.36-9+deb12u4")
        );
    }

    #[test]
    fn a_distroless_file_without_status_counts_as_installed() {
        let p = parse("Package: tzdata\nVersion: 2024a-0+deb12u1\nArchitecture: all\n");
        assert_eq!(p.len(), 1);
    }
}
