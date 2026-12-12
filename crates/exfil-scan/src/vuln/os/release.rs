//! `/etc/os-release` → the OSV ecosystem and release its advisories use.

use super::OsRelease;
use crate::vuln::Ecosystem;

/// The distribution release `os_release` (the file's text) describes, or a
/// human reason it is not one exfil can check.
pub fn detect(os_release: &str) -> Result<OsRelease, String> {
    let field = |key: &str| {
        os_release.lines().find_map(|line| {
            let (k, v) = line.trim().split_once('=')?;
            (k == key).then(|| v.trim().trim_matches(['"', '\'']).to_string())
        })
    };
    let id = field("ID").unwrap_or_default();
    let version = field("VERSION_ID").unwrap_or_default();
    let pretty =
        field("PRETTY_NAME").unwrap_or_else(|| format!("{id} {version}").trim().to_string());
    let unrecognised = || {
        let name = if pretty.is_empty() {
            "unknown"
        } else {
            pretty.as_str()
        };
        format!("unrecognised distribution: {name}")
    };
    if version.is_empty() {
        return Err(unrecognised());
    }
    let mut parts = version.split('.');
    let major = parts.next().unwrap_or_default().to_string();
    let minor = parts.next().unwrap_or_default().to_string();
    let numeric = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    let (eco, release) = match id.as_str() {
        "debian" if numeric(&major) => (Ecosystem::Debian, major),
        "ubuntu" if numeric(&major) && numeric(&minor) => {
            let lts = major.parse::<u32>().unwrap_or(1) % 2 == 0 && minor == "04";
            let r = if lts {
                format!("{major}.{minor}:LTS")
            } else {
                format!("{major}.{minor}")
            };
            (Ecosystem::Ubuntu, r)
        }
        "alpine" if numeric(&major) && numeric(&minor) => {
            (Ecosystem::Alpine, format!("v{major}.{minor}"))
        }
        "rocky" if numeric(&major) => (Ecosystem::RockyLinux, major),
        "almalinux" if numeric(&major) => (Ecosystem::AlmaLinux, major),
        "rhel" if numeric(&major) => (Ecosystem::RedHat, major),
        // CentOS Linux 7 and 8 rebuild RHEL with the same package versions,
        // so Red Hat's advisories for the release apply.
        "centos" if numeric(&major) => (Ecosystem::RedHat, major),
        _ => return Err(unrecognised()),
    };
    Ok(OsRelease {
        eco,
        release,
        pretty,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(text: &str) -> (Ecosystem, String) {
        let r = detect(text).unwrap();
        (r.eco, r.release)
    }

    #[test]
    fn centos_is_checked_against_red_hat() {
        assert_eq!(
            rel("NAME=\"CentOS Linux\"\nID=\"centos\"\nVERSION_ID=\"7\"\n"),
            (Ecosystem::RedHat, "7".into())
        );
    }

    #[test]
    fn known_distributions_map_to_osv_releases() {
        assert_eq!(
            rel("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n"),
            (Ecosystem::Debian, "12".into())
        );
        assert_eq!(
            rel("ID=ubuntu\nVERSION_ID=\"22.04\"\n"),
            (Ecosystem::Ubuntu, "22.04:LTS".into())
        );
        assert_eq!(
            rel("ID=ubuntu\nVERSION_ID=\"24.10\"\n"),
            (Ecosystem::Ubuntu, "24.10".into())
        );
        assert_eq!(
            rel("ID=alpine\nVERSION_ID=3.20.3\n"),
            (Ecosystem::Alpine, "v3.20".into())
        );
        assert_eq!(
            rel("ID=\"rocky\"\nVERSION_ID=\"9.4\"\n"),
            (Ecosystem::RockyLinux, "9".into())
        );
        assert_eq!(
            rel("ID=almalinux\nVERSION_ID=\"8.10\"\n"),
            (Ecosystem::AlmaLinux, "8".into())
        );
        assert_eq!(
            rel("ID=\"rhel\"\nVERSION_ID=\"9.4\"\n"),
            (Ecosystem::RedHat, "9".into())
        );
        assert_eq!(
            detect("ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"D 12\"\n")
                .unwrap()
                .pretty,
            "D 12"
        );
    }

    #[test]
    fn unknown_or_rolling_distributions_say_why() {
        let e = detect("PRETTY_NAME=\"Fedora Linux 40\"\nID=fedora\nVERSION_ID=40\n").unwrap_err();
        assert_eq!(e, "unrecognised distribution: Fedora Linux 40");
        let e = detect("PRETTY_NAME=\"Debian GNU/Linux trixie/sid\"\nID=debian\n").unwrap_err();
        assert!(e.contains("trixie/sid"), "{e}");
    }
}
