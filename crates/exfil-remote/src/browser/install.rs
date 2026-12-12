//! Getting a headless Chrome: a pinned Chrome for Testing
//! `chrome-headless-shell`, downloaded once, checked against a sha256
//! recorded here, and cached under the catalog directory.
//!
//! Chrome for Testing publishes no checksums, so exfil carries its own for
//! the one version it pins; bumping [`CHROME_VERSION`] means recording new
//! ones.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

/// The pinned Chrome for Testing version.
pub const CHROME_VERSION: &str = "158.0.8127.107";

/// Where Chrome for Testing is published.
pub const BASE_URL: &str = "https://storage.googleapis.com/chrome-for-testing-public";

/// One platform's build and the sha256 of its zip.
#[derive(Debug, Clone, Copy)]
pub struct Pin {
    /// Chrome for Testing's platform name (`linux64`, `mac-arm64`, …).
    pub platform: &'static str,
    /// sha256 of `chrome-headless-shell-<platform>.zip`, lowercase hex.
    pub sha256: &'static str,
}

/// The builds exfil will install. Recorded 2026-12-04 with
/// `curl -fsSL <BASE_URL>/<v>/<platform>/chrome-headless-shell-<platform>.zip | sha256sum`.
pub const PINS: &[Pin] = &[
    Pin {
        platform: "linux64",
        sha256: "a471489f6d63a8bf235009d2a74f4465e9adff3c79eb8620602775a284b999af",
    },
    Pin {
        platform: "linux-arm64",
        sha256: "efa5fb5763113b9ef27ca815ec53550e20626c033681a59a7f00bbbde7a59bcd",
    },
    Pin {
        platform: "mac-arm64",
        sha256: "9ab7c86e4bee7ad5d0d6ae4eb7f23ebf82392cb404ed1e92664095bd152265e7",
    },
    Pin {
        platform: "mac-x64",
        sha256: "342b6f94805bc36cfd19118e34991d8416956d79189cf027c6c1fd74d75b91b7",
    },
    Pin {
        platform: "win64",
        sha256: "8d16d67cab7cd6a45a90af8cb56446c02afad7e5d6f2e3741f026054607b7de8",
    },
];

/// An installed (or found) headless Chrome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// The executable.
    pub path: PathBuf,
    /// Its version.
    pub version: String,
    /// Whether this call downloaded it.
    pub downloaded: bool,
}

/// This machine's Chrome for Testing platform, when one is pinned.
pub fn host_platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("linux64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("macos", "aarch64") => Some("mac-arm64"),
        ("macos", "x86_64") => Some("mac-x64"),
        ("windows", "x86_64") => Some("win64"),
        _ => None,
    }
}

/// The executable inside an extracted `platform` build under `dir`.
pub fn executable_in(dir: &Path, platform: &str) -> PathBuf {
    let exe = if platform.starts_with("win") {
        "chrome-headless-shell.exe"
    } else {
        "chrome-headless-shell"
    };
    dir.join(format!("chrome-headless-shell-{platform}"))
        .join(exe)
}

/// The pinned build for `platform`, installed under `root` (downloading it
/// from `base_url` the first time).
pub async fn ensure(root: &Path, base_url: &str, platform: &str) -> Result<Installed> {
    ensure_with(root, base_url, platform, PINS).await
}

async fn ensure_with(
    root: &Path,
    base_url: &str,
    platform: &str,
    pins: &[Pin],
) -> Result<Installed> {
    let pin = pins
        .iter()
        .find(|p| p.platform == platform)
        .with_context(|| format!("no pinned headless Chrome for {platform}"))?;
    let dir = root.join(CHROME_VERSION).join(platform);
    let exe = executable_in(&dir, platform);
    if exe.is_file() {
        return Ok(Installed {
            path: exe,
            version: CHROME_VERSION.into(),
            downloaded: false,
        });
    }
    std::fs::create_dir_all(root).with_context(|| format!("create {}", root.display()))?;
    eprintln!(
        "downloading headless Chrome {CHROME_VERSION} (~100 MB) to {}\u{2026}",
        dir.display()
    );
    let url =
        format!("{base_url}/{CHROME_VERSION}/{platform}/chrome-headless-shell-{platform}.zip");
    // Unique names, not the pid: containers sharing a cached directory
    // often run with the same low pids.
    let zip_file = tempfile::Builder::new()
        .prefix(".download-")
        .suffix(".zip")
        .tempfile_in(root)
        .context("create a download file")?;
    let tmp = tempfile::Builder::new()
        .prefix(".tmp-")
        .tempdir_in(root)
        .context("create an extraction directory")?;
    download_and_extract(&url, zip_file.path(), tmp.path(), pin.sha256).await?;
    drop(zip_file);
    place(&tmp.keep(), &dir, &exe)?;
    Ok(Installed {
        path: exe,
        version: CHROME_VERSION.into(),
        downloaded: true,
    })
}

/// Stream `url` to `zip_path`, check its sha256, and unpack it into `into`.
/// Move an extracted install from `tmp` to `dir`. Another exfil may have
/// finished first: its install, which may be running, is kept and ours
/// thrown away. A directory without the executable is an interrupted
/// install and is replaced.
fn place(tmp: &Path, dir: &Path, exe: &Path) -> Result<()> {
    if exe.is_file() {
        let _ = std::fs::remove_dir_all(tmp);
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if dir.exists() {
        let _ = std::fs::remove_dir_all(dir);
    }
    if let Err(e) = std::fs::rename(tmp, dir) {
        let _ = std::fs::remove_dir_all(tmp);
        if !exe.is_file() {
            return Err(e).context("install headless Chrome");
        }
    }
    if !exe.is_file() {
        bail!("the headless Chrome download has no {}", exe.display());
    }
    Ok(())
}

async fn download_and_extract(url: &str, zip_path: &Path, into: &Path, sha256: &str) -> Result<()> {
    use std::io::Write;
    // Chrome for Testing's headless shell zip is under 200 MB.
    const MAX_ZIP: u64 = 1024 * 1024 * 1024;
    let client = exfil_source::http::client_with_deadline(std::time::Duration::from_secs(30 * 60))?;
    let resp = exfil_source::http::get(&client, url)
        .await
        .with_context(|| format!("download {url}"))?;
    let mut hasher = Sha256::new();
    {
        let mut f = std::fs::File::create(zip_path)?;
        exfil_source::http::stream_capped(resp, MAX_ZIP, "headless Chrome download", |chunk| {
            hasher.update(chunk);
            f.write_all(chunk).context("write headless Chrome download")
        })
        .await?;
    }
    let got = hex::encode(hasher.finalize());
    if got != sha256 {
        bail!("headless Chrome checksum mismatch: expected {sha256}, got {got}");
    }
    let mut archive = zip::ZipArchive::new(std::fs::File::open(zip_path)?)
        .context("headless Chrome download is not a zip")?;
    std::fs::create_dir_all(into)?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let Some(rel) = entry.enclosed_name() else {
            bail!("zip entry {:?} is outside the archive", entry.name());
        };
        let out = into.join(rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = std::fs::File::create(&out)?;
        std::io::copy(&mut entry, &mut f)?;
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(mode & 0o777))?;
        }
    }
    Ok(())
}

/// `<catalog>/browser`.
pub fn cache_root() -> Result<PathBuf> {
    Ok(exfil_config::catalog_dir()?.join("browser"))
}

/// Delete the cached browser, returning the bytes freed.
pub fn prune() -> Result<u64> {
    let root = cache_root()?;
    let freed = dir_size(&root);
    if root.exists() {
        std::fs::remove_dir_all(&root).with_context(|| format!("remove {}", root.display()))?;
    }
    Ok(freed)
}

fn dir_size(p: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_size(&e.path()),
            Ok(_) => e.metadata().map(|m| m.len()).unwrap_or(0),
            Err(_) => 0,
        })
        .sum()
}

/// An installed Chrome or Chromium on `PATH`.
pub fn find_on_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let names = ["google-chrome", "chromium", "chromium-browser", "chrome"];
    names.iter().find_map(|name| {
        std::env::split_paths(&path).find_map(|dir| {
            let p = dir.join(if cfg!(windows) {
                format!("{name}.exe")
            } else {
                name.to_string()
            });
            p.is_file().then_some(p)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A zip holding `entries` (name, bytes, unix mode).
    fn zip_of(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            for (name, data, mode) in entries {
                let opts: zip::write::FileOptions<()> =
                    zip::write::FileOptions::default().unix_permissions(*mode);
                w.start_file(*name, opts).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        buf
    }

    /// Serve `body` at any path; counts requests.
    fn serve(body: Vec<u8>) -> (String, Arc<AtomicUsize>, Arc<tiny_http::Server>) {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let (s, h) = (server.clone(), hits.clone());
        std::thread::spawn(move || {
            for req in s.incoming_requests() {
                h.fetch_add(1, Ordering::SeqCst);
                let _ = req.respond(tiny_http::Response::from_data(body.clone()));
            }
        });
        (base, hits, server)
    }

    fn hex_sha(b: &[u8]) -> &'static str {
        Box::leak(hex::encode(Sha256::digest(b)).into_boxed_str())
    }

    const SHELL: &str = "chrome-headless-shell-linux64/chrome-headless-shell";

    #[tokio::test]
    async fn a_verified_zip_is_installed_once() {
        let z = zip_of(&[(SHELL, b"#!/bin/sh\n", 0o755)]);
        let pins = [Pin {
            platform: "linux64",
            sha256: hex_sha(&z),
        }];
        let (base, hits, server) = serve(z);
        let root = tempfile::tempdir().unwrap();
        let a = ensure_with(root.path(), &base, "linux64", &pins)
            .await
            .unwrap();
        assert!(a.downloaded);
        assert_eq!(a.version, CHROME_VERSION);
        assert!(a.path.is_file(), "{}", a.path.display());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&a.path).unwrap().permissions().mode();
            assert!(mode & 0o100 != 0, "{mode:o}");
        }
        let b = ensure_with(root.path(), &base, "linux64", &pins)
            .await
            .unwrap();
        assert!(!b.downloaded);
        assert_eq!(b.path, a.path);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        server.unblock();
    }

    #[tokio::test]
    async fn a_checksum_mismatch_installs_nothing() {
        let z = zip_of(&[(SHELL, b"x", 0o755)]);
        let pins = [Pin {
            platform: "linux64",
            sha256: hex_sha(b"something else"),
        }];
        let (base, _, server) = serve(z);
        let root = tempfile::tempdir().unwrap();
        let err = ensure_with(root.path(), &base, "linux64", &pins)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("checksum mismatch"), "{err:#}");
        assert!(!root.path().join(CHROME_VERSION).exists());
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
        server.unblock();
    }

    #[tokio::test]
    async fn a_zip_escaping_its_directory_is_refused() {
        let z = zip_of(&[(SHELL, b"x", 0o755), ("../evil", b"x", 0o644)]);
        let pins = [Pin {
            platform: "linux64",
            sha256: hex_sha(&z),
        }];
        let (base, _, server) = serve(z);
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("browser");
        let err = ensure_with(&root, &base, "linux64", &pins)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("outside"), "{err:#}");
        assert!(!outer.path().join("evil").exists());
        assert!(!root.join(CHROME_VERSION).exists());
        server.unblock();
    }

    #[test]
    fn host_platform_maps_known_targets() {
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            assert_eq!(host_platform(), Some("linux64"));
        }
        assert_eq!(
            executable_in(Path::new("/x"), "win64"),
            Path::new("/x/chrome-headless-shell-win64/chrome-headless-shell.exe")
        );
    }

    #[test]
    fn an_install_another_process_finished_is_kept() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("v").join("linux64");
        let exe = executable_in(&dir, "linux64");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, "theirs").unwrap();
        let tmp = root.path().join(".tmp-mine");
        let mine = executable_in(&tmp, "linux64");
        std::fs::create_dir_all(mine.parent().unwrap()).unwrap();
        std::fs::write(&mine, "mine").unwrap();

        place(&tmp, &dir, &exe).unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "theirs");
        assert!(!tmp.exists());
    }

    #[test]
    fn a_partial_install_is_replaced() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("v").join("linux64");
        std::fs::create_dir_all(&dir).unwrap(); // no executable: interrupted
        let exe = executable_in(&dir, "linux64");
        let tmp = root.path().join(".tmp-mine");
        let mine = executable_in(&tmp, "linux64");
        std::fs::create_dir_all(mine.parent().unwrap()).unwrap();
        std::fs::write(&mine, "mine").unwrap();

        place(&tmp, &dir, &exe).unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "mine");
    }
}
