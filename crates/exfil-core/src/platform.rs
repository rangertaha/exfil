//! Cross-platform file-ownership metadata. Unix reads uid/gid/mode; windows
//! and other targets return zeros. The caller fills in the portable fields
//! (size, mtime, hash) from `Metadata`.

use std::fs::Metadata;

/// OS-level ownership fields that vary by platform.
#[derive(Debug, Clone, Default)]
pub struct Ownership {
    /// Unix permission/mode bits.
    pub mode: u32,
    /// Owning user id.
    pub uid: u32,
    /// Owning group id.
    pub gid: u32,
    /// Resolved user name, when available.
    pub user: String,
    /// Resolved group name, when available.
    pub group: String,
}

/// Capture ownership metadata on unix systems (uid/gid/mode).
#[cfg(unix)]
pub fn ownership(md: &Metadata) -> Ownership {
    use std::os::unix::fs::MetadataExt;
    // Only numeric ids for now; user/group names aren't resolved yet.
    Ownership {
        mode: md.mode(),
        uid: md.uid(),
        gid: md.gid(),
        user: String::new(),
        group: String::new(),
    }
}

/// Capture ownership metadata on Windows (currently empty; no SID lookup).
#[cfg(windows)]
pub fn ownership(_md: &Metadata) -> Ownership {
    // Windows has no uid/gid; owner SIDs aren't resolved yet.
    Ownership::default()
}

/// Fallback for platforms with neither unix nor windows metadata.
#[cfg(not(any(unix, windows)))]
pub fn ownership(_md: &Metadata) -> Ownership {
    Ownership::default()
}
