//! The layered filesystem view of an image.
//!
//! A layer is a tar of changes over the layers below it. A file named
//! `.wh.<name>` deletes `<name>` (and everything under it) from lower layers;
//! a `.wh..wh..opq` file in a directory hides everything lower layers put in
//! that directory. The final view is what a container sees. Files a later
//! layer deleted or replaced are kept apart, as "earlier" files: they cannot
//! run, but anyone who pulls the image can still extract them, so a secret in
//! one of them is a real leak.
//!
//! Nothing here holds file contents. A layer is indexed once (path -> offset
//! and size inside its uncompressed tar on disk), and [`read_entry`] reads
//! one file back on demand.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

/// Where one file's bytes live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Index of the layer (0-based) whose tar holds the bytes.
    pub layer: usize,
    /// Byte offset of the contents inside that tar.
    pub offset: u64,
    /// Content length.
    pub size: u64,
    /// What the entry is.
    pub kind: EntryKind,
    /// For a sparse file, where its header starts: its data has holes, so
    /// it's read through the tar reader rather than as one run of bytes.
    pub sparse: Option<u64>,
}

/// The kinds of entry a view keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file (hardlinks are resolved to one of these).
    File,
    /// A symbolic link to the given target.
    Symlink(String),
}

/// One layer's entries, whiteouts and opaque directories.
#[derive(Debug, Default)]
pub struct LayerIndex {
    entries: Vec<(String, Entry)>,
    whiteouts: Vec<String>,
    opaque: Vec<String>,
    /// Directories this layer creates, which replace a file or symlink a
    /// lower layer had at the same path.
    dirs: Vec<String>,
}

impl LayerIndex {
    /// Index the uncompressed layer tar at `tar` as layer number `layer`.
    pub fn build(layer: usize, tar: &Path) -> Result<LayerIndex> {
        let file = std::fs::File::open(tar).with_context(|| format!("open {}", tar.display()))?;
        let mut archive = tar::Archive::new(std::io::BufReader::new(file));
        let mut out = LayerIndex::default();
        // Hardlink targets resolve within this layer, after the walk.
        let mut hardlinks: Vec<(String, String)> = Vec::new();
        for entry in archive.entries().context("read layer tar")? {
            let entry = entry.context("read layer tar entry")?;
            let raw = entry.path_bytes().into_owned();
            let Some(path) = normalize(&String::from_utf8_lossy(&raw)) else {
                continue; // escapes the root, or is the root itself
            };
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
            if name == ".wh..wh..opq" {
                out.opaque.push(if dir.is_empty() {
                    "/".into()
                } else {
                    dir.to_string()
                });
                continue;
            }
            if let Some(gone) = name.strip_prefix(".wh.") {
                out.whiteouts.push(format!("{dir}/{gone}"));
                continue;
            }
            let header = entry.header();
            match header.entry_type() {
                tar::EntryType::Regular
                | tar::EntryType::Continuous
                | tar::EntryType::GNUSparse => {
                    out.entries.push((
                        path,
                        Entry {
                            layer,
                            offset: entry.raw_file_position(),
                            size: entry.size(),
                            kind: EntryKind::File,
                            sparse: (header.entry_type() == tar::EntryType::GNUSparse)
                                .then(|| entry.raw_header_position()),
                        },
                    ));
                }
                tar::EntryType::Symlink => {
                    let target = entry
                        .link_name_bytes()
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_default();
                    out.entries.push((
                        path,
                        Entry {
                            layer,
                            offset: 0,
                            size: 0,
                            kind: EntryKind::Symlink(target),
                            sparse: None,
                        },
                    ));
                }
                tar::EntryType::Link => {
                    if let Some(target) = entry
                        .link_name_bytes()
                        .and_then(|b| normalize(&String::from_utf8_lossy(&b)))
                    {
                        hardlinks.push((path, target));
                    }
                }
                tar::EntryType::Directory => out.dirs.push(path),
                _ => {} // devices, fifos
            }
        }
        // The last entry at each path, so a link resolves in one lookup
        // rather than a scan of the layer per link.
        let mut last: std::collections::HashMap<String, usize> = out
            .entries
            .iter()
            .enumerate()
            .map(|(i, (p, _))| (p.clone(), i))
            .collect();
        for (path, target) in hardlinks {
            if let Some(&i) = last.get(&target) {
                let e = out.entries[i].1.clone();
                last.insert(path.clone(), out.entries.len());
                out.entries.push((path, e));
            }
        }
        Ok(out)
    }
}

/// An image's files: the final view, and the files only earlier layers hold.
#[derive(Debug, Default)]
pub struct View {
    final_view: BTreeMap<String, Entry>,
    earlier: Vec<(String, Entry, usize)>,
}

impl View {
    /// Lay `layers` (bottom first) over each other.
    pub fn build(layers: Vec<LayerIndex>) -> View {
        let mut view = View::default();
        for (n, layer) in layers.into_iter().enumerate() {
            let by = n + 1; // 1-based layer doing the deleting
                            // Opaque directories and whiteouts apply to the layers below,
                            // so they run before this layer's own entries go in.
            for dir in &layer.opaque {
                let prefix = if dir == "/" {
                    "/".to_string()
                } else {
                    format!("{dir}/")
                };
                view.remove_prefixed(&prefix, by);
            }
            for gone in &layer.whiteouts {
                view.remove_path(gone, by);
                view.remove_prefixed(&format!("{gone}/"), by);
            }
            // `rm /cfg && mkdir /cfg`: the directory replaces the file, which
            // is deleted in this layer, not still in the image.
            for dir in &layer.dirs {
                view.remove_path(dir, by);
            }
            // An entry replaces whatever lower layers had at its path: a file
            // over a directory takes the directory's contents with it, and a
            // file under a path that was a file replaces that file.
            for (path, _) in &layer.entries {
                view.replace_kind_at(path, by);
            }
            for (path, entry) in layer.entries {
                if let Some(old) = view.final_view.insert(path.clone(), entry) {
                    if old.kind == EntryKind::File {
                        view.earlier.push((path, old, by));
                    }
                }
            }
        }
        view
    }

    /// Move to the earlier set what an entry at `path` replaces: everything
    /// under `path`, and any ancestor of it that is a regular file. An
    /// ancestor symlink stays: extraction follows it (merged-usr `/lib`).
    fn replace_kind_at(&mut self, path: &str, by: usize) {
        let prefix = format!("{path}/");
        let mut gone: Vec<String> = self
            .final_view
            .range(prefix.clone()..)
            .take_while(|(p, _)| p.starts_with(&prefix))
            .map(|(p, _)| p.clone())
            .collect();
        let mut at = path;
        while let Some((parent, _)) = at.rsplit_once('/') {
            if parent.is_empty() {
                break;
            }
            if self
                .final_view
                .get(parent)
                .is_some_and(|e| e.kind == EntryKind::File)
            {
                gone.push(parent.to_string());
            }
            at = parent;
        }
        for p in gone {
            if let Some(e) = self.final_view.remove(&p) {
                if e.kind == EntryKind::File {
                    self.earlier.push((p, e, by));
                }
            }
        }
    }

    /// Move every final path starting with `prefix` to the earlier set: a
    /// range of the ordered map, not a scan of every path.
    fn remove_prefixed(&mut self, prefix: &str, by: usize) {
        let gone: Vec<String> = self
            .final_view
            .range(prefix.to_string()..)
            .take_while(|(p, _)| p.starts_with(prefix))
            .map(|(p, _)| p.clone())
            .collect();
        for p in gone {
            self.remove_path(&p, by);
        }
    }

    /// Move the final path `p`, if present, to the earlier set.
    fn remove_path(&mut self, p: &str, by: usize) {
        if let Some(e) = self.final_view.remove(p) {
            if e.kind == EntryKind::File {
                self.earlier.push((p.to_string(), e, by));
            }
        }
    }

    /// Regular files in the final view, by path.
    pub fn final_files(&self) -> impl Iterator<Item = (&str, &Entry)> {
        self.final_view
            .iter()
            .filter(|(_, e)| e.kind == EntryKind::File)
            .map(|(p, e)| (p.as_str(), e))
    }

    /// Regular files only earlier layers hold, with the 1-based number of the
    /// layer that deleted or replaced each.
    pub fn earlier_files(&self) -> impl Iterator<Item = (&str, &Entry, usize)> {
        self.earlier.iter().map(|(p, e, by)| (p.as_str(), e, *by))
    }

    /// The regular file `path` names in the final view, following symlinks
    /// (in any path component) inside the image's own root; `None` when it
    /// does not exist, is not a file, or the links loop.
    pub fn resolve(&self, path: &str) -> Option<&Entry> {
        let mut path = normalize(path)?;
        let mut hops = 0;
        'restart: loop {
            // Walk the components; a symlink at any prefix is substituted and
            // the walk starts over on the rewritten path.
            let comps: Vec<&str> = path.trim_start_matches('/').split('/').collect();
            let mut prefix = String::new();
            for (k, c) in comps.iter().enumerate() {
                prefix.push('/');
                prefix.push_str(c);
                let Some(e) = self.final_view.get(&prefix) else {
                    if k + 1 == comps.len() {
                        return None;
                    }
                    continue; // an implicit directory
                };
                match &e.kind {
                    EntryKind::File if k + 1 == comps.len() => return Some(e),
                    EntryKind::File => return None, // a file used as a directory
                    EntryKind::Symlink(target) => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return None;
                        }
                        let parent = prefix.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                        let joined = if target.starts_with('/') {
                            target.clone()
                        } else {
                            format!("{parent}/{target}")
                        };
                        let rest = comps[k + 1..].join("/");
                        let next = if rest.is_empty() {
                            joined
                        } else {
                            format!("{joined}/{rest}")
                        };
                        path = normalize_within_root(&next);
                        continue 'restart;
                    }
                }
            }
            return None;
        }
    }
}

/// Read one file's bytes back from its layer tar; an error when it is larger
/// than `max`.
pub fn read_entry(tars: &[PathBuf], e: &Entry, max: u64) -> Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    if e.size > max {
        bail!("file is {} bytes, over the {max}-byte limit", e.size);
    }
    let tar = tars.get(e.layer).context("no such layer")?;
    let mut f = std::fs::File::open(tar).with_context(|| format!("open {}", tar.display()))?;
    if let Some(header) = e.sparse {
        f.seek(SeekFrom::Start(header)).context("seek in layer")?;
        let mut archive = tar::Archive::new(f);
        let entry = archive
            .entries()?
            .next()
            .context("sparse file's header")??;
        let mut buf = Vec::new();
        entry
            .take(max + 1)
            .read_to_end(&mut buf)
            .context("read sparse file from layer")?;
        return Ok(buf);
    }
    f.seek(SeekFrom::Start(e.offset)).context("seek in layer")?;
    let mut buf = vec![0; e.size as usize];
    f.read_exact(&mut buf).context("read file from layer")?;
    Ok(buf)
}

/// Longest symlink chain [`View::resolve`] follows.
const MAX_SYMLINK_HOPS: usize = 40;

/// A tar entry path as an absolute image path (`./etc/x` -> `/etc/x`), or
/// `None` when it climbs out of the root with `..` or names the root itself.
fn normalize(raw: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for c in raw.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            c => parts.push(c),
        }
    }
    (!parts.is_empty()).then(|| format!("/{}", parts.join("/")))
}

/// A symlink target joined onto its directory, with `..` clamped at the
/// image root the way the kernel clamps it at a chroot's.
fn normalize_within_root(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in raw.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    enum Item {
        File(&'static str, &'static [u8]),
        Link(&'static str, &'static str),
        Hard(&'static str, &'static str),
        Dir(&'static str),
    }
    use Item::*;

    fn tar_of(dir: &Path, name: &str, items: &[Item]) -> PathBuf {
        let path = dir.join(name);
        let mut b = tar::Builder::new(std::fs::File::create(&path).unwrap());
        for item in items {
            let mut h = tar::Header::new_gnu();
            match item {
                File(p, data) => {
                    h.set_entry_type(tar::EntryType::Regular);
                    h.set_size(data.len() as u64);
                    h.set_mode(0o644);
                    if p.contains("..") {
                        // `tar` refuses to write these; a hostile layer would not.
                        let name = &mut h.as_old_mut().name;
                        name[..p.len()].copy_from_slice(p.as_bytes());
                        h.set_cksum();
                        b.append(&h, *data).unwrap();
                    } else {
                        h.set_cksum();
                        b.append_data(&mut h, p, *data).unwrap();
                    }
                }
                Link(p, target) => {
                    h.set_entry_type(tar::EntryType::Symlink);
                    h.set_size(0);
                    b.append_link(&mut h, p, target).unwrap();
                }
                Hard(p, target) => {
                    h.set_entry_type(tar::EntryType::Link);
                    h.set_size(0);
                    b.append_link(&mut h, p, target).unwrap();
                }
                Dir(p) => {
                    h.set_entry_type(tar::EntryType::Directory);
                    h.set_size(0);
                    h.set_mode(0o755);
                    h.set_cksum();
                    b.append_data(&mut h, p, &[][..]).unwrap();
                }
            }
        }
        b.finish().unwrap();
        path
    }

    /// Build a view from layers of items; returns (view, tars, tempdir).
    fn view(layers: &[&[Item]]) -> (View, Vec<PathBuf>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let tars: Vec<PathBuf> = layers
            .iter()
            .enumerate()
            .map(|(i, items)| tar_of(dir.path(), &format!("{i}.tar"), items))
            .collect();
        let idx = tars
            .iter()
            .enumerate()
            .map(|(i, t)| LayerIndex::build(i, t).unwrap())
            .collect();
        (View::build(idx), tars, dir)
    }

    fn read(v: &View, tars: &[PathBuf], p: &str) -> Option<Vec<u8>> {
        v.resolve(p).map(|e| read_entry(tars, e, 1 << 20).unwrap())
    }

    fn finals(v: &View) -> Vec<&str> {
        v.final_files().map(|(p, _)| p).collect()
    }

    /// A layer of many hardlinks and whiteouts (cheap to make, well under the
    /// size limit) is merged in time linear in its entries.
    #[test]
    fn many_hardlinks_and_whiteouts_merge_quickly() {
        let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
        let n = 30_000;
        let mut base: Vec<Item> = (0..n)
            .map(|i| File(leak(format!("d/f{i}")), b"x"))
            .collect();
        base.extend((0..n).map(|i| Hard(leak(format!("h/l{i}")), leak(format!("d/f{i}")))));
        let wh: Vec<Item> = (0..n)
            .map(|i| File(leak(format!("x/.wh.g{i}")), b""))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let tars = [
            tar_of(dir.path(), "0.tar", &base),
            tar_of(dir.path(), "1.tar", &wh),
        ];
        let t = std::time::Instant::now();
        let idx = tars
            .iter()
            .enumerate()
            .map(|(i, t)| LayerIndex::build(i, t).unwrap())
            .collect();
        let v = View::build(idx);
        let took = t.elapsed();
        assert_eq!(v.final_files().count(), 2 * n);
        assert!(took.as_secs() < 3, "took {took:?}");
    }

    #[test]
    fn a_directory_that_replaces_a_file_deletes_it() {
        // `RUN rm /cfg && mkdir /cfg`, as overlay2 writes it.
        let (v, _t, _d) = view(&[
            &[File("cfg", b"secret=1")],
            &[Dir("cfg/"), File("cfg/.wh..wh..opq", b"")],
        ]);
        assert!(!finals(&v).contains(&"/cfg"), "{:?}", finals(&v));
        let earlier: Vec<_> = v.earlier_files().map(|(p, _, by)| (p, by)).collect();
        assert_eq!(earlier, [("/cfg", 2)]);
    }

    #[test]
    fn a_later_layer_overwrites_and_the_old_copy_is_earlier() {
        let (v, t, _d) = view(&[
            &[Dir("etc/"), File("etc/app.conf", b"a")],
            &[File("./etc/app.conf", b"b")],
        ]);
        assert_eq!(read(&v, &t, "/etc/app.conf").unwrap(), b"b");
        let earlier: Vec<_> = v.earlier_files().collect();
        assert_eq!(earlier.len(), 1);
        assert_eq!((earlier[0].0, earlier[0].2), ("/etc/app.conf", 2));
        assert_eq!(read_entry(&t, earlier[0].1, 10).unwrap(), b"a");
    }

    #[test]
    fn a_whiteout_deletes_but_the_secret_stays_in_earlier() {
        let (v, _t, _d) = view(&[
            &[File("root/.aws/credentials", b"AKIA")],
            &[File("root/.aws/.wh.credentials", b"")],
        ]);
        assert!(finals(&v).is_empty(), "{:?}", finals(&v));
        let earlier: Vec<_> = v.earlier_files().map(|(p, _, by)| (p, by)).collect();
        assert_eq!(earlier, [("/root/.aws/credentials", 2)]);
    }

    #[test]
    fn a_deleted_directory_recreated_later_holds_only_the_new_files() {
        let (v, _t, _d) = view(&[
            &[File("app/old.txt", b"o")],
            &[File(".wh.app", b"")],
            &[File("app/new.txt", b"n")],
        ]);
        assert_eq!(finals(&v), ["/app/new.txt"]);
    }

    /// A file put where a lower layer had a directory replaces the whole
    /// directory, and a directory put where a file was replaces the file.
    #[test]
    fn an_entry_of_another_kind_replaces_what_was_at_its_path() {
        let (v, _t, _d) = view(&[
            &[File("app/x", b"x"), File("cfg", b"c")],
            &[File("app", b"f"), File("cfg/y", b"y")],
        ]);
        assert_eq!(finals(&v), ["/app", "/cfg/y"]);
        let mut earlier: Vec<_> = v.earlier_files().map(|(p, _, by)| (p, by)).collect();
        earlier.sort();
        assert_eq!(earlier, [("/app/x", 2), ("/cfg", 2)]);
    }

    #[test]
    fn a_file_under_a_symlinked_directory_keeps_the_symlink() {
        let (v, _t, _d) = view(&[
            &[Link("lib", "usr/lib"), File("usr/lib/a", b"a")],
            &[File("lib/b", b"b")],
        ]);
        assert!(v.resolve("/lib/a").is_some(), "the merged-usr link stays");
    }

    #[test]
    fn an_opaque_directory_hides_only_lower_layers() {
        let (v, _t, _d) = view(&[
            &[File("data/x", b"x")],
            &[File("data/.wh..wh..opq", b""), File("data/y", b"y")],
        ]);
        assert_eq!(finals(&v), ["/data/y"]);
        assert_eq!(v.earlier_files().count(), 1);
    }

    #[test]
    fn symlinks_resolve_inside_the_image_root() {
        let (v, t, _d) = view(&[&[
            File("usr/lib/os-release", b"ID=debian"),
            Link("etc/os-release", "../usr/lib/os-release"),
            Link("escape", "../../../../etc/passwd"),
            Link("lib", "usr/lib"),
            Link("loop1", "loop2"),
            Link("loop2", "/loop1"),
        ]]);
        assert_eq!(read(&v, &t, "/etc/os-release").unwrap(), b"ID=debian");
        assert_eq!(read(&v, &t, "/lib/os-release").unwrap(), b"ID=debian");
        assert!(
            v.resolve("/escape").is_none(),
            "no /etc/passwd in this image"
        );
        assert!(v.resolve("/loop1").is_none());
        assert_eq!(
            finals(&v),
            ["/usr/lib/os-release"],
            "symlinks are not files to scan"
        );
    }

    #[test]
    fn hardlinks_read_their_target() {
        let (v, t, _d) = view(&[&[File("bin/a", b"same"), Hard("bin/b", "bin/a")]]);
        assert_eq!(read(&v, &t, "/bin/b").unwrap(), b"same");
    }

    #[test]
    fn paths_escaping_the_root_are_dropped() {
        let (v, _t, _d) = view(&[&[File("../../etc/evil", b"x"), File("ok", b"y")]]);
        assert_eq!(finals(&v), ["/ok"]);
    }

    #[test]
    fn oversize_reads_are_refused() {
        let (v, t, _d) = view(&[&[File("big", b"0123456789")]]);
        let e = v.resolve("/big").unwrap();
        assert!(read_entry(&t, e, 4).is_err());
    }
}
