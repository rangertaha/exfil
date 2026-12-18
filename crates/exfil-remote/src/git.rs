//! Git repositories as scan targets, history included: a secret committed
//! and then deleted is still in every clone.
//!
//! Uses the `git` command. A remote repository is cloned (bare) into a
//! temporary directory; a local one is read in place, without touching its
//! working tree.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use exfil_engine::RemoteFs;

/// Blobs bigger than this aren't read.
const MAX_BLOB: u64 = 32 << 20;

/// A repository to scan, as typed after `git+`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repo {
    /// `git+https://…` or `git+ssh://…`: cloned first.
    Remote(String),
    /// `git+file://PATH`: read where it is.
    Local(PathBuf),
}

impl Repo {
    /// Parse `git+https://…`, `git+ssh://…` or `git+file://PATH`. `None`
    /// when `spec` isn't a `git+` target.
    pub fn parse(spec: &str) -> Option<Result<Repo>> {
        let rest = spec.strip_prefix("git+")?;
        Some(if let Some(path) = rest.strip_prefix("file://") {
            Ok(Repo::Local(PathBuf::from(path)))
        } else if rest.starts_with("https://") || rest.starts_with("ssh://") {
            Ok(Repo::Remote(rest.to_string()))
        } else {
            Err(anyhow::anyhow!(
                "{spec}: use git+https://, git+ssh:// or git+file://"
            ))
        })
    }

    /// Whether reading it goes over the network.
    pub fn is_remote(&self) -> bool {
        matches!(self, Repo::Remote(_))
    }

    /// What it's called in finding paths.
    pub fn display(&self) -> String {
        match self {
            Repo::Remote(url) => format!("git+{url}"),
            Repo::Local(p) => format!("git+file://{}", p.display()),
        }
    }
}

/// One blob to scan: where it shows up, and why it's listed.
struct Blob {
    id: String,
    /// The commit it's shown at (HEAD's for what HEAD holds).
    commit: String,
    /// Only in history: the date of the commit that added it.
    history: Option<String>,
}

/// A repository's blobs, current and historical, ready to scan.
pub struct GitFs {
    root: String,
    blobs: HashMap<String, Blob>,
    order: Vec<String>,
    oversize: usize,
    in_history: usize,
    reader: Mutex<CatFile>,
    /// Holds a clone until the scan is done.
    _clone: Option<tempfile::TempDir>,
}

impl GitFs {
    /// Clone (or open) `repo` and list every blob reachable from any ref.
    pub fn open(repo: &Repo) -> Result<GitFs> {
        // Every repository is read from a fresh clone, never in place. A
        // repository's own config can name programs git runs while reading
        // it (`gpg.program` with `log.showSignature`, and more), and a clone
        // gets a config of its own.
        let tmp = tempfile::Builder::new()
            .prefix("exfil-git-")
            .tempdir()
            .context("create a temporary directory")?;
        let mut clone = git(None);
        match repo {
            Repo::Local(p) => {
                anyhow::ensure!(p.exists(), "{} does not exist", p.display());
                // A mirror, so remote-tracking branches and the stash come
                // too. Local clones hardlink the objects, so it's quick.
                clone.args(["clone", "--mirror", "--quiet", "--"]).arg(p);
            }
            Repo::Remote(url) => {
                // Bare, not `--mirror`: a mirror also takes the host's own
                // refs (GitHub's `refs/pull/*`, every pull request ever
                // opened), which aren't the repository's history.
                clone.args(["clone", "--bare", "--quiet", "--"]).arg(url);
            }
        }
        let status = clone
            .arg(tmp.path())
            .status()
            .context("run git (is it installed?)")?;
        anyhow::ensure!(status.success(), "git clone {} failed", repo.display());
        let (dir, clone) = (tmp.path().to_path_buf(), Some(tmp));
        let head = output(&dir, &["rev-parse", "--verify", "--quiet", "HEAD"])
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty());

        // Every blob HEAD holds, by path.
        let mut blobs = HashMap::new();
        let mut order = Vec::new();
        let mut oversize = 0;
        let mut seen = std::collections::HashSet::new();
        let root = repo.display();
        if let Some(head) = &head {
            let tree = output(&dir, &["ls-tree", "-r", "-l", "-z", head])?;
            for line in tree.split('\0').filter(|l| !l.is_empty()) {
                // `<mode> blob <id> <size>\t<path>`
                let Some((meta, path)) = line.split_once('\t') else {
                    continue;
                };
                let parts: Vec<&str> = meta.split_whitespace().collect();
                let [_, "blob", id, size] = parts[..] else {
                    continue;
                };
                seen.insert(id.to_string());
                if size.parse::<u64>().unwrap_or(u64::MAX) > MAX_BLOB {
                    oversize += 1;
                    continue;
                }
                let listed = format!("{root}@{}!{path}", short(head));
                order.push(listed.clone());
                blobs.insert(
                    listed,
                    Blob {
                        id: id.to_string(),
                        commit: head.clone(),
                        history: None,
                    },
                );
            }
        }

        // Everything else any commit on any ref ever held, at the first
        // commit that added it.
        let log = output(
            &dir,
            &[
                "log",
                "--all",
                "--reverse",
                "--raw",
                "--no-abbrev",
                "--no-renames",
                "-z",
                "--diff-filter=AM",
                "--format=%x01%H %as",
            ],
        )
        .unwrap_or_default();
        let sizes = blob_sizes(&dir)?;
        let mut in_history = 0;
        for chunk in log.split('\x01').filter(|c| !c.is_empty()) {
            let (header, raw) = chunk.split_once('\0').unwrap_or((chunk, ""));
            let header = header.trim();
            let Some((commit, date)) = header.split_once(' ') else {
                continue;
            };
            // `:<old mode> <new mode> <old id> <new id> <status>\0<path>\0`
            let mut fields = raw.split('\0').filter(|f| !f.trim().is_empty());
            while let Some(meta) = fields.next() {
                let Some(path) = fields.next() else { break };
                let parts: Vec<&str> = meta.split_whitespace().collect();
                let [_, mode, _, id, _] = parts[..] else {
                    continue;
                };
                // Submodules (160000) and links (120000) have no content here.
                if mode == "160000" || mode == "120000" || !seen.insert(id.to_string()) {
                    continue;
                }
                if sizes.get(id).copied().unwrap_or(0) > MAX_BLOB {
                    oversize += 1;
                    continue;
                }
                let listed = format!("{root}@{}!{path}", short(commit));
                if blobs.contains_key(&listed) {
                    continue;
                }
                in_history += 1;
                order.push(listed.clone());
                blobs.insert(
                    listed,
                    Blob {
                        id: id.to_string(),
                        commit: commit.to_string(),
                        history: Some(date.to_string()),
                    },
                );
            }
        }
        if head.is_none() && blobs.is_empty() {
            bail!("{} has no commits", repo.display());
        }
        Ok(GitFs {
            root,
            blobs,
            order,
            oversize,
            in_history,
            reader: Mutex::new(CatFile::start(&dir)?),
            _clone: clone,
        })
    }

    /// `git+URL`: the prefix of every path this repository yields.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// One line describing what was scanned.
    pub fn summary_line(&self) -> String {
        format!(
            "repository {}: {} files at HEAD, {} more only in history, {} over 32 MiB not scanned",
            self.root,
            self.blobs.len() - self.in_history,
            self.in_history,
            self.oversize
        )
    }
}

#[async_trait]
impl RemoteFs for GitFs {
    fn host(&self) -> &str {
        &self.root
    }

    fn listed_under(&self) -> Option<String> {
        Some(self.root.clone())
    }

    async fn list(&self, _root: &str) -> Result<Vec<String>> {
        Ok(self.order.clone())
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>> {
        let blob = self
            .blobs
            .get(path)
            .with_context(|| format!("not in the repository: {path}"))?;
        self.reader
            .lock()
            .map_err(|_| anyhow::anyhow!("git reader poisoned"))?
            .read(&blob.id)
    }

    fn annotate(&self, path: &str) -> Option<String> {
        let blob = self.blobs.get(path)?;
        blob.history.as_ref().map(|date| {
            format!(
                "only in history: added in commit {} ({date}), not in HEAD",
                short(&blob.commit)
            )
        })
    }

    /// A lockfile from an old commit doesn't say what's installed now.
    fn dependency_checks(&self, path: &str) -> bool {
        self.blobs.get(path).is_none_or(|b| b.history.is_none())
    }
}

fn short(id: &str) -> &str {
    &id[..id.len().min(12)]
}

/// A `git` command that never prompts and never reads the user's or system
/// config for anything but credentials.
fn git(dir: Option<&Path>) -> Command {
    let mut c = Command::new("git");
    if let Some(d) = dir {
        c.arg("-C").arg(d);
    }
    // Scanned repositories are cloned first, so their config is never read;
    // these also keep the user's own config from running anything.
    c.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "log.showSignature=false",
    ]);
    c.env("GIT_TERMINAL_PROMPT", "0");
    c
}

fn output(dir: &Path, args: &[&str]) -> Result<String> {
    let out = git(Some(dir))
        .args(args)
        .stderr(Stdio::piped())
        .output()
        .context("run git (is it installed?)")?;
    if !out.status.success() {
        bail!(
            "git {} failed: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The size of every blob in the repository.
fn blob_sizes(dir: &Path) -> Result<HashMap<String, u64>> {
    let all = output(
        dir,
        &[
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ],
    )?;
    Ok(all
        .lines()
        .filter_map(|l| {
            let mut p = l.split(' ');
            let (id, kind, size) = (p.next()?, p.next()?, p.next()?);
            (kind == "blob").then(|| (id.to_string(), size.parse().unwrap_or(u64::MAX)))
        })
        .collect())
}

/// A running `git cat-file --batch`, which reads blobs one after another
/// without starting a process per file.
struct CatFile {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl CatFile {
    fn start(dir: &Path) -> Result<CatFile> {
        let mut child = git(Some(dir))
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("run git cat-file")?;
        let input = child.stdin.take().context("git cat-file stdin")?;
        let output = BufReader::new(child.stdout.take().context("git cat-file stdout")?);
        Ok(CatFile {
            child,
            input,
            output,
        })
    }

    fn read(&mut self, id: &str) -> Result<Vec<u8>> {
        writeln!(self.input, "{id}")?;
        self.input.flush()?;
        // `<id> <type> <size>`, the bytes, then a newline.
        let mut header = String::new();
        self.output.read_line(&mut header)?;
        let size: u64 = header
            .split_whitespace()
            .nth(2)
            .and_then(|s| s.parse().ok())
            .with_context(|| format!("git cat-file: {}", header.trim()))?;
        let mut data = Vec::with_capacity(size.min(MAX_BLOB) as usize);
        (&mut self.output).take(size).read_to_end(&mut data)?;
        let mut newline = [0u8; 1];
        self.output.read_exact(&mut newline)?;
        Ok(data)
    }
}

impl Drop for CatFile {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }

    fn has_git() -> bool {
        Command::new("git").arg("--version").output().is_ok()
    }

    #[test]
    fn repo_specs_parse() {
        assert_eq!(
            Repo::parse("git+https://github.com/o/r").unwrap().unwrap(),
            Repo::Remote("https://github.com/o/r".into())
        );
        assert_eq!(
            Repo::parse("git+file:///src/r").unwrap().unwrap(),
            Repo::Local(PathBuf::from("/src/r"))
        );
        assert!(Repo::parse("git+ext::sh -c x").unwrap().is_err());
        assert!(Repo::parse("./r").is_none());
    }

    /// A repository's config can name a program for git to run while it's
    /// read. Scanning it mustn't run it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_repository_s_config_runs_nothing() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        if !has_git() {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("repo");
        std::fs::create_dir(&dir).unwrap();
        let marker = t.path().join("ran");
        let script = t.path().join("gpg.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        run(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "x\n").unwrap();
        run(&dir, &["add", "."]);
        run(&dir, &["commit", "-q", "-m", "one"]);
        // The same commit with a signature, which `log.showSignature` checks.
        let body = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["cat-file", "commit", "HEAD"])
            .output()
            .unwrap()
            .stdout;
        let body = String::from_utf8(body).unwrap().replacen(
            "\n\n",
            "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n -----END PGP SIGNATURE-----\n\n",
            1,
        );
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["hash-object", "-t", "commit", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        let id = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
        run(&dir, &["update-ref", "refs/heads/main", id.trim()]);
        run(&dir, &["config", "log.showSignature", "true"]);
        run(&dir, &["config", "gpg.program", script.to_str().unwrap()]);

        let fs = GitFs::open(&Repo::Local(dir.clone())).unwrap();
        assert!(!fs.list("").await.unwrap().is_empty());
        assert!(
            !marker.exists(),
            "scanning ran the repository's gpg.program"
        );
    }

    /// A secret committed and then deleted is listed at the commit that
    /// added it, and read back from git.
    #[tokio::test]
    async fn history_holds_what_head_deleted() {
        if !has_git() {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let dir = t.path();
        run(dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join(".env"), "AWS_KEY=AKIA0123456789ABCDEF\n").unwrap();
        std::fs::write(dir.join("app.py"), "print(1)\n").unwrap();
        run(dir, &["add", "."]);
        run(dir, &["commit", "-q", "-m", "first"]);
        std::fs::remove_file(dir.join(".env")).unwrap();
        std::fs::write(dir.join("app.py"), "print(2)\n").unwrap();
        run(dir, &["add", "-A"]);
        run(dir, &["commit", "-q", "-m", "second"]);

        let fs = GitFs::open(&Repo::Local(dir.to_path_buf())).unwrap();
        let list = fs.list("").await.unwrap();
        let at = |name: &str| {
            list.iter()
                .filter(|p| p.ends_with(name))
                .cloned()
                .collect::<Vec<_>>()
        };
        // app.py twice: HEAD's and the first commit's version.
        assert_eq!(at("!app.py").len(), 2, "{list:?}");
        let env = at("!.env");
        assert_eq!(env.len(), 1, "{list:?}");
        assert_eq!(
            fs.read(&env[0]).await.unwrap(),
            b"AWS_KEY=AKIA0123456789ABCDEF\n"
        );
        let note = fs.annotate(&env[0]).unwrap();
        assert!(
            note.starts_with("only in history: added in commit"),
            "{note}"
        );
        assert!(!fs.dependency_checks(&env[0]));
        assert!(
            fs.summary_line().contains("2 more only in history"),
            "{}",
            fs.summary_line()
        );
    }
}
