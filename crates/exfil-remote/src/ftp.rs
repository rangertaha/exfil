//! An FTP server as a scan target: `ftp://[user[:pass]@]host[:port][/path]`.
//! Each file under the path is scanned as `ftp://host!/path/to/file`.
//!
//! Without a user it logs in as `anonymous`, so it shows what the server
//! gives anyone. Plain FTP only, in passive mode. The tree is listed when the
//! target opens and files are fetched one at a time as the scan reads them,
//! over the one control connection.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use exfil_engine::RemoteFs;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

/// Most files listed from one server.
const MAX_FILES: usize = 10_000;
/// Largest file read; bigger ones are listed but skipped.
const MAX_FILE: u64 = 32 << 20;
/// Largest directory listing read.
const MAX_LISTING: u64 = 16 << 20;
/// How deep the walk goes below the start path.
const MAX_DEPTH: usize = 32;
/// Directories listed at most, so a server that answers every listing with
/// more directories can't keep a scan going forever.
const MAX_DIRS: usize = 10_000;
/// Longest reply line kept, so a hostile server can't grow one forever.
const MAX_LINE: u64 = 8 << 10;
/// How long any one connect, reply or read may take.
const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// How long one file may take in all, however steadily a slow server sends.
const FILE_DEADLINE: Duration = Duration::from_secs(600);

/// An FTP server and where on it to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Host name or address.
    pub host: String,
    /// Control port, 21 unless the URL names another.
    pub port: u16,
    /// Login user, `anonymous` when the URL has none.
    pub user: String,
    /// Login password.
    pub pass: String,
    /// Absolute path to walk; the login directory when empty.
    pub path: String,
}

impl Server {
    /// Parse `ftp://…`. `None` for anything else.
    pub fn parse(spec: &str) -> Option<Result<Server>> {
        if !spec.starts_with("ftp://") {
            return None;
        }
        Some((|| {
            let url = reqwest::Url::parse(spec).with_context(|| format!("{spec} is not a URL"))?;
            // An IPv6 host comes back in brackets, which connect() can't take.
            let host = url
                .host_str()
                .context("no host")?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let (user, pass) = if url.username().is_empty() {
                ("anonymous".to_string(), "anonymous@".to_string())
            } else {
                (
                    decode(url.username()),
                    url.password().map(decode).unwrap_or_default(),
                )
            };
            let path = decode(url.path());
            let path = path.trim_end_matches('/');
            Ok(Server {
                host,
                port: url.port().unwrap_or(21),
                user,
                pass,
                path: path.to_string(),
            })
        })())
    }

    /// `ftp://host` or `ftp://host:port`: the prefix every file's path gets.
    /// Never carries the login.
    pub fn display(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 21 {
            format!("ftp://{host}")
        } else {
            format!("ftp://{host}:{}", self.port)
        }
    }
}

/// A server's files, listed and ready to read.
pub struct FtpFs {
    server: Server,
    root: String,
    conn: Mutex<Option<Conn>>,
    /// Listed path → path on the server.
    files: HashMap<String, String>,
    order: Vec<String>,
    oversize: usize,
    truncated: bool,
    /// Directories whose listing failed, so their files weren't scanned.
    unreadable: usize,
    /// The walk stopped at [`MAX_DIRS`] directories.
    too_many_dirs: bool,
    /// The path the walk started from.
    start: String,
}

impl FtpFs {
    /// Log in and list everything under the server's path.
    pub async fn open(server: &Server) -> Result<FtpFs> {
        let mut conn = Conn::login(server).await?;
        let start = if server.path.is_empty() {
            conn.pwd().await?
        } else {
            server.path.clone()
        };
        let root = server.display();
        let (mut files, mut order, mut oversize, mut truncated) =
            (HashMap::new(), Vec::new(), 0, false);
        let (mut unreadable, mut listed_dirs, mut too_many_dirs) = (0, 0, false);
        // A path that names a file is scanned on its own. SIZE answers 213
        // for a file and an error for a directory.
        let mut dirs = Vec::new();
        let mut single = Vec::new();
        match conn.cmd(&format!("SIZE {start}")).await? {
            (213, size) if !server.path.is_empty() => single.push(Entry {
                name: start.clone(),
                kind: Kind::File,
                size: size.trim().parse().ok(),
            }),
            _ => dirs.push((start.trim_end_matches('/').to_string(), 0)),
        }
        if !single.is_empty() {
            dirs.push((String::new(), 0));
        }
        'walk: while let Some((dir, depth)) = dirs.pop() {
            let entries = if !single.is_empty() {
                std::mem::take(&mut single)
            } else {
                if listed_dirs >= MAX_DIRS {
                    too_many_dirs = true;
                    break 'walk;
                }
                listed_dirs += 1;
                let mut got = conn.list(&dir).await;
                // A session that fell out of step is logged into again, and
                // the directory tried once more.
                if got.as_ref().is_err_and(|e| e.is::<Dropped>()) {
                    conn = Conn::login(server).await?;
                    got = conn.list(&dir).await;
                }
                match got {
                    Ok(entries) => entries,
                    Err(e) if depth == 0 => return Err(e),
                    // One unreadable directory shouldn't stop the rest.
                    Err(_) => {
                        unreadable += 1;
                        continue;
                    }
                }
            };
            for e in entries {
                let path = if dir.is_empty() && e.name.starts_with('/') {
                    e.name.clone()
                } else {
                    format!("{dir}/{}", e.name)
                };
                match e.kind {
                    Kind::Dir if depth < MAX_DEPTH => dirs.push((path, depth + 1)),
                    Kind::Dir => {}
                    Kind::File if e.size.is_some_and(|s| s > MAX_FILE) => oversize += 1,
                    Kind::File => {
                        if order.len() >= MAX_FILES {
                            truncated = true;
                            break 'walk;
                        }
                        let listed = format!("{root}!{path}");
                        order.push(listed.clone());
                        files.insert(listed, path);
                    }
                }
            }
        }
        order.sort();
        Ok(FtpFs {
            server: server.clone(),
            root,
            conn: Mutex::new(Some(conn)),
            files,
            order,
            oversize,
            truncated,
            unreadable,
            too_many_dirs,
            start: start.trim_end_matches('/').to_string(),
        })
    }

    /// `ftp://host`: the prefix of every path this server yields.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// One line describing what was scanned.
    pub fn summary_line(&self) -> String {
        let mut line = format!(
            "ftp {}: {} files listed, {} over 32 MiB not read",
            self.root,
            self.order.len(),
            self.oversize
        );
        if self.truncated {
            line.push_str(&format!(", listing stopped at {MAX_FILES}"));
        }
        if self.too_many_dirs {
            line.push_str(&format!(", listing stopped at {MAX_DIRS} directories"));
        }
        if self.unreadable > 0 {
            line.push_str(&format!(
                ", {} directories couldn't be listed",
                self.unreadable
            ));
        }
        line
    }
}

#[async_trait]
impl RemoteFs for FtpFs {
    fn host(&self) -> &str {
        &self.root
    }

    fn listed_under(&self) -> Option<String> {
        let whole = !self.truncated && !self.too_many_dirs && self.unreadable == 0;
        whole.then(|| format!("{}!{}", self.root, self.start))
    }

    async fn list(&self, _root: &str) -> Result<Vec<String>> {
        Ok(self.order.clone())
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>> {
        let remote = self
            .files
            .get(path)
            .with_context(|| format!("not on the server: {path}"))?;
        let mut slot = self.conn.lock().await;
        // Servers drop idle sessions, so log in again once if the old one
        // is gone.
        for attempt in 0..2 {
            if slot.is_none() {
                *slot = Some(Conn::login(&self.server).await?);
            }
            let conn = slot.as_mut().expect("just logged in");
            let Ok(got) = timeout(FILE_DEADLINE, conn.retr(remote)).await else {
                // Cut off mid-transfer, so the session is a reply behind.
                *slot = None;
                bail!("{path}: took over {} minutes", FILE_DEADLINE.as_secs() / 60);
            };
            match got {
                Ok(bytes) => return Ok(bytes),
                Err(e) if attempt == 0 && e.is::<Dropped>() => *slot = None,
                Err(e) => return Err(e),
            }
        }
        unreachable!("the second attempt returns")
    }
}

/// The control connection went away mid-command.
#[derive(Debug)]
struct Dropped;

impl std::fmt::Display for Dropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the server closed the connection")
    }
}

impl std::error::Error for Dropped {}

/// A logged-in control connection.
struct Conn {
    ctrl: BufReader<TcpStream>,
    /// The server's address. Data connections go here whatever PASV says, so
    /// a server can't point exfil at another host.
    peer: SocketAddr,
    display: String,
}

impl Conn {
    async fn login(server: &Server) -> Result<Conn> {
        let display = server.display();
        let stream = timeout(
            IO_TIMEOUT,
            TcpStream::connect((server.host.as_str(), server.port)),
        )
        .await
        .with_context(|| format!("connect to {display}: timed out"))?
        .with_context(|| format!("connect to {display}"))?;
        let peer = stream.peer_addr()?;
        let mut conn = Conn {
            ctrl: BufReader::new(stream),
            peer,
            display,
        };
        conn.expect(&[220]).await?;
        let (code, _) = conn.cmd(&format!("USER {}", server.user)).await?;
        let (code, text) = match code {
            331 => conn.cmd(&format!("PASS {}", server.pass)).await?,
            _ => (code, String::new()),
        };
        if code != 230 {
            bail!(
                "{} refused the login as {} ({code} {text}); put a user and password in the URL (ftp://user:pass@host)",
                conn.display,
                server.user
            );
        }
        let reply = conn.cmd("TYPE I").await?;
        conn.ok(reply, "TYPE I")?;
        Ok(conn)
    }

    /// The directory the login landed in.
    async fn pwd(&mut self) -> Result<String> {
        let (code, text) = self.cmd("PWD").await?;
        if code != 257 {
            bail!("{}: PWD failed ({code} {text})", self.display);
        }
        // `257 "/home/ftp" is the current directory`, with `""` for a quote.
        let quoted = text.split_once('"').map_or("", |(_, rest)| rest);
        let mut dir = String::new();
        let mut chars = quoted.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                } else {
                    break;
                }
            }
            dir.push(c);
        }
        Ok(dir)
    }

    /// What's in `dir`: MLSD where the server has it, LIST otherwise.
    async fn list(&mut self, dir: &str) -> Result<Vec<Entry>> {
        let at = if dir.is_empty() { "/" } else { dir };
        let body = match self.transfer(&format!("MLSD {at}"), MAX_LISTING).await? {
            Transfer::Data(body) => return Ok(parse_mlsd(&String::from_utf8_lossy(&body))),
            // 500-502: the server doesn't know MLSD.
            Transfer::Refused(500..=502, _) => {
                self.transfer(&format!("LIST {at}"), MAX_LISTING).await?
            }
            other => other,
        };
        match body {
            Transfer::Data(body) => Ok(parse_list(&String::from_utf8_lossy(&body))),
            Transfer::TooBig => bail!("{at} is too big a listing"),
            Transfer::Refused(code, text) => bail!("{}: list {at} ({code} {text})", self.display),
        }
    }

    async fn retr(&mut self, path: &str) -> Result<Vec<u8>> {
        match self.transfer(&format!("RETR {path}"), MAX_FILE).await? {
            Transfer::Data(body) => Ok(body),
            Transfer::TooBig => bail!("{path} is over 32 MiB"),
            Transfer::Refused(code, text) => bail!("{}: read {path} ({code} {text})", self.display),
        }
    }

    /// Run a command that sends data back on a passive connection. The
    /// transfer is aborted once the data runs past `cap`.
    async fn transfer(&mut self, command: &str, cap: u64) -> Result<Transfer> {
        let addr = self.passive().await?;
        let data = timeout(IO_TIMEOUT, TcpStream::connect(addr))
            .await
            .context("data connection: timed out")?
            .context("data connection")?;
        let (code, text) = self.cmd(command).await?;
        if code != 125 && code != 150 {
            return Ok(Transfer::Refused(code, text));
        }
        // From here the server owes a final reply. A failure before it's read
        // leaves the session a reply behind, so it counts as dropped.
        let out_of_step = |e: anyhow::Error| anyhow::Error::new(Dropped).context(format!("{e:#}"));
        let Some(body) = read_capped(data, cap).await.map_err(out_of_step)? else {
            // The data connection is dropped mid-transfer, so the server
            // answers the transfer with 426 or 226, then ABOR with 226.
            self.send("ABOR").await?;
            for _ in 0..2 {
                if timeout(Duration::from_secs(5), self.reply()).await.is_err() {
                    break;
                }
            }
            return Ok(Transfer::TooBig);
        };
        self.expect(&[226, 250]).await.map_err(out_of_step)?;
        Ok(Transfer::Data(body))
    }

    /// Ask for a passive data port: EPSV first, then PASV.
    async fn passive(&mut self) -> Result<SocketAddr> {
        let (code, text) = self.cmd("EPSV").await?;
        if code == 229 {
            if let Some(port) = epsv_port(&text) {
                return Ok(SocketAddr::new(self.peer.ip(), port));
            }
        }
        let (code, text) = self.cmd("PASV").await?;
        match (code, pasv_port(&text)) {
            (227, Some(port)) => Ok(SocketAddr::new(self.peer.ip(), port)),
            _ => bail!("{} offers no passive mode ({code} {text})", self.display),
        }
    }

    async fn cmd(&mut self, line: &str) -> Result<(u16, String)> {
        self.send(line).await?;
        self.reply().await
    }

    async fn send(&mut self, line: &str) -> Result<()> {
        // A CR or LF in a path would end the command early and start another.
        if line.contains(['\r', '\n']) {
            bail!("a path with a line break can't be sent over FTP");
        }
        let stream = self.ctrl.get_mut();
        timeout(
            IO_TIMEOUT,
            stream.write_all(format!("{line}\r\n").as_bytes()),
        )
        .await
        .context("send: timed out")?
        .map_err(|_| Dropped)?;
        Ok(())
    }

    /// One reply, joining a multi-line one (`211-…` up to `211 …`).
    async fn reply(&mut self) -> Result<(u16, String)> {
        let first = self.line().await?;
        let code: u16 = first
            .get(..3)
            .and_then(|c| c.parse().ok())
            .with_context(|| format!("{}: not an FTP reply: {first:?}", self.display))?;
        let mut text = first[3..].trim_start_matches(['-', ' ']).to_string();
        if first.as_bytes().get(3) == Some(&b'-') {
            let end = format!("{code} ");
            loop {
                let line = self.line().await?;
                if line.starts_with(&end) || line == code.to_string() {
                    break;
                }
                text.push('\n');
                text.push_str(&line);
            }
        }
        Ok((code, text))
    }

    /// One reply line. A timeout or a line past [`MAX_LINE`] leaves the reply
    /// half read, so either counts as a dropped session.
    async fn line(&mut self) -> Result<String> {
        let mut buf = Vec::new();
        let n = timeout(
            IO_TIMEOUT,
            (&mut self.ctrl).take(MAX_LINE).read_until(b'\n', &mut buf),
        )
        .await
        .map_err(|_| anyhow::Error::new(Dropped).context("reply: timed out"))?
        .map_err(|_| Dropped)?;
        if n == 0 {
            return Err(Dropped.into());
        }
        if !buf.ends_with(b"\n") {
            return Err(anyhow::Error::new(Dropped).context("reply: line too long"));
        }
        Ok(String::from_utf8_lossy(&buf).trim_end().to_string())
    }

    async fn expect(&mut self, codes: &[u16]) -> Result<()> {
        let (code, text) = self.reply().await?;
        if !codes.contains(&code) {
            bail!("{}: unexpected reply ({code} {text})", self.display);
        }
        Ok(())
    }

    fn ok(&self, (code, text): (u16, String), what: &str) -> Result<()> {
        if (200..300).contains(&code) {
            Ok(())
        } else {
            bail!("{}: {what} failed ({code} {text})", self.display)
        }
    }
}

/// How a data transfer ended.
enum Transfer {
    Data(Vec<u8>),
    TooBig,
    /// The command was refused, with the server's code and text.
    Refused(u16, String),
}

/// Read `r` to the end, or `None` once it passes `cap` bytes.
async fn read_capped(r: impl AsyncRead + Unpin, cap: u64) -> Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    let mut limited = r.take(cap + 1);
    // On the heap: an array here would sit in every future that awaits this.
    let mut chunk = vec![0u8; 64 << 10];
    loop {
        let n = timeout(IO_TIMEOUT, limited.read(&mut chunk))
            .await
            .context("data: timed out")??;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok((body.len() as u64 <= cap).then_some(body))
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
}

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    name: String,
    kind: Kind,
    size: Option<u64>,
}

/// Parse an MLSD listing (RFC 3659): `type=file;size=12; name`.
fn parse_mlsd(body: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    for line in body.lines() {
        let Some((facts, name)) = line.split_once(' ') else {
            continue;
        };
        let (mut kind, mut size) = (None, None);
        for fact in facts.split(';') {
            let Some((k, v)) = fact.split_once('=') else {
                continue;
            };
            match k.to_ascii_lowercase().as_str() {
                "type" => {
                    kind = match v.to_ascii_lowercase().as_str() {
                        "file" => Some(Kind::File),
                        "dir" => Some(Kind::Dir),
                        // cdir, pdir and links.
                        _ => None,
                    }
                }
                "size" => size = v.parse().ok(),
                _ => {}
            }
        }
        if let Some(kind) = kind {
            if usable(name) {
                out.push(Entry {
                    name: name.to_string(),
                    kind,
                    size,
                });
            }
        }
    }
    out
}

/// Parse a Unix-style LIST listing (`ls -l`), the one most servers send.
/// Links and lines in other formats are skipped.
fn parse_list(body: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    for line in body.lines() {
        let kind = match line.as_bytes().first() {
            Some(b'-') => Kind::File,
            Some(b'd') => Kind::Dir,
            _ => continue,
        };
        // perms links owner group size month day time-or-year name
        let mut rest = line;
        let mut fields = Vec::new();
        for _ in 0..8 {
            rest = rest.trim_start();
            let end = rest.find(' ').unwrap_or(rest.len());
            fields.push(&rest[..end]);
            rest = &rest[end..];
        }
        let name = rest.strip_prefix(' ').unwrap_or(rest);
        if fields.len() < 8 || !usable(name) {
            continue;
        }
        out.push(Entry {
            name: name.to_string(),
            kind,
            size: fields[4].parse().ok(),
        });
    }
    out
}

/// Whether a listed name can be walked into or read.
fn usable(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\r', '\n'])
}

/// The port in an EPSV reply: `Entering Extended Passive Mode (|||6446|)`.
fn epsv_port(text: &str) -> Option<u16> {
    let inner = text.split_once('(')?.1.split_once(')')?.0;
    let mut parts = inner.split(inner.chars().next()?);
    parts.nth(3)?.parse().ok()
}

/// The port in a PASV reply: `Entering Passive Mode (h1,h2,h3,h4,p1,p2)`.
/// The address is ignored; see [`Conn::peer`].
fn pasv_port(text: &str) -> Option<u16> {
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let nums: Vec<u16> = text[start..]
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .take(6)
        .map(|s| s.parse().ok())
        .collect::<Option<_>>()?;
    match nums[..] {
        [_, _, _, _, hi, lo] if hi < 256 && lo < 256 => Some(hi * 256 + lo),
        _ => None,
    }
}

/// Undo a URL's percent-encoding.
fn decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(b) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn server_specs_parse() {
        let s = Server::parse("ftp://files.example/pub/").unwrap().unwrap();
        assert_eq!(
            (s.user.as_str(), s.port, s.path.as_str()),
            ("anonymous", 21, "/pub")
        );
        assert_eq!(s.display(), "ftp://files.example");
        let s = Server::parse("ftp://bob:p%40ss@10.0.0.5:2121")
            .unwrap()
            .unwrap();
        assert_eq!((s.user.as_str(), s.pass.as_str()), ("bob", "p@ss"));
        assert_eq!(s.path, "");
        assert_eq!(s.display(), "ftp://10.0.0.5:2121");
        assert!(Server::parse("sftp://x").is_none());
        // Connected to without brackets, shown with them.
        let s = Server::parse("ftp://[::1]:2121/").unwrap().unwrap();
        assert_eq!(s.host, "::1");
        assert_eq!(s.display(), "ftp://[::1]:2121");
    }

    #[test]
    fn a_failed_transfer_marks_the_session_dropped() {
        // transfer() wraps what fails after a 1xx this way, and read() and
        // the walk reconnect on Dropped.
        let e = anyhow::Error::new(Dropped).context("read data: connection reset");
        assert!(e.is::<Dropped>());
    }

    #[test]
    fn listings_parse() {
        let mlsd = "type=cdir;modify=1; .\r\ntype=dir; logs\r\ntype=file;size=42; a b.env\r\ntype=OS.unix=symlink; l\r\n";
        assert_eq!(
            parse_mlsd(mlsd),
            vec![
                Entry {
                    name: "logs".into(),
                    kind: Kind::Dir,
                    size: None
                },
                Entry {
                    name: "a b.env".into(),
                    kind: Kind::File,
                    size: Some(42)
                },
            ]
        );
        let list = "total 8\r\n\
            drwxr-xr-x    2 0 0  4096 Jan 01  2026 logs\r\n\
            -rw-r--r--    1 0 0    42 Mar 3 12:00 a b.env\r\n\
            lrwxrwxrwx    1 0 0     4 Jan 01  2026 l -> logs\r\n";
        assert_eq!(
            parse_list(list),
            vec![
                Entry {
                    name: "logs".into(),
                    kind: Kind::Dir,
                    size: Some(4096)
                },
                Entry {
                    name: "a b.env".into(),
                    kind: Kind::File,
                    size: Some(42)
                },
            ]
        );
    }

    #[test]
    fn passive_replies_parse() {
        assert_eq!(
            epsv_port("Entering Extended Passive Mode (|||6446|)"),
            Some(6446)
        );
        assert_eq!(
            pasv_port("Entering Passive Mode (10,0,0,5,25,46)."),
            Some(25 * 256 + 46)
        );
        assert_eq!(pasv_port("Entering Passive Mode (10,0,0,5,300,1)"), None);
    }

    /// A one-session FTP server. `mlsd` says whether it knows MLSD.
    async fn server(files: &'static [(&'static str, &'static [u8])], mlsd: bool) -> String {
        let ctrl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ctrl.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (s, _) = ctrl.accept().await.unwrap();
                tokio::spawn(session(s, files, mlsd));
            }
        });
        format!("ftp://127.0.0.1:{}", addr.port())
    }

    async fn session(s: TcpStream, files: &'static [(&'static str, &'static [u8])], mlsd: bool) {
        let mut s = BufReader::new(s);
        let mut data: Option<TcpListener> = None;
        s.get_mut().write_all(b"220 hi\r\n").await.unwrap();
        loop {
            let mut line = String::new();
            if s.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let line = line.trim_end();
            let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
            let send = |body: Vec<u8>, l: TcpListener| async move {
                let (mut d, _) = l.accept().await.unwrap();
                d.write_all(&body).await.unwrap();
            };
            let reply: String = match cmd {
                "USER" => "331 pass\r\n".into(),
                "PASS" => "230 in\r\n".into(),
                "TYPE" => "200 ok\r\n".into(),
                "PWD" => "257 \"/\" here\r\n".into(),
                "SIZE" => match files.iter().find(|(p, _)| *p == arg) {
                    Some((_, b)) => format!("213 {}\r\n", b.len()),
                    None => "550 no\r\n".into(),
                },
                "EPSV" => {
                    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let port = l.local_addr().unwrap().port();
                    data = Some(l);
                    format!("229 ok (|||{port}|)\r\n")
                }
                "MLSD" if !mlsd => "502 no\r\n".into(),
                "MLSD" | "LIST" => {
                    let dir = arg.trim_end_matches('/');
                    let mut out = String::new();
                    let mut dirs = std::collections::BTreeSet::new();
                    for (p, b) in files {
                        let Some(rest) = p.strip_prefix(&format!("{dir}/")) else {
                            continue;
                        };
                        match rest.split_once('/') {
                            Some((d, _)) => {
                                dirs.insert(d);
                            }
                            None if cmd == "MLSD" => {
                                out += &format!("type=file;size={}; {rest}\r\n", b.len())
                            }
                            None => {
                                out +=
                                    &format!("-rw-r--r-- 1 0 0 {} Jan 1 2026 {rest}\r\n", b.len())
                            }
                        }
                    }
                    for d in dirs {
                        out += &if cmd == "MLSD" {
                            format!("type=dir; {d}\r\n")
                        } else {
                            format!("drwxr-xr-x 2 0 0 0 Jan 1 2026 {d}\r\n")
                        };
                    }
                    s.get_mut().write_all(b"150 here\r\n").await.unwrap();
                    send(out.into_bytes(), data.take().unwrap()).await;
                    "226 done\r\n".into()
                }
                "RETR" => {
                    let Some((_, b)) = files.iter().find(|(p, _)| *p == arg) else {
                        s.get_mut().write_all(b"550 no\r\n").await.unwrap();
                        continue;
                    };
                    s.get_mut().write_all(b"150 here\r\n").await.unwrap();
                    send(b.to_vec(), data.take().unwrap()).await;
                    "226 done\r\n".into()
                }
                "QUIT" => return,
                _ => "502 what\r\n".into(),
            };
            s.get_mut().write_all(reply.as_bytes()).await.unwrap();
        }
    }

    const FILES: &[(&str, &[u8])] = &[
        ("/pub/readme.txt", b"hello"),
        (
            "/pub/backup/.env",
            b"AWS_ACCESS_KEY_ID=AKIA0123456789ABCDEF\n",
        ),
        ("/etc/skip", b"x"),
    ];

    #[tokio::test]
    async fn a_tree_is_listed_and_read_with_mlsd() {
        let base = server(FILES, true).await;
        let s = Server::parse(&format!("{base}/pub")).unwrap().unwrap();
        let fs = FtpFs::open(&s).await.unwrap();
        let list = fs.list("").await.unwrap();
        assert_eq!(
            list,
            vec![
                format!("{base}!/pub/backup/.env"),
                format!("{base}!/pub/readme.txt")
            ]
        );
        let env = fs.read(&list[0]).await.unwrap();
        assert!(String::from_utf8(env)
            .unwrap()
            .contains("AKIA0123456789ABCDEF"));
        assert_eq!(fs.read(&list[1]).await.unwrap(), b"hello");
    }

    #[tokio::test]
    async fn list_is_used_when_mlsd_is_not_known() {
        let base = server(FILES, false).await;
        let s = Server::parse(&base).unwrap().unwrap();
        let fs = FtpFs::open(&s).await.unwrap();
        assert_eq!(fs.list("").await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn a_path_to_a_file_scans_just_that_file() {
        let base = server(FILES, true).await;
        let s = Server::parse(&format!("{base}/pub/readme.txt"))
            .unwrap()
            .unwrap();
        let fs = FtpFs::open(&s).await.unwrap();
        let list = fs.list("").await.unwrap();
        assert_eq!(list, vec![format!("{base}!/pub/readme.txt")]);
        assert_eq!(fs.read(&list[0]).await.unwrap(), b"hello");
    }
}
