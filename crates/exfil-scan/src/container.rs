//! Shared limits and accounting for container expanders, which emit
//! `container!inner` virtual files.
//!
//! - [`Limits::max_files`] counts files emitted, never entries inspected.
//!   Otherwise padding a zip with empty directory entries hides whatever
//!   comes after them.
//! - [`Limits::max_file_bytes`] bounds one emitted file. Oversize entries are
//!   skipped ([`Emitter::push`]) or clamped ([`Emitter::push_clamped`]),
//!   depending on whether a prefix is still readable.
//! - [`Limits::max_total_bytes`] bounds the whole container's output, and is
//!   the only cap that ends the walk.
//!
//! Anything a cap or an error leaves out is recorded, so the container is
//! reported as not fully examined instead of looking clean.

use exfil_core::VirtualFile;
use exfil_task::Expanded;

/// Whether an expander should keep walking its container. Returned by every
/// [`Emitter`] push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Budget remains; keep going.
    Continue,
    /// A total-output cap is spent; stop walking this container.
    Stop,
}

impl Flow {
    /// Whether the caller's walk should end here.
    pub fn is_stop(self) -> bool {
        self == Flow::Stop
    }
}

/// Bounds on the work one container may cause. Format-specific caps live
/// next to this in each expander.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Largest container this task will look at. Bounds the input, since
    /// some formats (SQLite) must be staged whole before reading.
    pub max_input_bytes: usize,
    /// Most files emitted from one container.
    pub max_files: usize,
    /// Largest single emitted file.
    pub max_file_bytes: usize,
    /// Total bytes emitted across all files.
    pub max_total_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 2 << 30,   // 2 GiB
            max_files: 10_000,          //
            max_file_bytes: 32 << 20,   // 32 MiB
            max_total_bytes: 256 << 20, // 256 MiB
        }
    }
}

/// Collects the virtual files one container yields, enforcing [`Limits`].
/// Also builds the `container!inner` paths.
#[derive(Debug)]
pub struct Emitter {
    container: String,
    limits: Limits,
    files: Vec<VirtualFile>,
    bytes: usize,
    left_out: bool,
    /// An entry was refused for the file or total cap. Nothing more is taken
    /// after that, so callers that check [`is_full`](Self::is_full) stop
    /// reading instead of inflating every later entry to throw it away.
    stopped: bool,
}

impl Emitter {
    /// An emitter for files found inside `container`, bounded by `limits`.
    pub fn new(container: &str, limits: Limits) -> Self {
        Self {
            container: container.to_string(),
            limits,
            files: Vec::new(),
            bytes: 0,
            left_out: false,
            stopped: false,
        }
    }

    /// The bounds in force, for checks made before reading an entry's bytes.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Whether no further file can be accepted.
    pub fn is_full(&self) -> bool {
        self.stopped
            || self.files.len() >= self.limits.max_files
            || self.bytes >= self.limits.max_total_bytes
    }

    /// Offer one entry, skipping it whole if it exceeds [`Limits::max_file_bytes`].
    ///
    /// For formats where a partial entry is useless, like a deflate stream.
    pub fn push(&mut self, inner: &str, content: Vec<u8>) -> Flow {
        if content.len() > self.limits.max_file_bytes {
            // Skip, don't stop: one fat entry must not hide its siblings.
            self.left_out = true;
            return self.flow();
        }
        self.accept(inner, content)
    }

    /// Offer one entry, clamping it to [`Limits::max_file_bytes`] rather than
    /// dropping it.
    ///
    /// For formats where a prefix is still worth scanning (flattened tables,
    /// ISO members).
    pub fn push_clamped(&mut self, inner: &str, mut content: Vec<u8>) -> Flow {
        if content.len() > self.limits.max_file_bytes {
            content.truncate(self.limits.max_file_bytes);
            self.left_out = true;
        }
        self.accept(inner, content)
    }

    /// Record one accepted entry against the file and byte budgets.
    fn accept(&mut self, inner: &str, content: Vec<u8>) -> Flow {
        if self.stopped {
            self.left_out = true;
            return Flow::Stop;
        }
        if self.files.len() >= self.limits.max_files {
            self.left_out = true;
            self.stopped = true;
            return Flow::Stop;
        }
        // Checked before pushing so the last entry can't overshoot the total.
        if self.bytes + content.len() > self.limits.max_total_bytes {
            self.left_out = true;
            self.stopped = true;
            return Flow::Stop;
        }
        self.bytes += content.len();
        self.files.push(VirtualFile {
            path: format!("{}!{inner}", self.container),
            content,
        });
        self.flow()
    }

    /// Whether anything more can be accepted after the current state.
    fn flow(&self) -> Flow {
        if self.is_full() {
            Flow::Stop
        } else {
            Flow::Continue
        }
    }

    /// Record that part of the container was not read: an entry that failed
    /// to read, a stream cut off, or entries left after the caps filled up.
    pub fn left_out(&mut self) {
        self.left_out = true;
    }

    /// The files collected, in the order the container yielded them.
    pub fn finish(self) -> Expanded {
        Expanded {
            files: self.files,
            complete: !self.left_out,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            max_input_bytes: 1 << 20,
            max_files: 3,
            max_file_bytes: 10,
            max_total_bytes: 20,
        }
    }

    #[test]
    fn emitted_files_carry_the_container_path() {
        let mut e = Emitter::new("dist.zip", limits());
        assert_eq!(e.push("app/.env", b"k=1".to_vec()), Flow::Continue);
        let out = e.finish();
        assert!(out.complete, "nothing was left out");
        let files = out.files;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "dist.zip!app/.env");
        assert_eq!(files[0].content, b"k=1");
    }

    /// Entries that emit nothing must not consume the file budget, or padding
    /// hides the payload behind it.
    #[test]
    fn skipped_entries_do_not_spend_the_file_budget() {
        let mut e = Emitter::new("c", limits());
        // Ten oversize entries, all skipped, none of them costing a file slot.
        for i in 0..10 {
            assert_eq!(e.push(&format!("big{i}"), vec![b'x'; 50]), Flow::Continue);
        }
        assert!(!e.is_full(), "nothing was emitted, so nothing was spent");
        assert_eq!(e.push("payload", b"secret".to_vec()), Flow::Continue);
        let out = e.finish();
        assert!(!out.complete, "the skipped entries were never searched");
        let files = out.files;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "c!payload");
    }

    #[test]
    fn the_file_cap_counts_emitted_files() {
        let mut e = Emitter::new("c", limits());
        for i in 0..3 {
            e.push(&format!("f{i}"), b"x".to_vec());
        }
        assert!(e.is_full());
        assert_eq!(e.push("f3", b"x".to_vec()), Flow::Stop);
        let out = e.finish();
        assert_eq!(out.files.len(), 3, "capped at max_files");
        assert!(!out.complete, "f3 was refused");
    }

    #[test]
    fn the_total_cap_stops_the_walk_without_overshooting() {
        let mut e = Emitter::new("c", limits());
        assert_eq!(e.push("a", vec![b'x'; 9]), Flow::Continue);
        assert_eq!(e.push("b", vec![b'x'; 9]), Flow::Continue);
        // 9 + 9 + 9 exceeds the 20-byte total, so the third is refused.
        assert_eq!(e.push("c", vec![b'x'; 9]), Flow::Stop);
        let out = e.finish();
        assert!(!out.complete);
        let files = out.files;
        assert_eq!(files.len(), 2);
        assert_eq!(files.iter().map(|f| f.content.len()).sum::<usize>(), 18);
    }

    #[test]
    fn nothing_is_taken_after_the_total_cap_refuses_an_entry() {
        let mut e = Emitter::new("c", limits());
        assert_eq!(e.push("a", vec![b'x'; 9]), Flow::Continue);
        assert_eq!(e.push("b", vec![b'x'; 9]), Flow::Continue);
        assert_eq!(e.push("c", vec![b'x'; 9]), Flow::Stop);
        // Small enough to fit, but the walk already ended.
        assert!(e.is_full());
        assert_eq!(e.push("d", vec![b'x'; 1]), Flow::Stop);
        assert_eq!(e.finish().files.len(), 2);
    }

    #[test]
    fn push_clamped_keeps_a_prefix_instead_of_dropping_the_entry() {
        let mut e = Emitter::new("disc.iso", limits());
        e.push_clamped("big.txt", vec![b'x'; 50]);
        let out = e.finish();
        assert!(!out.complete, "the rest of big.txt was not searched");
        let files = out.files;
        assert_eq!(files.len(), 1, "clamped, not skipped");
        assert_eq!(files[0].content.len(), 10, "cut to max_file_bytes");
    }

    #[test]
    fn filling_the_caps_exactly_leaves_nothing_out() {
        let mut e = Emitter::new("c", limits());
        e.push("a", vec![b'x'; 10]);
        e.push_clamped("b", vec![b'x'; 10]);
        assert!(e.is_full());
        assert!(e.finish().complete);
    }

    #[test]
    fn flow_reports_whether_to_stop() {
        assert!(Flow::Stop.is_stop());
        assert!(!Flow::Continue.is_stop());
    }
}
