//! Bounded capture of a command's combined output.
//!
//! [`OutputCapture`] keeps a prefix, a suffix, or both — never the whole
//! stream — so memory use does not depend on how much a command produces.
//! stdout and stderr are merged into this single writer.

/// A writer that retains at most `limit` bytes, selecting the first
/// `head_lines` lines, the last `tail_lines` lines, or both (sharing one byte
/// budget). Non-positive line counts disable the corresponding selection.
pub struct OutputCapture {
    head_lines: usize,
    tail_lines: usize,
    head_budget: usize,
    tail_budget: usize,
    head: Vec<u8>,
    tail: Vec<u8>,
    head_newlines: usize,
    total_bytes: u64,
}

impl OutputCapture {
    pub fn new(limit: usize, head_lines: usize, tail_lines: usize) -> Self {
        let (head_budget, tail_budget) = if tail_lines == 0 {
            (limit, 0)
        } else if head_lines == 0 {
            (0, limit)
        } else {
            let head = limit.div_ceil(2);
            (head, limit - head)
        };
        Self {
            head_lines,
            tail_lines,
            head_budget,
            tail_budget,
            head: Vec::new(),
            tail: Vec::new(),
            head_newlines: 0,
            total_bytes: 0,
        }
    }

    /// Record a chunk of combined output.
    pub fn write(&mut self, data: &[u8]) {
        let length = data.len();

        if self.head_budget > self.head.len() {
            let mut end = length;
            if self.head_lines > 0 {
                // Retain at most `head_lines` complete lines.
                end = 0;
                while self.head_newlines < self.head_lines && end < length {
                    match data[end..].iter().position(|&byte| byte == b'\n') {
                        Some(newline) => {
                            end += newline + 1;
                            self.head_newlines += 1;
                        }
                        None => {
                            end = length;
                            break;
                        }
                    }
                }
            }
            let space = self.head_budget - self.head.len();
            if end > space {
                end = space;
            }
            self.head.extend_from_slice(&data[..end]);
        }

        if self.tail_budget > 0 {
            if length >= self.tail_budget {
                self.tail.clear();
                self.tail
                    .extend_from_slice(&data[length - self.tail_budget..]);
            } else {
                let grown = self.tail.len() + length;
                if grown > self.tail_budget {
                    self.tail.drain(..grown - self.tail_budget);
                }
                self.tail.extend_from_slice(data);
            }
        }

        self.total_bytes += u64::try_from(length).unwrap_or(u64::MAX);
    }

    /// Render the retained output and report whether anything was dropped.
    ///
    /// The retained bytes are converted lossily: valid UTF-8 passes through
    /// unchanged, and a trailing rune cut in half by the byte limit is never
    /// rendered as a replacement character.
    pub fn finish(&self) -> (String, bool) {
        if self.tail_lines == 0 {
            let prefix = complete_utf8_prefix(&self.head);
            let text = String::from_utf8_lossy(prefix).into_owned();
            let omitted = u64::try_from(prefix.len()).unwrap_or(u64::MAX) < self.total_bytes;
            return (text, omitted);
        }

        // Absolute offset at which the retained tail begins.
        let mut tail_start = self.total_bytes - u64::try_from(self.tail.len()).unwrap_or(0);

        // Walk back over the last `tail_lines` lines of the ring.
        let mut start = 0;
        let mut end = self.tail.len();
        if end > 0 && self.tail[end - 1] == b'\n' {
            end -= 1;
        }
        for _ in 0..self.tail_lines {
            match self.tail[..end].iter().rposition(|&byte| byte == b'\n') {
                Some(newline) => {
                    start = newline + 1;
                    end = newline;
                }
                None => {
                    start = 0;
                    break;
                }
            }
        }
        // If the ring starts inside a line, do not render a broken UTF-8 rune.
        if start == 0 && tail_start > 0 {
            while start < self.tail.len() && is_utf8_continuation(self.tail[start]) {
                start += 1;
            }
        }
        tail_start += u64::try_from(start).unwrap_or(0);
        let tail = &self.tail[start..];

        if self.head_lines == 0 {
            let text = String::from_utf8_lossy(tail).into_owned();
            return (text, tail_start > 0);
        }

        let head = complete_utf8_prefix(&self.head);
        let head_end = u64::try_from(head.len()).unwrap_or(0);
        if tail_start <= head_end {
            // The selections overlap: splice them without duplication.
            let mut overlap = head_end - tail_start;
            if overlap > u64::try_from(tail.len()).unwrap_or(0) {
                overlap = u64::try_from(tail.len()).unwrap_or(0);
            }
            let overlap = usize::try_from(overlap).unwrap_or(0);
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(head),
                String::from_utf8_lossy(&tail[overlap..])
            );
            let omitted = u64::try_from(combined.len()).unwrap_or(u64::MAX) < self.total_bytes;
            return (combined, omitted);
        }

        let separator = if head.ends_with(b"\n") {
            "\n[... output omitted ...]\n\n"
        } else {
            "\n\n[... output omitted ...]\n\n"
        };
        (
            format!(
                "{}{}{}",
                String::from_utf8_lossy(head),
                separator,
                String::from_utf8_lossy(tail)
            ),
            true,
        )
    }
}

/// True for UTF-8 continuation bytes (0b10xxxxxx).
fn is_utf8_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
}

/// Truncate `data` at the last position that does not cut a multi-byte rune
/// in half, so the rendered text never ends with a broken character.
fn complete_utf8_prefix(data: &[u8]) -> &[u8] {
    let length = data.len();
    for index in (length.saturating_sub(3)..length).rev() {
        let byte = data[index];
        if byte < 0x80 {
            // ASCII: whatever follows is a complete rune or irrelevant.
            return data;
        }
        if byte & 0xC0 == 0xC0 {
            // Lead byte: expect the full sequence to be present.
            let expected = if byte < 0xE0 {
                2
            } else if byte < 0xF0 {
                3
            } else {
                4
            };
            if length - index < expected {
                return &data[..index];
            }
            return data;
        }
        // Continuation byte: keep scanning backwards for its lead.
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_only_keeps_first_bytes() {
        let mut capture = OutputCapture::new(10, 0, 0);
        capture.write(b"hello world, this is long");
        let (text, omitted) = capture.finish();
        assert_eq!(text, "hello worl");
        assert!(omitted);
    }

    #[test]
    fn head_only_line_selection() {
        let mut capture = OutputCapture::new(100, 2, 0);
        capture.write(b"line1\nline2\nline3\nline4\n");
        let (text, omitted) = capture.finish();
        assert_eq!(text, "line1\nline2\n");
        assert!(omitted);
    }

    #[test]
    fn no_omission_when_everything_fits() {
        let mut capture = OutputCapture::new(100, 0, 0);
        capture.write(b"small");
        let (text, omitted) = capture.finish();
        assert_eq!(text, "small");
        assert!(!omitted);
    }

    #[test]
    fn tail_only_keeps_last_bytes() {
        // tail_lines > 0 selects the tail; the byte budget is the limit.
        let mut capture = OutputCapture::new(5, 0, 1);
        capture.write(b"abcdef");
        let (text, omitted) = capture.finish();
        assert_eq!(text, "bcdef");
        assert!(omitted);
    }

    #[test]
    fn tail_line_selection() {
        let mut capture = OutputCapture::new(100, 0, 2);
        capture.write(b"a\nb\nc\nd\n");
        let (text, omitted) = capture.finish();
        // The last two lines are kept; the earlier lines count as omitted.
        assert_eq!(text, "c\nd\n");
        assert!(omitted);
    }

    #[test]
    fn head_and_tail_are_spliced_with_a_marker() {
        let mut capture = OutputCapture::new(20, 1, 1);
        capture.write(b"first line\nmiddle\nlast line\n");
        let (text, omitted) = capture.finish();
        assert!(omitted);
        assert!(text.starts_with("first line\n"), "head kept: {text}");
        assert!(text.ends_with("last line\n"), "tail kept: {text}");
        assert!(text.contains("[... output omitted ...]"), "marker: {text}");
    }

    #[test]
    fn overlapping_head_and_tail_splice_without_duplication() {
        // Small enough budget that head and tail overlap: every byte is
        // retained exactly once and nothing is marked omitted.
        let mut capture = OutputCapture::new(12, 3, 3);
        capture.write(b"abcdefghijk");
        let (text, omitted) = capture.finish();
        assert_eq!(text, "abcdefghijk");
        assert!(!omitted);
    }

    #[test]
    fn trailing_partial_rune_is_not_rendered() {
        let mut capture = OutputCapture::new(4, 0, 0);
        // "a" + U+1F600 (4 bytes) — only 3 bytes of the rune fit.
        capture.write("a\u{1F600}b".as_bytes());
        let (text, _) = capture.finish();
        assert_eq!(text, "a");
    }

    #[test]
    fn tail_ring_starting_mid_rune_is_adjusted() {
        let mut capture = OutputCapture::new(4, 0, 1);
        // "aébé" is 61 C3 A9 62 C3 A9 (6 bytes); the 4-byte budget starts
        // the ring on the continuation byte of the first "é".
        capture.write("aébé".as_bytes());
        let (text, omitted) = capture.finish();
        assert_eq!(text, "bé");
        assert!(omitted);
    }

    #[test]
    fn empty_capture() {
        let capture = OutputCapture::new(16, 0, 0);
        let (text, omitted) = capture.finish();
        assert_eq!(text, "");
        assert!(!omitted);
    }

    #[test]
    fn complete_utf8_prefix_leaves_valid_data_untouched() {
        let valid = "héllo\u{1F600}".as_bytes();
        assert_eq!(complete_utf8_prefix(valid), valid);
        // "a" + a lone lead byte: the incomplete rune is cut.
        assert_eq!(complete_utf8_prefix(b"a\xC3"), b"a");
        // A cleanly terminated prefix is untouched.
        assert_eq!(complete_utf8_prefix(b"abc"), b"abc");
    }
}
