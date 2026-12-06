use std::io::{self, BufRead};

const LIMIT: usize = 64 * 1024;

pub enum Frame<'a> {
    Record(&'a [u8]),
    Rejected(&'static str),
}

pub struct Framer {
    bytes: Vec<u8>,
}

impl Default for Framer {
    fn default() -> Self {
        Self {
            bytes: Vec::with_capacity(LIMIT),
        }
    }
}

impl Framer {
    pub fn next(&mut self, reader: &mut impl BufRead) -> io::Result<Option<Frame<'_>>> {
        self.bytes.clear();
        let mut discarded = false;
        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                return Ok(if discarded {
                    Some(Frame::Rejected("oversized_line"))
                } else if self.bytes.is_empty() {
                    None
                } else {
                    Some(Frame::Rejected("incomplete_line"))
                });
            }
            let delimiter = available.iter().position(|&byte| byte == b'\n');
            let len = delimiter.map_or(available.len(), |pos| pos + 1);
            if !discarded && len <= LIMIT - self.bytes.len() {
                self.bytes.extend_from_slice(&available[..len]);
            } else {
                discarded = true;
            }
            reader.consume(len);
            if delimiter.is_some() {
                return Ok(Some(if discarded {
                    Frame::Rejected("oversized_line")
                } else {
                    Frame::Record(&self.bytes)
                }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Read};

    #[test]
    fn reuses_reserved_capacity_across_exact_limit_and_oversized_lines() {
        let source = io::repeat(b'x')
            .take((LIMIT - 2) as u64)
            .chain(&b"\r\n"[..])
            .chain(io::repeat(b'x').take(LIMIT as u64))
            .chain(&b"\n{}\n"[..]);
        let mut reader = BufReader::with_capacity(113, source);
        let mut framer = Framer::default();
        let capacity = framer.bytes.capacity();
        assert!(capacity >= LIMIT);
        assert!(framer.bytes.is_empty());

        match framer.next(&mut reader).unwrap() {
            Some(Frame::Record(bytes)) => {
                assert_eq!(bytes.len(), LIMIT);
                assert!(bytes.ends_with(b"\r\n"));
            }
            _ => panic!("the 64 KiB line, including CRLF, must be accepted"),
        }
        assert_eq!(framer.bytes.capacity(), capacity);
        assert!(matches!(
            framer.next(&mut reader).unwrap(),
            Some(Frame::Rejected("oversized_line"))
        ));
        assert!(framer.bytes.len() <= LIMIT);
        assert_eq!(framer.bytes.capacity(), capacity);
        assert!(matches!(
            framer.next(&mut reader).unwrap(),
            Some(Frame::Record(b"{}\n"))
        ));
        assert!(framer.next(&mut reader).unwrap().is_none());
        assert_eq!(framer.bytes.capacity(), capacity);
    }

    #[test]
    fn distinguishes_incomplete_and_oversized_lines_at_eof() {
        for (len, expected) in [(LIMIT, "incomplete_line"), (LIMIT + 1, "oversized_line")] {
            let source = io::repeat(b'x').take(len as u64);
            let mut reader = BufReader::with_capacity(113, source);
            let mut framer = Framer::default();
            assert!(matches!(
                framer.next(&mut reader).unwrap(),
                Some(Frame::Rejected(reason)) if reason == expected
            ));
            assert!(framer.next(&mut reader).unwrap().is_none());
        }
    }

    #[test]
    fn drains_oversized_input_without_retaining_it_and_continues() {
        let source = io::repeat(b'x')
            .take((LIMIT * 32) as u64)
            .chain(&b"\n{}\r\n{"[..]);
        let mut reader = BufReader::with_capacity(113, source);
        let mut framer = Framer::default();
        assert!(matches!(
            framer.next(&mut reader).unwrap(),
            Some(Frame::Rejected("oversized_line"))
        ));
        assert!(framer.bytes.len() <= LIMIT);
        assert!(matches!(
            framer.next(&mut reader).unwrap(),
            Some(Frame::Record(b"{}\r\n"))
        ));
        assert!(matches!(
            framer.next(&mut reader).unwrap(),
            Some(Frame::Rejected("incomplete_line"))
        ));
        assert!(framer.next(&mut reader).unwrap().is_none());
    }
}
