//! BOM and newline handling shared by every text adapter.
//!
//! Alloto preserves the user's byte-order mark and line ending style. Adapters
//! receive the UTF-8 body without the BOM and a `TextStyle`; the executor calls
//! `TextStyle::encode` with the final body.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Newline {
    Lf,
    Crlf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextStyle {
    pub bom: bool,
    pub newline: Newline,
}

impl TextStyle {
    pub fn detect(bytes: &[u8]) -> (TextStyle, String) {
        let bom = bytes.starts_with(&[0xef, 0xbb, 0xbf]);
        let body = if bom { &bytes[3..] } else { bytes };
        let newline = if body.windows(2).any(|window| window == b"\r\n") {
            Newline::Crlf
        } else {
            Newline::Lf
        };
        // The caller has already validated UTF-8. `from_utf8_lossy` would
        // silently change bytes, so invalid input is reported by the caller
        // before calling this helper.
        let text = String::from_utf8_lossy(body).into_owned();
        (Self { bom, newline }, text)
    }

    pub fn encode(self, body: &str) -> Vec<u8> {
        let body = match self.newline {
            Newline::Lf => body.to_owned(),
            Newline::Crlf => {
                let mut out = String::with_capacity(body.len() + body.len() / 16);
                let mut chars = body.chars().peekable();
                while let Some(ch) = chars.next() {
                    if ch == '\r' {
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                        out.push('\r');
                        out.push('\n');
                    } else if ch == '\n' {
                        out.push('\r');
                        out.push('\n');
                    } else {
                        out.push(ch);
                    }
                }
                out
            }
        };
        if self.bom {
            let mut bytes = Vec::with_capacity(body.len() + 3);
            bytes.extend_from_slice(&[0xef, 0xbb, 0xbf]);
            bytes.extend_from_slice(body.as_bytes());
            bytes
        } else {
            body.into_bytes()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_bom_and_crlf() {
        let (style, text) = TextStyle::detect(b"\xef\xbb\xbf{\r\n  \"a\": 1\r\n}\r\n");
        assert!(style.bom);
        assert_eq!(style.newline, Newline::Crlf);
        assert!(text.starts_with('{'));
        let encoded = style.encode(&text.replace("\r\n", "\n"));
        assert_eq!(encoded, b"\xef\xbb\xbf{\r\n  \"a\": 1\r\n}\r\n");
    }
}
