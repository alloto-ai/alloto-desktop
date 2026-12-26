//! Parsing for the fixed Linux metadata helper output.
//!
//! The Windows transport asks the distribution for `ls -ldin` metadata with a
//! fixed script and parses it strictly here. This module is platform-neutral so
//! the owner, link, kind and mode proof (including the refusal of ACL, set-id
//! and symlink markers) is exercised by local synthetic tests. Only paths,
//! static options and numeric metadata cross the helper boundary; file bytes
//! and secrets never do.

use std::collections::BTreeMap;

use crate::setup::types::{ErrorCode, Issue};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LinuxStat {
    pub(super) id: String,
    pub(super) kind: char,
    pub(super) mode: u32,
    pub(super) links: u64,
    pub(super) owner: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct LinuxInspect {
    pub(super) uid: u64,
    pub(super) entries: BTreeMap<String, LinuxStat>,
}

pub(super) fn parse_ls_mode(text: &str) -> Option<(char, u32)> {
    let bytes = text.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    // GNU ls may append '.' for an SELinux context; '+' (ACL) and anything
    // else that changes the permission proof are refused.
    if bytes.len() > 10 && !bytes[10..].iter().all(|byte| *byte == b'.') {
        return None;
    }
    let kind = bytes[0] as char;
    if !matches!(kind, '-' | 'd') {
        return None;
    }
    let mut mode = 0u32;
    for (index, ch) in bytes[1..10].iter().enumerate() {
        let bit = match *ch {
            b'r' => 4,
            b'w' => 2,
            b'x' => 1,
            b'-' => 0,
            // Special bits and any unexpected marker are refused.
            _ => return None,
        };
        let shift = match index / 3 {
            0 => 6,
            1 => 3,
            _ => 0,
        };
        mode |= bit << shift;
    }
    Some((kind, mode))
}

pub(super) fn decode_helper_output(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    text.replace('\r', "")
}

fn permission(message: &str) -> Issue {
    Issue::new(ErrorCode::PermissionDenied, message)
}

fn unsafe_path(message: &str) -> Issue {
    Issue::new(ErrorCode::UnsafePath, message)
}

pub(super) fn parse_inspect(bytes: &[u8]) -> Result<LinuxInspect, Issue> {
    let text = decode_helper_output(bytes);
    let mut lines = text.lines().filter(|line| !line.is_empty());
    let first = lines
        .next()
        .ok_or_else(|| permission("The WSL file metadata was empty; nothing was changed."))?;
    let mut first_fields = first.split('\t');
    if first_fields.next() != Some("uid") {
        return Err(permission(
            "The WSL file metadata was not understood; nothing was changed.",
        ));
    }
    let uid: u64 = first_fields
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| permission("The WSL file owner could not be read; nothing was changed."))?;
    let mut entries = BTreeMap::new();
    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 6 || fields[0] != "e" {
            return Err(permission(
                "The WSL file metadata was not understood; nothing was changed.",
            ));
        }
        let path = fields[1].to_owned();
        let inode: u64 = fields[2]
            .parse()
            .map_err(|_| permission("The WSL inode could not be read; nothing was changed."))?;
        if inode == 0 {
            return Err(permission(
                "The WSL inode is not reliable; nothing was changed.",
            ));
        }
        let (kind, mode) = parse_ls_mode(fields[3]).ok_or_else(|| {
            unsafe_path(
                "A WSL object has a link, ACL or special permission bit that is not accepted; nothing was changed.",
            )
        })?;
        let links: u64 = fields[4].parse().map_err(|_| {
            permission("The WSL link count could not be read; nothing was changed.")
        })?;
        let owner: u64 = fields[5].parse().map_err(|_| {
            permission("The WSL file owner could not be read; nothing was changed.")
        })?;
        entries.insert(
            path,
            LinuxStat {
                id: format!("ino:{inode}"),
                kind,
                mode,
                links,
                owner,
            },
        );
    }
    Ok(LinuxInspect { uid, entries })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut text = String::from("uid\t1000\n");
        for (path, mode) in entries {
            text.push_str(&format!("e\t{path}\t42\t{mode}\t1\t1000\n"));
        }
        text.into_bytes()
    }

    #[test]
    fn mode_parser_accepts_only_proven_regular_and_directory_modes() {
        assert_eq!(parse_ls_mode("-rw-------"), Some(('-', 0o600)));
        assert_eq!(parse_ls_mode("-rw-r--r--"), Some(('-', 0o644)));
        assert_eq!(parse_ls_mode("drwx------"), Some(('d', 0o700)));
        assert_eq!(parse_ls_mode("drwxr-xr-x"), Some(('d', 0o755)));
        // SELinux context dot is allowed; ACL plus and special bits are never.
        assert_eq!(parse_ls_mode("-rw-r--r--."), Some(('-', 0o644)));
        for rejected in [
            "lrwx------",  // symlink
            "-rw-r--r--+", // ACL marker
            "-rwSr--r--",  // set-id
            "-rwxrwxrwt",  // sticky
            "-rw-r--r--@", // extended attribute marker
            "p---------",  // fifo
            "s---------",  // socket
            "-rw------",   // short
            "-rw-rw-rw-+", // ACL marker with write bits
        ] {
            assert!(parse_ls_mode(rejected).is_none(), "accepted {rejected:?}");
        }
    }

    #[test]
    fn inspect_parse_records_before_and_after_modes_and_rejects_unproven_objects() {
        let before = parse_inspect(&output(&[(
            "/home/alice/.claude/settings.json",
            "-rw-------",
        )]))
        .unwrap();
        assert_eq!(before.uid, 1000);
        let stat = before
            .entries
            .get("/home/alice/.claude/settings.json")
            .unwrap();
        assert_eq!(stat.id, "ino:42");
        assert_eq!(stat.kind, '-');
        assert_eq!(stat.mode, 0o600);
        assert_eq!(stat.links, 1);
        assert_eq!(stat.owner, 1000);

        // A later inspect sees a changed mode for the same path; the transport
        // compares the mode rather than trusting an earlier proof.
        let after = parse_inspect(&output(&[(
            "/home/alice/.claude/settings.json",
            "-rw-rw-r--",
        )]))
        .unwrap();
        let changed = after
            .entries
            .get("/home/alice/.claude/settings.json")
            .unwrap();
        assert_eq!(changed.id, stat.id);
        assert_ne!(changed.mode, stat.mode);

        // Helper output may carry a UTF-8 BOM and CRLF line endings.
        let mut crlf = b"\xef\xbb\xbf".to_vec();
        crlf.extend_from_slice(b"uid\t1000\r\ne\t/home/user/.claude\t7\tdrwx------\t2\t1000\r\n");
        let parsed = parse_inspect(&crlf).unwrap();
        let dir = parsed.entries.get("/home/user/.claude").unwrap();
        assert_eq!(dir.kind, 'd');
        assert_eq!(dir.mode, 0o700);

        // Malformed output, zero/reused inode proof, a symlink, ACL marker and
        // a non-owner line fail closed with a structured error.
        for bad in [
            b"".to_vec(),
            b"nope\n".to_vec(),
            b"uid\tx\n".to_vec(),
            b"uid\t1000\ne\t/home/a\t0\t-rw-------\t1\t1000\n".to_vec(),
            b"uid\t1000\ne\t/home/a\t42\tlrwx------\t1\t1000\n".to_vec(),
            b"uid\t1000\ne\t/home/a\t42\t-rw-r--r--+\t1\t1000\n".to_vec(),
            b"uid\t1000\ne\t/home/a\t42\t-rw-------\t1\n".to_vec(),
            b"uid\t1000\nx\t/home/a\t42\t-rw-------\t1\t1000\n".to_vec(),
        ] {
            assert!(parse_inspect(&bad).is_err(), "accepted {bad:?}");
        }
    }
}
