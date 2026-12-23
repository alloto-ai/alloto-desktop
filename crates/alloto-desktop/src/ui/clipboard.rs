//! Reading a key from the native clipboard.
//!
//! Every read follows an explicit user action. Only the plain-text flavor is
//! read: other flavors that the source application added are ignored, and the
//! clipboard is never changed.

use zeroize::Zeroizing;

/// The plain-text flavor that every macOS text source provides.
pub(crate) const PLAIN_TEXT: &str = "public.utf8-plain-text";
/// Copied files also carry their name as plain text. A file is not a key.
const FILE_URL: &str = "public.file-url";

/// Whether a native clipboard holds exactly one text item.
///
/// macOS always lists more than one flavor, even for plain text: the modern
/// name plus the legacy `NSStringPboardType`. Terminals add RTF, and browsers
/// add HTML and their own private flavors. So the list only has to contain
/// plain text; it must never be required to contain nothing else.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn is_single_text_item<'a>(
    item_count: usize,
    flavors: impl IntoIterator<Item = &'a str>,
) -> bool {
    let mut has_text = false;
    for flavor in flavors {
        if flavor == FILE_URL {
            return false;
        }
        has_text |= flavor == PLAIN_TEXT;
    }
    item_count == 1 && has_text
}

/// Read the text on the clipboard, or `None` when it holds no usable text.
#[cfg(target_os = "macos")]
pub(crate) fn read_clipboard_text() -> Option<Zeroizing<Vec<u8>>> {
    use objc2::{class, msg_send, rc::Retained};
    use objc2_app_kit::NSPasteboard;

    // SAFETY: This is AppKit's class getter. Accept nil as unavailable rather
    // than asserting that a general pasteboard exists.
    let pasteboard: Option<Retained<NSPasteboard>> =
        unsafe { msg_send![class!(NSPasteboard), generalPasteboard] };
    read_pasteboard_text(&*pasteboard?)
}

#[cfg(target_os = "macos")]
fn read_pasteboard_text(pasteboard: &objc2_app_kit::NSPasteboard) -> Option<Zeroizing<Vec<u8>>> {
    use objc2_app_kit::NSPasteboardTypeString;

    let revision = pasteboard.changeCount();
    let items = pasteboard.pasteboardItems()?;
    let item = items.firstObject()?;
    let flavors: Vec<String> = item.types().iter().map(|kind| kind.to_string()).collect();
    if !is_single_text_item(items.len(), flavors.iter().map(String::as_str)) {
        return None;
    }
    // SAFETY: AppKit exports this immutable NSString constant.
    let data = item.dataForType(unsafe { NSPasteboardTypeString })?;
    // Another application may replace the clipboard between the two reads.
    (pasteboard.changeCount() == revision).then(|| Zeroizing::new(data.to_vec()))
}

#[cfg(target_os = "windows")]
pub(crate) fn read_clipboard_text() -> Option<Zeroizing<Vec<u8>>> {
    read_windows_clipboard_text()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(crate) fn read_clipboard_text() -> Option<Zeroizing<Vec<u8>>> {
    None
}

#[cfg(any(test, target_os = "windows"))]
const WINDOWS_KEY_CLIPBOARD_MAX_UNITS: usize = alloto_credentials::MAX_SECRET_BYTES + 1;
#[cfg(any(test, target_os = "windows"))]
const WINDOWS_KEY_CLIPBOARD_MAX_BYTES: usize =
    WINDOWS_KEY_CLIPBOARD_MAX_UNITS * std::mem::size_of::<u16>();

/// Decode one clipboard allocation that was requested as `CF_UNICODETEXT`.
///
/// `bytes` is the OS-reported allocation, not a trusted string length. Only
/// the first `MAX_SECRET_BYTES + 1` UTF-16 units are examined: enough for a
/// maximum-length key plus its NUL terminator. A missing terminator inside
/// that bound, an odd allocation, or malformed UTF-16 is rejected instead of
/// being truncated or replaced. The returned UTF-8 bytes are zeroized on drop.
#[cfg(any(test, target_os = "windows"))]
pub(crate) fn decode_windows_key_clipboard(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units = (bytes.len() / 2).min(WINDOWS_KEY_CLIPBOARD_MAX_UNITS);
    let bounded = &bytes[..units * 2];
    let (pairs, _) = bounded.as_chunks::<2>();
    let terminator = pairs.iter().position(|unit| unit[0] == 0 && unit[1] == 0)?;
    // One BMP UTF-16 unit encodes to at most 3 UTF-8 bytes (a surrogate pair
    // uses 2 units for 4 bytes). Allocate once before decoding so plaintext is
    // never left in a freed growth allocation.
    let mut utf8 = Zeroizing::new(Vec::with_capacity(terminator * 3));
    for decoded in char::decode_utf16(
        pairs[..terminator]
            .iter()
            .map(|pair| u16::from_le_bytes(*pair)),
    ) {
        let character = decoded.ok()?;
        let mut scratch = Zeroizing::new([0u8; 4]);
        let encoded = character.encode_utf8(&mut scratch[..]);
        utf8.extend_from_slice(encoded.as_bytes());
    }
    Some(utf8)
}

/// Build one `CF_UNICODETEXT` allocation for tests.
#[cfg(test)]
pub(crate) fn windows_clipboard_bytes(text: &str, nul_terminated: bool) -> Vec<u8> {
    let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    if nul_terminated {
        bytes.extend_from_slice(&[0, 0]);
    }
    bytes
}

#[cfg(target_os = "windows")]
fn read_windows_clipboard_text() -> Option<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Foundation::HGLOBAL;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, OpenClipboard,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            // SAFETY: the guard is created only after OpenClipboard succeeds
            // and closes that one open clipboard on every exit path.
            unsafe { CloseClipboard() };
        }
    }

    struct GlobalLockGuard(HGLOBAL);
    impl Drop for GlobalLockGuard {
        fn drop(&mut self) {
            // SAFETY: the guard is created only after GlobalLock succeeds for
            // this clipboard-owned handle, and unlocks it exactly once.
            unsafe { GlobalUnlock(self.0) };
        }
    }

    // SAFETY: null associates the clipboard with this task. Opening does not
    // modify clipboard contents.
    if unsafe { OpenClipboard(std::ptr::null_mut()) } == 0 {
        return None;
    }
    let _clipboard = ClipboardGuard;

    // SAFETY: the clipboard is open. Request only CF_UNICODETEXT; no other
    // clipboard format is enumerated, inspected, or converted explicitly.
    let handle = unsafe { GetClipboardData(u32::from(CF_UNICODETEXT)) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: handle is a clipboard-owned HGLOBAL valid while the clipboard is
    // open. GlobalSize only reads its allocation size; the handle is never
    // freed or used after CloseClipboard.
    let allocation = unsafe { GlobalSize(handle) };
    if allocation == 0 || !allocation.is_multiple_of(2) {
        return None;
    }
    // GlobalSize may include allocation rounding; never examine past the
    // declared key limit even if the reported block is larger.
    let bounded_bytes = allocation.min(WINDOWS_KEY_CLIPBOARD_MAX_BYTES);

    // SAFETY: the handle is still owned by the open clipboard. GlobalLock
    // returns null on failure and otherwise a pointer valid for the allocation.
    let pointer = unsafe { GlobalLock(handle) };
    if pointer.is_null() {
        return None;
    }
    let _locked = GlobalLockGuard(handle);

    // Copy bytes with ReadProcessMemory instead of making a Rust slice over
    // clipboard-owned capacity: GlobalSize may include padding the producer
    // did not initialize. The current-process pseudo handle has
    // PROCESS_ALL_ACCESS and must not be closed. Only this locked clipboard
    // HGLOBAL address is read; there is no other-process path or fallback.
    let mut bytes = Zeroizing::new(vec![0u8; bounded_bytes]);
    let mut copied = 0usize;
    // SAFETY: GetCurrentProcess returns the current-process pseudo handle.
    // `pointer` is the GlobalLock address of this clipboard HGLOBAL and
    // `bounded_bytes <= GlobalSize(handle)`. `bytes` is a distinct,
    // initialized, writable buffer of exactly bounded_bytes, and `copied` is
    // a valid out-pointer. The clipboard stays open and the global locked
    // until after the copy and decode.
    let copied_all = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            pointer.cast_const(),
            bytes.as_mut_ptr().cast(),
            bounded_bytes,
            &mut copied,
        )
    };
    if copied_all == 0 || copied != bounded_bytes {
        // `bytes` is zeroized on drop, before the global is unlocked and the
        // clipboard is closed.
        return None;
    }
    decode_windows_key_clipboard(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_clipboard_decodes_utf16_and_ignores_trailing_allocation_bytes() {
        let bytes = windows_clipboard_bytes("sk-密钥-🔑", true);
        let decoded = decode_windows_key_clipboard(&bytes).expect("valid UTF-16 clipboard");
        assert_eq!(
            std::str::from_utf8(&decoded).expect("decoded UTF-8"),
            "sk-密钥-🔑"
        );

        let mut padded = bytes;
        padded.extend_from_slice(&[0x41, 0x00, 0x42, 0x00]);
        let decoded = decode_windows_key_clipboard(&padded).expect("terminated UTF-16 clipboard");
        assert_eq!(
            std::str::from_utf8(&decoded).expect("decoded UTF-8"),
            "sk-密钥-🔑"
        );
    }

    #[test]
    fn windows_clipboard_allocates_fixed_utf8_capacity_before_decode() {
        let text = "密".repeat(1000);
        let bytes = windows_clipboard_bytes(&text, true);
        let decoded = decode_windows_key_clipboard(&bytes).expect("non-ASCII UTF-16 clipboard");
        assert_eq!(std::str::from_utf8(&decoded).expect("decoded UTF-8"), text);
        assert_eq!(
            decoded.capacity(),
            text.encode_utf16().count() * 3,
            "UTF-8 output must be preallocated once instead of reallocating plaintext"
        );
    }

    #[test]
    fn windows_clipboard_rejects_malformed_utf16() {
        assert!(decode_windows_key_clipboard(&[]).is_none());
        assert!(decode_windows_key_clipboard(&[b'a', 0, b'b']).is_none());
        assert!(
            decode_windows_key_clipboard(&windows_clipboard_bytes("sk-unterminated", false))
                .is_none()
        );
        assert!(decode_windows_key_clipboard(&[0x3d, 0xd8, 0, 0]).is_none());
        assert!(decode_windows_key_clipboard(&[0x00, 0xdc, 0, 0]).is_none());
        assert!(
            decode_windows_key_clipboard(&[0x00, 0xdc, 0x3d, 0xd8, 0, 0]).is_none(),
            "a reversed surrogate pair is not valid UTF-16"
        );
    }

    #[test]
    fn windows_clipboard_bounds_reads_by_declared_key_limit() {
        let max = alloto_credentials::MAX_SECRET_BYTES;
        let at_limit = windows_clipboard_bytes(&"a".repeat(max), true);
        let decoded = decode_windows_key_clipboard(&at_limit).expect("at the key limit");
        assert_eq!(decoded.len(), max);

        let over_limit = windows_clipboard_bytes(&"a".repeat(max + 1), true);
        assert!(
            decode_windows_key_clipboard(&over_limit).is_none(),
            "a terminator beyond the declared key limit must not be reached"
        );

        let large_unterminated = vec![0x61; (max + 4096) * 2];
        assert!(decode_windows_key_clipboard(&large_unterminated).is_none());
    }

    #[test]
    fn real_macos_flavor_lists_are_accepted() {
        // Recorded on macOS 26 from pbcopy, Terminal and a browser.
        for flavors in [
            &[PLAIN_TEXT][..],
            &[PLAIN_TEXT, "NSStringPboardType"],
            &[
                "public.rtf",
                "NeXT Rich Text Format v1.0 pasteboard type",
                PLAIN_TEXT,
                "NSStringPboardType",
                "public.utf16-external-plain-text",
            ],
            &["public.html", PLAIN_TEXT, "org.chromium.source-url"],
        ] {
            assert!(
                is_single_text_item(1, flavors.iter().copied()),
                "refused {flavors:?}"
            );
        }
    }

    #[test]
    fn files_images_and_multiple_items_are_not_a_key() {
        assert!(!is_single_text_item(0, []));
        assert!(!is_single_text_item(1, ["public.png"]));
        assert!(!is_single_text_item(1, [PLAIN_TEXT, FILE_URL]));
        assert!(!is_single_text_item(2, [PLAIN_TEXT]));
    }

    /// The real AppKit pasteboard, on a private one so the user's clipboard is
    /// never read or changed.
    #[cfg(target_os = "macos")]
    #[test]
    fn native_pasteboard_text_is_read_next_to_other_flavors() {
        use objc2_app_kit::{
            NSPasteboard, NSPasteboardTypeFileURL, NSPasteboardTypeHTML, NSPasteboardTypeRTF,
            NSPasteboardTypeString,
        };

        // SAFETY: AppKit exports these immutable NSString constants. The plain
        // text flavor's own name doubles as the sample text.
        let (text, rtf, html, file) = unsafe {
            (
                NSPasteboardTypeString,
                NSPasteboardTypeRTF,
                NSPasteboardTypeHTML,
                NSPasteboardTypeFileURL,
            )
        };
        let pasteboard = NSPasteboard::pasteboardWithUniqueName();
        let read = || read_pasteboard_text(&pasteboard).map(|bytes| bytes.to_vec());

        pasteboard.clearContents();
        assert_eq!(read(), None, "an empty clipboard has no text");

        for extra in [None, Some(rtf), Some(html)] {
            pasteboard.clearContents();
            if let Some(extra) = extra {
                assert!(pasteboard.setString_forType(text, extra));
            }
            assert!(pasteboard.setString_forType(text, text));
            assert_eq!(read().as_deref(), Some(PLAIN_TEXT.as_bytes()), "{extra:?}");
        }

        assert!(pasteboard.setString_forType(text, file));
        assert_eq!(read(), None, "a copied file is not a key");
        // SAFETY: a plain AppKit method that frees this test's own pasteboard
        // in the pasteboard server; it is not used afterwards.
        let () = unsafe { objc2::msg_send![&*pasteboard, releaseGlobally] };
    }

    /// The real Windows clipboard. It replaces what the user copied, so only CI
    /// runs it, by name.
    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "replaces the clipboard; CI runs it by name"]
    fn native_windows_clipboard_text_is_read() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        use std::time::Duration;

        const COPIED: &str = "alloto-ci-clipboard-text";
        let mut last = None;
        // Another process may hold the clipboard for a moment.
        for _ in 0..20 {
            let mut clip = Command::new("clip.exe")
                .stdin(Stdio::piped())
                .spawn()
                .expect("start clip.exe");
            clip.stdin
                .take()
                .expect("clip.exe input")
                .write_all(COPIED.as_bytes())
                .expect("write to clip.exe");
            clip.wait().expect("clip.exe exit");
            last = read_clipboard_text().map(|bytes| bytes.to_vec());
            if last.as_deref() == Some(COPIED.as_bytes()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        panic!("the copied text was not read; last read {last:?}");
    }
}
