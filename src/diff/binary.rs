//! Check the framing of Git binary patches before whole-file selection.

/// Returns true when the Git `index` header in `rest` indicates a content change or has missing or non-hexadecimal IDs.
/// The section then needs a hunk or a binary marker.
/// An all-zero ID marks an absent side. Adding or deleting an empty file needs no hunk because there are no lines to show.
pub(super) fn index_needs_content_diff(rest: &str) -> bool {
    let Some(range) = rest.split_whitespace().next() else {
        return true;
    };
    let Some((old_hash, new_hash)) = range.split_once("..") else {
        return true;
    };
    if old_hash.is_empty()
        || new_hash.is_empty()
        || !old_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !new_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return true;
    }
    let is_absent = |hash: &str| hash.bytes().all(|byte| byte == b'0');
    let present = match (is_absent(old_hash), is_absent(new_hash)) {
        (true, false) => new_hash,
        (false, true) => old_hash,
        (false, false) => return old_hash != new_hash,
        (true, true) => return true,
    };
    // Git abbreviates object IDs to at least four digits. Both object formats can name the empty blob.
    const EMPTY_SHA1: &str = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
    const EMPTY_SHA256: &str = "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813";
    present.len() < 4 || !(EMPTY_SHA1.starts_with(present) || EMPTY_SHA256.starts_with(present))
}

/// Report whether `line` is a complete Git binary diff marker (`GIT binary patch` or `Binary files ... and ... differ`).
/// Returns true when `line` matches a complete binary marker, false otherwise.
pub(super) fn is_binary_marker(line: &str) -> bool {
    line == "GIT binary patch"
        || (line.starts_with("Binary files ")
            && line.contains(" and ")
            && line.ends_with(" differ"))
}

/// Report whether `mode` is a valid six-digit octal Git file mode such as `100644`.
/// Returns true when `mode` has six ASCII octal digits, false otherwise.
pub(super) fn is_valid_git_mode(mode: &str) -> bool {
    mode.len() == 6 && mode.bytes().all(|byte| matches!(byte, b'0'..=b'7'))
}

/// Consume the forward block and any reverse block after the marker in `lines`.
/// Returns false if Git's encoded data ends early, lacks a valid block header, or carries more than two blocks.
pub(super) fn consume_blocks(lines: &mut std::iter::Peekable<std::str::Lines<'_>>) -> bool {
    if !consume_binary_block(lines) {
        return false;
    }
    if lines
        .peek()
        .is_some_and(|s| s.starts_with("literal ") || s.starts_with("delta "))
    {
        if !consume_binary_block(lines) {
            return false;
        }
        if lines
            .peek()
            .is_some_and(|s| s.starts_with("literal ") || s.starts_with("delta "))
        {
            return false;
        }
    }
    true
}

/// Read one Git binary block from the remaining patch lines without applying the data.
/// Returns true for a length header and encoded records followed by a blank line.
fn consume_binary_block<'a>(lines: &mut impl Iterator<Item = &'a str>) -> bool {
    let Some(("literal" | "delta", size)) = lines.next().and_then(|s| s.split_once(' ')) else {
        return false;
    };
    if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    for (index, line) in lines.enumerate() {
        if line.is_empty() {
            return index > 0;
        }
        // A length letter encodes 1..=52 raw bytes and determines the exact five-character group count.
        let Some(&marker) = line.as_bytes().first() else {
            return false;
        };
        let decoded_bytes = match marker {
            b'A'..=b'Z' => usize::from(marker - b'A' + 1),
            b'a'..=b'z' => usize::from(marker - b'a' + 27),
            _ => return false,
        };
        let expected_len = 1 + decoded_bytes.div_ceil(4) * 5;
        if line.len() != expected_len || !line.bytes().all(|b| b.is_ascii_graphic()) {
            return false;
        }
    }
    false
}
