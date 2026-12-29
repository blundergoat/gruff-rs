//! Decide when Git metadata requires a text hunk or a binary patch.
//! A valid empty file needs neither. A binary patch must carry complete encoded blocks before the scan can select the whole file.
//! Also recognise the path prefixes that `git diff -R` swaps in a file header.

use super::PendingContent;

/// Returns `rest`, the paths after `diff --git `, when it has the swapped prefixes that `git diff -R` writes, such as `b/` before `a/`.
/// A real move between folders with those names also matches, so the caller must check the rename or copy metadata.
pub(super) fn reversed_header_paths(rest: &str) -> Option<String> {
    let middle = rest.len() / 2;
    // With --no-prefix an edit repeats one path, and a folder such as "b/my a/" can look like two prefixes.
    if rest.as_bytes().get(middle) == Some(&b' ') && rest[..middle] == rest[middle + 1..] {
        return None;
    }
    let paths = rest.replace('"', "");
    [
        ("b/", " a/"),
        ("w/", " i/"),
        ("w/", " c/"),
        ("w/", " o/"),
        ("i/", " c/"),
        ("2/", " 1/"),
    ]
    .iter()
    .any(|(source, destination)| paths.starts_with(source) && paths.contains(destination))
    .then(|| rest.to_string())
}

/// Returns whether the Git `index` header in `rest` still requires a hunk or binary marker.
/// An empty blob can satisfy a `pending` addition or deletion only when the opposite side is absent.
pub(super) fn index_needs_content_diff(rest: &str, pending: Option<PendingContent>) -> bool {
    let range = match rest.split_once(' ') {
        Some((range, mode)) if is_valid_git_mode(mode) => range,
        Some(_) => return true,
        None => rest,
    };
    let Some((old_hash, new_hash)) = range.split_once("..") else {
        return true;
    };
    // Git abbreviates both IDs to at least four digits, including the all-zero side.
    if old_hash.len() < 4
        || new_hash.len() < 4
        || !old_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !new_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return true;
    }
    let is_absent = |hash: &str| hash.bytes().all(|byte| byte == b'0');
    let present_blob_id = match pending {
        Some(PendingContent::Addition) if is_absent(old_hash) => new_hash,
        Some(PendingContent::Deletion) if is_absent(new_hash) => old_hash,
        None => return old_hash != new_hash || is_absent(old_hash),
        // Neither equal IDs nor a later index can cancel a previously announced edit.
        _ => return true,
    };
    // Both object formats can name the empty blob.
    const EMPTY_SHA1: &str = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
    const EMPTY_SHA256: &str = "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813";
    !(EMPTY_SHA1.starts_with(present_blob_id) || EMPTY_SHA256.starts_with(present_blob_id))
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

/// Returns true if the Git metadata `line` reports dissimilarity or a similarity below 100%.
/// An unreadable similarity percentage also requires a hunk or binary marker before the section can be accepted.
pub(super) fn similarity_needs_content_diff(line: &str) -> bool {
    if line.starts_with("dissimilarity index ") {
        return true;
    }
    let Some(rest) = line.strip_prefix("similarity index ") else {
        return false;
    };
    let pct_text = rest.trim().trim_end_matches('%');
    pct_text.parse::<u32>().map_or(true, |value| value < 100)
}

/// Extract the new-side blob hex prefix from a Git `index <old>..<new>[ <mode>]` line.
///
/// `rest` is the text immediately after `"index "`.
/// Returns the lowercase hex prefix when it is at least 4 hex digits and not all zeroes, otherwise None.
pub(super) fn parse_git_index_new_blob(rest: &str) -> Option<String> {
    let range = rest.split_whitespace().next()?;
    let (_, new_hash) = range.split_once("..")?;
    let valid_hex = new_hash.len() >= 4
        && new_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        && new_hash.bytes().any(|byte| byte != b'0');
    valid_hex.then(|| new_hash.to_ascii_lowercase())
}
