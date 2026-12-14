//! Read the unified patch a developer passes to `analyse --diff-patch` or supplies through standard input.
//!
//! Keep the new-side paths and line ranges so the report can show findings relevant to the edit.
//! A deletion with no new lines contributes no line range to inspect.

use super::*;

/// Record the new-side lines a patch lets a changed-code scan inspect.
///
/// File-only entries cover changes with no usable hunk context. A file can also have no added lines.
/// Callers can list the changed files even when none contributes a line to filter.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DiffPatchLineMap {
    pub(crate) lines_by_file: BTreeMap<String, BTreeSet<usize>>,
    pub(crate) whole_files: BTreeSet<String>,
    pub(crate) saw_hunk: bool,
    pub(crate) saw_malformed_hunk: bool,
    pub(crate) saw_incomplete_section: bool,
    pub(crate) saw_mnemonic_prefix: bool,
    pub(crate) saw_git_header: bool,
    pub(crate) saw_git_metadata_change: bool,
    pub(crate) all_git_paths: BTreeSet<String>,
    pub(crate) blob_hashes: BTreeMap<String, String>,
}

impl DiffPatchLineMap {
    /// List the files this map records, including entries with no added lines and whole-file changes.
    ///
    /// Returns the sorted union of the files in `lines_by_file`, including those with no added lines, and those in `whole_files`.
    pub(crate) fn changed_files(&self) -> BTreeSet<String> {
        self.lines_by_file
            .keys()
            .chain(self.whole_files.iter())
            .cloned()
            .collect()
    }
}

/// Read the unified diff a `--diff-patch` run filters by, from standard input when the path is `-`.
///
/// `project_root` anchors a relative `path`, and `path` is the patch file, or `-` for standard input.
/// Returns the patch text, or Err naming stdin or `path` when it cannot be read.
pub(crate) fn read_diff_patch(project_root: &Path, path: &Path) -> Result<String, String> {
    if path == Path::new("-") {
        let mut patch = String::new();
        std::io::stdin()
            .read_to_string(&mut patch)
            .map_err(|error| format!("unable to read --diff-patch from stdin: {error}"))?;
        return Ok(patch);
    }
    let patch_path = absolutize(project_root, path);
    fs::read_to_string(&patch_path)
        .map_err(|error| format!("unable to read --diff-patch {}: {error}", path.display()))
}

/// Track where the patch reader is in the file and new-side hunk.
///
/// Until a file and line have been read, there is no changed line for a finding to match.
/// The reader resets the position when the next file or hunk begins.
#[derive(Default)]
pub(crate) struct DiffPatchState {
    current_file: Option<String>,
    current_new_line: Option<usize>,
    remaining_old: usize,
    remaining_new: usize,
    in_git_section: bool,
    section_header_dest: Option<String>,
    section_rename_dest: Option<String>,
    section_blob_id: Option<String>,
    section_deleted: bool,
    section_awaiting_plus: bool,
    section_saw_plus_plus_plus: bool,
    section_saw_hunk: bool,
    section_saw_change: bool,
    section_needs_content_diff: bool,
    section_mode_only: bool,
    section_new_file: bool,
    after_hunk: bool,
}

/// Decide how a patch line affects the location of a finding on the new side.
///
/// Added lines enter the changed region. Context advances the new-side location without marking it changed.
/// Old-side lines and the newline marker contribute no new-side locations.
pub(crate) enum DiffHunkLineKind {
    Added,
    Context,
    OldSideOnly,
    NoNewlineMarker,
    OutsideHunk,
}

/// Collect the new-side line numbers each file gains in a unified diff, so findings can be matched against the changed region.
///
/// `patch` is the diff text; trailing carriage returns are ignored, and inside a hunk a `+++` line counts as an added line, not a header.
/// Returns the added new-side line numbers per named file, an empty set for a file with none, and `saw_hunk` set once a hunk header parses.
pub(crate) fn parse_unified_diff(patch: &str) -> DiffPatchLineMap {
    let mut line_map = DiffPatchLineMap::default();
    let mut state = DiffPatchState::default();

    for raw_line in patch.lines() {
        let line = raw_line.trim_end_matches('\r');
        if consume_active_hunk_line(line, &mut state, &mut line_map) {
            continue;
        }
        if should_handle_diff_header(line, &mut state, &mut line_map) {
            continue;
        }
        record_diff_hunk_line(line, &mut state, &mut line_map);
    }
    if state.remaining_old > 0 || state.remaining_new > 0 {
        line_map.saw_malformed_hunk = true;
    }
    finish_git_section(&mut state, &mut line_map);

    line_map
}

/// Advance an active hunk when `line` belongs inside it, or close the hunk and flag truncation on early exit.
///
/// `line` has no trailing CR; `state` tracks remaining old and new line counts; `line_map` records added lines or truncation.
/// Returns true when `line` was consumed by the active hunk, and false when the caller should inspect `line` as a header.
fn consume_active_hunk_line(
    line: &str,
    state: &mut DiffPatchState,
    line_map: &mut DiffPatchLineMap,
) -> bool {
    if state.current_new_line.is_none() {
        return false;
    }
    // Git's diff.suppressBlankEmpty omits the leading space on empty context lines.
    let kind = if line.is_empty() && state.remaining_old > 0 && state.remaining_new > 0 {
        DiffHunkLineKind::Context
    } else {
        diff_hunk_line_kind(line)
    };
    if kind.is_inside_hunk() {
        record_diff_hunk_line_kind(kind, state, line_map);
        return true;
    }
    // Leaving a hunk before all declared old/new lines were read means the patch was truncated.
    if state.remaining_old > 0 || state.remaining_new > 0 {
        line_map.saw_malformed_hunk = true;
    }
    state.current_new_line = None;
    state.remaining_old = 0;
    state.remaining_new = 0;
    false
}

/// Commit any rename-only, mode-only, empty-new-file, or blob-hash metadata accumulated for the current Git diff section.
///
/// `state` is reset for the next section, and `line_map` gains whole-file or empty-line entries and new-side blob digests for surviving paths.
/// Returns unit.
fn finish_git_section(state: &mut DiffPatchState, line_map: &mut DiffPatchLineMap) {
    if state.section_awaiting_plus || (state.section_saw_plus_plus_plus && !state.section_saw_hunk)
    {
        line_map.saw_incomplete_section = true;
    }
    state.section_awaiting_plus = false;
    state.section_saw_hunk = false;
    state.after_hunk = false;
    if !state.in_git_section {
        state.section_saw_plus_plus_plus = false;
        state.section_deleted = false;
        return;
    }
    if !state.section_saw_change || state.section_needs_content_diff {
        line_map.saw_incomplete_section = true;
    }
    let destination = git_section::record_section_destination(state, line_map);
    if let (Some(dest), Some(blob)) = (destination, state.section_blob_id.take()) {
        line_map.blob_hashes.insert(dest, blob);
    }
    state.in_git_section = false;
    state.section_deleted = false;
    state.section_saw_plus_plus_plus = false;
    state.section_saw_change = false;
    state.section_needs_content_diff = false;
    state.section_mode_only = false;
    state.section_new_file = false;
}

/// Apply a file or hunk header line to the parse state, so the lines after it are attributed to the right file and new-side line.
///
/// `line` is one patch line with any trailing carriage return removed.
/// `state` takes the file from a `---`/`+++` pair, Git metadata header, or `@@` hunk; a `diff --git` line finishes any earlier Git section first.
/// `line_map` records surviving files, Git metadata markers, blob hashes, and `saw_hunk`.
///
/// Returns true when `line` was one of these headers, and false when it must be handled as hunk content.
pub(crate) fn should_handle_diff_header(
    line: &str,
    state: &mut DiffPatchState,
    line_map: &mut DiffPatchLineMap,
) -> bool {
    flag_missing_plus_header(line, state, line_map);
    if let Some(rest) = line.strip_prefix("diff --git ") {
        git_section::start_section(rest, state, line_map);
        return true;
    }
    if let Some(path) = line.strip_prefix("--- ") {
        git_section::apply_minus_header(path, state, line_map);
        return true;
    }
    if let Some(path) = line.strip_prefix("+++ ") {
        git_section::apply_plus_header(path, state, line_map);
        return true;
    }
    if handle_binary_or_git_metadata_header(line, state, line_map) {
        return true;
    }
    if line.starts_with("@@") {
        git_section::apply_hunk_header(line, state, line_map);
        return true;
    }
    false
}

/// Flag an incomplete file section when a `--- ` header is not followed immediately by `+++ `.
///
/// `line` is the next non-hunk line; `state` clears `section_awaiting_plus` and `line_map` records incompleteness on mismatch.
/// Returns unit.
fn flag_missing_plus_header(
    line: &str,
    state: &mut DiffPatchState,
    line_map: &mut DiffPatchLineMap,
) {
    if state.section_awaiting_plus && !line.starts_with("+++ ") {
        line_map.saw_incomplete_section = true;
        state.section_awaiting_plus = false;
    }
}

/// Handle Git metadata lines and binary diff markers outside hunk bodies.
///
/// `line` is one non-hunk patch line; `state` and `line_map` record metadata changes, binary markers, and clear `after_hunk`.
/// Returns true when `line` matched a Git metadata or binary diff marker, false otherwise.
fn handle_binary_or_git_metadata_header(
    line: &str,
    state: &mut DiffPatchState,
    line_map: &mut DiffPatchLineMap,
) -> bool {
    if state.in_git_section && handle_git_section_metadata(line, state, line_map) {
        state.after_hunk = false;
        return true;
    }
    if line.starts_with("Binary files ") || line == "GIT binary patch" {
        state.current_new_line = None;
        state.after_hunk = false;
        if state.in_git_section {
            state.section_saw_change = true;
            state.section_needs_content_diff = false;
            line_map.saw_git_metadata_change = true;
        }
        return true;
    }
    false
}

mod git_section {
    use super::*;

    /// Record any hunkless rename, empty-new-file, or mode-only destination for the closing Git section.
    ///
    /// Consumes `section_rename_dest` and `section_header_dest` from `state` and populates `line_map`.
    /// Returns the surviving destination path for blob-hash recording, or None when deleted or unnamed.
    pub(super) fn record_section_destination(
        state: &mut DiffPatchState,
        line_map: &mut DiffPatchLineMap,
    ) -> Option<String> {
        let rename_dest = state.section_rename_dest.take();
        let header_dest = state.section_header_dest.take();
        if state.section_deleted {
            return None;
        }
        if state.section_saw_plus_plus_plus {
            return state.current_file.clone().or(rename_dest).or(header_dest);
        }
        if let Some(dest) = rename_dest {
            line_map.whole_files.insert(dest.clone());
            line_map.lines_by_file.entry(dest.clone()).or_default();
            return Some(dest);
        }
        if let Some(dest) = header_dest {
            if state.section_new_file {
                line_map.whole_files.insert(dest.clone());
                line_map.lines_by_file.entry(dest.clone()).or_default();
            } else if state.section_mode_only {
                line_map.lines_by_file.entry(dest.clone()).or_default();
            }
            return Some(dest);
        }
        None
    }

    /// Start a new `diff --git` section after flushing any previous section's rename or mode metadata.
    ///
    /// `rest` is the text after `"diff --git "`; `state` and `line_map` are updated in place.
    /// Returns unit.
    pub(super) fn start_section(
        rest: &str,
        state: &mut DiffPatchState,
        line_map: &mut DiffPatchLineMap,
    ) {
        finish_git_section(state, line_map);
        state.current_file = None;
        state.current_new_line = None;
        state.in_git_section = true;
        state.section_saw_change = false;
        state.section_needs_content_diff = false;
        line_map.saw_git_header = true;
        if is_mnemonic_prefix_git_header(rest) {
            line_map.saw_mnemonic_prefix = true;
        }
        if let Some((old_path, new_path)) = parse_git_diff_header_paths(rest) {
            if let Some(old_path) = old_path {
                line_map.all_git_paths.insert(old_path);
            }
            if let Some(new_path) = new_path {
                line_map.all_git_paths.insert(new_path.clone());
                state.section_header_dest = Some(new_path);
            }
        }
    }

    /// Record a `--- ` old-file header so the following `+++ ` header forms a valid pair and source paths undergo safety checks.
    ///
    /// `path` is the raw text after `"--- "`; `state` and `line_map` mark awaiting `+++ ` and record non-`/dev/null` source paths.
    /// Returns unit.
    pub(super) fn apply_minus_header(
        path: &str,
        state: &mut DiffPatchState,
        line_map: &mut DiffPatchLineMap,
    ) {
        if state.section_saw_plus_plus_plus && !state.section_saw_hunk {
            line_map.saw_incomplete_section = true;
        }
        state.after_hunk = false;
        state.current_new_line = None;
        state.section_saw_plus_plus_plus = false;
        state.section_saw_hunk = false;
        state.section_awaiting_plus = true;
        if !is_dev_null_diff_path(path) {
            match parse_diff_path(path) {
                Some(src) => {
                    line_map.all_git_paths.insert(src);
                }
                None => line_map.saw_incomplete_section = true,
            }
        }
    }

    /// Record a `+++ ` destination file header, mark `/dev/null` deletions, and reject unpaired or empty destinations.
    ///
    /// `path` is the raw text after `"+++ "`; `state` and `line_map` record the destination file or incomplete-section flag.
    /// Returns unit.
    pub(super) fn apply_plus_header(
        path: &str,
        state: &mut DiffPatchState,
        line_map: &mut DiffPatchLineMap,
    ) {
        if !state.section_awaiting_plus {
            line_map.saw_incomplete_section = true;
        }
        state.section_awaiting_plus = false;
        state.after_hunk = false;
        state.current_new_line = None;
        state.section_saw_plus_plus_plus = true;
        state.section_saw_hunk = false;
        if is_dev_null_diff_path(path) {
            state.current_file = None;
            state.section_deleted = true;
        } else if let Some(dest) = parse_diff_path(path) {
            state.current_file = Some(dest.clone());
            state.section_deleted = false;
            line_map.all_git_paths.insert(dest);
        } else {
            state.current_file = None;
            state.section_deleted = false;
            line_map.saw_incomplete_section = true;
        }
    }

    /// Open a unified diff hunk from an `@@` header line, or clear hunk state when the header is malformed.
    ///
    /// `line` is the `@@` header; `state` and `line_map` record line counters and `saw_hunk`.
    /// Returns unit.
    pub(super) fn apply_hunk_header(
        line: &str,
        state: &mut DiffPatchState,
        line_map: &mut DiffPatchLineMap,
    ) {
        state.after_hunk = false;
        if !state.section_saw_plus_plus_plus {
            state.current_new_line = None;
            state.remaining_old = 0;
            state.remaining_new = 0;
            line_map.saw_malformed_hunk = true;
            return;
        }
        let Some((old_count, new_start, new_count)) = parse_hunk_header(line) else {
            state.current_new_line = None;
            state.remaining_old = 0;
            state.remaining_new = 0;
            line_map.saw_malformed_hunk = true;
            return;
        };
        state.current_new_line = Some(new_start);
        state.remaining_old = old_count;
        state.remaining_new = new_count;
        state.section_saw_hunk = true;
        state.section_saw_change = true;
        state.section_needs_content_diff = false;
        ensure_diff_file_entry(line_map, &state.current_file);
        line_map.saw_hunk = true;
        // A header-only hunk, such as @@ -3,0 +3,0 @@, has no body lines to count.
        if state.remaining_old == 0 && state.remaining_new == 0 {
            state.current_new_line = None;
            state.after_hunk = true;
        }
    }
}

/// Record Git section metadata lines (`rename to`, `copy to`, `index`, file modes) between `diff --git` and `@@`.
///
/// `line` is one header line inside an open Git section; `state` and `line_map` store rename targets, mode flags, and new-side blob digests.
/// Returns true when `line` matched a recognized Git metadata header.
fn handle_git_section_metadata(
    line: &str,
    state: &mut DiffPatchState,
    line_map: &mut DiffPatchLineMap,
) -> bool {
    if handle_git_rename_or_copy_metadata(line, state, line_map) {
        return true;
    }
    if handle_git_mode_metadata(line, state, line_map) {
        return true;
    }
    if similarity_needs_content_diff(line) {
        state.section_needs_content_diff = true;
        return true;
    }
    if let Some(rest) = line.strip_prefix("index ") {
        if index_names_changed_content(rest) {
            state.section_needs_content_diff = true;
        }
        state.section_blob_id = parse_git_index_new_blob(rest);
        return true;
    }
    false
}

/// Report whether `line` is a Git similarity (<100%) or dissimilarity header promising a following content diff.
///
/// `line` is one metadata line inside a `diff --git` section.
/// Returns true for `dissimilarity index` or `similarity index <N>%` below 100%, false otherwise.
fn similarity_needs_content_diff(line: &str) -> bool {
    if line.starts_with("dissimilarity index ") {
        return true;
    }
    let Some(rest) = line.strip_prefix("similarity index ") else {
        return false;
    };
    let pct_text = rest.trim().trim_end_matches('%');
    pct_text.parse::<u32>().map_or(true, |value| value < 100)
}

/// Record `rename`/`copy` metadata headers inside an open Git section; only `to` headers complete a section change.
///
/// `line` is one metadata line; `state` stores rename destinations and change completion, and `line_map` records seen paths.
/// Returns true when `line` was a `rename` or `copy` header.
fn handle_git_rename_or_copy_metadata(
    line: &str,
    state: &mut DiffPatchState,
    line_map: &mut DiffPatchLineMap,
) -> bool {
    if let Some(raw) = line
        .strip_prefix("rename to ")
        .or_else(|| line.strip_prefix("copy to "))
    {
        if let Some(path) = parse_git_metadata_path(raw) {
            line_map.all_git_paths.insert(path.clone());
            state.section_rename_dest = Some(path);
        }
        state.section_saw_change = true;
        line_map.saw_git_metadata_change = true;
        return true;
    }
    if let Some(raw) = line
        .strip_prefix("rename from ")
        .or_else(|| line.strip_prefix("copy from "))
    {
        if let Some(path) = parse_git_metadata_path(raw) {
            line_map.all_git_paths.insert(path);
        }
        return true;
    }
    false
}

/// Record file-mode headers (`deleted file mode`, `new file mode`, `new mode`, `old mode`) inside an open Git section.
///
/// `line` is one header line; `state` and `line_map` record deletion, addition, and mode-only completion flags.
/// Returns true when `line` matched a Git file-mode header.
fn handle_git_mode_metadata(
    line: &str,
    state: &mut DiffPatchState,
    line_map: &mut DiffPatchLineMap,
) -> bool {
    if line.starts_with("deleted file mode ") {
        state.section_deleted = true;
    } else if line.starts_with("new file mode ") {
        state.section_new_file = true;
    } else if line.starts_with("new mode ") {
        state.section_mode_only = true;
    } else {
        return line.starts_with("old mode ");
    }
    state.section_saw_change = true;
    line_map.saw_git_metadata_change = true;
    true
}

/// Report whether the tail after `"index "` promises a content diff or binary marker before the section ends.
///
/// `rest` is the substring immediately after `"index "`.
/// Returns true when old and new blob prefixes are distinct non-zero hex strings or when the range is truncated.
fn index_names_changed_content(rest: &str) -> bool {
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
    let old_nonzero = old_hash.bytes().any(|byte| byte != b'0');
    let new_nonzero = new_hash.bytes().any(|byte| byte != b'0');
    old_hash != new_hash && old_nonzero && new_nonzero
}

/// Report whether `(old_byte, new_byte)` is a Git `diff.mnemonicPrefix` prefix pair.
///
/// `old_byte` and `new_byte` are leading single-letter path prefixes before `/`.
/// Returns true for `c/i`, `i/w`, `c/w`, `o/w`, and `1/2`, false otherwise.
fn is_mnemonic_prefix_pair(old_byte: u8, new_byte: u8) -> bool {
    matches!(
        (old_byte, new_byte),
        (b'c', b'i') | (b'i', b'w') | (b'c', b'w') | (b'o', b'w') | (b'1', b'2')
    )
}

/// Extract single-letter prefixes from an equal-path `diff --git` tail, preserving spaces in filenames.
///
/// `trimmed` is the trimmed substring after `"diff --git "`.
/// Returns `Some((old_prefix, new_prefix))` when both halves share the path after `X/`, or `None` otherwise.
fn same_path_git_header_prefixes(trimmed: &str) -> Option<(u8, u8)> {
    for (index, _) in trimmed.match_indices(' ') {
        let left_raw = &trimmed[..index];
        let right_raw = &trimmed[index + 1..];
        let left_owned = unquote_git_path(left_raw);
        let right_owned = unquote_git_path(right_raw);
        let left = left_owned.as_deref().unwrap_or(left_raw).as_bytes();
        let right = right_owned.as_deref().unwrap_or(right_raw).as_bytes();
        if left.len() >= 3
            && right.len() >= 3
            && left[1] == b'/'
            && right[1] == b'/'
            && left[2..] == right[2..]
        {
            return Some((left[0], right[0]));
        }
    }
    None
}

/// Report whether a `diff --git` header tail uses `diff.mnemonicPrefix` prefixes such as `i/` and `w/`.
///
/// `rest` is the text immediately following `"diff --git "`.
/// Returns true for recognised mnemonic prefix pairs (`c/i`, `i/w`, `c/w`, `o/w`, `1/2`), false for `a/b` or `--no-prefix`.
fn is_mnemonic_prefix_git_header(rest: &str) -> bool {
    let trimmed = rest.trim();
    if let Some((old_byte, new_byte)) = same_path_git_header_prefixes(trimmed) {
        return is_mnemonic_prefix_pair(old_byte, new_byte);
    }
    let Some((first, tail)) = take_git_header_token(trimmed) else {
        return false;
    };
    let Some((second, _)) = take_git_header_token(tail.trim_start()) else {
        return false;
    };
    let old_owned = unquote_git_path(first);
    let new_owned = unquote_git_path(second);
    let old_bytes = old_owned.as_deref().unwrap_or(first).as_bytes();
    let new_bytes = new_owned.as_deref().unwrap_or(second).as_bytes();
    old_bytes.len() >= 3
        && new_bytes.len() >= 3
        && old_bytes[1] == b'/'
        && new_bytes[1] == b'/'
        && is_mnemonic_prefix_pair(old_bytes[0], new_bytes[0])
}

/// Extract the new-side blob hex prefix from a Git `index <old>..<new>[ <mode>]` line.
///
/// `rest` is the text immediately after `"index "`.
/// Returns the lowercase hex prefix when it is at least 4 hex digits and not all zeroes, otherwise None.
fn parse_git_index_new_blob(rest: &str) -> Option<String> {
    let range = rest.split_whitespace().next()?;
    let (_, new_hash) = range.split_once("..")?;
    let valid_hex = new_hash.len() >= 4
        && new_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        && new_hash.bytes().any(|byte| byte != b'0');
    valid_hex.then(|| new_hash.to_ascii_lowercase())
}

/// Normalise one path from `rename from`, `rename to`, `copy from`, or `copy to` without stripping `a/` or `b/` prefixes.
///
/// `raw_path` may be C-quoted by Git. Returns the normalised relative path, or None when empty.
fn parse_git_metadata_path(raw_path: &str) -> Option<String> {
    let decoded = unquote_git_path(raw_path);
    let trimmed = decoded.as_deref().unwrap_or(raw_path).trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return None;
    }
    let normalized = normalize_report_path(trimmed);
    (!normalized.is_empty()).then_some(normalized)
}

/// Parse the old and new paths from the tail of a `diff --git <old> <new>` header line.
///
/// `rest` is the text immediately after `"diff --git "`, with optional Git C-quoting on either path.
/// Returns `(old_path, new_path)` with leading `a/` and `b/` stripped, or None when two tokens cannot be separated.
fn parse_git_diff_header_paths(rest: &str) -> Option<(Option<String>, Option<String>)> {
    let trimmed = rest.trim();
    if let Some(after_a) = trimmed.strip_prefix("a/") {
        for (idx, _) in after_a.match_indices(" b/") {
            let left = &after_a[..idx];
            let right = &after_a[idx + 3..];
            if !left.is_empty() && left == right {
                let normalized = parse_diff_path(&format!("b/{right}"));
                return Some((normalized.clone(), normalized));
            }
        }
    }
    let (first, tail) = take_git_header_token(trimmed)?;
    let (second, rest_after_second) = take_git_header_token(tail.trim_start())?;
    if !rest_after_second.trim().is_empty() {
        if let Some(split) = trimmed.rfind(" b/") {
            return Some((
                parse_diff_path(&trimmed[..split]),
                parse_diff_path(&trimmed[split + 1..]),
            ));
        }
    }
    Some((parse_diff_path(first), parse_diff_path(second)))
}

/// Read one quoted or space-delimited path token from the start of a `diff --git` header tail.
///
/// `text` starts at the token's first byte.
/// Returns `(token, remaining_text)` or None when `text` is empty or has an unterminated quote.
fn take_git_header_token(text: &str) -> Option<(&str, &str)> {
    if text.is_empty() {
        return None;
    }
    if text.starts_with('"') {
        let bytes = text.as_bytes();
        let mut index = 1usize;
        while index < bytes.len() {
            if bytes[index] == b'\\' {
                index = index.saturating_add(2);
                continue;
            }
            if bytes[index] == b'"' {
                return Some((&text[..=index], &text[index + 1..]));
            }
            index += 1;
        }
        return None;
    }
    match text.find(' ') {
        Some(space) => Some((&text[..space], &text[space + 1..])),
        None => Some((text, "")),
    }
}

/// Register the current file in the line map before any added line, so a file whose hunks only delete still counts as changed.
///
/// `line_map` gains an empty line set for `current_file` unless it has one, and nothing happens when `current_file` is None.
/// Returns unit.
pub(crate) fn ensure_diff_file_entry(
    line_map: &mut DiffPatchLineMap,
    current_file: &Option<String>,
) {
    if let Some(file) = current_file {
        line_map.lines_by_file.entry(file.clone()).or_default();
    }
}

/// Advance the new-side line counter over one hunk line, recording its line number when added.
///
/// `line` is ignored unless `state` has both a current file and an open hunk; added lines are recorded in `line_map`.
/// Added and context lines advance the new-side counter, while non-hunk text or reaching zero remaining lines closes the hunk.
/// Returns unit.
pub(crate) fn record_diff_hunk_line(
    line: &str,
    state: &mut DiffPatchState,
    line_map: &mut DiffPatchLineMap,
) {
    if state.current_new_line.is_none() {
        if state.after_hunk && is_surplus_hunk_body_line(line) {
            line_map.saw_malformed_hunk = true;
            return;
        }
        if !line.starts_with('\\') {
            state.after_hunk = false;
        }
        return;
    }
    record_diff_hunk_line_kind(diff_hunk_line_kind(line), state, line_map);
}

/// Report whether `line` looks like a surplus hunk body line after a hunk's declared counts reached zero.
///
/// `line` is a non-header line immediately following a completed hunk; `"-- "` is allowed as a Git email separator.
/// Returns true for unexpected `+`, `-`, or space-prefixed body lines, false otherwise.
fn is_surplus_hunk_body_line(line: &str) -> bool {
    line != "-- " && (line.starts_with('+') || line.starts_with('-') || line.starts_with(' '))
}

/// Apply one classified hunk body line to `state` and `line_map`, flagging count overruns or premature exits as malformed.
///
/// `kind` is the line classification, `state` tracks remaining old/new counts and cursor, and `line_map` records added lines and errors.
/// Returns unit.
fn record_diff_hunk_line_kind(
    kind: DiffHunkLineKind,
    state: &mut DiffPatchState,
    line_map: &mut DiffPatchLineMap,
) {
    if state.current_new_line.is_none() {
        return;
    }
    match kind {
        DiffHunkLineKind::Added => record_added_hunk_line(state, line_map),
        DiffHunkLineKind::Context => record_context_hunk_line(state, line_map),
        DiffHunkLineKind::OldSideOnly => {
            if let Some(next_old) = state.remaining_old.checked_sub(1) {
                state.remaining_old = next_old;
            } else {
                line_map.saw_malformed_hunk = true;
            }
        }
        DiffHunkLineKind::NoNewlineMarker => {}
        DiffHunkLineKind::OutsideHunk => {
            line_map.saw_malformed_hunk |= state.remaining_old > 0 || state.remaining_new > 0;
            state.current_new_line = None;
            state.remaining_old = 0;
            state.remaining_new = 0;
            return;
        }
    }
    // Close the hunk once all declared old and new lines are consumed, so a non-git `diff -ru` header like `--- file` is not read as a deletion.
    if state.remaining_old == 0 && state.remaining_new == 0 {
        state.current_new_line = None;
        state.after_hunk = true;
    }
}

/// Record one `+` added line inside an open hunk, flagging an overrun when `remaining_new` is already zero.
///
/// `state` supplies the file path, new-side cursor, and remaining new count; `line_map` records the line or malformed flag.
/// Returns unit.
fn record_added_hunk_line(state: &mut DiffPatchState, line_map: &mut DiffPatchLineMap) {
    let Some(next_new) = state.remaining_new.checked_sub(1) else {
        line_map.saw_malformed_hunk = true;
        return;
    };
    if let Some(new_line) = state.current_new_line.as_mut() {
        if let Some(file) = &state.current_file {
            line_map
                .lines_by_file
                .entry(file.clone())
                .or_default()
                .insert(*new_line);
        }
        *new_line += 1;
    }
    state.remaining_new = next_new;
}

/// Advance the hunk cursor over one context line, flagging an overrun when either side's remaining count is zero.
///
/// `state` updates `current_new_line`, `remaining_old`, and `remaining_new`; `line_map` records malformed overruns.
/// Returns unit.
fn record_context_hunk_line(state: &mut DiffPatchState, line_map: &mut DiffPatchLineMap) {
    match (
        state.remaining_old.checked_sub(1),
        state.remaining_new.checked_sub(1),
    ) {
        (Some(next_old), Some(next_new)) => {
            if let Some(new_line) = state.current_new_line.as_mut() {
                *new_line += 1;
            }
            state.remaining_old = next_old;
            state.remaining_new = next_new;
        }
        _ => line_map.saw_malformed_hunk = true,
    }
}

/// Classify one patch line by its first character, as it would read inside a hunk.
///
/// `line` is the patch line without its trailing carriage return.
/// Returns `NoNewlineMarker` for `\`, `OldSideOnly` for `-`, `Added` for `+` and `Context` for a space.
/// Any other line, including an empty one, is `OutsideHunk`.
pub(crate) fn diff_hunk_line_kind(line: &str) -> DiffHunkLineKind {
    match line.as_bytes().first() {
        Some(b'\\') => DiffHunkLineKind::NoNewlineMarker,
        Some(b'-') => DiffHunkLineKind::OldSideOnly,
        Some(b'+') => DiffHunkLineKind::Added,
        Some(b' ') => DiffHunkLineKind::Context,
        _ => DiffHunkLineKind::OutsideHunk,
    }
}

impl DiffHunkLineKind {
    /// Tell whether a line of this kind continues an open hunk.
    ///
    /// Returns true for added, context, old-side-only and no-newline-marker lines, and false for `OutsideHunk`.
    fn is_inside_hunk(&self) -> bool {
        !matches!(self, Self::OutsideHunk)
    }
}

/// Strip quotes and tab-separated timestamps from a raw `--- ` or `+++ ` header path.
///
/// `raw_path` is the raw text after `"--- "` or `"+++ "`.
/// Returns the trimmed decoded path string (including `"/dev/null"` when present).
fn decode_diff_header_path(raw_path: &str) -> String {
    let trimmed = raw_path.trim();
    let stripped = if trimmed.starts_with('"') {
        take_git_header_token(trimmed).map_or(trimmed, |(token, _)| token)
    } else {
        trimmed.split_once('\t').map_or(trimmed, |(path, _)| path)
    };
    let unquoted = unquote_git_path(stripped);
    unquoted.as_deref().unwrap_or(stripped).trim().to_string()
}

/// Report whether the raw path text of a `--- ` or `+++ ` header explicitly names `/dev/null`.
///
/// `raw_path` may be C-quoted or carry a tab-separated timestamp.
/// Returns true only when the decoded header path is `/dev/null`, distinguishing real deletions from empty or `.` headers.
fn is_dev_null_diff_path(raw_path: &str) -> bool {
    decode_diff_header_path(raw_path) == "/dev/null"
}

/// Turn the path text of a `+++` header into the report-relative path findings use.
///
/// `raw_path` may be C-quoted or carry a tab-separated timestamp, and one leading `b/` or `a/` prefix is stripped from it.
/// Returns the normalised path, or None for `/dev/null` or a path that is empty after normalising.
pub(crate) fn parse_diff_path(raw_path: &str) -> Option<String> {
    let path = decode_diff_header_path(raw_path);
    if path == "/dev/null" {
        return None;
    }
    let unprefixed = path
        .strip_prefix("b/")
        .or_else(|| path.strip_prefix("a/"))
        .unwrap_or(&path);
    let normalized = normalize_report_path(unprefixed);
    (!normalized.is_empty()).then_some(normalized)
}

pub(crate) use git_quoted::unquote_git_path;

mod git_quoted {
    /// Decode a quoted git path's octal, newline, carriage-return and tab escapes; any other escaped byte just loses its backslash.
    ///
    /// `raw_path` is the path text; whitespace around it is ignored.
    /// Returns the decoded path, with invalid UTF-8 replaced lossily, or None when `raw_path` is not wrapped in double quotes.
    pub(crate) fn unquote_git_path(raw_path: &str) -> Option<String> {
        let trimmed = raw_path.trim();
        if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
            return None;
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let inner_bytes = inner.as_bytes();
        let mut bytes = Vec::with_capacity(inner.len());
        let mut index = 0usize;
        while index < inner_bytes.len() {
            index = push_unquoted_byte(inner_bytes, index, &mut bytes);
        }
        Some(String::from_utf8_lossy(&bytes).to_string())
    }

    /// Decode one character of a quoted git path, either a literal byte or a backslash escape.
    ///
    /// `bytes` is the text between the quotes, and `index` is where this character starts; an `index` at or past the end panics.
    /// `output` gains the decoded byte, or a lone backslash when the text ends in one.
    /// Returns the index just after the consumed character or escape.
    fn push_unquoted_byte(bytes: &[u8], index: usize, output: &mut Vec<u8>) -> usize {
        if bytes[index] != b'\\' {
            output.push(bytes[index]);
            return index + 1;
        }

        let escape_start = index + 1;
        if let Some((value, next_index)) = read_octal_escape(bytes, escape_start) {
            output.push(value);
            return next_index;
        }

        match bytes.get(escape_start).copied() {
            Some(escaped) => {
                output.push(escaped_byte(escaped));
                escape_start + 1
            }
            None => {
                output.push(b'\\');
                escape_start
            }
        }
    }

    /// Read a git octal escape of one to three digits, the form git uses for non-ASCII path bytes.
    ///
    /// `bytes` is the quoted path text and `start` is the index just after the backslash.
    /// Returns the byte value, capped at 255, with the index after the last digit, or None when no octal digit is at `start`.
    fn read_octal_escape(bytes: &[u8], start: usize) -> Option<(u8, usize)> {
        bytes.get(start).copied().filter(|byte| is_octal(*byte))?;
        let mut value = 0u8;
        let mut index = start;
        for _ in 0..3 {
            let Some(octal) = bytes.get(index).copied().filter(|byte| is_octal(*byte)) else {
                break;
            };
            value = value.saturating_mul(8).saturating_add(octal - b'0');
            index += 1;
        }
        Some((value, index))
    }

    /// Test whether a byte is an ASCII octal digit, the only digits a git path escape uses.
    ///
    /// `byte` is the candidate escape character.
    /// Returns true for `0` through `7`.
    fn is_octal(byte: u8) -> bool {
        matches!(byte, b'0'..=b'7')
    }

    /// Decode the character after a backslash in a quoted git path when it does not start an octal escape.
    ///
    /// `byte` is the escaped character.
    /// Returns a newline, carriage return or tab for `n`, `r` and `t`, and `byte` itself otherwise, as for an escaped quote or backslash.
    fn escaped_byte(byte: u8) -> u8 {
        match byte {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            other => other,
        }
    }
}

/// Read the old-side count, new-side start line, and new-side count from an `@@ -a[,b] +c[,d] @@` hunk header.
///
/// `line` is the hunk header; omitted counts default to 1 per unified diff syntax, and start line 0 becomes 1.
/// Returns `(old_count, new_start, new_count)`, or `None` when the header does not match unified-diff `@@ -a[,b] +c[,d] @@` syntax.
fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize)> {
    let body = line.strip_prefix("@@ -")?;
    let closing = body.find(" @@")?;
    let (old_part, new_part) = body[..closing].split_once(" +")?;
    let (_, old_count) = parse_hunk_range_count(old_part)?;
    let (new_start, new_count) = parse_hunk_range_count(new_part)?;
    Some((old_count, new_start.max(1), new_count))
}

/// Read the `start[,count]` portion of a unified-diff hunk range such as `10,4` or `10`.
///
/// `range_text` is the exact slice between `-`/`+` and the following space in an `@@` header.
/// Returns `(start, count)` with an omitted count defaulting to `1`, or `None` when either number is missing or non-numeric.
fn parse_hunk_range_count(range_text: &str) -> Option<(usize, usize)> {
    match range_text.split_once(',') {
        Some((start, count)) => Some((start.parse::<usize>().ok()?, count.parse::<usize>().ok()?)),
        None => Some((range_text.parse::<usize>().ok()?, 1)),
    }
}

/// Bring a patch or finding path into one form, so the two can be compared directly.
///
/// `path` is a file path from a patch or a finding.
/// Returns `path` with backslashes turned into forward slashes and every leading `./` removed.
pub(crate) fn normalize_report_path(path: &str) -> String {
    path.replace('\\', "/").trim_start_matches("./").to_string()
}

/// Returns whether `path` consists of project-relative components without parent traversal, drive prefixes, or bare `.`.
pub(crate) fn is_relative_scan_path(path: &str) -> bool {
    // An empty path or one holding a NUL byte cannot name a file in the project.
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    let bytes = path.as_bytes();
    // A Windows drive path such as C:\src is absolute, even on a Unix host.
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    let mut has_normal = false;
    // Every part must be a plain folder or file name; `..` or a root would climb out of the project.
    for component in Path::new(path).components() {
        match component {
            std::path::Component::Normal(_) => has_normal = true,
            std::path::Component::CurDir => {}
            _ => return false,
        }
    }
    has_normal
}

/// Exercise the hunk-only behavior of `--diff-patch` on an existing report in a test.
///
/// `patch` selects changed lines, `analysed_files` records what was scanned, and `config` supplies score settings.
/// Returns the filtered `report` with the updated counts and diagnostic.
#[cfg(test)]
pub(crate) fn apply_diff_patch_filter(
    report: AnalysisReport,
    patch: &DiffPatchLineMap,
    analysed_files: &BTreeSet<String>,
    config: &Config,
) -> AnalysisReport {
    apply_changed_region_filter(
        report,
        patch,
        analysed_files,
        config,
        &BTreeMap::new(),
        ChangedScope::Hunk,
    )
}

/// Narrow a finished report to the findings inside the changed region and rescore it, recording what was dropped.
///
/// `report` is consumed, `patch` is the parsed diff, and `analysed_files` lets patch files the run never scanned be named.
/// `config` drives the rescoring, and `function_blocks_by_file` and `scope` feed the check that decides which findings touch the change.
///
/// Returns the report holding only intersecting findings, with its summary and score recomputed over them.
/// Its per-rule deltas count kept findings as introduced and dropped ones as removed, and are None when there are none.
///
/// Its suppressed-finding audit narrows the same way and `suppressed_count` holds the dropped count.
/// A `patch-filter` diagnostic is added only when kept findings remain so quiet runs stay clean.
pub(crate) fn apply_changed_region_filter(
    mut report: AnalysisReport,
    patch: &DiffPatchLineMap,
    analysed_files: &BTreeSet<String>,
    config: &Config,
    function_blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>,
    scope: ChangedScope,
) -> AnalysisReport {
    let total_findings = report.findings.len();
    let changed_files = patch.changed_files();
    let missing_files = unanalysed_patch_files(&changed_files, analysed_files);
    let DiffPatchPartition { kept, suppressed } = partition_findings_by_patch(
        &mut report,
        patch,
        &changed_files,
        function_blocks_by_file,
        scope,
    );
    let kept_findings = kept.len();
    let suppressed_findings = total_findings.saturating_sub(kept_findings);

    let deltas = patch_rule_deltas(&kept, &suppressed);
    report.findings = kept;
    report.summary = summarize(&report.findings);
    // Under a diff, align the pre-baseline summary with the filtered set so
    // `gate.scope: all` gates over the changed region too (ADR-003 addendum).
    report.all_findings_summary = Some(report.summary);
    // Rescoring the changed region keeps the run's own denominator, so the delta measures the
    // findings the diff selected rather than the difference between two project sizes.
    report.score = score_report(&report.findings, config, report.score.evaluated_files);
    report.per_rule_deltas = (!deltas.is_empty()).then_some(deltas);
    report.suppressed_count = Some(suppressed_findings);
    // Keep valid quiet or zero-match diff runs free of unconditional diagnostics so `--fail-on-diagnostics` stays exit 0.
    if kept_findings > 0 {
        push_patch_filter_diagnostic(
            &mut report,
            total_findings,
            kept_findings,
            suppressed_findings,
            &missing_files,
        );
    }
    report
}

/// Summarise only the findings that touch the changed region, leaving the findings themselves untouched.
///
/// `findings` are the run's findings and `patch` is the parsed diff.
/// `function_blocks_by_file` and `scope` feed the same intersection check `apply_changed_region_filter` uses.
/// Returns the summary of the intersecting findings.
pub(crate) fn summarize_changed_findings(
    findings: &[Finding],
    patch: &DiffPatchLineMap,
    function_blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>,
    scope: ChangedScope,
) -> Summary {
    let changed_files = patch.changed_files();
    let changed_findings: Vec<Finding> = findings
        .iter()
        .filter(|finding| {
            patch_intersects_finding_with_scope(
                finding,
                patch,
                &changed_files,
                function_blocks_by_file,
                scope,
            )
        })
        .cloned()
        .collect();
    summarize(&changed_findings)
}

/// Count, per rule, the findings the changed-region filter kept as introduced and those it dropped as removed.
///
/// `kept` are the findings inside the changed region and `suppressed` are those outside it.
/// Returns the per-rule deltas that `rule_deltas_from_counts` builds from those two counts.
fn patch_rule_deltas(kept: &[Finding], suppressed: &[Finding]) -> Vec<RuleDelta> {
    let mut introduced_per_rule: BTreeMap<String, usize> = BTreeMap::new();
    for finding in kept {
        *introduced_per_rule
            .entry(finding.rule_id.clone())
            .or_insert(0) += 1;
    }
    let mut removed_per_rule: BTreeMap<String, usize> = BTreeMap::new();
    for finding in suppressed {
        *removed_per_rule.entry(finding.rule_id.clone()).or_insert(0) += 1;
    }
    crate::rule_deltas_from_counts(&introduced_per_rule, &removed_per_rule)
}

/// Find the recorded patch files that the run never analysed, so the filter diagnostic can name them.
///
/// `changed_files` are the files the patch map records and `analysed_files` the files the run scanned.
/// Returns the changed files missing from `analysed_files` in sorted order, or an empty list when all were analysed.
fn unanalysed_patch_files(
    changed_files: &BTreeSet<String>,
    analysed_files: &BTreeSet<String>,
) -> Vec<String> {
    changed_files
        .iter()
        .filter(|file| !analysed_files.contains(*file))
        .cloned()
        .collect()
}

/// Separate findings that belong in a changed-code report from those filtered out.
///
/// The kept rows are presented to the caller for review.
/// The excluded rows support the audit of what stayed outside this edit's scope.
struct DiffPatchPartition {
    kept: Vec<Finding>,
    suppressed: Vec<Finding>,
}

/// Split the report's findings into those that touch the changed region and those that do not.
///
/// `report` is changed in place: its findings are moved out, and suppressed findings outside the region leave its audit and counts.
/// `patch`, `changed_files`, `function_blocks_by_file` and `scope` feed the intersection check that decides each finding.
/// Returns the kept findings and the dropped ones, each in their original order.
fn partition_findings_by_patch(
    report: &mut AnalysisReport,
    patch: &DiffPatchLineMap,
    changed_files: &BTreeSet<String>,
    function_blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>,
    scope: ChangedScope,
) -> DiffPatchPartition {
    let mut kept = Vec::new();
    let mut suppressed = Vec::new();
    for finding in std::mem::take(&mut report.findings) {
        if patch_intersects_finding_with_scope(
            &finding,
            patch,
            changed_files,
            function_blocks_by_file,
            scope,
        ) {
            kept.push(finding);
        } else {
            suppressed.push(finding);
        }
    }
    report.suppressed_findings.retain(|suppressed| {
        patch_intersects_finding_with_scope(
            &suppressed.finding,
            patch,
            changed_files,
            function_blocks_by_file,
            scope,
        )
    });
    recount_suppressions(&mut report.suppressions, &report.suppressed_findings);
    DiffPatchPartition { kept, suppressed }
}

/// Record what the changed-region filter did as a `patch-filter` diagnostic on the report.
///
/// `report` gains the diagnostic, which names no file or line and leaves `invalidates_run` unset.
/// `total_findings`, `kept_findings` and `suppressed_findings` are the filter's before, kept and dropped counts.
/// `missing_files` are the patch files the run did not analyse, named in the message.
/// Returns unit.
fn push_patch_filter_diagnostic(
    report: &mut AnalysisReport,
    total_findings: usize,
    kept_findings: usize,
    suppressed_findings: usize,
    missing_files: &[String],
) {
    report.diagnostics.push(RunDiagnostic {
        diagnostic_type: "patch-filter".to_string(),
        message: patch_filter_message(
            total_findings,
            kept_findings,
            suppressed_findings,
            missing_files,
        ),
        file_path: None,
        line: None,
        invalidates_run: None,
    });
}

/// Recompute each suppression summary's count from the suppressed findings that remain after a filter dropped some.
///
/// `summaries` are changed in place: every count is reset to 0, then raised by one per finding whose config key and index match.
/// `suppressed_findings` are the suppressed findings still in the report; one matching no summary is not counted.
/// Returns unit.
pub(crate) fn recount_suppressions(
    summaries: &mut [SuppressionSummary],
    suppressed_findings: &[SuppressedFinding],
) {
    for summary in summaries.iter_mut() {
        summary.suppressed = 0;
    }
    for suppressed in suppressed_findings {
        // Entry indexes are section-local, so a row is identified by its config key and index together.
        if let Some(summary) = summaries.iter_mut().find(|summary| {
            summary.config_key == suppressed.suppression.config_key
                && summary.index == suppressed.suppression.index
        }) {
            summary.suppressed += 1;
        }
    }
}

/// Decide whether one finding falls inside the changed region by its file and line span.
///
/// `finding` gives the file and line span, `patch` the added lines and whole-file changes, and `changed_files` the files the map records.
///
/// Returns false for a file outside `changed_files`, and true for a whole-file change or a finding with no line.
/// Otherwise it returns whether an added line falls from the finding's line through its end line, a missing or earlier end meaning one line.
pub(crate) fn patch_intersects_finding(
    finding: &Finding,
    patch: &DiffPatchLineMap,
    changed_files: &BTreeSet<String>,
) -> bool {
    let file_path = normalize_report_path(&finding.file_path);
    if !changed_files.contains(&file_path) {
        return false;
    }
    if patch.whole_files.contains(&file_path) {
        return true;
    }
    let Some(line) = finding.line else {
        return true;
    };
    if let Some(spans) = &finding.hunk_spans {
        return spans
            .iter()
            .any(|&(start, end)| patch_range_intersects(patch, &file_path, start, end));
    }
    let end_line = finding.end_line.unwrap_or(line).max(line);
    patch_range_intersects(patch, &file_path, line, end_line)
}

/// True when any changed line of `file_path` lies in `start..=end`, or the whole
/// file changed. Shared by `patch_intersects_finding` here and the symbol-scope
/// check in `changed_region`.
///
/// `patch` holds the added lines and whole-file changes, and `file_path` is the normalised report path to look up.
/// `start` and `end` are the first and last line of the span, both inclusive.
/// Returns true on a whole-file change or an added line inside the span, and false otherwise, including for a file the patch never names.
pub(crate) fn patch_range_intersects(
    patch: &DiffPatchLineMap,
    file_path: &str,
    start: usize,
    end: usize,
) -> bool {
    if patch.whole_files.contains(file_path) {
        return true;
    }
    patch
        .lines_by_file
        .get(file_path)
        .is_some_and(|lines| (start..=end).any(|line| lines.contains(&line)))
}

/// Word the `patch-filter` diagnostic so a reader sees how much the changed-region filter kept and which patch files went unanalysed.
///
/// `total_findings`, `kept_findings` and `suppressed_findings` are the counts quoted in the message.
/// `missing_files` are listed comma-separated as patch files not analysed.
/// Returns the message, ending with a note that all patch files were analysed when `missing_files` is empty.
pub(crate) fn patch_filter_message(
    total_findings: usize,
    kept_findings: usize,
    suppressed_findings: usize,
    missing_files: &[String],
) -> String {
    let mut message = format!(
        "Patch filter kept {kept_findings} of {total_findings} findings; suppressed {suppressed_findings} outside changed new-side lines."
    );
    if missing_files.is_empty() {
        message.push_str(" All patch files were analysed.");
    } else {
        message.push_str(&format!(
            " Patch files not analysed: {}.",
            missing_files.join(", ")
        ));
    }
    message
}
