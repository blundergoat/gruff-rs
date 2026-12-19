//! Limit findings to the changed code a developer or hook asked to check.
//!
//! A hook can pass `--changed-ranges 3-3,8-10` or `--diff-patch` without invoking Git.
//! Git-backed modes invoke Git explicitly. All modes use the selected hunk or symbol scope to decide which findings remain visible.

use super::*;

/// Choose how far a changed-code scan looks beyond a touched line.
///
/// `Symbol` includes the enclosing declaration. `Hunk` keeps findings within the edited lines.
/// The CLI and hook use this setting to explain the scope in their output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum ChangedScope {
    Symbol,
    Hunk,
}

/// A resolved changed-region filter: the line map to scope findings against, the
/// symbol/hunk scope, and whether it came from explicit `--changed-ranges` (which
/// must not also narrow the analysed file set, since the ranges already scope it).
pub(crate) struct ResolvedDiffFilter {
    pub(crate) patch: DiffPatchLineMap,
    pub(crate) scope: ChangedScope,
    pub(crate) explicit_ranges: bool,
    pub(crate) files_only: bool,
}

/// Resolve the requested diff selection into a `ResolvedDiffFilter`, or `None`
/// when no diff mode was requested. Acquires the line map per mode: a unified
/// patch (`--diff-patch`), a Git diff (`--diff`/`--since`), or explicit ranges.
///
/// `project_root` is passed to the patch reader and is the directory Git runs in; `options` carries the diff selection and Git's path operands.
/// `files` is the analysed file set that explicit ranges are applied to; the patch and Git modes ignore it.
/// Returns `Ok(None)` when no diff was requested, otherwise the filter; an `Err` carries the patch, Git or range-parsing failure message.
pub(crate) fn resolve_diff_filter(
    project_root: &Path,
    options: &AnalysisOptions,
    files: &[SourceFile],
) -> Result<Option<ResolvedDiffFilter>, String> {
    // No diff flag was passed, so the operator asked for a full scan and every finding is kept.
    let Some(selection) = &options.diff else {
        return Ok(None);
    };
    let filter = match selection {
        DiffSelection::Patch { path, scope } => ResolvedDiffFilter {
            patch: parse_patch_selection(project_root, path)?,
            scope: *scope,
            explicit_ranges: false,
            files_only: false,
        },
        DiffSelection::Git { mode, scope } => ResolvedDiffFilter {
            patch: git_diff_patch(project_root, mode, &options.paths)?,
            scope: *scope,
            explicit_ranges: false,
            files_only: false,
        },
        DiffSelection::GitFiles { mode } => ResolvedDiffFilter {
            patch: git_diff_patch(project_root, mode, &options.paths)?,
            scope: ChangedScope::Symbol,
            explicit_ranges: false,
            files_only: true,
        },
        DiffSelection::ExplicitRanges { ranges, scope } => ResolvedDiffFilter {
            patch: explicit_ranges_patch(ranges, files)?,
            scope: *scope,
            explicit_ranges: true,
            files_only: false,
        },
    };
    Ok(Some(filter))
}

/// Read and parse a `--diff-patch` / `--diff -` input into a line map, resolving nested Git patch roots without spawning Git.
///
/// Empty or whitespace-only standard input (`-`) is a valid no-change diff and returns an empty `DiffPatchLineMap`.
/// Empty `--diff-patch <file>` inputs and non-empty text without a hunk or Git metadata change fail closed as unparseable unified diffs.
///
/// `project_root` and `path` are handed to `read_diff_patch` to load the patch, and `path` is named in the not-a-diff error.
/// Returns the parsed and root-resolved line map, or an `Err` carrying a read, path-traversal, or parse failure message.
fn parse_patch_selection(project_root: &Path, path: &Path) -> Result<DiffPatchLineMap, String> {
    let patch_text = read_diff_patch(project_root, path)?;
    // A clean `git diff` piped to stdin produces zero bytes, so empty stdin is a valid empty diff; empty patch files stay fail-closed.
    if path == Path::new("-") && patch_text.trim().is_empty() {
        return Ok(DiffPatchLineMap::default());
    }
    let mut patch = parse_unified_diff(&patch_text);
    validate_parsed_patch(path, &patch)?;
    if patch.saw_git_header && !patch.changed_files().is_empty() {
        nested_patch_root::resolve_nested_git_patch(project_root, &mut patch);
    }
    Ok(patch)
}

/// Validate a parsed unified diff before root resolution, rejecting mnemonic prefixes, outside paths, or incomplete sections.
///
/// `path` names the input source for error messages, and `patch` holds the parsed diff flags and paths.
/// Returns `Ok(())` when `patch` is safe and complete, or `Err` explaining why it was refused.
fn validate_parsed_patch(path: &Path, patch: &DiffPatchLineMap) -> Result<(), String> {
    // Reject unmapped diff.mnemonicPrefix headers (i/, w/, etc.) before path checks so they never silently select zero files.
    if patch.saw_mnemonic_prefix {
        return Err(
            "stdin patch uses Git's mnemonic path prefixes (diff.mnemonicPrefix); pipe git diff --src-prefix=a/ --dst-prefix=b/ instead"
                .to_string(),
        );
    }
    // A patch from a different layout can name an outside path. Reject traversal or absolute paths before root resolution.
    let has_outside_path = patch
        .changed_files()
        .iter()
        .chain(patch.all_git_paths.iter())
        .any(|entry| !crate::diff::is_relative_scan_path(entry));
    if has_outside_path {
        return Err("--diff-patch contains a path outside the project".to_string());
    }
    // Non-empty text with malformed hunks, incomplete file sections, or neither a hunk nor Git metadata change is not a valid unified diff.
    if patch.saw_malformed_hunk
        || patch.saw_incomplete_section
        || (!patch.saw_hunk && !patch.saw_git_metadata_change)
    {
        return Err(format!(
            "--diff-patch {} is not a parseable unified diff",
            path.display()
        ));
    }
    Ok(())
}

/// Narrow discovery to the patch's changed files for file-based diff modes.
/// Explicit-range mode keeps every analysed file because the ranges already scope the findings.
///
/// `discovery` is changed in place: its `files` keep only entries whose display path the patch lists as changed.
/// `diff_filter` is the resolved filter; `None`, a full scan, leaves `discovery` untouched.
/// Returns unit.
pub(crate) fn apply_diff_file_selection(
    discovery: &mut DiscoveryResult,
    diff_filter: Option<&ResolvedDiffFilter>,
) {
    // A full scan was requested, so discovery keeps every file it found.
    let Some(diff_filter) = diff_filter else {
        return;
    };
    // The caller supplied line ranges rather than a diff, so it never told us which files to keep. Narrowing here would
    // drop every file the ranges were meant to apply to.
    if diff_filter.explicit_ranges {
        return;
    }
    let initial_count = discovery.files.len();
    let changed = diff_filter.patch.changed_files();
    discovery
        .files
        .retain(|file| changed.contains(&file.display_path));
    discovery.complete_root &= discovery.files.len() == initial_count;
}

/// Build a `DiffPatchLineMap` from explicit `--changed-ranges` (e.g. `3-3,8-10`)
/// applied to every analysed file. Git-free: the caller already knows which lines
/// changed, so a coding-agent hook can pass them straight in.
///
/// `ranges` is the raw `--changed-ranges` value, and every file in `files` is keyed by its display path to the same line set.
/// Returns the line map with `saw_hunk` set; an `Err` carries the `parse_changed_ranges` message for a malformed or empty `ranges`.
pub(crate) fn explicit_ranges_patch(
    ranges: &str,
    files: &[SourceFile],
) -> Result<DiffPatchLineMap, String> {
    let lines = parse_changed_ranges(ranges)?;
    let mut line_map = DiffPatchLineMap {
        saw_hunk: true,
        ..DiffPatchLineMap::default()
    };
    // The same ranges apply to every analysed file, because the caller already chose the files by passing them as paths.
    for file in files {
        line_map
            .lines_by_file
            .insert(file.display_path.clone(), lines.clone());
    }
    Ok(line_map)
}

/// Read changes for a caller who explicitly enabled Git-backed scanning with `--diff-git-unsafe`.
/// With `working-tree`, new untracked files enter the report as whole-file changes.
/// `mode` selects `working-tree`, `staged`, `unstaged`, or a Git ref to compare against.
///
/// `project_root` is the repository Git runs in, and `paths` are the operands passed after `--` to both the diff and the untracked-file listing.
/// Returns the parsed diff; an `Err` carries a spawn failure or Git's stderr when `git diff` or `git ls-files` fails.
/// With `staged`, an `Err` also names each staged file that has unstaged edits.
pub(crate) fn git_diff_patch(
    project_root: &Path,
    mode: &str,
    paths: &[PathBuf],
) -> Result<DiffPatchLineMap, String> {
    // `--relative` keeps patch paths relative to `project_root` even inside a nested member crate;
    // `--no-ext-diff`/`--no-textconv` stop an untrusted repo's configured diff drivers from executing.
    let mut diff_arguments = vec![
        "diff",
        "--relative",
        "--no-ext-diff",
        "--no-textconv",
        // Repository display settings can hide hunk headers or change the path prefixes the parser recognises.
        "--no-color",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--unified=0",
    ];
    match mode {
        // Compare the working tree against the last commit, which is what an operator means by "what have I changed".
        "working-tree" => diff_arguments.push("HEAD"),
        // Only what is already staged, so a partially staged file contributes just the staged hunks.
        "staged" => diff_arguments.push("--cached"),
        // Git's own default compares the working tree against the index, so no extra operand is needed.
        "unstaged" => {}
        // Anything else is taken as a ref the operator named, such as a branch or tag to compare against.
        base => {
            if base.starts_with('-') {
                return Err(format!(
                    "invalid Git ref `{base}`: refs cannot start with `-`"
                ));
            }
            diff_arguments.push("--end-of-options");
            diff_arguments.push(base);
        }
    }
    let patch = git_output(project_root, &git_args_with_paths(&diff_arguments, paths))?;
    let mut parsed = parse_unified_diff(&patch);
    // Analysis reads files from disk, so a staged file with later unstaged edits would be scanned on lines the staged ranges do not describe.
    // Refuse such files by name instead of reporting a falsely clean result.
    if mode == "staged" {
        refuse_unstaged_edits(project_root, paths)?;
    }
    // A new file has no committed side to diff against, so `git diff` says nothing about it. Working-tree mode folds those
    // in as whole-file changes; without this a file the operator just created would be scanned and then filtered away.
    if mode == "working-tree" {
        for path in git_untracked_files(project_root, paths)? {
            parsed.whole_files.insert(path.clone());
            parsed.lines_by_file.entry(path).or_default();
        }
    }
    Ok(parsed)
}

/// Refuse a staged diff when any staged file also differs between the index and the working tree.
/// An unstaged edit to a file that is not staged blocks nothing.
///
/// `project_root` is the repository Git runs in, and `paths` scopes both name lists to the requested operands.
/// Returns `Ok(())` when no staged file has unstaged edits.
/// An `Err` carries Git's failure, or names each staged file that also has unstaged edits.
/// Returns unit on success.
fn refuse_unstaged_edits(project_root: &Path, paths: &[PathBuf]) -> Result<(), String> {
    // Without `--cached`, `git diff` lists the files whose working-tree copy differs from the index; `-z` keeps unusual names unquoted.
    let mut arguments = vec![
        "diff",
        "--relative",
        "--no-ext-diff",
        "--no-textconv",
        "--name-only",
        "--no-renames",
        "-z",
    ];
    let unstaged = git_output_bytes(project_root, &git_args_with_paths(&arguments, paths))?;
    // Name-only output includes mode changes and rename destinations that have no patch hunks.
    arguments.push("--cached");
    let staged = git_output_bytes(project_root, &git_args_with_paths(&arguments, paths))?;
    let staged_files = staged.split(|byte| *byte == 0).collect::<BTreeSet<_>>();
    let diverged = unstaged
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty() && staged_files.contains(name))
        .map(|name| String::from_utf8_lossy(name).to_string())
        .collect::<BTreeSet<_>>();
    if diverged.is_empty() {
        return Ok(());
    }
    Err(format!(
        "staged diff cannot be checked against working-tree files because {} also has unstaged edits; stage or stash unstaged changes, or use --diff working-tree",
        diverged.into_iter().collect::<Vec<_>>().join(", ")
    ))
}

/// Parse a `--changed-ranges` value (comma-separated `start-end` or single lines) into the set of 1-based line numbers it covers.
/// Errors on non-integers, zero or negative lines, reversed ranges, or an empty result.
///
/// Blank parts between commas in `ranges` are skipped.
/// Returns the covered line numbers in ascending order; an `Err` quotes the offending part, or says no line was given.
fn parse_changed_ranges(ranges: &str) -> Result<BTreeSet<usize>, String> {
    let mut lines = BTreeSet::new();
    // e.g. a hook passed `--changed-ranges 3-3,8-10` after rewriting two regions of one file.
    for raw_part in ranges.split(',') {
        let part = raw_part.trim();
        // A trailing comma or doubled separator is tolerated rather than rejected, so a caller building the list by string
        // concatenation does not have to special-case the last element.
        if part.is_empty() {
            continue;
        }
        let (start, end) = match part.split_once('-') {
            // A span such as `8-10` covers every line between its ends inclusive.
            Some((start, end)) => (
                parse_positive_line(start, part)?,
                parse_positive_line(end, part)?,
            ),
            // A bare number such as `3` is the one-line span `3-3`.
            None => {
                let line = parse_positive_line(part, part)?;
                (line, line)
            }
        };
        // A reversed span would silently cover nothing, so the scan would report clean for lines the caller believes it
        // checked. Rejecting it tells them the range is wrong instead.
        if end < start {
            return Err(format!(
                "invalid changed range `{part}`: end must be >= start"
            ));
        }
        lines.extend(start..=end);
    }
    // Every part was blank, so the caller asked to scan nothing while appearing to request a filter; that would gate on an
    // empty set and pass unconditionally.
    if lines.is_empty() {
        return Err("--changed-ranges must include at least one line or range".to_string());
    }
    Ok(lines)
}

/// Parse one `--changed-ranges` line number, requiring a `>= 1` integer.
///
/// `raw` is parsed as given, without trimming, and `original` is the whole range part quoted in either error message.
/// Returns the line number; an `Err` says it is not an integer or is zero.
fn parse_positive_line(raw: &str, original: &str) -> Result<usize, String> {
    let value = raw.parse::<usize>().map_err(|_| {
        format!("invalid changed range `{original}`: line numbers must be integers")
    })?;
    // Diff line numbers start at 1, so a zero means the caller is counting from a different base and every range it sends
    // is off by one.
    if value == 0 {
        return Err(format!(
            "invalid changed range `{original}`: line numbers must be >= 1"
        ));
    }
    Ok(value)
}

/// Build a git argv: `prefix` tokens, a `--` separator, then the paths. Keeps the
/// path operands after `--` so a path that looks like a flag is never misread.
///
/// Returns the owned argument list; with empty `paths` it ends at the `--` separator.
pub(crate) fn git_args_with_paths(prefix: &[&str], paths: &[PathBuf]) -> Vec<String> {
    prefix
        .iter()
        .map(|value| value.to_string())
        .chain(std::iter::once("--".to_string()))
        .chain(paths.iter().map(|path| path.display().to_string()))
        .collect()
}

/// Prepare `git -C <root> <args>` for an explicitly requested Git operation. Refs and paths are passed as separate arguments.
///
/// Git can still get diff drivers from repository settings and attributes. `git_diff_patch` disables external diff and text conversion separately.
/// Keep those flags off other Git commands because `cat-file` and `ls-tree` reject them.
///
/// `project_root` is passed as the `-C` directory, so Git runs inside the scanned repository.
/// Returns the unspawned `Command` with system and global config, system attributes, hooks, pager and the external-diff variable disabled.
fn git_command(project_root: &Path, args: &[String]) -> std::process::Command {
    let mut command = std::process::Command::new("git");
    command
        .arg("--no-pager")
        .arg("-C")
        .arg(project_root)
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env_remove("GIT_EXTERNAL_DIFF")
        .env_remove("GIT_PAGER");
    command
}

/// Run a git command under `project_root` and return its stdout, mapping a non-zero exit to an `Err` with git's stderr,
/// and a spawn failure to an `Err` naming the subcommand.
///
/// Callers build argv with `git_args_with_paths` or fixed argument vectors so refs and paths remain inert argv data, never shell input.
///
/// `args` is the argv after git's global options; its first entry names the subcommand in a spawn-failure message.
/// Returns stdout decoded as UTF-8 with invalid bytes replaced; an `Err` carries the failure text described above.
pub(crate) fn git_output(project_root: &Path, args: &[String]) -> Result<String, String> {
    let output = git_output_bytes(project_root, args)?;
    Ok(String::from_utf8_lossy(&output).to_string())
}

/// Run a git command that produces bytes rather than text, for output such as blob contents that is not required to be
/// valid UTF-8. An empty `Ok` result means git succeeded and had nothing to say, which is a normal answer for a query that
/// matched no paths.
///
/// `project_root` is the repository Git runs in and `args` the argv after git's global options; no stdin pipe is opened.
/// Returns raw stdout; an `Err` carries git's stderr on a non-zero exit, or a spawn-failure message naming the subcommand.
pub(crate) fn git_output_bytes(project_root: &Path, args: &[String]) -> Result<Vec<u8>, String> {
    git_output_bytes_with_stdin(project_root, args, &[])
}

/// Run an opted-in Git query for changed-code scanning and return its raw output.
/// Pass stdin for batch queries such as `cat-file --batch`. Empty input runs without a pipe, and nonzero exits report Git's own stderr.
///
/// `project_root` is the repository Git runs in and `args` the argv after git's global options, its first entry naming the subcommand in errors.
/// Returns raw stdout; an `Err` also reports a failed spawn, an unavailable stdin pipe, or a failure waiting for git's output.
pub(crate) fn git_output_bytes_with_stdin(
    project_root: &Path,
    args: &[String],
    stdin: &[u8],
) -> Result<Vec<u8>, String> {
    let mut command = git_command(project_root, args);
    // This helper backs every git subcommand (diff, ls-tree, cat-file, ...), so the
    // spawn-failure message names the actual subcommand rather than always "diff".
    let subcommand = args.first().map(String::as_str).unwrap_or("command");
    // Nothing to send, so git runs without a stdin pipe and the whole exchange is one call.
    if stdin.is_empty() {
        let output = command
            .output()
            .map_err(|error| format!("unable to execute git {subcommand}: {error}"))?;
        return git_stdout_or_error(output);
    }

    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| format!("unable to execute git {subcommand}: {error}"))?;
    // git exited between spawn and here, so there is no pipe to write the query into and the caller gets an error instead
    // of a scan built from a half-sent request.
    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "unable to open git stdin".to_string())?;
    // Write stdin on a separate thread: batched git commands (e.g. `cat-file
    // --batch -Z`) stream stdout while still reading stdin, so writing the whole
    // query buffer before reading stdout would deadlock once the stdout pipe fills.
    let stdin_payload = stdin.to_vec();
    let stdin_writer = std::thread::spawn(move || child_stdin.write_all(&stdin_payload));
    let output = child
        .wait_with_output()
        .map_err(|error| format!("unable to read git output: {error}"))?;
    // git's exit status is authoritative; a `stdin_writer` broken-pipe error (git exiting
    // early) surfaces through git's own stderr in `git_stdout_or_error`.
    let _ = stdin_writer.join();
    git_stdout_or_error(output)
}

/// Turn a finished git process into stdout bytes, or into git's own stderr text when it failed.
/// The failure string keeps git's own wording, so an operator searching for it finds git's documentation rather than
/// gruff's paraphrase; an empty stderr on failure yields an empty error string rather than a fabricated reason.
///
/// `output` is the completed process; on failure its stderr is trimmed and decoded with invalid UTF-8 replaced.
/// Returns the stdout bytes unchanged on a successful exit status, otherwise that stderr text as the `Err`.
fn git_stdout_or_error(output: std::process::Output) -> Result<Vec<u8>, String> {
    // git rejected the request - a bad ref, an unreadable object, a path outside the repo - so there is no diff to trust
    // and the caller must surface the failure rather than scan an empty result as if nothing had changed.
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(output.stdout)
}

/// List untracked, non-ignored files under `paths` via `git ls-files --others
/// --exclude-standard`, normalised to report paths. Used to treat new files as
/// whole-file changes in `working-tree` mode.
///
/// `project_root` is the repository Git runs in.
/// Returns the normalised paths with empty lines dropped; an `Err` carries the `git_output` failure for `git ls-files`.
fn git_untracked_files(project_root: &Path, paths: &[PathBuf]) -> Result<Vec<String>, String> {
    let output = git_output(
        project_root,
        &git_args_with_paths(&["ls-files", "--others", "--exclude-standard"], paths),
    )?;
    // A trailing newline leaves one empty entry; keeping it would insert a whole-file change for a path that does not exist.
    Ok(output
        .lines()
        .map(normalize_report_path)
        .filter(|path| !path.is_empty())
        .collect())
}

/// Check which findings the caller should see for their change.
/// For example, a signature finding stays visible after a body-only edit in symbol scope. Hunk scope keeps only the edited lines.
///
/// `finding` first goes through `patch_intersects_finding` with `patch` and `changed_files` under both scopes; `scope` only governs widening.
/// `function_blocks_by_file` maps a normalised report path to its parsed function blocks, searched only for a line-bearing finding.
/// Returns `true` when that check accepts the finding or, under `Symbol`, its enclosing block overlaps `patch`; else `false`.
pub(crate) fn patch_intersects_finding_with_scope(
    finding: &Finding,
    patch: &DiffPatchLineMap,
    changed_files: &BTreeSet<String>,
    function_blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>,
    scope: ChangedScope,
) -> bool {
    // The common case: the finding sits on a line the change touched, so it belongs to this change under either scope.
    if patch_intersects_finding(finding, patch, changed_files) {
        return true;
    }
    // Hunk scope stops here by definition - the operator asked for touched lines only, so an untouched line is out.
    if scope == ChangedScope::Hunk {
        return false;
    }
    // A file-level finding has no line to widen from, so symbol scope cannot rescue it.
    let Some(line) = finding.line else {
        return false;
    };
    let file_path = normalize_report_path(&finding.file_path);
    // No parsed functions for this file - a text or unparseable file - so there is no symbol to widen to.
    let Some(blocks) = function_blocks_by_file.get(&file_path) else {
        return false;
    };
    // The finding sits outside every function, at module level, so nothing encloses it.
    let Some(block) = enclosing_block(line, finding.symbol.as_deref(), blocks) else {
        return false;
    };
    let block_end = block.start_line + block.line_count.saturating_sub(1);
    patch_range_intersects(patch, &file_path, block.start_line, block_end)
}

/// Find the smallest function block containing `line` - preferring one whose name
/// matches `symbol`, then falling back to any block - so a finding maps to the
/// tightest enclosing function for symbol-scope checks.
///
/// `blocks` are the parsed function blocks of the finding's file.
/// Returns the chosen block, or `None` when no block in `blocks` contains `line`.
fn enclosing_block<'a>(
    line: usize,
    symbol: Option<&str>,
    blocks: &'a [FunctionBlock],
) -> Option<&'a FunctionBlock> {
    // Prefer a block whose name matches the finding's symbol; with nested functions this picks the one the finding actually
    // names rather than whichever happens to be smallest.
    blocks
        .iter()
        .filter(|block| {
            let end = block.start_line + block.line_count.saturating_sub(1);
            line >= block.start_line && line <= end && symbol_matches(symbol, &block.name)
        })
        .min_by_key(|block| block.line_count)
        .or_else(|| {
            // No name matched - the finding carries a symbol this file spells differently, or none at all - so fall back to
            // the tightest block containing the line.
            blocks
                .iter()
                .filter(|block| {
                    let end = block.start_line + block.line_count.saturating_sub(1);
                    line >= block.start_line && line <= end
                })
                .min_by_key(|block| block.line_count)
        })
}

/// Match a finding's `symbol` against a block name, accepting an exact match or a
/// dotted suffix (e.g. `Type.method` matches block `method`). `None` matches any.
///
/// `block_name` is the short name of the parsed function block being tested.
/// Returns `true` for an exact or dotted-suffix match, or whenever `symbol` is `None`.
fn symbol_matches(symbol: Option<&str>, block_name: &str) -> bool {
    symbol.is_none_or(|symbol| symbol == block_name || symbol.ends_with(&format!(".{block_name}")))
}

pub(crate) mod nested_patch_root {
    use super::*;

    /// Resolve a Git diff parsed from stdin or a patch file when invoked inside a nested package below the Git repository root.
    ///
    /// Runs without executing `git` (preserving ADR-008 and ADR-019) by locating `.git` on parent directories and comparing
    /// Git blob digests computed directly from disk bytes. Ties resolve to the repository root.
    ///
    /// `project_root` anchors the scan; `patch` is mutated in place with paths rebased relative to `project_root`.
    /// Returns unit.
    pub(crate) fn resolve_nested_git_patch(project_root: &Path, patch: &mut DiffPatchLineMap) {
        let canonical_project = project_root
            .canonicalize()
            .unwrap_or_else(|_| project_root.to_path_buf());
        // Anchor repository lookup to the scanned project so programmatic tests running from another CWD never bind to an unrelated repo.
        let Some(repo_root) = find_git_repo_root(&canonical_project) else {
            return;
        };
        let launch_dir = std::env::current_dir()
            .ok()
            .and_then(|dir| dir.canonicalize().ok())
            .filter(|dir| dir.starts_with(&repo_root))
            .unwrap_or_else(|| canonical_project.clone());
        if launch_dir == repo_root && canonical_project == repo_root {
            return;
        }
        let chosen_base = if launch_dir != repo_root
            && patch_prefers_launch_base(patch, &launch_dir, &repo_root)
        {
            &launch_dir
        } else {
            &repo_root
        };
        rebase_patch_paths(patch, chosen_base, &canonical_project);
    }

    /// Walk `start` and its ancestors to find the nearest directory containing a `.git` entry without spawning `git`.
    ///
    /// `start` is a canonicalized launch or project directory.
    /// Returns the enclosing repository root path, or None when no `.git` directory or file is present.
    fn find_git_repo_root(start: &Path) -> Option<PathBuf> {
        let mut cursor = Some(start);
        while let Some(dir) = cursor {
            if dir.join(".git").exists() {
                return Some(dir.to_path_buf());
            }
            cursor = dir.parent();
        }
        None
    }

    /// Decide whether `patch` names files relative to `launch_base` instead of `repo_root` per FAMILY-CONTRACT.md section 7.
    ///
    /// Checks launch-directory presence first, then new-content blob matches, falling back to surviving destination counts only on 0 vs 0.
    /// Any tie resolves to `repo_root` (returns false).
    fn patch_prefers_launch_base(
        patch: &DiffPatchLineMap,
        launch_base: &Path,
        repo_root: &Path,
    ) -> bool {
        let candidate_paths: BTreeSet<String> = if patch.all_git_paths.is_empty() {
            patch.changed_files()
        } else {
            patch.all_git_paths.clone()
        };
        let present_below = candidate_paths
            .iter()
            .filter(|rel| is_regular_file(&launch_base.join(rel)))
            .count();
        if present_below == 0 {
            return false;
        }

        let (mut blob_below, mut blob_at_root) = (0usize, 0usize);
        for (rel, expected_prefix) in &patch.blob_hashes {
            if file_matches_git_blob(&launch_base.join(rel), expected_prefix) {
                blob_below += 1;
            }
            if file_matches_git_blob(&repo_root.join(rel), expected_prefix) {
                blob_at_root += 1;
            }
        }
        if blob_below > 0 || blob_at_root > 0 {
            return blob_below > blob_at_root;
        }

        let surviving = patch.changed_files();
        let dest_below = surviving
            .iter()
            .filter(|rel| is_regular_file(&launch_base.join(rel)))
            .count();
        let dest_at_root = surviving
            .iter()
            .filter(|rel| is_regular_file(&repo_root.join(rel)))
            .count();
        dest_below > dest_at_root
    }

    /// Rebase all changed-file keys in `patch` from `chosen_base` into `project_root`, dropping paths outside `project_root`.
    ///
    /// `patch` is modified in place; `chosen_base` and `project_root` are canonicalized directories.
    /// Returns unit.
    fn rebase_patch_paths(patch: &mut DiffPatchLineMap, chosen_base: &Path, project_root: &Path) {
        if chosen_base == project_root {
            return;
        }
        let mut rebased_lines = BTreeMap::new();
        for (rel, lines) in std::mem::take(&mut patch.lines_by_file) {
            if let Some(mapped) = map_relative_to_project(chosen_base, project_root, &rel) {
                rebased_lines.insert(mapped, lines);
            }
        }
        let mut rebased_whole = BTreeSet::new();
        for rel in std::mem::take(&mut patch.whole_files) {
            if let Some(mapped) = map_relative_to_project(chosen_base, project_root, &rel) {
                rebased_whole.insert(mapped);
            }
        }
        patch.lines_by_file = rebased_lines;
        patch.whole_files = rebased_whole;
    }

    /// Map one relative path `rel` rooted at `chosen_base` onto a normalised path relative to `project_root`.
    ///
    /// Returns the mapped relative path when `chosen_base/rel` sits inside `project_root`, otherwise None.
    fn map_relative_to_project(
        chosen_base: &Path,
        project_root: &Path,
        rel: &str,
    ) -> Option<String> {
        let joined = chosen_base.join(rel);
        let stripped = joined.strip_prefix(project_root).ok()?;
        let normalized = normalize_report_path(&stripped.to_string_lossy());
        (!normalized.is_empty()).then_some(normalized)
    }

    /// Report whether `path` is a regular file on disk without following symlinks (blocking symlink escapes and special files).
    ///
    /// Returns true only when `symlink_metadata` succeeds and reports a regular file.
    fn is_regular_file(path: &Path) -> bool {
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|meta| meta.file_type().is_file())
    }

    /// Report whether the regular file at `path` hashes to a Git blob object ID starting with `expected_prefix`.
    ///
    /// Checks `symlink_metadata` first so symlinks and special files (such as FIFOs) are never opened, then streams bytes in chunks.
    /// Returns true when the computed Git blob digest starts with `expected_prefix`, and false when non-regular, unreadable, or mismatched.
    fn file_matches_git_blob(path: &Path, expected_prefix: &str) -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if !meta.file_type().is_file() {
            return false;
        }
        let Ok(mut file) = fs::File::open(path) else {
            return false;
        };
        let expected_len = meta.len();
        let mut hasher = GitBlobHasher::new(expected_len);
        let mut buf = [0u8; 8192];
        let mut read_total = 0u64;
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    read_total = read_total.saturating_add(n as u64);
                    if read_total > expected_len {
                        return false;
                    }
                    hasher.update(&buf[..n]);
                }
                Err(_) => return false,
            }
        }
        read_total == expected_len && hasher.finish_hex().starts_with(expected_prefix)
    }

    /// Compute the 40-character lowercase hexadecimal Git blob object ID for `content` without executing `git`.
    ///
    /// Formats the Git blob header (`blob <len>\0`) before `content` and computes its 160-bit digest per RFC 3174.
    /// Returns the 40-character hex digest string.
    #[cfg(test)]
    pub(crate) fn git_blob_hex_digest(content: &[u8]) -> String {
        let mut hasher = GitBlobHasher::new(content.len() as u64);
        hasher.update(content);
        hasher.finish_hex()
    }

    /// Incremental RFC 3174 Git blob hasher avoiding whole-file copies in memory.
    struct GitBlobHasher {
        state: [u32; 5],
        block: [u8; 64],
        block_len: usize,
        total_len: u64,
    }

    impl GitBlobHasher {
        /// Initialize a hasher seeded with the Git `blob <content_len>\0` header.
        fn new(content_len: u64) -> Self {
            let mut hasher = Self {
                state: [
                    0x6745_2301u32,
                    0xEFCD_AB89u32,
                    0x98BA_DCFEu32,
                    0x1032_5476u32,
                    0xC3D2_E1F0u32,
                ],
                block: [0u8; 64],
                block_len: 0,
                total_len: 0,
            };
            let header = format!("blob {content_len}\0");
            hasher.update(header.as_bytes());
            hasher
        }

        /// Feed `bytes` into the rolling 64-byte compression buffer.
        ///
        /// Returns unit.
        fn update(&mut self, bytes: &[u8]) {
            self.total_len = self.total_len.wrapping_add(bytes.len() as u64);
            let mut offset = 0usize;
            while offset < bytes.len() {
                let take = (64 - self.block_len).min(bytes.len() - offset);
                self.block[self.block_len..self.block_len + take]
                    .copy_from_slice(&bytes[offset..offset + take]);
                self.block_len += take;
                offset += take;
                if self.block_len == 64 {
                    compress_git_object_block(&mut self.state, &self.block);
                    self.block_len = 0;
                }
            }
        }

        /// Pad the remaining bytes, flush final block(s), and produce the lowercase hex digest.
        ///
        /// Returns the 40-character lowercase hexadecimal Git blob object ID.
        fn finish_hex(mut self) -> String {
            let bit_len = self.total_len.wrapping_mul(8);
            self.block[self.block_len] = 0x80;
            self.block_len += 1;
            if self.block_len > 56 {
                self.block[self.block_len..64].fill(0);
                compress_git_object_block(&mut self.state, &self.block);
                self.block_len = 0;
            }
            self.block[self.block_len..56].fill(0);
            self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
            compress_git_object_block(&mut self.state, &self.block);
            format!(
                "{:08x}{:08x}{:08x}{:08x}{:08x}",
                self.state[0], self.state[1], self.state[2], self.state[3], self.state[4]
            )
        }
    }

    /// Run one 64-byte compression round on `state` using the 160-bit Git object digest schedule.
    ///
    /// `state` holds the five 32-bit accumulator words updated in place; `chunk` must be 64 bytes long.
    /// Returns unit.
    fn compress_git_object_block(state: &mut [u32; 5], chunk: &[u8]) {
        let mut words = [0u32; 80];
        for (slot, raw) in words.iter_mut().take(16).zip(chunk.chunks_exact(4)) {
            *slot = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *state;
        for (round, &word) in words.iter().enumerate() {
            let (mixed, constant) = match round {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(mixed)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
}
