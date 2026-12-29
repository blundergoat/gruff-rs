//! Limit findings to the changed code a developer or hook asked to check.
//!
//! Both `analyse` and `hook` accept `--changed-ranges 3-3,8-10` or a patch on stdin with `--diff -` without running Git.
//! With Git enabled, `analyse` filters by hunk or symbol. A Git comparison in `hook` selects whole files unless explicit ranges are supplied.

use super::*;

/// Choose how far a changed-code scan looks beyond a touched line.
///
/// Both scopes accept whole-file changes, findings without a line in a changed file, and spans that overlap added lines.
/// `Symbol` also keeps a finding when another line in its enclosing function changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum ChangedScope {
    Symbol,
    Hunk,
}

/// The patch determines which discovered files to scan and which findings to keep.
/// Explicit ranges apply to every selected file. Other modes narrow the file list before parsing.
/// A whole-file comparison skips the later hunk or symbol check.
pub(crate) struct ResolvedDiffFilter {
    pub(crate) patch: DiffPatchLineMap,
    pub(crate) scope: ChangedScope,
    pub(crate) explicit_ranges: bool,
    pub(crate) files_only: bool,
}

/// Resolve the selection in `options` relative to `project_root`, where Git runs with the requested paths.
/// Discovered `files` supply the targets for explicit ranges and help resolve ambiguous paths in a supplied patch.
/// Returns the filter, `Ok(None)` for an unfiltered scan, or an error explaining why the patch, Git command or ranges failed.
pub(crate) fn resolve_diff_filter(
    project_root: &Path,
    options: &AnalysisOptions,
    files: &[SourceFile],
) -> Result<Option<ResolvedDiffFilter>, String> {
    let Some(selection) = &options.diff else {
        return Ok(None);
    };
    let paths = &options.paths;
    let (patch, scope) = match selection {
        DiffSelection::Patch { path, scope } => {
            (parse_patch_selection(project_root, path)?, *scope)
        }
        DiffSelection::Git {
            mode,
            scope,
            explicit_ref,
        } => {
            let patch = if *explicit_ref {
                read_git_diff(project_root, paths, GitComparison::Ref(mode))?
            } else {
                git_diff_patch(project_root, mode, paths)?
            };
            (patch, *scope)
        }
        DiffSelection::GitFiles { mode, commit } => (
            hook_git_patch(project_root, paths, mode, commit.as_deref())?,
            ChangedScope::Symbol,
        ),
        DiffSelection::PriorFiles { files, .. } => (
            DiffPatchLineMap {
                whole_files: files.clone(),
                ..Default::default()
            },
            ChangedScope::Symbol,
        ),
        DiffSelection::ExplicitRanges { ranges, scope } => {
            (explicit_ranges_patch(ranges, files)?, *scope)
        }
    };
    Ok(Some(ResolvedDiffFilter {
        patch: name_linked_files_as_typed(project_root, options, files, patch)?,
        scope,
        explicit_ranges: matches!(selection, DiffSelection::ExplicitRanges { .. }),
        files_only: matches!(
            selection,
            DiffSelection::GitFiles { .. } | DiffSelection::PriorFiles { .. }
        ),
    }))
}

/// Read the unified diff a `--diff-patch` run filters by, from standard input when the path is `-`.
///
/// `project_root` anchors a relative `path`, and `path` is the patch file, or `-` for standard input.
/// Returns the patch text, or Err naming stdin or `path` when it cannot be read.
fn read_diff_patch(project_root: &Path, path: &Path) -> Result<String, String> {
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

/// Read `path` relative to `project_root` and resolve nested patch paths without running Git.
/// Returns the line map or an error for unreadable input, paths outside the project or an invalid patch.
/// Only stdin (`-`) accepts blank input. Other input needs a hunk or a Git metadata change.
fn parse_patch_selection(project_root: &Path, path: &Path) -> Result<DiffPatchLineMap, String> {
    let patch_text = read_diff_patch(project_root, path)?;
    // A clean `git diff` can produce an empty pipe, which selects no files.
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

/// Validate a parsed unified diff before root resolution, rejecting reversed patches, mnemonic prefixes, outside paths, or incomplete sections.
///
/// `path` names the input source for error messages, and `patch` holds the parsed diff flags and paths.
/// Returns `Ok(())` when `patch` is safe and complete, or `Err` explaining why it was refused.
fn validate_parsed_patch(path: &Path, patch: &DiffPatchLineMap) -> Result<(), String> {
    if patch.saw_reversed_prefix {
        return Err(
            "stdin patch is reversed; pipe git diff --src-prefix=a/ --dst-prefix=b/ without -R, or swap the two revisions"
                .to_string(),
        );
    }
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
/// An absent `diff_filter` leaves `discovery` untouched.
/// Returns unit.
pub(crate) fn apply_diff_file_selection(
    discovery: &mut DiscoveryResult,
    diff_filter: Option<&ResolvedDiffFilter>,
) {
    let Some(diff_filter) = diff_filter else {
        return;
    };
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

/// Choose files to export from `base_ref` under `project_root`. Changed Rust modules can have unchanged owners.
/// Each `.gitignore` above a selected file comes along, because discovery skips folders such as `build/` in a project that has none.
/// Returns the paths selected by `options` plus that context, or an error if Git cannot list the tree.
pub(crate) fn git_base_tree_paths(
    project_root: &Path,
    base_ref: &str,
    options: &AnalysisOptions,
) -> Result<Vec<String>, String> {
    // Git stores a link as text that names its target. Ask for the target's source instead.
    let linked = linked_operands(project_root, &options.paths);
    let operands = with_link_targets(project_root, &options.paths);
    let Some(DiffSelection::PriorFiles { files, .. }) = &options.diff else {
        let mut paths = list_git_tree_paths(project_root, base_ref, &operands)?;
        paths.retain(|path| !linked.iter().any(|(name, _)| name == path));
        return Ok(paths);
    };
    let mut files = files.clone();
    for (name, target) in linked {
        if files.remove(&name) {
            files.insert(normalize_report_path(&target.to_string_lossy()));
        }
    }
    // Conventional crate roots cannot inherit a test gate. A named module can, even if no parent changed.
    let needs_owners = files.iter().map(Path::new).any(|path| {
        path.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            && !path.ends_with("src/lib.rs")
            && !path.ends_with("src/main.rs")
    });
    let ignore_files: BTreeSet<_> = files
        .iter()
        .flat_map(|file| Path::new(file).ancestors().skip(1))
        .flat_map(|folder| [".gitignore", ".ignore"].map(|name| folder.join(name)))
        .collect();
    if !needs_owners {
        let sources = files.iter().map(PathBuf::from);
        let context: BTreeSet<_> = sources.chain(ignore_files).collect();
        return list_git_tree_files(project_root, base_ref, &context);
    }
    // Keep context within the original operands. PriorFiles still limits rule execution to the changed files.
    let mut paths = list_git_tree_paths(project_root, base_ref, &operands)?;
    paths.retain(|path| {
        let source = Path::new(path);
        files.contains(path)
            || source
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            || source.ends_with("Cargo.toml")
            || source.ends_with(".gitignore")
            || source.ends_with(".ignore")
    });
    paths.extend(list_git_tree_files(project_root, base_ref, &ignore_files)?);
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// Query the index at `project_root`. Returns whether it contains the exact Git-relative `name`, or a Git error.
pub(crate) fn git_tracks_file(project_root: &Path, name: &str) -> Result<bool, String> {
    let args = git_args_with_paths(&["ls-files", "-z"], &[PathBuf::from(name)]);
    Ok(git_output(project_root, &args)?
        .split('\0')
        .any(|tracked| tracked == name))
}

/// Read the content of every listed base-tree path in one `git cat-file --batch -Z` call.
///
/// `project_root` is the repository git runs in, and each of `base_paths` is queried at `base_ref` as a NUL-terminated `ref:./path` query.
/// The `./` keeps each path relative to the current folder, so a nested member crate resolves its own files.
/// When `follow_links` is true, Git resolves links inside the historical tree. Returns the batch output or a Git error.
pub(crate) fn git_cat_file_batch(
    project_root: &Path,
    base_ref: &str,
    base_paths: &[&str],
    follow_links: bool,
) -> Result<Vec<u8>, String> {
    let mut queries = Vec::new();
    for path in base_paths {
        queries.extend_from_slice(base_ref.as_bytes());
        queries.extend_from_slice(b":./");
        queries.extend_from_slice(path.as_bytes());
        queries.push(0);
    }
    let mut args = vec![
        "cat-file".to_string(),
        "--batch".to_string(),
        "-Z".to_string(),
    ];
    if follow_links {
        args.push("--follow-symlinks".to_string());
    }
    git_output_bytes_with_stdin(project_root, &args, &queries)
}

/// Windows allows 32,767 characters for a whole command. This limit on file names leaves room for Git's own arguments.
const MAX_GIT_FILE_ARGUMENT_BYTES: usize = 24_000;

/// List which of the exact `files` exist in the `base_ref` tree, relative to `project_root`.
/// A large change can name more files than a command line holds. In that case, list the whole tree and keep the matches.
/// Returns the paths found, or an error if Git cannot list the tree.
fn list_git_tree_files(
    project_root: &Path,
    base_ref: &str,
    files: &BTreeSet<PathBuf>,
) -> Result<Vec<String>, String> {
    // Each name also needs a separator and, if it contains a space on Windows, two quotes.
    let argument_bytes: usize = files.iter().map(|file| file.as_os_str().len() + 3).sum();
    if argument_bytes <= MAX_GIT_FILE_ARGUMENT_BYTES {
        let files: Vec<_> = files.iter().cloned().collect();
        return list_git_tree_paths(project_root, base_ref, &files);
    }
    let mut paths = list_git_tree_paths(project_root, base_ref, &[PathBuf::from(".")])?;
    paths.retain(|path| files.contains(Path::new(path)));
    Ok(paths)
}

/// List files under `paths` in the `base_ref` tree relative to `project_root`. Pass `.` for the whole tree, because an empty list matches nothing.
/// Git separates names with NUL bytes so non-ASCII names arrive unquoted.
/// Returns paths in Git order with blank entries dropped, or an error if the ref starts with a dash or Git fails.
fn list_git_tree_paths(
    project_root: &Path,
    base_ref: &str,
    paths: &[PathBuf],
) -> Result<Vec<String>, String> {
    if base_ref.starts_with('-') {
        return Err(format!(
            "invalid Git ref `{base_ref}`: refs cannot start with `-`"
        ));
    }
    let listed = git_output(
        project_root,
        &git_args_with_paths(
            &[
                "ls-tree",
                "-z",
                "-r",
                "--name-only",
                "--end-of-options",
                base_ref,
            ],
            paths,
        ),
    )?;
    Ok(listed
        .split('\0')
        .filter(|path| !path.trim().is_empty())
        .map(str::to_string)
        .collect())
}

/// Select the hook's `paths` under `project_root` against its pinned `commit`, or use `mode` directly for an index comparison.
/// Returns the Git patch or a lookup error. Working-tree mode also includes untracked files when the base is pinned.
fn hook_git_patch(
    project_root: &Path,
    paths: &[PathBuf],
    mode: &str,
    commit: Option<&str>,
) -> Result<DiffPatchLineMap, String> {
    match commit {
        Some(base) if mode == "staged" => {
            read_git_diff(project_root, paths, GitComparison::Staged(Some(base)))
        }
        Some(base) if mode == "working-tree" => {
            read_git_diff(project_root, paths, GitComparison::WorkingTree(base))
        }
        Some(base) => read_git_diff(project_root, paths, GitComparison::Ref(base)),
        None => git_diff_patch(project_root, mode, paths),
    }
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
    let comparison = match mode {
        "working-tree" => GitComparison::WorkingTree("HEAD"),
        "staged" => GitComparison::Staged(None),
        "unstaged" => GitComparison::Unstaged,
        base => GitComparison::Ref(base),
    };
    read_git_diff(project_root, paths, comparison)
}

/// Keep a caller-supplied ref distinct from mode names, even for a branch called staged.
#[derive(Clone, Copy)]
enum GitComparison<'a> {
    WorkingTree(&'a str),
    Ref(&'a str),
    Staged(Option<&'a str>),
    Unstaged,
}

/// Run the resolved `comparison` under `project_root` for the selected `paths`.
/// Returns changed regions or an error for a failed Git read or an inconsistent staged selection.
fn read_git_diff(
    project_root: &Path,
    paths: &[PathBuf],
    comparison: GitComparison<'_>,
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
    match comparison {
        GitComparison::Staged(base) => {
            diff_arguments.push("--cached");
            if let Some(commit) = base {
                diff_arguments.extend(["--end-of-options", commit]);
            }
        }
        GitComparison::Unstaged => {}
        GitComparison::WorkingTree(base) | GitComparison::Ref(base) => {
            if base.starts_with('-') {
                return Err(format!(
                    "invalid Git ref `{base}`: refs cannot start with `-`"
                ));
            }
            diff_arguments.push("--end-of-options");
            diff_arguments.push(base);
        }
    }
    let paths = &with_link_targets(project_root, paths);
    let patch = git_output(project_root, &git_args_with_paths(&diff_arguments, paths))?;
    let mut parsed = parse_unified_diff(&patch);
    // Analysis reads files from disk, so a staged file with later unstaged edits would be scanned on lines the staged ranges do not describe.
    // Refuse such files by name instead of reporting a falsely clean result.
    if let GitComparison::Staged(base) = comparison {
        refuse_unstaged_edits(project_root, paths, base)?;
    }
    for path in files_without_hunks(project_root, paths, comparison, &patch)? {
        parsed.whole_files.insert(path.clone());
        parsed.lines_by_file.entry(path).or_default();
    }
    Ok(parsed)
}

/// Find changed files under `paths` that `patch` cannot describe line by line, so the scan checks each one whole.
/// Git prints a merge conflict as a combined diff with `@@@` hunks, and a working-tree `comparison` omits untracked files.
/// Returns their report paths, or the error from running Git in `project_root`.
fn files_without_hunks(
    project_root: &Path,
    paths: &[PathBuf],
    comparison: GitComparison<'_>,
    patch: &str,
) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    let is_conflict =
        |line: &str| line.starts_with("diff --cc ") || line.starts_with("* Unmerged path ");
    if patch.lines().any(is_conflict) {
        files.extend(conflicted_files(project_root, paths)?);
    }
    if matches!(comparison, GitComparison::WorkingTree(_)) {
        let command = ["ls-files", "--others", "--exclude-standard", "-z"];
        files.extend(git_file_names(project_root, &command, paths)?);
    }
    Ok(files)
}

/// List the files under `paths` that have an unresolved merge conflict. Editing one does not resolve it; only `git add` or `git rm` does.
/// Returns their report paths in order, or the error from running Git in `project_root`.
fn conflicted_files(project_root: &Path, paths: &[PathBuf]) -> Result<Vec<String>, String> {
    let mut command = vec!["diff", "--relative", "--no-ext-diff"];
    command.extend(["--name-only", "--diff-filter=U", "-z"]);
    let mut files = git_file_names(project_root, &command, paths)?;
    files.sort();
    files.dedup();
    Ok(files)
}

/// Give each linked file that `options` names its target's changes in `patch`, because a scan reports it under the name the caller typed.
/// The target's own entry stays only if the discovered `files` include it. Otherwise the report would call it a file nobody checked.
/// `project_root` anchors the operands. Explicit ranges and an empty stdin patch need no names, so they pass through.
/// Returns the patch, or an error when an operand links to a target outside the project, whose changes no patch here can show.
fn name_linked_files_as_typed(
    project_root: &Path,
    options: &AnalysisOptions,
    files: &[SourceFile],
    mut patch: DiffPatchLineMap,
) -> Result<DiffPatchLineMap, String> {
    match &options.diff {
        Some(DiffSelection::Git { .. } | DiffSelection::GitFiles { .. }) => {}
        Some(DiffSelection::Patch { .. }) if !patch.changed_files().is_empty() => {}
        _ => return Ok(patch),
    }
    refuse_links_leaving_project(project_root, &options.paths, files)?;
    let linked = linked_operands(project_root, &options.paths);
    let targets: Vec<_> = linked
        .iter()
        .map(|(_, target)| normalize_report_path(&target.to_string_lossy()))
        .collect();
    for ((name, _), target) in linked.iter().zip(&targets) {
        if patch.whole_files.contains(target) {
            patch.whole_files.insert(name.clone());
        }
        if patch.introduced_files.contains(target) {
            patch.introduced_files.insert(name.clone());
        }
        if let Some(lines) = patch.lines_by_file.get(target).cloned() {
            patch.lines_by_file.insert(name.clone(), lines);
        }
    }
    // Two links can share one target, so remove it only after every link has its changes.
    for target in &targets {
        if !files.iter().any(|file| file.display_path == *target) {
            patch.whole_files.remove(target);
            patch.lines_by_file.remove(target);
        }
    }
    Ok(patch)
}

/// Refuse an operand in `paths` that is named inside `project_root` but links to a source file outside it.
/// Selecting nothing would pass a changed file that nobody checked. Discovered `files` show which operands the scan would read.
/// Returns `Ok(())`, or an error naming the first such operand and asking for its real path.
fn refuse_links_leaving_project(
    project_root: &Path,
    paths: &[PathBuf],
    files: &[SourceFile],
) -> Result<(), String> {
    let Ok(root) = project_root.canonicalize() else {
        return Ok(());
    };
    for path in paths {
        let operand = absolutize(project_root, path);
        let named_inside =
            crate::diff::is_relative_scan_path(&display_path(project_root, &operand));
        // An ignored or unsupported file is never scanned, so it leaves no gap.
        let scanned = files.iter().any(|file| file.absolute_path == operand);
        if named_inside
            && scanned
            && operand
                .canonicalize()
                .is_ok_and(|real| !real.starts_with(&root))
        {
            return Err(format!(
                "{} links outside the project, so its changes cannot be read; pass its real path",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Add the target of each linked operand to `paths`. Git matches names below `project_root` and never follows links.
/// Returns the operands followed by those targets.
pub(crate) fn with_link_targets(project_root: &Path, paths: &[PathBuf]) -> Vec<PathBuf> {
    let linked = linked_operands(project_root, paths).into_iter();
    let targets = linked.map(|(_, target)| target);
    paths.iter().cloned().chain(targets).collect()
}

/// Find the operands in `paths` that reach a file or directory inside `project_root` through a link.
/// Returns each operand's report name with its target relative to the root.
pub(crate) fn linked_operands(project_root: &Path, paths: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let Ok(root) = project_root.canonicalize() else {
        return Vec::new();
    };
    paths
        .iter()
        .filter_map(|path| {
            let operand = absolutize(project_root, path);
            let real = operand.canonicalize().ok()?;
            let target = real.strip_prefix(&root).ok()?;
            let name = display_path(project_root, &operand);
            // Git already resolves `..`, and such a name must never place a file outside an exported tree.
            if target == Path::new(&name) || !crate::diff::is_relative_scan_path(&name) {
                return None;
            }
            // Git rejects an empty path, so a link to the root itself becomes a dot.
            let is_root = target.as_os_str().is_empty();
            Some((name, if is_root { ".".into() } else { target.into() }))
        })
        .collect()
}

/// Refuse a staged diff when a merge conflict remains, or when a file staged against the same optional `base` also differs on disk.
/// The index holds two or three versions of a conflicted file, so there is no staged version to check.
/// An unstaged edit to a file that is not staged blocks nothing.
///
/// `project_root` is the repository Git runs in, and `paths` scopes both name lists to the requested operands.
/// Returns `Ok(())` when no staged file has a merge conflict or unstaged edits.
/// An `Err` carries Git's failure, or names each conflicted file, or each staged file that also has unstaged edits.
/// Returns unit on success.
fn refuse_unstaged_edits(
    project_root: &Path,
    paths: &[PathBuf],
    base: Option<&str>,
) -> Result<(), String> {
    let conflicted = conflicted_files(project_root, paths)?;
    if !conflicted.is_empty() {
        return Err(format!(
            "staged changes cannot be checked while merge conflicts remain in {}; resolve and stage them, or use --diff unstaged",
            conflicted.join(", ")
        ));
    }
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
    if let Some(commit) = base {
        arguments.extend(["--end-of-options", commit]);
    }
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

/// Prepare Git with the comparison `args`. A name like `:notes.rs` must select the same literal file in the working tree and the base.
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
        .arg("--literal-pathspecs")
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

/// Resolve `revision` to one unambiguous Git commit ID under `project_root`.
/// Returns the trimmed commit hash, or an error string when the ref is missing, non-commit, or ambiguous.
pub(crate) fn git_resolve_unambiguous_commit(
    project_root: &Path,
    revision: &str,
) -> Result<String, String> {
    let args = [
        "-c".to_string(),
        "core.warnAmbiguousRefs=true".to_string(),
        "rev-parse".to_string(),
        "--verify".to_string(),
        "--end-of-options".to_string(),
        format!("{revision}^{{commit}}"),
    ];
    let output = git_command(project_root, &args)
        .output()
        .map_err(|error| format!("unable to execute git rev-parse: {error}"))?;
    let stdout = git_stdout_or_error(output.clone())?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.to_ascii_lowercase().contains("ambiguous") {
        return Err("ambiguous size comparison ref".into());
    }
    Ok(String::from_utf8_lossy(&stdout).trim().to_owned())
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
    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "unable to open git stdin".to_string())?;
    // `git cat-file --batch` can fill its output pipe before it finishes reading the query, so the two pipes must drain concurrently.
    let stdin_payload = stdin.to_vec();
    let stdin_writer = std::thread::spawn(move || child_stdin.write_all(&stdin_payload));
    let output = child
        .wait_with_output()
        .map_err(|error| format!("unable to read git output: {error}"))?;
    // If Git rejects the query and closes its input early, return Git's stderr even when the writer also encounters a broken pipe.
    let _ = stdin_writer.join();
    git_stdout_or_error(output)
}

/// Returns the raw stdout from `output` on success. An empty result can mean that no paths matched.
/// On failure, returns Git's trimmed stderr with invalid UTF-8 replaced. Empty stderr leaves the error message empty.
fn git_stdout_or_error(output: std::process::Output) -> Result<Vec<u8>, String> {
    // A missing ref or unreadable object can also leave stdout empty, so Git's exit status decides whether the scan can continue.
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(output.stdout)
}

/// List the files a Git `command` prints under `paths`, for changes that a diff leaves out or cannot show line by line.
/// `command` must separate names with NUL bytes.
/// Returns normalised report paths or the error from running Git in `project_root`.
fn git_file_names(
    project_root: &Path,
    command: &[&str],
    paths: &[PathBuf],
) -> Result<Vec<String>, String> {
    let output = git_output(project_root, &git_args_with_paths(command, paths))?;
    // NUL separation keeps Git from quoting non-ASCII names and embedded newlines.
    Ok(output
        .split_terminator('\0')
        .map(normalize_report_path)
        .filter(|path| !path.is_empty())
        .collect())
}

/// Returns true if `finding` matches `patch` in `changed_files` or `scope` extends the match to its enclosing function.
/// Symbol scope uses `function_blocks_by_file` to find that function when the finding has a line.
/// For example, an edit in the body can keep a finding on the function signature visible.
pub(crate) fn patch_intersects_finding_with_scope(
    finding: &Finding,
    patch: &DiffPatchLineMap,
    changed_files: &BTreeSet<String>,
    function_blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>,
    scope: ChangedScope,
) -> bool {
    if patch_intersects_finding(finding, patch, changed_files) {
        return true;
    }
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
            // A finding can name a symbol differently from the parser, so use the smallest block containing its line as a fallback.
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

/// Map patch paths to a nested project without running Git.
/// For example, `lib.rs` can exist in both the repository root and the member where the scan started.
/// The patch's blob IDs can identify which file was edited even when both names match.
pub(crate) mod nested_patch_root {
    use super::*;

    /// Rebase the changed paths in `patch` relative to `project_root`, using the files on disk to choose a base.
    /// If no enclosing `.git` entry is found, leave the paths as supplied. Returns unit.
    pub(super) fn resolve_nested_git_patch(project_root: &Path, patch: &mut DiffPatchLineMap) {
        let canonical_project = project_root
            .canonicalize()
            .unwrap_or_else(|_| project_root.to_path_buf());
        // A caller can start outside the scanned repository, so look for its root from the project directory.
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

    /// Compare every destination in `patch` with the files on disk, including files this scan will not check.
    /// All paths in one patch start from the same folder, so an unscanned `LICENSE` is evidence for the sources beside it.
    /// Returns true when `launch_base` has more matching blobs than `repo_root`, or more readable files if neither has a match.
    /// Equal positive match counts favour the repository root even if more files exist in the launch directory.
    fn patch_prefers_launch_base(
        patch: &DiffPatchLineMap,
        launch_base: &Path,
        repo_root: &Path,
    ) -> bool {
        let candidate = |base: &Path, rel: &str| open_regular_file(base, Path::new(rel));
        let destinations = patch.changed_files();
        // With no local candidate, repository-relative paths win without reading any file contents.
        if !destinations
            .iter()
            .any(|rel| candidate(launch_base, rel).is_some())
        {
            return false;
        }
        let (mut launch_matches, mut root_matches) = (0, 0);
        let (mut launch_file_count, mut root_file_count) = (0, 0);
        for rel in destinations {
            let launch = candidate(launch_base, &rel);
            let root = candidate(repo_root, &rel);
            launch_file_count += usize::from(launch.is_some());
            root_file_count += usize::from(root.is_some());
            let Some(prefix) = patch.blob_hashes.get(&rel) else {
                continue;
            };
            let (below, at_root) = matching_patch_copies(launch, root, prefix);
            launch_matches += usize::from(below);
            root_matches += usize::from(at_root);
        }
        launch_matches > root_matches
            || (launch_matches == 0 && root_matches == 0 && launch_file_count > root_file_count)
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
        patch.introduced_files = std::mem::take(&mut patch.introduced_files)
            .iter()
            .filter_map(|rel| map_relative_to_project(chosen_base, project_root, rel))
            .collect();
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

    /// Open the validated path `rel` under `base`, resolving each component from the previous directory without following links.
    /// Returns a regular file or None. Missing, linked and unreadable paths contribute nothing to the choice of patch root.
    #[cfg(unix)]
    fn open_regular_file(base: &Path, rel: &Path) -> Option<fs::File> {
        use rustix::fs::{open, openat, statat, AtFlags, FileType, Mode, OFlags};

        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let directory = flags | OFlags::DIRECTORY;
        let mut parent = open(base, directory, Mode::empty()).ok()?;
        for part in rel.parent()?.iter() {
            parent = openat(&parent, part, directory, Mode::empty()).ok()?;
        }
        let leaf = rel.file_name()?;
        let info = statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW).ok()?;
        if !FileType::from_raw_mode(info.st_mode).is_file() {
            return None;
        }
        // A replacement between stat and open must neither block this scan nor redirect the read.
        let descriptor = openat(
            &parent,
            leaf,
            flags | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        )
        .ok()?;
        let file = fs::File::from(descriptor);
        file.metadata().ok()?.is_file().then_some(file)
    }

    /// Returns the regular file at validated `rel` under canonical `base`, or None if a path check or the read-only open fails.
    /// A linked or redirected path must not count as another copy when choosing the patch root.
    #[cfg(not(unix))]
    fn open_regular_file(base: &Path, rel: &Path) -> Option<fs::File> {
        let mut path = base.to_path_buf();
        for part in rel {
            path.push(part);
            if path.symlink_metadata().ok()?.is_symlink() {
                return None;
            }
        }
        if !path.is_file() || path.canonicalize().ok()? != path {
            return None;
        }
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        let file = options.open(&path).ok()?;
        file.metadata().ok()?.is_file().then_some(file)
    }

    /// Returns which copies of a destination match `prefix` under `launch` and `root`. Exact matches take precedence.
    /// Without Git, two possible CRLF conversions cannot distinguish the copies. Leave the decision to the other destinations.
    fn matching_patch_copies(
        mut launch: Option<fs::File>,
        mut root: Option<fs::File>,
        prefix: &str,
    ) -> (bool, bool) {
        let mut matches = |normalize| {
            let check = |file: &mut fs::File| file_matches_git_blob(file, prefix, normalize);
            (
                launch.as_mut().is_some_and(check),
                root.as_mut().is_some_and(check),
            )
        };
        let exact = matches(false);
        if exact != (false, false) {
            return exact;
        }
        match matches(true) {
            (true, true) => (false, false),
            inferred => inferred,
        }
    }

    /// Return whether the opened file matches expected_prefix without running Git or any checkout filters.
    /// With normalize set, retry text with LF endings. Git includes the converted byte length in its blob header.
    fn file_matches_git_blob(file: &mut fs::File, expected_prefix: &str, normalize: bool) -> bool {
        use std::io::Seek;
        let Ok(meta) = file.metadata() else {
            return false;
        };
        let mut len = meta.len();
        // Bound each pass even if the file grows during the scan. One extra byte exposes growth in the raw digest.
        let limit = len.saturating_add(1);
        if normalize {
            if file.rewind().is_err() {
                return false;
            }
            let Some(converted) = read_blob_chunks(file.take(limit), true, |_| {}) else {
                return false;
            };
            if converted >= len || file.rewind().is_err() {
                return false;
            }
            len = converted;
        }
        git_blob_hex_digests(file.take(limit), len, normalize).is_some_and(|digests| {
            digests
                .iter()
                .any(|digest| digest.starts_with(expected_prefix))
        })
    }

    /// Stream file to consume in bounded chunks. With normalize set, collapse CRLF pairs and preserve lone carriage returns.
    /// Returns the byte count or None for a read error or an attempt to normalize binary data.
    fn read_blob_chunks(
        mut file: impl Read,
        normalize: bool,
        mut consume: impl FnMut(&[u8]),
    ) -> Option<u64> {
        let mut buf = [0u8; 8192];
        let mut pending = 0;
        let mut total = 0;
        loop {
            let n = file.read(&mut buf[pending..]).ok()?;
            let end = pending + n;
            if end == 0 {
                return Some(total);
            }
            if !normalize {
                consume(&buf[..end]);
                total += end as u64;
                continue;
            }
            if buf[..end].contains(&0) {
                return None;
            }
            // A CR at the end of a block may pair with the first byte of the next block.
            pending = usize::from(n > 0 && buf[end - 1] == b'\r');
            let mut len = 0;
            for index in 0..end - pending {
                if buf[index] != b'\r' || buf[..end].get(index + 1) != Some(&b'\n') {
                    buf[len] = buf[index];
                    len += 1;
                }
            }
            consume(&buf[..len]);
            total += len as u64;
            buf[0] = b'\r';
        }
    }

    /// Stream `content` once for both Git object formats, folding CRLF to LF when `normalize` is set.
    /// Returns SHA-1 and SHA-256 names, or None on a read error or a change in length from `expected_len`.
    pub(crate) fn git_blob_hex_digests(
        content: impl Read,
        expected_len: u64,
        normalize: bool,
    ) -> Option<[String; 2]> {
        let header = format!("blob {expected_len}\0");
        let mut sha1 = sha1::Sha1::new_with_prefix(&header);
        let mut sha256 = Sha256::new_with_prefix(&header);
        let length = read_blob_chunks(content, normalize, |bytes| {
            sha1.update(bytes);
            sha256.update(bytes);
        })?;
        (length == expected_len).then(|| {
            [
                crate::report_identity::lower_hex(&sha1.finalize()),
                crate::report_identity::lower_hex(&sha256.finalize()),
            ]
        })
    }
}
