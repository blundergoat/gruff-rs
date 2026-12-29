//! Changed-region regressions for `--changed-ranges` and staged Git diffs.
//!
//! A user reaches this code by narrowing a run to changed lines; the run then reports only findings in that region.
//!
//! - Symbol and hunk scope run through the real range parser and function-block extraction.
//! - The JSON suppressed count covers every finding left out, and `--no-baseline` re-surfaces baselined findings.
//! - A staged diff is refused when a staged file also has unstaged edits.

use super::*;

/// Two undocumented public functions for the changed-region trio tests below.
///
/// - `alpha` occupies lines 1-7; a blank line 8 precedes `beta` on lines 9-15.
/// - Each draws one `docs.missing-public-doc` finding anchored at its function-block start.
/// - That start is line 1 for `alpha` and line 8 for `beta`, because the block start absorbs the leading blank line.
/// - Running them through `--changed-ranges` drives the real range parse and AST block extraction, not hand-built blocks.
const UNDOCUMENTED_FUNCTIONS_FIXTURE: &str = "\
pub fn alpha(seed: u32) -> u32 {
    let mut total = 0;
    for value in 0..seed {
        total += value;
    }
    total
}

pub fn beta(seed: u32) -> u32 {
    let mut total = 1;
    for value in 1..seed {
        total *= value;
    }
    total
}
";

/// Create a temporary project holding a README and a `sample.rs` written from `UNDOCUMENTED_FUNCTIONS_FIXTURE`.
///
/// Returns the `TempDir` guard, which deletes the project when dropped; it panics if the directory or either file cannot be written.
fn undocumented_functions_project() -> tempfile::TempDir {
    let dir = tempdir().expect("tempdir");
    fs::write(dir.path().join("README.md"), "# Fixture\n").expect("readme write");
    fs::write(dir.path().join("sample.rs"), UNDOCUMENTED_FUNCTIONS_FIXTURE).expect("fixture write");
    dir
}

/// Build analysis options that scan only `sample.rs` with config and baseline loading turned off.
///
/// Returns those options over `default_test_options`, the full-file run that changed-region results are compared against.
fn full_file_options() -> AnalysisOptions {
    AnalysisOptions {
        paths: vec![PathBuf::from("sample.rs")],
        no_config: true,
        no_baseline: true,
        ..default_test_options()
    }
}

/// Build the full-file options with an explicit changed-range diff selection, so the run reports only the changed region.
///
/// `ranges` is the range text, such as `4-4`, and `scope` chooses whether a change keeps only its hunk or widens to the enclosing symbol.
/// Returns `full_file_options` with `diff` set to `DiffSelection::ExplicitRanges` holding those two values.
fn changed_region_options(ranges: &str, scope: ChangedScope) -> AnalysisOptions {
    AnalysisOptions {
        diff: Some(DiffSelection::ExplicitRanges {
            ranges: ranges.to_string(),
            scope,
        }),
        ..full_file_options()
    }
}

// End-to-end symbol-scope widening through the live `--changed-ranges` path.
//
// A line strictly inside `alpha`'s body (line 4) must keep `alpha`'s signature-anchored finding and suppress everything outside the symbol.
// The same line under hunk scope keeps nothing, because no finding sits on line 4.
// The suppressed count must account for every finding outside the kept set, pinning `in_region + suppressedCount == full_file_count`.
#[test]
pub(crate) fn changed_ranges_symbol_scope_widens_to_enclosing_function() {
    let _guard = analysis_lock();
    let project = undocumented_functions_project();

    let full = run_project_analysis(project.path(), full_file_options())
        .expect("full-file analysis succeeds");
    let total = full.findings.len();
    assert!(
        ["alpha", "beta"].iter().all(|name| {
            full.findings.iter().any(|finding| {
                finding.rule_id == "docs.missing-public-doc"
                    && finding.symbol.as_deref() == Some(name)
            })
        }),
        "fixture must yield a missing-public-doc finding for both functions; got {:?}",
        full.findings
            .iter()
            .map(|finding| (&finding.rule_id, &finding.symbol))
            .collect::<Vec<_>>()
    );

    let symbol = run_project_analysis(
        project.path(),
        changed_region_options("4-4", ChangedScope::Symbol),
    )
    .expect("symbol-scope analysis succeeds");
    assert!(
        symbol
            .findings
            .iter()
            .any(|finding| finding.symbol.as_deref() == Some("alpha")),
        "symbol scope must keep alpha's signature finding for a body-only change"
    );
    assert!(
        !symbol
            .findings
            .iter()
            .any(|finding| finding.symbol.as_deref() == Some("beta")),
        "beta is outside the changed symbol and must be suppressed"
    );
    assert!(
        symbol.findings.len() < total,
        "something outside alpha must be suppressed"
    );
    assert_eq!(
        symbol.suppressed_count,
        Some(total - symbol.findings.len()),
        "suppressed_count must account for every finding outside the changed symbol"
    );

    let hunk = run_project_analysis(
        project.path(),
        changed_region_options("4-4", ChangedScope::Hunk),
    )
    .expect("hunk-scope analysis succeeds");
    assert!(
        hunk.findings.is_empty(),
        "hunk scope must not keep findings off the changed line; got {:?}",
        hunk.findings
            .iter()
            .map(|finding| (&finding.rule_id, finding.line))
            .collect::<Vec<_>>()
    );
    assert_eq!(hunk.suppressed_count, Some(total));
}

/// A required trait method has no body, so its parameter-count finding spans the signature instead.
///
/// Changing only a parameter line, line 5 here, keeps the finding under both scopes; a change outside the signature drops it.
#[test]
pub(crate) fn changed_ranges_keep_a_required_trait_method_when_a_parameter_line_changes() {
    let _guard = analysis_lock();
    let project = tempdir().expect("tempdir");
    fs::write(project.path().join("README.md"), "# Fixture\n").expect("readme write");
    fs::write(
        project.path().join("sample.rs"),
        "/// Draws shapes.\npub trait Surface {\n    /// Draws one shape.\n    fn draw(\n        &self,\n        a: u8,\n        b: u8,\n        c: u8,\n        d: u8,\n        e: u8,\n        f: u8,\n        g: u8,\n        h: u8,\n    );\n}\n\n/// Unrelated code below the trait.\npub fn other() {}\n",
    )
    .expect("fixture write");
    let parameter_findings = |ranges: &str, scope: ChangedScope| {
        run_project_analysis(project.path(), changed_region_options(ranges, scope))
            .expect("changed-range analysis succeeds")
            .findings
            .into_iter()
            .filter(|finding| finding.rule_id == "size.parameter-count")
            .map(|finding| (finding.line, finding.end_line))
            .collect::<Vec<_>>()
    };

    for scope in [ChangedScope::Symbol, ChangedScope::Hunk] {
        assert_eq!(
            parameter_findings("9-9", scope),
            vec![(Some(4), Some(14))],
            "a changed parameter line must keep the signature's finding"
        );
        assert_eq!(
            parameter_findings("18-18", scope),
            Vec::new(),
            "a change outside the signature must not keep it"
        );
    }
}

/// A documentation finding stands on the line of the method's name, and symbol scope keeps it for a change elsewhere in that method.
#[test]
pub(crate) fn changed_ranges_symbol_scope_covers_the_methods_of_a_trait() {
    let _guard = analysis_lock();
    let project = tempdir().expect("tempdir");
    fs::write(project.path().join("README.md"), "# Fixture\n").expect("readme write");
    fs::write(
        project.path().join("sample.rs"),
        "/// Draws shapes.\npub trait Surface {\n    /// Draws one shape.\n    fn draw(\n        &self,\n        size: u8,\n    );\n\n    /// Draws every shape.\n    fn draw_all(&self, size: u8);\n}\n",
    )
    .expect("fixture write");
    let report = run_project_analysis(
        project.path(),
        changed_region_options("6-6", ChangedScope::Symbol),
    )
    .expect("symbol-scope analysis succeeds");

    let lines: Vec<Option<usize>> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "docs.missing-param-doc")
        .map(|finding| finding.line)
        .collect();
    assert_eq!(lines, vec![Some(4)], "only the changed method reports");
}

// `--no-baseline` must override an applied baseline in changed-region mode.
//
// The agent hook always passes `--no-baseline`, so a stray baseline, explicit or the default `gruff-baseline.json`, never hides findings.
// With the baseline applied, the in-region finding is matched and removed before the region filter; with `--no-baseline` it re-surfaces.
#[test]
pub(crate) fn no_baseline_resurfaces_baselined_findings_in_changed_region() {
    let _guard = analysis_lock();
    let project = undocumented_functions_project();

    run_project_analysis(
        project.path(),
        AnalysisOptions {
            generate_baseline: Some(PathBuf::from("baseline.json")),
            ..full_file_options()
        },
    )
    .expect("baseline generation succeeds");

    let with_baseline = run_project_analysis(
        project.path(),
        AnalysisOptions {
            baseline: Some(PathBuf::from("baseline.json")),
            no_baseline: false,
            ..changed_region_options("4-4", ChangedScope::Symbol)
        },
    )
    .expect("baseline-applied analysis succeeds");
    assert!(
        !with_baseline
            .findings
            .iter()
            .any(|finding| finding.symbol.as_deref() == Some("alpha")),
        "an applied baseline must suppress alpha even inside the changed region"
    );
    assert!(
        with_baseline
            .baseline
            .as_ref()
            .is_some_and(|baseline| baseline.suppressed >= 1),
        "baseline report must record the suppression"
    );

    let no_baseline = run_project_analysis(
        project.path(),
        AnalysisOptions {
            baseline: Some(PathBuf::from("baseline.json")),
            no_baseline: true,
            ..changed_region_options("4-4", ChangedScope::Symbol)
        },
    )
    .expect("no-baseline analysis succeeds");
    assert!(
        no_baseline.baseline.is_none(),
        "--no-baseline must leave report.baseline None even with --baseline set"
    );
    assert!(
        no_baseline.findings.iter().any(|finding| {
            finding.rule_id == "docs.missing-public-doc"
                && finding.symbol.as_deref() == Some("alpha")
        }),
        "--no-baseline must re-surface the baselined finding inside the changed region"
    );
}

// A scoped v3 report publishes the out-of-region total as
// `summary.suppressedFindings`. Pin both the serialized field and the scoping so
// a refactor cannot silently drop the count or leak an out-of-region finding. A
// full-tree run must omit the optional field entirely.
#[test]
pub(crate) fn changed_region_json_carries_suppressed_finding_count_and_scopes_findings() {
    let _guard = analysis_lock();
    let project = undocumented_functions_project();

    let full = run_project_analysis(project.path(), full_file_options())
        .expect("full-file analysis succeeds");
    let full_json = render_report(&full, OutputFormat::Json);
    let full_value: serde_json::Value =
        serde_json::from_str(&full_json).expect("full-tree JSON parses");
    assert!(full_value["summary"].get("suppressedFindings").is_none());

    let scoped = run_project_analysis(
        project.path(),
        changed_region_options("4-4", ChangedScope::Symbol),
    )
    .expect("changed-region analysis succeeds");
    let expected_suppressed = scoped
        .suppressed_count
        .expect("a diff run must set suppressed_count");
    assert!(
        expected_suppressed >= 1,
        "at least beta must be suppressed outside the changed symbol"
    );

    let rendered = render_report(&scoped, OutputFormat::Json);
    let value: serde_json::Value = serde_json::from_str(&rendered).expect("scoped JSON parses");
    assert_eq!(
        value["summary"]["suppressedFindings"].as_u64(),
        Some(expected_suppressed as u64),
        "summary.suppressedFindings must equal the out-of-region total"
    );
    assert_eq!(
        value["diff"]["filteredFindings"].as_u64(),
        Some(expected_suppressed as u64)
    );
    let findings = value["findings"].as_array().expect("findings array");
    assert!(
        findings.iter().any(|finding| finding["symbol"] == "alpha"),
        "scoped JSON must keep the in-region (alpha) finding"
    );
    assert!(
        findings.iter().all(|finding| finding["symbol"] != "beta"),
        "scoped JSON must exclude the out-of-region (beta) finding"
    );
}

/// A staged file edited again on disk is refused by name, because analysis would read lines the staged diff does not describe.
#[test]
pub(crate) fn staged_diff_refuses_a_staged_file_with_unstaged_edits() {
    let dir = tempdir().expect("tempdir");
    stage_lib_change(dir.path());
    fs::write(
        dir.path().join("src/lib.rs"),
        "// unstaged\npub fn value() -> i32 { 2 }\n",
    )
    .expect("unstaged write");

    let error = crate::changed_region::git_diff_patch(dir.path(), "staged", &[])
        .expect_err("staged diff refuses the overlap");

    assert!(
        error.contains("because src/lib.rs also has unstaged edits"),
        "{error}"
    );
}

/// A file resolved by hand stays conflicted until `git add`, even when its text equals one side of the merge.
/// An unstaged diff checks that file whole, and a staged diff refuses it by name.
#[test]
fn conflicted_file_is_checked_whole_or_refused_by_name() {
    let dir = tempdir().expect("tempdir");
    let lib = dir.path().join("src/lib.rs");
    stage_lib_change(dir.path());
    super::hook::git(dir.path(), &["commit", "-m", "ours"]);
    super::hook::git(dir.path(), &["checkout", "-b", "theirs", "HEAD~1"]);
    fs::write(&lib, "pub fn value() -> i32 { 3 }\n").expect("theirs write");
    super::hook::git(dir.path(), &["commit", "-am", "theirs"]);
    let merge = ["merge", "@{-1}"].map(String::from);
    crate::changed_region::git_output(dir.path(), &merge).expect_err("the merge conflicts");

    for resolved in [
        "pub fn value() -> i32 { 3 }\n",
        "pub fn value() -> i32 { 5 }\n",
    ] {
        fs::write(&lib, resolved).expect("resolved write");
        let unstaged = crate::changed_region::git_diff_patch(dir.path(), "unstaged", &[])
            .expect("unstaged diff");
        assert!(unstaged.whole_files.contains("src/lib.rs"), "{unstaged:?}");
        let error = crate::changed_region::git_diff_patch(dir.path(), "staged", &[])
            .expect_err("staged diff refuses the conflict");
        assert!(
            error.contains("while merge conflicts remain in src/lib.rs;"),
            "{error}"
        );
    }
}

#[test]
fn partial_staged_rename_checks_destination_within_scope() {
    let dir = tempdir().expect("tempdir");
    stage_lib_change(dir.path());
    super::hook::git(dir.path(), &["mv", "src/other.rs", "src/new.rs"]);
    fs::write(dir.path().join("src/new.rs"), "pub fn edited() {}\n").expect("edit");
    let diff = crate::changed_region::git_diff_patch;
    assert!(diff(dir.path(), "staged", &[PathBuf::from("src/lib.rs")]).is_ok());
    assert!(diff(dir.path(), "staged", &[])
        .expect_err("overlap")
        .contains("src/new.rs"));
}

/// Pinning HEAD must preserve the index selection and its overlap check.
#[test]
fn pinned_staged_hook_checks_only_the_index() {
    let dir = tempdir().expect("tempdir");
    stage_lib_change(dir.path());
    let selection = |base: &str| {
        let options = AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            diff: Some(DiffSelection::GitFiles {
                mode: "staged".into(),
                commit: Some(base.into()),
            }),
            ..full_file_options()
        };
        crate::changed_region::resolve_diff_filter(dir.path(), &options, &[])
    };
    fs::write(dir.path().join("src/other.rs"), "fn other() {}\n").unwrap();
    let filter = selection("HEAD").unwrap().unwrap();
    assert_eq!(
        filter.patch.changed_files(),
        std::collections::BTreeSet::from(["src/lib.rs".to_string()])
    );
    fs::write(dir.path().join("src/lib.rs"), "fn later() {}\n").unwrap();
    assert!(selection("HEAD")
        .err()
        .unwrap()
        .contains("src/lib.rs also has unstaged edits"));

    // The index tree differs from HEAD. Neither Git call may fall back to HEAD when given that tree.
    let tree = crate::changed_region::git_output(dir.path(), &["write-tree".into()]).unwrap();
    let identical = selection(tree.trim()).unwrap().unwrap();
    assert!(identical.patch.changed_files().is_empty());
}

/// An unstaged edit to a file that is not staged leaves the staged diff usable.
#[test]
pub(crate) fn staged_diff_allows_an_unstaged_edit_in_another_file() {
    let dir = tempdir().expect("tempdir");
    stage_lib_change(dir.path());
    fs::write(
        dir.path().join("src/other.rs"),
        "// unstaged\npub fn other() {}\n",
    )
    .expect("unstaged write");

    let patch = crate::changed_region::git_diff_patch(dir.path(), "staged", &[])
        .expect("staged diff succeeds");

    assert_eq!(
        patch.changed_files(),
        std::collections::BTreeSet::from(["src/lib.rs".to_string()])
    );
}

/// Commits `src/lib.rs` and `src/other.rs` in a new repository at `root`, then stages a one-line change to `src/lib.rs`.
///
/// Returns nothing; the repository is left with that change staged and `src/other.rs` unchanged.
/// Panics when a write or Git command fails.
fn stage_lib_change(root: &Path) {
    fs::create_dir_all(root.join("src")).expect("src dir");
    fs::write(root.join("src/lib.rs"), "pub fn value() -> i32 { 1 }\n").expect("lib write");
    fs::write(root.join("src/other.rs"), "pub fn other() {}\n").expect("other write");
    super::hook::init_git_repo(root);
    super::hook::git(root, &["add", "."]);
    super::hook::git(root, &["commit", "-m", "initial"]);
    fs::write(root.join("src/lib.rs"), "pub fn value() -> i32 { 2 }\n").expect("lib write");
    super::hook::git(root, &["add", "src/lib.rs"]);
}
