//! Exercise the saves that must leave an existing `gruff-baseline.json` alone, through the built `gruff-rs` binary.
//!
//! The file holds findings a team has reviewed. Saving a partial scan, or saving over another tool's file, would lose
//! those reviews without a warning.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

/// Run `gruff-rs analyse` on the project in `cwd` with `arguments` split on single spaces.
/// Returns the exit status and captured stdout and stderr.
fn analyse(cwd: &Path, arguments: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gruff-rs"))
        .current_dir(cwd)
        .args(["--no-interaction", "analyse", "--no-config"])
        .args(arguments.split(' '))
        .output()
        .expect("run gruff-rs")
}

/// Returns the bytes of the baseline at the shared default name in `root`.
fn baseline(root: &Path) -> Vec<u8> {
    fs::read(root.join("gruff-baseline.json")).expect("baseline")
}

/// A changed-line run holds only part of the findings, so saving it would drop every review outside the change.
#[test]
fn changed_line_runs_cannot_replace_a_baseline() {
    let project = tempdir().expect("project");
    let root = project.path();
    fs::write(root.join("lib.rs"), "pub fn probe() {}\n").expect("source");
    let saved = analyse(root, ". --fail-on none --generate-baseline");
    assert!(saved.status.success(), "{saved:?}");
    let reviewed = baseline(root);
    for selector in [
        "--diff -",
        "--diff-patch -",
        "--changed-ranges 1-1",
        "--diff-git-unsafe --since HEAD",
        "--diff-git-unsafe --diff-base HEAD",
    ] {
        let refused = analyse(
            root,
            &format!("lib.rs --force {selector} --generate-baseline"),
        );
        assert_eq!(refused.status.code(), Some(2), "{selector}: {refused:?}");
        let message = String::from_utf8_lossy(&refused.stderr);
        assert!(message.contains("--generate-baseline"), "{message}");
        assert!(message.contains("cannot be used with"), "{message}");
        assert_eq!(baseline(root), reviewed, "{selector}");
    }
}

/// A reviewed file that stops parsing makes the scan invalid, so its accepted findings must stay in the baseline.
#[test]
fn an_invalid_scan_leaves_the_baseline_unchanged() {
    let project = tempdir().expect("project");
    let root = project.path();
    fs::write(root.join("kept.rs"), "pub fn kept() {}\n").expect("source");
    fs::write(root.join("edited.rs"), "pub fn edited() {}\n").expect("source");
    let saved = analyse(root, ". --fail-on none --generate-baseline");
    assert!(saved.status.success(), "{saved:?}");
    let reviewed = baseline(root);
    fs::write(root.join("edited.rs"), "pub fn edited( {\n").expect("half-finished edit");
    let failed = analyse(root, ". --generate-baseline");
    assert_eq!(failed.status.code(), Some(2), "{failed:?}");
    assert_eq!(baseline(root), reviewed);
}

/// Every port uses the same default name, so another tool's reviews need `--force` before they can be replaced.
#[test]
fn another_tools_baseline_needs_force() {
    let project = tempdir().expect("project");
    let root = project.path();
    let foreign = br#"{"schemaVersion":"gruff.baseline.v3","toolLanguage":"ts","occurrences":[]}"#;
    fs::write(root.join("lib.rs"), "pub fn probe() {}\n").expect("source");
    fs::write(root.join("gruff-baseline.json"), foreign).expect("other tool's baseline");
    let refused = analyse(root, ". --generate-baseline");
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(message.contains("was written by ts"), "{message}");
    assert_eq!(baseline(root), foreign);
    let forced = analyse(root, ". --fail-on none --force --generate-baseline");
    assert!(forced.status.success(), "{forced:?}");
    assert_ne!(baseline(root), foreign);
}
