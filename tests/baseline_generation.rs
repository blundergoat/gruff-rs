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

/// A looser threshold cannot prove a review resolved when the comparison skipped deep analysis.
#[test]
fn a_bounded_project_comparison_preserves_a_review_hidden_by_an_override() {
    let project = tempdir().expect("project");
    let root = project.path();
    let config =
        "schemaVersion: gruff-rs.config.v1\nrules:\n  complexity.cognitive:\n    threshold: 5\n    severity: warning\n";
    fs::write(root.join(".gruff-rs.yaml"), config).unwrap();
    fs::write(
        root.join("loose.yaml"),
        config.replace("threshold: 5", "threshold: 200"),
    )
    .unwrap();
    fs::write(
        root.join("lib.rs"),
        include_str!("fixtures/rules/complexity_naming_positive.rs"),
    )
    .unwrap();
    let save = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_gruff-rs"))
            .current_dir(root)
            .args([
                "analyse",
                ".",
                "--include-rule",
                "complexity.cognitive",
                "--generate-baseline",
                "--fail-on",
                "none",
            ])
            .args(extra)
            .output()
            .unwrap()
    };
    let saved = save(&[]);
    assert!(saved.status.success(), "{saved:?}");
    assert!(
        String::from_utf8_lossy(&saved.stdout).contains("1 accepted"),
        "{saved:?}"
    );
    let reviewed = baseline(root);
    fs::write(
        root.join(".gruff-rs.yaml"),
        format!("{config}deepScanBudget:\n  enabled: true\n  maxLines: 1\n  maxBytes: 99\n"),
    )
    .unwrap();
    let refused = save(&["--config", "loose.yaml"]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--force"));
    assert_eq!(baseline(root), reviewed);
}

/// Invalid syntax in a reviewed file prevents the entire baseline replacement.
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

/// An omitted value uses the project root. Even that same name typed explicitly belongs to the caller.
#[test]
fn generation_names_the_saved_file_and_honours_its_origin() {
    let project = tempdir().expect("project");
    let root = project.path();
    let src = root.join("src");
    fs::create_dir(&src).unwrap();
    fs::create_dir(root.join(".git")).unwrap();
    fs::write(src.join("lib.rs"), "pub fn probe() {}\n").unwrap();
    fs::write(src.join("settings.yaml"), "workers: 2\n").unwrap();
    for args in [
        "--generate-baseline settings.yaml",
        "settings.yaml --generate-baseline",
    ] {
        let saved = analyse(&src, &format!("--force --fail-on none {args}"));
        assert!(saved.status.success(), "{saved:?}");
        assert_eq!(
            fs::read_to_string(src.join("settings.yaml")).unwrap(),
            "workers: 2\n"
        );
        assert!(!src.join("gruff-baseline.json").exists());
        assert!(!baseline(root).is_empty());
    }
    let saved = analyse(&src, ". --fail-on advisory --generate-baseline");
    assert!(saved.status.success(), "{saved:?}");
    let message = String::from_utf8_lossy(&saved.stdout);
    assert!(
        message.starts_with("Baseline saved to gruff-baseline.json ("),
        "{message}"
    );
    assert!(message.contains("accepted, 0 sensitive, 0 with #)"));
    assert!(!message.contains("--baseline "));
    assert!(!src.join("gruff-baseline.json").exists());
    assert!(!baseline(root).is_empty());
    assert!(analyse(&src, ". --fail-on advisory").status.success());

    let typed = analyse(&src, ". --generate-baseline gruff-baseline.json");
    assert!(typed.status.success(), "{typed:?}");
    assert!(!baseline(&src).is_empty());
    assert!(String::from_utf8_lossy(&typed.stdout).contains("--baseline gruff-baseline.json"));
    assert!(
        analyse(&src, ". --baseline gruff-baseline.json --fail-on advisory")
            .status
            .success()
    );
}

/// A narrower save must preserve the bytes until the user chooses to retire omitted reviews.
#[test]
fn narrower_generation_requires_force_only_when_reviews_are_lost() {
    let project = tempdir().expect("project");
    let root = project.path();
    for file in ["one.rs", "two.rs"] {
        fs::write(root.join(file), "pub fn probe() { panic!(\"probe\"); }\n").unwrap();
    }
    assert!(analyse(root, ". --generate-baseline").status.success());
    let original = baseline(root);
    fs::write(
        root.join("legacy.json"),
        r#"{"schemaVersion":"gruff.baseline.v1","entries":[]}"#,
    )
    .unwrap();
    let migrated = analyse(
        root,
        "one.rs --generate-baseline --migrate-baseline legacy.json",
    );
    assert_eq!(migrated.status.code(), Some(2), "{migrated:?}");
    assert!(String::from_utf8_lossy(&migrated.stderr).contains("--force"));
    assert_eq!(original, baseline(root));
    let invalid = analyse(root, "one.rs --generate-baseline --force --fail-on-new");
    assert_eq!(invalid.status.code(), Some(2));
    assert_eq!(original, baseline(root));
    let refused = analyse(root, "one.rs --generate-baseline");
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("unchecked"));
    assert_eq!(original, baseline(root));
    assert!(analyse(root, "one.rs --force --generate-baseline")
        .status
        .success());
    assert!(analyse(root, "one.rs --generate-baseline").status.success());
}
