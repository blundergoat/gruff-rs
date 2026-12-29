//! Exercise the saves that must leave an existing `gruff-baseline.json` alone, through the built `gruff-rs` binary.
//!
//! The file holds findings a team has reviewed. Saving a partial scan, or saving over another tool's file, would lose
//! those reviews without a warning.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
    assert!(message.contains("was written by gruff-ts"), "{message}");
    assert_eq!(baseline(root), foreign);
    let forced = analyse(root, ". --fail-on none --force --generate-baseline");
    assert!(forced.status.success(), "{forced:?}");
    assert_ne!(baseline(root), foreign);
}

/// TypeScript also writes a newer format. Saving over or reading either one names the writer and never offers a 0.5 migration.
#[test]
fn another_tools_baseline_is_named_in_either_format() {
    for schema in ["gruff.baseline.v3", "gruff.baseline.v4"] {
        let project = tempdir().expect("project");
        let root = project.path();
        let foreign =
            format!(r#"{{"schemaVersion":"{schema}","toolLanguage":"ts","occurrences":[]}}"#);
        fs::write(root.join("lib.rs"), "pub fn probe() {}\n").expect("source");
        fs::write(root.join("gruff-baseline.json"), &foreign).expect("other tool's baseline");
        for args in [". --generate-baseline", "."] {
            let refused = analyse(root, args);
            assert_eq!(refused.status.code(), Some(2), "{refused:?}");
            let message = String::from_utf8_lossy(&refused.stderr);
            assert!(message.contains("was written by gruff-ts"), "{message}");
            assert!(message.contains("separate filename"), "{message}");
            let saves = args.contains("--generate-baseline");
            assert_eq!(message.contains("--force"), saves, "{message}");
            assert!(!message.contains("--migrate-baseline"), "{message}");
            assert_eq!(baseline(root), foreign.as_bytes());
        }
        // A typed path is not the shared default name, but the file still holds another tool's reviews.
        fs::write(root.join("reviews.json"), &foreign).unwrap();
        let refused = analyse(root, ". --no-baseline --generate-baseline=reviews.json");
        assert_eq!(refused.status.code(), Some(2), "{refused:?}");
        let message = String::from_utf8_lossy(&refused.stderr);
        assert!(message.contains("written by gruff-ts"), "{message}");
        assert!(message.contains("separate filename"), "{message}");
        assert!(message.contains("--force"), "{message}");
        let kept = fs::read_to_string(root.join("reviews.json")).unwrap();
        assert_eq!(kept, foreign);
    }
}

const WIDE: &str = "size.parameter-count";
const SHORT: &str = "naming.short-variable";
const UNUSED: &str = "dead-code.unused-private-item-candidate";
const WEAK: &str = "security.weak-crypto";

/// Write `lib.rs` in `root` with two local variables named `variable`, a function named `qq` and a function named `other`.
///
/// `has_second` adds a method that is also named `qq`. All of these functions take one parameter too many, and `qq` is too short for a variable. No other rule warns.
/// Returns unit.
fn write_shared_name_source(root: &Path, variable: &str, has_second: bool) {
    let names = [
        "ant", "bee", "cat", "dog", "eel", "fox", "gnu", "hen", "ibex",
    ];
    let parameters = names.map(|name| format!("{name}: i32")).join(", ");
    let described = names.map(|name| format!("`{name}`")).join(", ");
    let small = ["total", "count"].map(|name| {
        format!("/// Returns a number.\npub fn {name}() -> i32 {{\n    let {variable} = 3;\n    {variable}\n}}\n\n")
    });
    let bodies = [
        ("qq", names.join(" + ")),
        ("other", format!("qq({})", names.join(", "))),
    ];
    let wide = bodies.map(|(name, body)| {
        format!("/// Returns the sum of {described}.\npub fn {name}({parameters}) -> i32 {{\n    {body}\n}}\n\n")
    });
    let second = format!(
        "/// Holds nothing.\npub struct Holder;\n\nimpl Holder {{\n{}}}\n",
        wide[0]
    );
    let source = format!(
        "//! Two variables and two wide functions.\n\n{}{}{}",
        small.concat(),
        wide.concat(),
        if has_second { &second } else { "" }
    );
    fs::write(root.join("lib.rs"), source).unwrap();
    fs::write(root.join("README.md"), "# Sample\n").unwrap();
}

/// Save reviews of `lib.rs` as `name` in `root`, in the format gruff-rs 0.8 wrote. Each of the `rows` is a rule and a subject.
/// Returns the bytes written.
fn write_v3_baseline(root: &Path, name: &str, rows: &[(&str, &str)]) -> Vec<u8> {
    let occurrences: Vec<Value> = rows
        .iter()
        .map(|(rule, subject)| {
            let digest = Sha256::digest(["rs", rule, "lib.rs", subject].join("\0"));
            let identity: String = digest[..8].iter().map(|byte| format!("{byte:02x}")).collect();
            json!({"identity": identity, "count": 1, "ruleId": rule, "path": "lib.rs", "subject": subject})
        })
        .collect();
    let document = json!({"schemaVersion": "gruff.baseline.v3", "toolLanguage": "rs", "occurrences": occurrences});
    fs::write(root.join(name), document.to_string()).unwrap();
    fs::read(root.join(name)).unwrap()
}

/// Scan `root` against its `saved.json`.
/// Returns the JSON report.
fn report_against_saved(root: &Path) -> Value {
    let scan = analyse(root, ". --fail-on none --format json --baseline saved.json");
    assert!(scan.status.success(), "{scan:?}");
    serde_json::from_slice(&scan.stdout).unwrap()
}

/// A function used to take the number of a variable above it with its name, so its reviewed warning came back once the variable was renamed.
#[test]
fn fixing_a_variable_keeps_the_review_of_its_namesake() {
    let project = tempdir().expect("project");
    let root = project.path();
    write_shared_name_source(root, "qq", false);
    let saved = analyse(root, ". --fail-on none --generate-baseline=saved.json");
    assert!(saved.status.success(), "{saved:?}");
    let before = report_against_saved(root);
    write_shared_name_source(root, "amount", false);
    let after = report_against_saved(root);
    assert_eq!(before["findings"], json!([]));
    assert_eq!(after["findings"], json!([]));
    assert_eq!(after["baseline"]["resolvedFindings"], 2);
}

/// Build `lib.rs` with a local variable named `variable`, then two traits that each declare a method named `qq`.
///
/// Each value in `wide` gives the method of that trait one parameter too many. `has_body` gives both methods a default body.
/// Returns the source text.
fn trait_source(variable: &str, wide: [bool; 2], has_body: bool) -> String {
    let names = [
        "ant", "bee", "cat", "dog", "eel", "fox", "gnu", "hen", "ibex",
    ];
    let traits = [("Alpha", wide[0]), ("Beta", wide[1])].map(|(title, is_wide)| {
        let taken = if is_wide { &names[..] } else { &names[..1] };
        let described: Vec<_> = taken.iter().map(|name| format!("`{name}`")).collect();
        let parameters: Vec<_> = taken.iter().map(|name| format!("{name}: i32")).collect();
        let body = if has_body {
            format!(" {{\n        {}\n    }}", taken.join(" + "))
        } else {
            ";".to_owned()
        };
        format!(
            "/// Adds numbers as {title}.\npub trait {title} {{\n    /// Returns the sum of {}.\n    fn qq({}) -> i32{body}\n}}\n\n",
            described.join(", "),
            parameters.join(", ")
        )
    });
    format!(
        "//! One variable and two traits.\n\n/// Returns a number.\npub fn total() -> i32 {{\n    let {variable} = 3;\n    {variable}\n}}\n\n{}",
        traits.concat()
    )
}

/// Trait methods count like other functions, so neither a variable nor another trait can take the review of one.
#[test]
fn a_trait_method_keeps_its_own_review() {
    for has_body in [false, true] {
        let project = tempdir().expect("project");
        let root = project.path();
        fs::write(root.join("README.md"), "# Sample\n").unwrap();
        fs::write(
            root.join("lib.rs"),
            trait_source("qq", [true, false], has_body),
        )
        .unwrap();
        let saved = analyse(root, ". --fail-on none --generate-baseline=saved.json");
        assert!(saved.status.success(), "{saved:?}");

        // Renaming the variable leaves the reviewed method as it was.
        let renamed = trait_source("amount", [true, false], has_body);
        fs::write(root.join("lib.rs"), renamed).unwrap();
        let report = report_against_saved(root);
        assert_eq!(report["findings"], json!([]), "{report}");
        assert_eq!(report["baseline"]["resolvedFindings"], 1, "{report}");

        // Repairing the reviewed method must not hide the same warning on the other trait.
        let swapped = trait_source("amount", [false, true], has_body);
        let second = swapped.lines().position(|line| line.contains("Beta {"));
        fs::write(root.join("lib.rs"), swapped).unwrap();
        let report = report_against_saved(root);
        let visible = report["findings"].as_array().unwrap();
        assert_eq!(visible.len(), 1, "{report}");
        assert_eq!(visible[0]["ruleId"], WIDE);
        assert!(
            visible[0]["line"].as_u64() > second.map(|line| line as u64),
            "{report}"
        );
        assert_eq!(report["baseline"]["resolvedFindings"], 2, "{report}");
    }
}

/// Version 0.8 numbered a trait method only while it had a finding, so its file cannot say which of two methods a review was for.
/// With a single method of the name, the review still applies.
#[test]
fn a_v3_review_shared_by_two_trait_methods_needs_checking_again() {
    for (name, wide, is_shared, shown) in [
        ("the reviewed method still warns", [false, true], true, 1),
        ("the other method warns now", [true, false], true, 1),
        ("only one method has the name", [true, false], false, 0),
    ] {
        let project = tempdir().expect("project");
        let root = project.path();
        fs::write(root.join("README.md"), "# Sample\n").unwrap();
        let mut source = trait_source("amount", wide, true);
        if !is_shared {
            source = source[..source.find("/// Adds numbers as Beta").unwrap()].to_owned();
        }
        fs::write(root.join("lib.rs"), source).unwrap();
        write_v3_baseline(root, "saved.json", &[(WIDE, "qq#1")]);
        let report = report_against_saved(root);
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            shown,
            "{name}: {report}"
        );
        assert_eq!(
            report["baseline"]["resolvedFindings"], 0,
            "{name}: {report}"
        );
        assert_eq!(
            report["diagnostics"]
                .to_string()
                .contains("declaration ownership for 1 Rust v3 review(s)"),
            is_shared,
            "{name}: {report}"
        );
    }
}

/// A v3 review shows as new when a variable came before the function with its name. Every other review still applies.
///
/// One notice counts the affected reviews, none of them counts as resolved, and a hook only mentions those of the lines it was given.
#[test]
fn a_v3_review_of_a_shared_name_needs_checking_again() {
    let first = [
        (SHORT, "qq#1"),
        (SHORT, "qq#2"),
        (WIDE, "qq#3"),
        (WIDE, "other#1"),
    ];
    let before_clean = [(SHORT, "qq#1"), (WIDE, "qq#2"), (WIDE, "other#1")];
    let unused = [(UNUSED, "qq#1"), (WIDE, "qq#2"), (WIDE, "other#1")];
    let weak = [(WEAK, "qq#1"), (WIDE, "qq#2"), (WIDE, "other#1")];
    let after = [(WIDE, "qq#1"), (SHORT, "qq#2"), (WIDE, "other#1")];
    let never = [(WIDE, "qq#1"), (WIDE, "other#1")];
    for (name, variable, rows, shown, uncertain, hook_notice) in [
        ("the variables still warn", "qq", &first[..], 3, 3, true),
        ("the variables were fixed", "amount", &first[..], 1, 3, true),
        (
            "a second function was clean then",
            "amount",
            &before_clean[..],
            2,
            2,
            true,
        ),
        (
            "an unused item was warned then",
            "amount",
            &unused[..],
            2,
            2,
            true,
        ),
        (
            "a weak hash was warned then",
            "amount",
            &weak[..],
            2,
            2,
            true,
        ),
        ("the variable came after", "amount", &after[..], 0, 0, false),
        (
            "no variable was ever warned",
            "amount",
            &never[..],
            0,
            0,
            false,
        ),
    ] {
        let project = tempdir().expect("project");
        let root = project.path();
        // These rows leave the second function's own review out, so showing nothing for it would hide a warning.
        write_shared_name_source(root, variable, name.ends_with(" then"));
        write_v3_baseline(root, "saved.json", rows);
        let report = report_against_saved(root);
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            shown,
            "{name}: {report}"
        );
        let notice =
            format!("Cannot confirm declaration ownership for {uncertain} Rust v3 review(s)");
        assert_eq!(
            report["diagnostics"].to_string().contains(&notice),
            uncertain > 0,
            "{name}: {report}"
        );
        if uncertain > 0 {
            assert_eq!(report["baseline"]["resolvedFindings"], 0, "{name}");
        }
        for (ranges, noticed) in [("1-99", hook_notice), ("1-1", false)] {
            let hook = Command::new(env!("CARGO_BIN_EXE_gruff-rs"))
                .current_dir(root)
                .args([
                    "hook",
                    "--no-config",
                    "--baseline",
                    "saved.json",
                    "--changed-ranges",
                    ranges,
                    "lib.rs",
                ])
                .output()
                .unwrap();
            let payload: Value = serde_json::from_slice(&hook.stdout).unwrap();
            assert_eq!(
                payload["run"]["baseline"]["schemaVersion"], "gruff.baseline.v3",
                "{name}"
            );
            let shown = payload["diagnostics"]
                .to_string()
                .contains("baseline-review-required");
            assert_eq!(shown, noticed, "{name} over {ranges}: {payload}");
        }
    }
}

/// One v3 row that lost its description could have named a variable, so no later declaration can be matched.
/// A review on a first declaration still applies.
#[test]
fn an_edited_v3_row_leaves_only_first_declarations_trusted() {
    let project = tempdir().expect("project");
    let root = project.path();
    write_shared_name_source(root, "amount", false);
    let source = fs::read_to_string(root.join("lib.rs")).unwrap();
    let again =
        &source[source.find("/// Returns the sum").unwrap()..source.find("pub fn other").unwrap()];
    let again = again.rsplit_once("///").unwrap().0;
    fs::write(
        root.join("lib.rs"),
        format!("{source}/// Holds a namesake.\npub mod inner {{\n{again}}}\n"),
    )
    .unwrap();
    let rows = [(WIDE, "qq#1"), (WIDE, "qq#2"), (WIDE, "other#1")];
    let saved = write_v3_baseline(root, "saved.json", &rows);
    assert_eq!(report_against_saved(root)["findings"], json!([]));

    let mut edited: Value = serde_json::from_slice(&saved).unwrap();
    edited["occurrences"][2]
        .as_object_mut()
        .unwrap()
        .remove("subject");
    fs::write(root.join("saved.json"), edited.to_string()).unwrap();
    let report = report_against_saved(root);
    let visible = report["findings"].as_array().unwrap();
    assert_eq!(visible.len(), 1, "{report}");
    assert_eq!(visible[0]["symbol"], "qq");
    assert!(visible[0]["line"].as_u64() > Some(24), "{report}");
    assert_eq!(report["baseline"]["resolvedFindings"], 0);
}

/// Version 0.8 cannot read v4, so not even `--force` may take away the v3 file a user would go back to, by any name or through a link.
#[cfg(unix)]
#[test]
fn the_v3_baseline_is_never_replaced() {
    for name in ["gruff-baseline.json", "reviewed.json"] {
        let project = tempdir().expect("project");
        let root = project.path();
        fs::write(root.join("lib.rs"), "pub fn probe() {}\n").expect("source");
        let kept = write_v3_baseline(root, name, &[(WIDE, "qq#1")]);
        std::os::unix::fs::symlink(name, root.join("link.json")).unwrap();
        for destination in [name, "link.json"] {
            let refused = analyse(
                root,
                &format!(". --no-baseline --force --generate-baseline={destination}"),
            );
            assert_eq!(refused.status.code(), Some(2), "{refused:?}");
            let message = String::from_utf8_lossy(&refused.stderr);
            assert!(
                message.contains("Keep the Rust v3 baseline for rollback"),
                "{message}"
            );
        }
        assert_eq!(fs::read(root.join(name)).unwrap(), kept);
        let written = analyse(
            root,
            ". --no-baseline --fail-on none --generate-baseline=separate.json",
        );
        assert!(written.status.success(), "{written:?}");
        let separate = fs::read_to_string(root.join("separate.json")).unwrap();
        assert!(separate.contains("gruff.baseline.v4"), "{separate}");
    }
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
