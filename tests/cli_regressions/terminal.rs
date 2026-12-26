//! Test the terminal and hook views of the same scan through the built CLI.

use super::*;

/// Exercise the human report against the same paths as the complete hook output.
#[test]
fn terminal_status_and_reviews() {
    let project = tempdir().expect("project");
    let root = project.path();
    let scan = |expected: i32, args: &[&str]| {
        let result = run(root, args);
        assert_eq!(result.status.code(), Some(expected), "{args:?}: {result:?}");
        String::from_utf8(result.stdout).expect("text")
    };
    assert!(scan(0, &["analyse", "--diff", "-"]).contains("Empty patch: no files checked."));
    assert!(scan(0, &["summary", "."]).contains("Status: empty selection"));
    let broken = root.join("broken.rs");
    fs::write(&broken, "pub fn broken(").expect("broken source");
    for command in ["analyse", "summary"] {
        let failed = scan(2, &[command, "."]);
        assert!(failed.contains("Status: failed") && failed.contains("Composite: n/a"));
    }
    let source: String = (0..11)
        .map(|index| format!("pub fn example_{index}() {{}}\n"))
        .collect();
    fs::write(root.join("lib.rs"), source).expect("valid source");
    for command in ["analyse", "summary"] {
        let mixed = scan(2, &[command, "."]);
        assert!(
            mixed.contains("Status: partial") && mixed.contains("docs.missing-public-doc"),
            "{mixed}"
        );
    }
    fs::remove_file(broken).expect("remove broken source");
    fs::write(root.join("README.md"), "# Scan\n").expect("readme");
    let hook = json_output(&run(root, &["hook", "."]));
    assert_eq!(
        hook["findings"]
            .as_array()
            .expect("rows")
            .iter()
            .filter(|finding| finding["ruleId"] == "docs.missing-public-doc")
            .count(),
        11
    );
    assert!(scan(1, &["analyse", "."]).contains("Omitted: docs.missing-public-doc · 1 more"));
    scan(0, &["analyse", "--generate-baseline"]);
    for command in ["analyse", "summary"] {
        let reviewed = scan(0, &[command, "."]);
        assert!(
            reviewed.contains("Status: complete")
                && reviewed.contains("Review: 0 active · 11 baselined (grade excludes 11"),
            "{reviewed}"
        );
    }
    let baseline = root.join("gruff-baseline.json");
    assert!(scan(0, &["summary", "--no-baseline", "."]).contains("0 baselined"));
    fs::rename(&baseline, root.join("reviews.json")).expect("rename");
    assert!(scan(0, &["summary", "--baseline", "reviews.json", "."]).contains("grade excludes"));
    fs::write(baseline, r#"{"schemaVersion":"gruff.baseline.v1"}"#).expect("old baseline");
    scan(2, &["summary", "."]);
}
