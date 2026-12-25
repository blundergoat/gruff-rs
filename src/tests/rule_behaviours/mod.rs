pub(crate) use super::*;

mod comment_masking_guards;
mod false_positive_guards;
mod idiomatic_handling;
mod mission_retune_guards;
mod release_noise_guards;
mod rubric_false_positive_guards;
mod rust_rules;
mod security_repair_shapes;

/// Scans a project made of `files`, which may replace the default manifest, and returns where `rule` reports.
pub(crate) fn flagged(rule: &str, files: &[(&str, &str)]) -> Vec<(String, usize)> {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(dir.path(), "//! Probe.\n");
    for (path, source) in files {
        let target = dir.path().join(path);
        fs::create_dir_all(target.parent().expect("fixture has a folder")).expect("fixture folder");
        fs::write(target, source).expect("fixture file");
    }
    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");
    let mut lines: Vec<(String, usize)> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == rule)
        .map(|finding| (finding.file_path.clone(), finding.line.unwrap_or(0)))
        .collect();
    lines.sort();
    lines
}

/// Checks that `rule` reports exactly the lines of `files` that end in `// reported`. Returns unit.
pub(crate) fn assert_marked_lines_report(rule: &str, files: &[(&str, &str)]) {
    let mut expected: Vec<(String, usize)> = files
        .iter()
        .flat_map(|(path, source)| {
            source
                .lines()
                .enumerate()
                .filter(|(_, line)| line.ends_with("// reported"))
                .map(|(index, _)| (path.to_string(), index + 1))
        })
        .collect();
    expected.sort();
    assert_eq!(flagged(rule, files), expected, "{rule}");
}
