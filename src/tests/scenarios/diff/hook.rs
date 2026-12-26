//! Hook capability, changed-region, and native new-only comparison contracts.
//!
//! These tests keep serialized hook findings stable while line shifts and
//! duplicate identities are matched by occurrence count.

use super::*;

/// Let hook consumers distinguish an invalid change selection from a config they cannot load.
#[test]
pub(crate) fn hook_names_an_unreadable_scope_changed_region_and_a_bad_config_config() {
    // A scope the run could not read carries one family type on every surface (FAMILY-CONTRACT.md section 6).
    for message in [
        "invalid changed range `=abc`: line numbers must be integers",
        "--changed-ranges must include at least one line or range",
    ] {
        let value: Value = serde_json::from_str(&crate::hook::render_run_failure(
            &RunFailure::ChangedRegion(message.to_string()),
        ))
        .expect("run failure json");

        assert_eq!(
            value["diagnostics"][0]["type"], "changed-region",
            "{message}"
        );
        assert_eq!(value["diagnostics"][0]["severity"], "fatal", "{message}");
        assert_eq!(value["findings"].as_array().expect("findings").len(), 0);
    }

    // A configuration the loader refused keeps the payload's own config block, which points at the right file.
    let refused: Value = serde_json::from_str(&crate::hook::render_run_failure(
        &RunFailure::Config("config schema is not recognised".to_string()),
    ))
    .expect("config failure json");

    assert_eq!(refused["diagnostics"][0]["type"], "config");
    assert_eq!(refused["config"]["schemaOk"], false);
}

/// A hook can check which machine contract the installed binary supports before asking it to scan.
#[test]
pub(crate) fn hook_capabilities_advertise_gruff_hook_v2() {
    let value: Value =
        serde_json::from_str(&crate::hook::render_capabilities()).expect("capabilities json");

    assert_eq!(value["contractVersion"], "gruff.hook.v2");
    assert_eq!(value["analyzer"]["name"], "gruff-rs");
    // Each advertised capability must be true of this port.
    for capability in [
        "baseline",
        "baselineV3",
        "changedRanges",
        "confidenceGate",
        "deepScanBudget",
        "diagnostics",
        "diff",
        "ignoreReport",
        "metadata",
        "newOnly",
        "scopeField",
        "sizeBandCrossings",
        "stableIdentity",
    ] {
        assert_eq!(value["supports"][capability], true, "{capability}");
    }
    assert_eq!(value["flags"]["baseline"], "--baseline");
    assert_eq!(value["flags"]["changedRanges"], "--changed-ranges");
    assert_eq!(value["flags"]["deepScanBudget"], "--deep-scan-budget");
    assert_eq!(value["flags"]["diff"], "--diff");
    assert_eq!(value["flags"]["failOnDiagnostics"], "--fail-on-diagnostics");
    assert_eq!(value["flags"]["minConfidence"], "--min-confidence");
    assert_eq!(
        value["flags"]["sizeBandCrossings"],
        "--report-size-crossings"
    );
    assert_eq!(value["flagOrder"], "any");
}

/// Accept the argument ordering callers commonly use when constructing hook commands.
#[test]
pub(crate) fn hook_accepts_flags_before_and_after_paths() {
    let before = Cli::try_parse_from([
        "gruff-rs",
        "hook",
        "--changed-ranges",
        "1-1",
        "--format",
        "json",
        "src/lib.rs",
    ])
    .expect("flags before path parse");
    let after = Cli::try_parse_from([
        "gruff-rs",
        "hook",
        "src/lib.rs",
        "--changed-ranges",
        "1-1",
        "--format",
        "json",
    ])
    .expect("flags after path parse");

    let Commands::Hook(before) = before.command else {
        panic!("expected hook command");
    };
    let Commands::Hook(after) = after.command else {
        panic!("expected hook command");
    };
    assert_eq!(before.paths, after.paths);
    assert_eq!(before.changed_ranges, after.changed_ranges);
    assert_eq!(before.changed_ranges.as_deref(), Some("1-1"));
}

/// A full-scan consumer can locate findings and display their available remediation.
#[test]
pub(crate) fn hook_full_scan_emits_file_and_line_scopes_with_remediation_and_metadata() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    write_secret_oversized_rust_file(dir.path(), 1001);

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("src/lib.rs")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("full hook fixture analysis succeeds");
    let value = render_hook_value(report, false, false);
    let findings = value["findings"].as_array().expect("findings array");

    let file_length = finding_by_rule(findings, "size.file-length");
    assert_eq!(file_length["scope"], "file");
    assert_eq!(file_length["file"], "src/lib.rs");
    assert!(file_length["remediation"]
        .as_str()
        .is_some_and(|text| !text.is_empty()));
    assert_eq!(file_length["metadata"]["measured"], 1001);
    assert_eq!(file_length["metadata"]["threshold"], 1000);
    assert_eq!(file_length["metadata"]["unit"], "lines");
    assert_eq!(file_length["metadata"]["direction"], "above");
    assert!(file_length["stableIdentity"].as_str().is_some());

    let secret = finding_by_rule(findings, "sensitive-data.aws-access-key");
    assert_eq!(secret["scope"], "line");
    assert_eq!(secret["severity"], "warning");
    assert!(secret["remediation"]
        .as_str()
        .is_some_and(|text| !text.is_empty()));
    assert_eq!(value["suppressed"]["count"], 0);
    assert_eq!(value["config"]["schemaOk"], true);
}

/// A line-only edit must not make the hook block on an unrelated file-wide finding.
#[test]
pub(crate) fn hook_changed_region_drops_file_scope_without_anchor_residual() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    write_secret_oversized_rust_file(dir.path(), 1001);

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("src/lib.rs")],
            diff: Some(DiffSelection::ExplicitRanges {
                ranges: "1-1".to_string(),
                scope: ChangedScope::Symbol,
            }),
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("changed-region analysis succeeds");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "size.file-length"),
        "native changed-region path still has the anchor residual before hook filtering"
    );

    let value = render_hook_value(report, true, false);
    let findings = value["findings"].as_array().expect("findings array");
    assert!(
        findings
            .iter()
            .all(|finding| finding["ruleId"] != "size.file-length"),
        "hook output must omit file-scope findings under changed-region scope"
    );
    assert!(
        value["suppressed"]["count"].as_u64().unwrap_or_default() >= 1,
        "hook output must count the file-scope suppression"
    );
    assert!(findings.iter().any(|finding| finding["scope"] == "line"));
}

/// Avoid renaming the underlying issue when a developer moves code or changes its measured size.
#[test]
pub(crate) fn hook_stable_identity_survives_line_shift_and_measured_value_change() {
    let line_ten = Finding::new(FindingDescriptor {
        rule_id: "waste.unwrap-expect".to_string(),
        message: "Function `load` unwraps an Option/Result.".to_string(),
        file_path: "src/lib.rs".to_string(),
        line: Some(10),
        severity: Severity::Advisory,
        pillar: Pillar::Waste,
        confidence: Confidence::High,
        symbol: Some("load".to_string()),
        remediation: None,
        metadata: json!({}),
    });
    let line_eleven = Finding::new(FindingDescriptor {
        line: Some(11),
        ..finding_descriptor_from(&line_ten)
    });
    assert_eq!(line_ten.stable_identity, line_eleven.stable_identity);
    assert_ne!(line_ten.fingerprint, line_eleven.fingerprint);

    let six_oh_one = file_length_finding(1001);
    let six_oh_two = file_length_finding(1002);
    assert_eq!(six_oh_one.stable_identity, six_oh_two.stable_identity);
    assert_eq!(six_oh_one.scope, FindingScope::File);
}

/// Keep reviewed file findings quiet while reporting a newly crossed threshold.
#[test]
pub(crate) fn hook_baseline_new_only_suppresses_existing_file_scope_and_keeps_new_threshold_crossing(
) {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    let baseline_path = dir.path().join("baseline.json");

    write_oversized_rust_file(dir.path(), 1001);
    let before = analyse_lib_no_config(dir.path());
    let size = before
        .findings
        .iter()
        .find(|finding| finding.rule_id == "size.file-length")
        .expect("size finding before baseline")
        .clone();
    write_baseline(&baseline_path, &[size]).expect("baseline write");

    write_oversized_rust_file(dir.path(), 1002);
    let after = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("src/lib.rs")],
            baseline: Some(PathBuf::from("baseline.json")),
            no_config: true,
            no_baseline: false,
            ..default_test_options()
        },
    )
    .expect("baseline-applied analysis succeeds");
    assert_missing_rule(&after, "size.file-length");

    write_oversized_rust_file(dir.path(), 599);
    write_baseline(&baseline_path, &[]).expect("empty baseline write");
    write_oversized_rust_file(dir.path(), 1001);
    let newly_crossed = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("src/lib.rs")],
            baseline: Some(PathBuf::from("baseline.json")),
            no_config: true,
            no_baseline: false,
            ..default_test_options()
        },
    )
    .expect("newly crossed baseline analysis succeeds");
    assert_has_rule(&newly_crossed, "size.file-length");
}

/// Compare file-level warnings across a Git edit without relying on moved line numbers.
#[test]
pub(crate) fn hook_diff_new_only_uses_stable_identity_for_file_scope_thresholds() {
    let _guard = analysis_lock();
    let existing = tempdir().expect("tempdir");
    init_git_repo(existing.path());
    write_oversized_rust_file(existing.path(), 1001);
    git(existing.path(), &["add", "src/lib.rs"]);
    git(existing.path(), &["commit", "-m", "base"]);

    write_oversized_rust_file(existing.path(), 1002);
    let mut current = analyse_lib_no_config(existing.path());
    assert_has_rule(&current, "size.file-length");
    let options = hook_diff_test_options();
    let base_identities = crate::hook::diff_base_stable_identities(
        existing.path(),
        &options,
        &Config::default(),
        "HEAD",
    )
    .expect("base identities");
    crate::hook::apply_stable_identity_new_only(&mut current, &base_identities);
    assert_missing_rule(&current, "size.file-length");

    let newly_crossing = tempdir().expect("tempdir");
    init_git_repo(newly_crossing.path());
    write_oversized_rust_file(newly_crossing.path(), 599);
    git(newly_crossing.path(), &["add", "src/lib.rs"]);
    git(newly_crossing.path(), &["commit", "-m", "base"]);
    write_oversized_rust_file(newly_crossing.path(), 1001);
    let mut current = analyse_lib_no_config(newly_crossing.path());
    let base_identities = crate::hook::diff_base_stable_identities(
        newly_crossing.path(),
        &options,
        &Config::default(),
        "HEAD",
    )
    .expect("base identities");
    crate::hook::apply_stable_identity_new_only(&mut current, &base_identities);
    assert_has_rule(&current, "size.file-length");
}

/// Keep skip reasons and config failures available to consumers that read only hook JSON.
#[test]
pub(crate) fn hook_reports_ignored_paths_and_config_errors_in_band() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("src")).expect("src dir");
    fs::write(dir.path().join("src/ignored.rs"), "fn ignored() {}\n").expect("ignored file");
    write_config(dir.path(), "paths:\n  ignore:\n    - src/ignored.rs\n");

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("src/ignored.rs")],
            no_config: false,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("ignored-path analysis succeeds");
    let value = render_hook_value(report, false, false);
    let ignored = value["ignored"]["paths"].as_array().expect("ignored paths");
    assert_eq!(ignored.len(), 1);
    assert_eq!(ignored[0]["path"], "src/ignored.rs");
    assert_eq!(ignored[0]["source"], "config");
    assert_eq!(ignored[0]["pattern"], "src/ignored.rs");

    let error: Value = serde_json::from_str(&crate::hook::render_config_error("bad config"))
        .expect("config error json");
    assert_eq!(error["config"]["schemaOk"], false);
    assert_eq!(error["config"]["error"]["message"], "bad config");
    assert!(error["config"]["error"]["remediation"]
        .as_str()
        .is_some_and(|text| text.contains("configuration")));
}

/// The hook requires Git permission and reports an existing violation once it reaches 75 lines, only on request.
#[test]
pub(crate) fn hook_size_crossings_preserve_new_only_and_require_git_permission() {
    assert!(Cli::try_parse_from([
        "gruff-rs",
        "hook",
        "--report-size-crossings",
        "--diff",
        "HEAD"
    ])
    .is_err());
    let _guard = analysis_lock();
    let repo = tempdir().expect("tempdir");
    init_git_repo(repo.path());
    std::fs::create_dir_all(repo.path().join("src")).expect("src");
    let write = |lines: usize| {
        // The signature, return expression and closing brace account for three lines of the measured function.
        let body = "    value += 1;\n".repeat(lines - 3);
        std::fs::write(repo.path().join("src/lib.rs"),
            format!("//! Example.\n/// Grow the value.\npub fn grow(mut value: i32) -> i32 {{\n{body}    value\n}}\n")).expect("source");
    };
    write(60);
    git(repo.path(), &["add", "src/lib.rs"]);
    git(repo.path(), &["commit", "-m", "lower band"]);
    let options = hook_diff_test_options();
    let config = Config::default();
    let prior = crate::hook::diff_base_stable_identities(repo.path(), &options, &config, "HEAD")
        .expect("base");
    for lines in [74, 75, 76] {
        write(lines);
        let mut legacy = analyse_lib_no_config(repo.path());
        assert_has_rule(&legacy, "size.function-length");
        crate::hook::apply_stable_identity_new_only(&mut legacy, &prior);
        assert_missing_rule(&legacy, "size.function-length");
        let mut requested = analyse_lib_no_config(repo.path());
        crate::hook::apply_size_comparison(&mut requested, repo.path(), &options, &config, "HEAD")
            .expect("comparison");
        assert_eq!(
            requested
                .findings
                .iter()
                .filter(|row| row.rule_id == "size.function-length")
                .count(),
            usize::from(lines >= 75)
        );
    }

    // Git can decorate or rename patch headers even in a pipe. The changed function must still reach the size comparison.
    git(repo.path(), &["config", "color.ui", "always"]);
    git(repo.path(), &["config", "diff.mnemonicPrefix", "true"]);
    let patch = crate::changed_region::git_diff_patch(repo.path(), "HEAD", &[]).expect("diff");
    assert!(patch.lines_by_file.contains_key("src/lib.rs"));

    // A path absent from a valid commit has no prior occurrences to suppress.
    let added = PathBuf::from("src/added.rs");
    fs::copy(repo.path().join("src/lib.rs"), repo.path().join(&added)).expect("new file");
    let added_options = || AnalysisOptions {
        paths: vec![added.clone()],
        ..hook_diff_test_options()
    };
    let mut new_report = run_project_analysis(repo.path(), added_options()).expect("analysis");
    crate::hook::apply_size_comparison(
        &mut new_report,
        repo.path(),
        &added_options(),
        &config,
        "HEAD",
    )
    .expect("new file has no prior version");
    assert_has_rule(&new_report, "size.function-length");

    // Selecting an untracked file still requires the pinned base. Falling back to the live HEAD would hide a missing base.
    let select = |base: &str| {
        let options = AnalysisOptions {
            diff: Some(DiffSelection::GitFiles {
                mode: "working-tree".into(),
                commit: Some(base.into()),
            }),
            ..added_options()
        };
        crate::changed_region::resolve_diff_filter(repo.path(), &options, &[])
    };
    assert!(select("HEAD^").is_err());
    let selected = select("HEAD").expect("valid base").expect("filter");
    assert!(selected.patch.whole_files.contains("src/added.rs"));
}

/// Ask for an explicit opt-in before entering a Git-backed hook comparison.
#[test]
pub(crate) fn hook_diff_requires_the_unsafe_git_opt_in() {
    // Git-executing `--diff` modes must hard-error without `--diff-git-unsafe` (ADR-019).
    for mode in ["HEAD", "working-tree", "staged", "unstaged"] {
        assert!(
            Cli::try_parse_from([
                "gruff-rs",
                "hook",
                "--diff",
                mode,
                "--format",
                "json",
                "src/lib.rs",
            ])
            .is_err(),
            "hook --diff {mode} must hard-error without --diff-git-unsafe"
        );
    }

    // Literal `--diff -` reads stdin as pure data without spawning Git, so it needs no opt-in.
    let stdin_hook = Cli::try_parse_from([
        "gruff-rs",
        "hook",
        "--diff",
        "-",
        "--format",
        "json",
        "src/lib.rs",
    ])
    .expect("hook --diff - parses without the unsafe opt-in");
    let Commands::Hook(stdin_hook) = stdin_hook.command else {
        panic!("expected hook command");
    };
    assert_eq!(stdin_hook.diff.as_deref(), Some("-"));
    assert!(!stdin_hook.diff_git_unsafe);

    let allowed = Cli::try_parse_from([
        "gruff-rs",
        "hook",
        "--diff",
        "HEAD",
        "--diff-git-unsafe",
        "--format",
        "json",
        "src/lib.rs",
    ])
    .expect("hook --diff parses with the unsafe opt-in");
    let Commands::Hook(allowed) = allowed.command else {
        panic!("expected hook command");
    };
    assert_eq!(allowed.diff.as_deref(), Some("HEAD"));
    assert!(allowed.diff_git_unsafe);

    // The consumer's contract path never needs the opt-in.
    Cli::try_parse_from([
        "gruff-rs",
        "hook",
        "--format",
        "json",
        "--changed-ranges",
        "1-1",
        "src/lib.rs",
    ])
    .expect("hook --changed-ranges parses without the unsafe opt-in");
}

/// A reviewed file remains comparable when its path uses characters outside ASCII.
#[test]
pub(crate) fn hook_diff_base_export_handles_non_ascii_filenames() {
    let _guard = analysis_lock();
    let repo = tempdir().expect("tempdir");
    init_git_repo(repo.path());
    // A non-ASCII filename forces git's default `core.quotePath` C-quoting; the
    // `-z` ls-tree in export_git_base_tree is what keeps this from hard-erroring.
    write_named_oversized_rust_file(repo.path(), "src/café.rs", 1001);
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "base"]);

    let options = AnalysisOptions {
        paths: vec![PathBuf::from("src")],
        no_config: true,
        no_baseline: true,
        ..default_test_options()
    };
    let base_identities =
        crate::hook::diff_base_stable_identities(repo.path(), &options, &Config::default(), "HEAD")
            .expect("non-ascii base tree export succeeds");
    assert!(
        !base_identities.is_empty(),
        "base export should surface the oversized non-ascii file finding"
    );
}

/// A newline in a filename stays part of the path during the Git comparison.
#[test]
pub(crate) fn hook_diff_base_export_handles_newline_filenames() {
    let _guard = analysis_lock();
    let repo = tempdir().expect("tempdir");
    init_git_repo(repo.path());
    write_named_oversized_rust_file(repo.path(), "src/line\nbreak.rs", 1001);
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "base"]);

    let options = AnalysisOptions {
        paths: vec![PathBuf::from("src")],
        no_config: true,
        no_baseline: true,
        ..default_test_options()
    };
    let base_identities =
        crate::hook::diff_base_stable_identities(repo.path(), &options, &Config::default(), "HEAD")
            .expect("newline base tree export succeeds");
    assert!(
        !base_identities.is_empty(),
        "base export should surface the oversized newline-path file finding"
    );
}

/// A change that adds tens of thousands of files must not fail because their names overflow one Git command.
#[test]
pub(crate) fn hook_diff_base_export_handles_more_names_than_a_command_line_holds() {
    let repo = tempdir().expect("tempdir");
    init_git_repo(repo.path());
    fs::create_dir_all(repo.path().join("src")).expect("src dir");
    for name in [".gitignore", ".ignore", "src/lib.rs", "src/tests.rs"] {
        fs::write(repo.path().join(name), "\n").expect("base file write");
    }
    git(repo.path(), &["add", "-A"]);
    let base = crate::changed_region::git_output(repo.path(), &["write-tree".into()])
        .expect("base tree write");
    // Linux allows 2 MB of arguments. The folder names are long because each folder also adds ignore-file lookups.
    let added: Vec<_> = (0..40_000)
        .map(|index| format!("{}{index}/new.json", "n".repeat(100)))
        .collect();

    // An edited `tests.rs` takes a separate lookup that also brings its siblings.
    for (edited, expected) in [
        ("src/lib.rs", vec![".gitignore", ".ignore", "src/lib.rs"]),
        (
            "src/tests.rs",
            vec![".gitignore", ".ignore", "src/lib.rs", "src/tests.rs"],
        ),
    ] {
        let files = added.iter().cloned().chain([edited.to_string()]).collect();
        let options = AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            diff: Some(DiffSelection::PriorFiles {
                mode: "HEAD".to_string(),
                files,
            }),
            ..default_test_options()
        };
        let mut listed =
            crate::changed_region::git_base_tree_paths(repo.path(), base.trim(), &options)
                .expect("base files are listed");
        listed.sort();
        assert_eq!(listed, expected, "{edited}");
    }
}

/// A helper that starts shipping must not lose its new warnings to an invented production finding in the Git base.
#[test]
fn hook_base_accounts_for_unchanged_owners_of_a_named_helper() {
    let _guard = analysis_lock();
    let repo = tempdir().expect("tempdir");
    let root = repo.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("src/panel")).unwrap();
    fs::write(root.join("src/lib.rs"), "mod panel;\nmod live;\n").unwrap();
    fs::write(root.join("src/panel.rs"), "#[cfg(test)] mod fake;\n").unwrap();
    let child = "src/panel/fake.rs";
    fs::write(root.join(child), "fn stop() { panic!(\"missing\"); }\n").unwrap();
    let options = AnalysisOptions {
        diff: Some(DiffSelection::PriorFiles {
            mode: "HEAD".into(),
            files: BTreeSet::from([child.into()]),
        }),
        ..default_test_options()
    };
    write_config(
        root,
        "rules:\n  select: [error-handling.production-panic]\n",
    );
    let config = load_config(root, &options).unwrap();
    for (other, expected) in [("", 0), ("#[path = \"panel/fake.rs\"] mod shared;", 1)] {
        fs::write(root.join("src/live.rs"), other).unwrap();
        git(root, &["add", "-A"]);
        let tree = crate::changed_region::git_output(root, &["write-tree".into()]).unwrap();
        let prior = crate::hook::diff_base_stable_identities(root, &options, &config, tree.trim())
            .expect("base identities");
        assert_eq!(prior.values().sum::<usize>(), expected, "{other}");
    }
}

/// A reviewed occurrence cannot hide a second occurrence introduced by the edit.
#[test]
pub(crate) fn hook_diff_new_only_keeps_a_newly_added_duplicate_line_finding() {
    let _guard = analysis_lock();
    let repo = tempdir().expect("tempdir");
    init_git_repo(repo.path());
    // Base: one AWS key. Its line-scope finding has a constant message and no
    // symbol, so a second copy in the same file collides on stableIdentity.
    write_aws_key_file(repo.path(), 1);
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "base"]);

    // Working tree: two AWS keys -> two findings sharing one stableIdentity.
    write_aws_key_file(repo.path(), 2);
    let mut current = analyse_lib_no_config(repo.path());
    assert_eq!(
        aws_key_count(&current),
        2,
        "both AWS keys are detected before new-only filtering"
    );

    let base_counts = crate::hook::diff_base_stable_identities(
        repo.path(),
        &hook_diff_test_options(),
        &Config::default(),
        "HEAD",
    )
    .expect("base counts");
    crate::hook::apply_stable_identity_new_only(&mut current, &base_counts);

    assert_eq!(
        aws_key_count(&current),
        1,
        "count-based new-only suppresses only the pre-existing occurrence; the new duplicate survives"
    );
}

/// Position identifies one of several functions with the same name only while the file holds as many of them as before.
/// A trait's default method counts like any other function.
#[test]
fn hook_size_crossings_pair_same_named_functions_by_count() {
    let _guard = analysis_lock();
    let repo = tempdir().expect("tempdir");
    init_git_repo(repo.path());
    std::fs::create_dir_all(repo.path().join("src")).expect("src");
    // Each entry is the length of one `grow`: a trait's default method for `trait`, or a function in its own module for `mod`.
    let write = |functions: &[(&str, usize)]| {
        let functions = functions.iter().enumerate().map(|(index, (container, lines))| {
            let body = "    value += 1;\n".repeat(lines - 3);
            format!("{container} Part{index} {{\nfn grow(mut value: i32) -> i32 {{\n{body}    value\n}}\n}}\n")
        });
        let source = functions.collect::<String>();
        std::fs::write(repo.path().join("src/lib.rs"), source).expect("source");
    };
    let options = hook_diff_test_options();
    let modules = |lengths: &[usize]| lengths.iter().map(|lines| ("mod", *lines)).collect();
    let three: Vec<(&str, usize)> = modules(&[5, 60, 80]);
    for (before, after, crossings) in [
        (three.clone(), modules(&[5, 76, 80]), 1),
        (three.clone(), modules(&[6, 60, 80]), 0),
        (three.clone(), modules(&[60, 80]), 0),
        (three, modules(&[5, 5, 60, 80]), 0),
        (vec![("trait", 60)], vec![("trait", 76)], 1),
        (vec![("trait", 60), ("mod", 80)], vec![("mod", 80)], 0),
    ] {
        write(&before);
        git(repo.path(), &["add", "src/lib.rs"]);
        git(repo.path(), &["commit", "--allow-empty", "-m", "before"]);
        write(&after);
        let mut report = analyse_lib_no_config(repo.path());
        crate::hook::apply_size_comparison(
            &mut report,
            repo.path(),
            &options,
            &Config::default(),
            "HEAD",
        )
        .expect("comparison");
        let crossed = report
            .findings
            .iter()
            .filter(|row| row.rule_id == "size.function-length")
            .filter(|row| row.baseline_status.as_deref() == Some("unchanged"));
        assert_eq!(crossed.count(), crossings, "{before:?} to {after:?}");
    }
}

/// A piped patch has no earlier version to compare, but a file it adds or renames had no whole-file finding at that path before.
#[test]
fn hook_reports_the_length_of_a_file_a_piped_patch_introduces() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    write_named_oversized_rust_file(dir.path(), "src/long.rs", 1005);
    let source = fs::read_to_string(dir.path().join("src/long.rs")).expect("source");
    let added_lines = source.trim_end().replace('\n', "\n+");
    let added = format!("diff --git a/src/long.rs b/src/long.rs\nnew file mode 100644\n--- /dev/null\n+++ b/src/long.rs\n@@ -0,0 +1,1005 @@\n+{added_lines}\n");
    let rename = |percent: usize| {
        format!("diff --git a/src/old.rs b/src/long.rs\nsimilarity index {percent}%\nrename from src/old.rs\nrename to src/long.rs\n")
    };
    let edit = |from: &str| {
        format!("--- a/src/{from}.rs\n+++ b/src/long.rs\n@@ -3 +3 @@\n-pub const OLD: usize = 2;\n+pub const FILLER_2: usize = 2;\n")
    };
    let git_edit = format!("diff --git a/src/long.rs b/src/long.rs\n{}", edit("long"));
    let patch_path = dir.path().join("change.patch");
    for (patch, reported) in [
        (added, true),
        (rename(100), true),
        (rename(99) + &edit("old"), true),
        (git_edit, false),
    ] {
        fs::write(&patch_path, &patch).expect("patch write");
        let options = AnalysisOptions {
            paths: vec![PathBuf::from("src/long.rs")],
            diff: Some(DiffSelection::Patch {
                path: patch_path.clone(),
                scope: ChangedScope::Symbol,
            }),
            ..hook_diff_test_options()
        };
        let report = run_project_analysis(dir.path(), options).expect("analysis");
        let hook = render_hook_value(report, true, false);
        let findings = hook["findings"].as_array().expect("findings");
        let has_length = findings
            .iter()
            .any(|row| row["ruleId"] == "size.file-length");
        assert_eq!(has_length, reported, "{}", &patch[..60]);
    }
}

/// Renders `report` as hook output and parses the JSON text back into a value for assertions.
///
/// `changed_region_active` and `new_only_active` tell the renderer whether changed-region scope and new-only filtering applied to the run.
/// Returns the parsed hook document; panics when the rendered text is not valid JSON.
fn render_hook_value(
    report: AnalysisReport,
    changed_region_active: bool,
    new_only_active: bool,
) -> Value {
    serde_json::from_str(&crate::hook::render_hook_report(
        report,
        changed_region_active,
        new_only_active,
    ))
    .expect("hook json")
}

/// Finds the first hook finding in `findings` whose `ruleId` field equals `rule_id`.
///
/// Returns a reference to that finding; panics, printing all of `findings`, when none matches.
fn finding_by_rule<'a>(findings: &'a [Value], rule_id: &str) -> &'a Value {
    findings
        .iter()
        .find(|finding| finding["ruleId"] == rule_id)
        .unwrap_or_else(|| panic!("missing {rule_id} in {findings:#?}"))
}

/// Writes `src/lib.rs` under `root` as one constant holding an AWS-access-key-shaped string followed by filler constants.
///
/// `lines` is the total line count including the key line, and a value of 0 still writes that line.
/// Creates `src/` when missing and replaces any existing `src/lib.rs`; panics when either write fails.
/// Returns unit.
fn write_secret_oversized_rust_file(root: &Path, lines: usize) {
    fs::create_dir_all(root.join("src")).expect("src dir");
    let mut source = String::from("const LEAKED_KEY: &str = \"AKIA1234567890ABCDEF\";\n");
    for index in 1..lines {
        source.push_str(&format!("pub const FILLER_{index}: usize = {index};\n"));
    }
    fs::write(root.join("src/lib.rs"), source).expect("lib write");
}

/// Writes `src/lib.rs` under `root` as `lines` public `usize` filler constants, one per line, to set its file length.
///
/// Creates `src/` when missing and replaces any existing `src/lib.rs`; panics when either write fails.
/// Returns unit.
fn write_oversized_rust_file(root: &Path, lines: usize) {
    fs::create_dir_all(root.join("src")).expect("src dir");
    let source = (0..lines)
        .map(|index| format!("pub const FILLER_{index}: usize = {index};\n"))
        .collect::<String>();
    fs::write(root.join("src/lib.rs"), source).expect("lib write");
}

/// Writes `lines` public `usize` filler constants, one per line, to the file at `rel` under `root`.
///
/// `rel` is the file path relative to `root`; its parent directories are created first and any existing file is replaced.
/// Panics when a directory or the file cannot be written.
/// Returns unit.
fn write_named_oversized_rust_file(root: &Path, rel: &str, lines: usize) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent dir");
    }
    let source = (0..lines)
        .map(|index| format!("pub const FILLER_{index}: usize = {index};\n"))
        .collect::<String>();
    fs::write(&path, source).expect("named lib write");
}

/// Writes `src/lib.rs` under `root` as `count` differently named constants that all hold the same AWS-access-key-shaped string.
///
/// Creates `src/` when missing and replaces any existing `src/lib.rs`; panics when either write fails.
/// Returns unit.
fn write_aws_key_file(root: &Path, count: usize) {
    fs::create_dir_all(root.join("src")).expect("src dir");
    // Distinct const names, identical AWS key value: each line yields a line-scope finding with the same constant message and no symbol.
    let source = (0..count)
        .map(|index| format!("const KEY_{index}: &str = \"AKIA1234567890ABCDEF\";\n"))
        .collect::<String>();
    fs::write(root.join("src/lib.rs"), source).expect("lib write");
}

/// Counts the `sensitive-data.aws-access-key` findings in `report`.
///
/// Returns that count, which is 0 when the rule did not fire.
fn aws_key_count(report: &AnalysisReport) -> usize {
    report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "sensitive-data.aws-access-key")
        .count()
}

/// Analyses only `src/lib.rs` in the project at `root`, without reading a config file or baseline.
///
/// Returns the analysis report; panics when config loading or the analysis fails.
fn analyse_lib_no_config(root: &Path) -> AnalysisReport {
    run_project_analysis(
        root,
        AnalysisOptions {
            paths: vec![PathBuf::from("src/lib.rs")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds")
}

/// Builds the analysis options the hook diff tests pass when exporting base stable identities.
///
/// Returns `default_test_options` narrowed to `src/lib.rs`, with config files and baselines turned off.
fn hook_diff_test_options() -> AnalysisOptions {
    AnalysisOptions {
        paths: vec![PathBuf::from("src/lib.rs")],
        no_config: true,
        no_baseline: true,
        ..default_test_options()
    }
}

/// Initialises a Git repository at `root` and sets a local test user name and email so commits can be made there.
///
/// Panics when any of the Git commands fails.
/// Returns unit.
pub(super) fn init_git_repo(root: &Path) {
    git(root, &["init"]);
    git(root, &["config", "user.name", "Gruff Test"]);
    git(root, &["config", "user.email", "gruff@example.test"]);
}

/// Runs Git in the repository at `root` with the command-line arguments `args`, discarding its output.
///
/// Panics when the command fails.
/// Returns unit.
pub(super) fn git(root: &Path, args: &[&str]) {
    let args = args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
    crate::changed_region::git_output(root, &args).expect("git command succeeds");
}

/// Builds a `size.file-length` error finding for `src/lib.rs` that reports `lines` measured lines against a threshold of 1000.
///
/// Returns the finding, placed on line 1 with high confidence and no symbol or remediation.
fn file_length_finding(lines: usize) -> Finding {
    Finding::new(FindingDescriptor {
        rule_id: "size.file-length".to_string(),
        message: format!("File has {lines} substantive lines, above the threshold of 1000."),
        file_path: "src/lib.rs".to_string(),
        line: Some(1),
        severity: Severity::Error,
        pillar: Pillar::Size,
        confidence: Confidence::High,
        symbol: None,
        remediation: None,
        metadata: json!({
            "measured": lines,
            "threshold": 1000,
            "unit": "lines",
            "direction": "above"
        }),
    })
}

/// Copies every descriptor field of `finding` into a new `FindingDescriptor`, so a test can rebuild the finding with some fields changed.
///
/// Returns the descriptor, cloned field by field from `finding`.
fn finding_descriptor_from(finding: &Finding) -> FindingDescriptor {
    FindingDescriptor {
        rule_id: finding.rule_id.clone(),
        message: finding.message.clone(),
        file_path: finding.file_path.clone(),
        line: finding.line,
        severity: finding.severity,
        pillar: finding.pillar,
        confidence: finding.confidence,
        symbol: finding.symbol.clone(),
        remediation: finding.remediation.clone(),
        metadata: finding.metadata.clone(),
    }
}
