//! Verify how baseline and hook consumers recognize findings between scans.
//!
//! The cases distinguish location-sensitive fingerprints from the line-free identities used for reviewed findings.
//! They also check report redaction and the score policy a developer sees after analysis.

use super::*;

/// Fixture-PII messages carry only the ratified zero-payload marker, and their identities stay deterministic.
#[test]
pub(crate) fn fixture_pii_message_and_identity_carry_no_matched_value() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(dir.path(), "/// Probe.\npub fn entry() {}\n");
    fs::create_dir_all(dir.path().join("tests/fixtures")).expect("fixture dir");
    fs::write(
        dir.path().join("tests/fixtures/users.txt"),
        "alice.smith@gmail.com\n123-45-6789\n212-867-5309\n",
    )
    .expect("fixture write");

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("tests/fixtures/users.txt")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");
    let expected = [
        (
            "email",
            "Realistic email value `[redacted:email]` found in a fixture/sample file; replace with synthetic placeholder.",
            "70348abd6bb12274",
            "1e0d8c9dc9bffd24",
        ),
        (
            "ssn",
            "Realistic ssn value `[redacted:ssn]` found in a fixture/sample file; replace with synthetic placeholder.",
            "55bf45dde170be2d",
            "ed8f1d6d8d8b5d61",
        ),
        (
            "phone",
            "Realistic phone value `[redacted:phone]` found in a fixture/sample file; replace with synthetic placeholder.",
            "919d252a926d85b6",
            "6476a7454a38f17c",
        ),
    ];

    for (kind, message, fingerprint, stable_identity) in expected {
        let finding = report
            .findings
            .iter()
            .find(|finding| {
                finding.rule_id == "sensitive-data.pii-test-fixture"
                    && finding.metadata["kind"] == kind
            })
            .expect("missing expected fixture-PII kind");
        assert_eq!(finding.message, message, "{kind}");
        assert_eq!(finding.fingerprint, fingerprint, "{kind}");
        assert_eq!(finding.stable_identity, stable_identity, "{kind}");
        assert!(
            !finding.message.contains("(redacted,"),
            "FAMILY-CONTRACT section 5 forbids a length-bearing preview in {kind}"
        );
    }
    let serialized = serde_json::to_string(&report.findings).expect("findings serialize");
    for fragment in [
        "alice.smith",
        "gmail.com",
        "123-45",
        "6789",
        "212-867",
        "5309",
    ] {
        assert!(
            !serialized.contains(fragment),
            "fixture-PII output leaked the matched fragment {fragment}"
        );
    }
}

/// Outcome B keeps fixture-PII line shifts and added duplicates compatible with hook new-only.
#[test]
pub(crate) fn outcome_b_keeps_structured_pii_hook_new_only_identity_compatible() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(dir.path(), "/// Probe.\npub fn entry() {}\n");
    fs::create_dir_all(dir.path().join("tests/fixtures")).expect("fixture dir");
    let fixture_path = dir.path().join("tests/fixtures/users.txt");
    fs::write(&fixture_path, "123-45-6789\n").expect("base fixture write");

    let base = analyse_structured_pii_fixture(dir.path());
    let mut base_counts = BTreeMap::new();
    for finding in base.findings {
        *base_counts.entry(finding.stable_identity).or_default() += 1;
    }

    fs::write(&fixture_path, "\n123-45-6789\n123-45-6789\n").expect("current fixture write");
    let mut current = analyse_structured_pii_fixture(dir.path());
    assert_eq!(current.findings.len(), 2, "both current SSNs are detected");
    assert_eq!(
        current.findings[0].stable_identity, current.findings[1].stable_identity,
        "same-category duplicates share the unchanged PII identity subject"
    );

    crate::hook::apply_stable_identity_new_only(&mut current, &base_counts);
    assert_eq!(
        current.findings.len(),
        1,
        "the shifted base occurrence suppresses while the added duplicate remains new"
    );
}

/// Analyse the focused fixture path used by the Outcome B hook compatibility guard.
///
/// `root` is the project directory to scan; only its `tests/fixtures/users.txt` is analysed, with config and baseline loading turned off.
/// Returns the analysis report for that fixture; it panics when the analysis fails.
fn analyse_structured_pii_fixture(root: &Path) -> AnalysisReport {
    run_project_analysis(
        root,
        AnalysisOptions {
            paths: vec![PathBuf::from("tests/fixtures/users.txt")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds")
}

/// Build a synthetic advisory naming finding for the stable-identity and fingerprint tests.
///
/// `rule_id` and `file` set the rule and path that both hashes include, and `line` sets the reported line, which the message also names.
/// `symbol` is the identity subject when present, so the stable identity ignores `line`; with `None` it may fall back to the message instead.
/// The fingerprint always hashes `line`, so it changes with the line either way.
///
/// Returns the `Finding` that `Finding::new` builds from these values, with high confidence, no remediation and empty metadata.
fn make_finding(rule_id: &str, file: &str, line: usize, symbol: Option<&str>) -> Finding {
    Finding::new(FindingDescriptor {
        rule_id: rule_id.to_string(),
        message: format!("Synthetic finding for {rule_id} at line {line}"),
        file_path: file.to_string(),
        line: Some(line),
        severity: Severity::Advisory,
        pillar: Pillar::Naming,
        confidence: Confidence::High,
        symbol: symbol.map(str::to_string),
        remediation: None,
        metadata: serde_json::json!({}),
    })
}

/// Adding lines above a finding should leave comparison tooling able to recognize it.
#[test]
pub(crate) fn stable_identity_is_invariant_under_line_shifts() {
    let same_symbol_line_1 = make_finding("naming.short", "src/foo.rs", 1, Some("x"));
    let same_symbol_line_42 = make_finding("naming.short", "src/foo.rs", 42, Some("x"));

    assert_eq!(
        same_symbol_line_1.stable_identity, same_symbol_line_42.stable_identity,
        "stable identity must be invariant under line shifts for the same rule + symbol",
    );
    assert_ne!(
        same_symbol_line_1.fingerprint, same_symbol_line_42.fingerprint,
        "fingerprint MUST shift with line - that's the baseline contract this milestone preserves",
    );
}

/// Findings from different rules remain separate even when they point at the same code.
#[test]
pub(crate) fn stable_identity_distinguishes_rule_ids() {
    let one_rule = make_finding("naming.short", "src/foo.rs", 10, Some("x"));
    let other_rule = make_finding("naming.generic", "src/foo.rs", 10, Some("x"));

    assert_ne!(
        one_rule.stable_identity, other_rule.stable_identity,
        "two findings differing only by rule_id must have different stable identities",
    );
}

/// The same rule in another file must not inherit the first file's comparison identity.
#[test]
pub(crate) fn stable_identity_distinguishes_files() {
    let in_first_file = make_finding("naming.short", "src/auth.rs", 10, Some("x"));
    let in_second_file = make_finding("naming.short", "src/api.rs", 10, Some("x"));

    assert_ne!(
        in_first_file.stable_identity,
        in_second_file.stable_identity
    );
}

/// A finding without a named symbol remains comparable by its message across line edits.
#[test]
pub(crate) fn stable_identity_falls_back_to_message_when_symbol_is_none() {
    /// Build a symbol-free finding to compare the same `message` and `file` at different `line` values.
    /// Returns the fixture with only those parts varied between calls.
    fn finding_with(message: &str, file: &str, line: usize) -> Finding {
        Finding::new(FindingDescriptor {
            rule_id: "sensitive-data.api-key".to_string(),
            message: message.to_string(),
            file_path: file.to_string(),
            line: Some(line),
            severity: Severity::Advisory,
            pillar: Pillar::SensitiveData,
            confidence: Confidence::High,
            symbol: None,
            remediation: None,
            metadata: serde_json::json!({}),
        })
    }

    let same_message_line_10 = finding_with("API key pattern detected.", "src/foo.rs", 10);
    let same_message_line_20 = finding_with("API key pattern detected.", "src/foo.rs", 20);
    assert_eq!(
        same_message_line_10.stable_identity, same_message_line_20.stable_identity,
        "same message + same file + no symbol must produce a line-invariant identity",
    );

    let different_message = finding_with("Different message.", "src/foo.rs", 10);
    assert_ne!(
        same_message_line_10.stable_identity, different_message.stable_identity,
        "different message text must produce a different identity when symbol is absent",
    );
}

/// Keep the stored identity format readable by the baseline loader and downstream consumers.
#[test]
pub(crate) fn stable_identity_is_sixteen_hex_chars() {
    let finding = make_finding("naming.short", "src/foo.rs", 1, Some("x"));
    assert_eq!(
        finding.stable_identity.len(),
        16,
        "stable identity must be a 16-character SHA-256 prefix (got {:?})",
        finding.stable_identity
    );
    assert!(
        finding
            .stable_identity
            .chars()
            .all(|c| c.is_ascii_hexdigit()),
        "stable identity must be lowercase hex",
    );
}

/// Keep the legacy fingerprint shape available to existing report consumers.
#[test]
pub(crate) fn fingerprint_byte_identical_to_pre_m02_formula() {
    // Pin the legacy fingerprint for comparison tools: hash rule, path, line or 0, and symbol or empty with NUL separators.
    let finding = make_finding("naming.short", "src/foo.rs", 42, Some("x"));
    let mut hasher = sha2::Sha256::new();
    sha2::Digest::update(&mut hasher, b"naming.short");
    sha2::Digest::update(&mut hasher, b"\0");
    sha2::Digest::update(&mut hasher, b"src/foo.rs");
    sha2::Digest::update(&mut hasher, b"\0");
    sha2::Digest::update(&mut hasher, b"42");
    sha2::Digest::update(&mut hasher, b"\0");
    sha2::Digest::update(&mut hasher, b"x");
    let expected: String = hasher
        .finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(finding.fingerprint, expected);
}

/// Prove which severity gate a caller gets from an explicit flag, project config, or neither.
#[test]
pub(crate) fn analyse_resolution_falls_through_cli_then_config_then_default() {
    let mut config = Config::default();
    config
        .minimum_severity
        .insert("analyse".to_string(), FailThreshold::Error);

    // No CLI override -> config wins.
    assert_eq!(
        resolve_fail_on(None, &config, "analyse", FailThreshold::Advisory),
        FailThreshold::Error
    );
    // CLI override beats config.
    assert_eq!(
        resolve_fail_on(
            Some(FailThreshold::Warning),
            &config,
            "analyse",
            FailThreshold::Advisory
        ),
        FailThreshold::Warning
    );
    // No config entry, no CLI -> binary default.
    let empty = Config::default();
    assert_eq!(
        resolve_fail_on(None, &empty, "analyse", FailThreshold::Error),
        FailThreshold::Error
    );
}

/// Report users who set no threshold can still get a document containing findings.
#[test]
pub(crate) fn report_resolution_returns_none_default_when_unset() {
    let empty = Config::default();
    assert_eq!(
        resolve_fail_on(None, &empty, "report", FailThreshold::None),
        FailThreshold::None
    );

    let mut config = Config::default();
    config
        .minimum_severity
        .insert("report".to_string(), FailThreshold::Warning);
    assert_eq!(
        resolve_fail_on(None, &config, "report", FailThreshold::None),
        FailThreshold::Warning
    );
    assert_eq!(
        resolve_fail_on(
            Some(FailThreshold::Error),
            &config,
            "report",
            FailThreshold::None
        ),
        FailThreshold::Error
    );
}

/// A gate configured for one CLI command must not change the exit policy of another.
#[test]
pub(crate) fn config_entry_for_one_command_does_not_leak_to_another() {
    let mut config = Config::default();
    config
        .minimum_severity
        .insert("analyse".to_string(), FailThreshold::Error);

    // analyse picks up its own override.
    assert_eq!(
        resolve_fail_on(None, &config, "analyse", FailThreshold::Advisory),
        FailThreshold::Error
    );
    // report does not see analyse's override.
    assert_eq!(
        resolve_fail_on(None, &config, "report", FailThreshold::None),
        FailThreshold::None
    );
}
/// Build a synthetic finding at `src/auth.rs` line 10 for the composite-score exclusion tests.
///
/// `rule_id` is the rule that `rule_settings` exclusions match, and it also appears in the message.
/// `severity` sets the finding's penalty weight in `score_report`, and `pillar` picks the pillar whose penalty bucket receives it.
///
/// Returns the `Finding` that `Finding::new` builds with high confidence, no symbol, no remediation and empty metadata.
fn synth_finding(rule_id: &str, severity: Severity, pillar: Pillar) -> Finding {
    Finding::new(FindingDescriptor {
        rule_id: rule_id.to_string(),
        message: format!("Synthetic finding for {rule_id}."),
        file_path: "src/auth.rs".to_string(),
        line: Some(10),
        severity,
        pillar,
        confidence: Confidence::High,
        symbol: None,
        remediation: None,
        metadata: serde_json::json!({}),
    })
}

/// A rule can stay visible in the report without changing scores when config excludes its weight.
#[test]
pub(crate) fn excluded_rule_findings_do_not_affect_composite_penalty() {
    let findings = vec![
        synth_finding(
            "docs.missing-public-doc",
            Severity::Advisory,
            Pillar::Documentation,
        ),
        synth_finding(
            "docs.missing-public-doc",
            Severity::Advisory,
            Pillar::Documentation,
        ),
    ];

    let baseline_config = Config::default();
    let baseline_score = score_report(&findings, &baseline_config, 10);
    assert!(
        baseline_score.composite < Some(100.0),
        "advisory findings should depress the score under default config",
    );

    let mut exclusion_config = Config::default();
    exclusion_config.rule_settings.insert(
        "docs.missing-public-doc".to_string(),
        RuleSetting {
            exclude_from_score: Some(true),
            ..RuleSetting::default()
        },
    );
    let excluded_score = score_report(&findings, &exclusion_config, 10);
    assert_eq!(
        excluded_score.composite,
        Some(100.0),
        "exclusion must zero out the rule's penalty contribution",
    );

    let doc_pillar = excluded_score
        .pillars
        .iter()
        .find(|pillar| pillar.pillar == Pillar::Documentation)
        .expect("documentation pillar present");
    assert_eq!(
        doc_pillar.findings, 2,
        "exclusion preserves the per-pillar finding count - only the penalty bucket is empty",
    );
    assert_eq!(
        doc_pillar.penalty, 0.0,
        "exclusion zeroes the penalty bucket",
    );
}

/// An ordinary actionable finding still contributes its configured scoring weight.
#[test]
pub(crate) fn non_excluded_rule_scores_normally() {
    let findings = vec![synth_finding(
        "naming.short-variable",
        Severity::Advisory,
        Pillar::Naming,
    )];
    let baseline = score_report(&findings, &Config::default(), 10);
    assert!(baseline.composite < Some(100.0));

    let mut other_excluded = Config::default();
    other_excluded.rule_settings.insert(
        "docs.missing-public-doc".to_string(),
        RuleSetting {
            exclude_from_score: Some(true),
            ..RuleSetting::default()
        },
    );
    let still_penalised = score_report(&findings, &other_excluded, 10);
    assert_eq!(
        still_penalised.composite, baseline.composite,
        "excluding one rule does not affect penalty contributions from others",
    );
}

/// Show reviewers when a security rule is visible but no longer affects the grade.
#[test]
pub(crate) fn excluding_security_rule_emits_warning_diagnostic() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_config(
        dir.path(),
        "rules:\n  security.process-command:\n    excludeFromScore: true\n",
    );
    let options = AnalysisOptions {
        paths: vec![std::path::PathBuf::from(".")],
        no_baseline: true,
        ..default_test_options()
    };
    let config = load_config(dir.path(), &options).expect("config loads");
    let report = run_analysis_in_project(dir.path(), &options, &config).expect("analysis runs");

    let diagnostic = report
        .diagnostics
        .iter()
        .find(|d| d.diagnostic_type == "excluded-security-rule-from-score")
        .expect("diagnostic must surface for excluded Security rule");
    assert!(
        diagnostic.message.contains("security.process-command"),
        "diagnostic names the affected rule: {}",
        diagnostic.message
    );
    assert!(
        !diagnostic.is_failure(),
        "warning is non-fatal; strict-mode escalation deferred",
    );
}

/// An ordinary score exclusion needs no security warning.
#[test]
pub(crate) fn excluding_non_security_rule_emits_no_diagnostic() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_config(
        dir.path(),
        "rules:\n  docs.missing-public-doc:\n    excludeFromScore: true\n",
    );
    let options = AnalysisOptions {
        paths: vec![std::path::PathBuf::from(".")],
        no_baseline: true,
        ..default_test_options()
    };
    let config = load_config(dir.path(), &options).expect("config loads");
    let report = run_analysis_in_project(dir.path(), &options, &config).expect("analysis runs");

    assert!(
        !report
            .diagnostics
            .iter()
            .any(|d| d.diagnostic_type == "excluded-security-rule-from-score"),
        "non-Security/SensitiveData exclusions are silent: {:?}",
        report.diagnostics,
    );
}

/// Reject a malformed score exclusion before the caller relies on the grade.
#[test]
pub(crate) fn exclude_from_score_rejects_non_boolean_value() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_config(
        dir.path(),
        "rules:\n  docs.missing-public-doc:\n    excludeFromScore: \"yes\"\n",
    );
    let error =
        load_config(dir.path(), &default_test_options()).expect_err("non-boolean must reject");
    assert!(
        error.contains("excludeFromScore"),
        "error names the config key: {error}",
    );
    assert!(
        error.contains("boolean"),
        "error explains the required shape: {error}",
    );
}

/// Keep score-exclusion warnings in a predictable order for review and automation.
#[test]
pub(crate) fn excluded_security_rule_diagnostics_are_sorted_by_rule_id() {
    // Several security-related rules may be excluded from scoring. Stable diagnostic order lets callers compare JSON or HTML across scans.
    let dir = tempfile::tempdir().expect("tempdir");
    write_config(
        dir.path(),
        "rules:\n  \
         security.process-command:\n    excludeFromScore: true\n  \
         sensitive-data.api-key-pattern:\n    excludeFromScore: true\n",
    );
    let options = AnalysisOptions {
        paths: vec![std::path::PathBuf::from(".")],
        no_baseline: true,
        ..default_test_options()
    };
    let config = load_config(dir.path(), &options).expect("config loads");
    let report = run_analysis_in_project(dir.path(), &options, &config).expect("analysis runs");

    let security_diagnostics: Vec<&str> = report
        .diagnostics
        .iter()
        .filter(|d| d.diagnostic_type == "excluded-security-rule-from-score")
        .map(|d| d.message.as_str())
        .collect();
    assert_eq!(
        security_diagnostics.len(),
        2,
        "both excluded rules surface: {security_diagnostics:?}"
    );
    let mut sorted = security_diagnostics.clone();
    sorted.sort();
    assert_eq!(
        security_diagnostics, sorted,
        "diagnostics must already be sorted by rule id; got {security_diagnostics:?}"
    );
}

/// Report an unsupported scoring setting on a user-authored rule before scanning.
#[test]
pub(crate) fn custom_rules_cannot_set_exclude_from_score() {
    // `enabled` is the only custom-rule setting under `rules.<id>`. An unsupported score setting must fail before the caller sees a grade.
    let dir = tempfile::tempdir().expect("tempdir");
    write_config(
        dir.path(),
        r#"
rules:
  custom.fake-secret:
    excludeFromScore: true
custom_rules:
  - id: custom.fake-secret
    pillar: Security
    severity: warning
    message: Fake secret pattern
    scope: text
    pattern: 'SECRET_TOKEN'
"#,
    );
    let error = load_config(dir.path(), &default_test_options())
        .expect_err("custom rule + excludeFromScore must reject at load time");
    assert!(
        error.contains("custom rule `custom.fake-secret`")
            && error.contains("only supports `enabled`"),
        "error names the rule + the loader restriction: {error}",
    );
}

/// A target named from outside its project gets the same project-wide checks as an in-project call.
#[test]
pub(crate) fn explicit_scan_target_makes_project_context_caller_cwd_invariant() {
    let _guard = analysis_lock();
    let sandbox = tempfile::tempdir().expect("sandbox");
    let project = sandbox.path().join("project");
    let empty_cwd = sandbox.path().join("empty-cwd");
    let stray_cwd = sandbox.path().join("stray-cwd");
    fs::create_dir_all(project.join("src")).expect("project source directory");
    fs::create_dir_all(&empty_cwd).expect("empty caller directory");
    fs::create_dir_all(&stray_cwd).expect("stray caller directory");
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"cwd-proof\"\nversion = \"0.1.0\"\n",
    )
    .expect("project manifest");
    fs::write(project.join("README.md"), "# CWD proof\n").expect("project readme");
    fs::write(
        project.join("src/lib.rs"),
        "mod sibling;\nfn private_candidate() {}\n",
    )
    .expect("selected source");
    fs::write(project.join("src/sibling.rs"), "pub fn used() {}\n").expect("unselected sibling");
    fs::write(
        stray_cwd.join("Cargo.toml"),
        "[package]\nname = \"stray\"\nversion = \"0.1.0\"\n",
    )
    .expect("stray manifest");
    fs::write(stray_cwd.join("stray.rs"), "fn caller_only() {}\n").expect("stray Rust source");

    let original_cwd = std::env::current_dir().expect("original cwd");
    let _restore = RestoreCurrentDir(original_cwd);
    let target = project
        .join("src/lib.rs")
        .canonicalize()
        .expect("selected source canonical path");
    let scan = |caller: &Path| {
        std::env::set_current_dir(caller).expect("set caller cwd");
        let cli = Cli::try_parse_from([
            "gruff-rs",
            "analyse",
            "--no-config",
            "--no-baseline",
            "--format",
            "json",
            "--fail-on",
            "none",
            target.to_str().expect("UTF-8 fixture path"),
        ])
        .expect("CLI target parses");
        let Commands::Analyse(args) = cli.command else {
            panic!("expected analyse command");
        };
        let cli_fail_on = args.fail_on;
        let deep_scan_budget = args.deep_scan_budget.clone();
        let base = options_from_analyse(*args, FailThreshold::Advisory);
        let (root, options, config) = resolve_command_setup(
            base,
            cli_fail_on,
            "analyse",
            FailThreshold::Advisory,
            deep_scan_budget.as_ref(),
        )
        .expect("command setup resolves");
        let report = run_analysis_in_project(&root, &options, &config).expect("analysis succeeds");
        (root, options, report)
    };

    let (empty_root, empty_options, empty_report) = scan(&empty_cwd);
    let (stray_root, stray_options, stray_report) = scan(&stray_cwd);
    let expected_root = project.canonicalize().expect("project canonical root");

    assert_eq!(empty_root, expected_root);
    assert_eq!(stray_root, expected_root);
    assert_eq!(empty_options.paths, vec![PathBuf::from("src/lib.rs")]);
    assert_eq!(stray_options.paths, empty_options.paths);
    assert_eq!(empty_report.run.project_root, stray_report.run.project_root);
    assert_eq!(
        serde_json::to_value(&empty_report.paths).expect("paths serialize"),
        serde_json::to_value(&stray_report.paths).expect("paths serialize")
    );
    assert_eq!(empty_report.diagnostics, stray_report.diagnostics);
    assert_eq!(
        serde_json::to_value(&empty_report.findings).expect("findings serialize"),
        serde_json::to_value(&stray_report.findings).expect("findings serialize")
    );
    assert_eq!(
        serde_json::to_value(&empty_report.score).expect("score serializes"),
        serde_json::to_value(&stray_report.score).expect("score serializes")
    );
    assert!(diagnostic_types(&empty_report).contains(&"partial-context-rule-suppressed"));
}

/// Explicit baseline paths retain their shell meaning when analysis loads config from another directory.
#[test]
pub(crate) fn typed_baseline_paths_are_read_from_the_launch_directory() {
    // `--generate-baseline ../../base.json` and `--baseline ../../base.json` typed two levels inside the project name
    // the project's own file. Read against the project root they named a file above it: the write landed outside the
    // project, and the read missed and published the joined host path.
    let _guard = analysis_lock();
    let sandbox = tempfile::tempdir().expect("sandbox");
    let project = sandbox.path().join("outer/inner/project");
    let nested = project.join("a/b");
    fs::create_dir_all(&nested).expect("nested launch directory");
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"baseline-proof\"\nversion = \"0.1.0\"\n",
    )
    .expect("project manifest");
    fs::write(
        project.join("lib.rs"),
        "pub fn probe(rx: i32) -> i32 {\n    rx + rx\n}\n",
    )
    .expect("project source");

    let original_cwd = std::env::current_dir().expect("original cwd");
    let _restore = RestoreCurrentDir(original_cwd);
    std::env::set_current_dir(&nested).expect("enter the nested launch directory");
    let scan = |baseline_flag: &str, baseline_path: &str| {
        let cli = Cli::try_parse_from([
            "gruff-rs",
            "analyse",
            "--no-config",
            "--format",
            "json",
            "--fail-on",
            "none",
            baseline_flag,
            baseline_path,
            "../..",
        ])
        .expect("CLI parses");
        let Commands::Analyse(args) = cli.command else {
            panic!("expected analyse command");
        };
        let cli_fail_on = args.fail_on;
        let deep_scan_budget = args.deep_scan_budget.clone();
        let base = options_from_analyse(*args, FailThreshold::Advisory);
        let (root, options, config) = resolve_command_setup(
            base,
            cli_fail_on,
            "analyse",
            FailThreshold::Advisory,
            deep_scan_budget.as_ref(),
        )
        .expect("command setup resolves");
        run_analysis_in_project(&root, &options, &config)
    };

    scan("--generate-baseline", "../../base.json").expect("generate succeeds");
    assert!(project.join("base.json").is_file());
    assert!(!sandbox.path().join("outer/base.json").exists());

    let applied = scan("--baseline", "../../base.json").expect("apply succeeds");
    let baseline = applied.baseline.expect("the baseline is applied");
    assert_eq!(baseline.path, "base.json");

    let missing =
        scan("--baseline", "../../missing.json").expect_err("a missing baseline is an error");
    assert!(
        !missing
            .message()
            .contains(&sandbox.path().display().to_string()),
        "{missing}"
    );
}

/// Nested Git repositories (standard `.git` directory or worktree `.git` file) stop project-root discovery from escaping into an ancestor repository.
#[test]
pub(crate) fn project_root_stops_at_git_boundary_for_nested_repos() {
    let sandbox = tempfile::tempdir().expect("sandbox");
    let parent = sandbox.path().join("parent");
    let nested_dir_repo = parent.join("scratch/polyglot");
    let nested_file_repo = parent.join("scratch/worktree");
    fs::create_dir_all(nested_dir_repo.join(".git")).expect("git dir");
    fs::create_dir_all(nested_dir_repo.join("docs")).expect("docs dir");
    fs::create_dir_all(nested_dir_repo.join("src-tauri/src")).expect("nested crate");
    fs::create_dir_all(nested_file_repo.join("sub")).expect("worktree subdir");
    fs::write(parent.join("Cargo.toml"), "[package]\nname = \"parent\"\n").expect("parent cargo");
    fs::write(
        parent.join(".gruff-rs.yaml"),
        format!("schemaVersion: {SCHEMA_VERSION}\n"),
    )
    .expect("parent config");
    fs::write(
        nested_dir_repo.join("src-tauri/Cargo.toml"),
        "[package]\nname = \"app\"\n",
    )
    .expect("nested cargo");
    fs::write(
        nested_dir_repo.join("src-tauri/src/lib.rs"),
        "pub fn ok() {}\n",
    )
    .expect("nested source");
    fs::write(nested_file_repo.join(".git"), "gitdir: /tmp/example\n").expect("git file");

    let canonical_parent = parent.canonicalize().expect("canonical parent");
    let canonical_dir_repo = nested_dir_repo.canonicalize().expect("canonical dir repo");
    let canonical_crate = nested_dir_repo
        .join("src-tauri")
        .canonicalize()
        .expect("canonical nested crate");
    let canonical_file_repo = nested_file_repo
        .canonicalize()
        .expect("canonical worktree repo");

    let (root, paths) = command_setup::resolve_scan_context(
        &canonical_parent,
        &[PathBuf::from("scratch/polyglot")],
    )
    .expect("resolve nested git dir repo");
    assert_eq!(root, canonical_dir_repo);
    assert_eq!(paths, vec![PathBuf::from(".")]);

    let (docs_root, docs_paths) = command_setup::resolve_scan_context(
        &canonical_parent,
        &[PathBuf::from("scratch/polyglot/docs")],
    )
    .expect("resolve subdir inside nested git repo");
    assert_eq!(docs_root, canonical_dir_repo);
    assert_eq!(docs_paths, vec![PathBuf::from("docs")]);

    let (crate_root, crate_paths) = command_setup::resolve_scan_context(
        &canonical_parent,
        &[PathBuf::from("scratch/polyglot/src-tauri/src/lib.rs")],
    )
    .expect("resolve nested crate");
    assert_eq!(crate_root, canonical_crate);
    assert_eq!(crate_paths, vec![PathBuf::from("src/lib.rs")]);

    let (wt_root, wt_paths) = command_setup::resolve_scan_context(
        &canonical_parent,
        &[PathBuf::from("scratch/worktree/sub")],
    )
    .expect("resolve nested git worktree file");
    assert_eq!(wt_root, canonical_file_repo);
    assert_eq!(wt_paths, vec![PathBuf::from("sub")]);
}

/// A linked directory gives callers the same relative paths and finding identities as the real project.
#[cfg(unix)]
#[test]
pub(crate) fn linked_project_target_keeps_relative_report_paths_and_identities() {
    let _guard = analysis_lock();
    let sandbox = tempdir().expect("temporary caller");
    let caller = sandbox.path().canonicalize().expect("canonical caller");
    let project = caller.join("project");
    fs::create_dir_all(project.join(".git")).expect("Git marker");
    fs::write(project.join("lib.rs"), "pub fn calculate() {}\n").expect("fixture source");
    std::os::unix::fs::symlink(&project, caller.join("linked")).expect("project link");

    let scan = |target: &str| {
        let (root, paths) = command_setup::resolve_scan_context(&caller, &[PathBuf::from(target)])
            .expect("resolve project targets");
        assert_eq!(root, project);
        let report = analyse_project_paths(&root, paths);
        assert_eq!(report.paths.analysed_files, 1);
        serde_json::to_value(report).expect("serialize relative report")
    };
    let direct = scan("project");
    let linked = scan("linked");
    assert_eq!(linked["run"]["inputs"], serde_json::json!(["."]));
    assert_eq!(linked["findings"], direct["findings"]);
    assert_eq!(linked["paths"], direct["paths"]);
}

/// The directory walker applies the owning project's policy to named directory links.
#[cfg(unix)]
#[test]
pub(crate) fn ignored_directory_link_keeps_its_typed_path() {
    let _guard = analysis_lock();
    let sandbox = tempdir().expect("tempdir");
    let root = sandbox.path().canonicalize().expect("root");
    fs::create_dir(root.join("src")).expect("source directory");
    fs::create_dir(root.join("vendor")).expect("vendor directory");
    fs::write(root.join("src/lib.rs"), "pub fn calculate() {}").expect("source");
    fs::create_dir(root.join(".git")).expect("Git marker");
    fs::write(
        root.join(".gitignore"),
        "allowed/git-skipped.rs\nsrc/real-skipped.rs\n",
    )
    .expect("Git ignores");
    // Check Git and config exclusions under both spellings of an explicitly named directory link.
    for file in ["git-skipped.rs", "real-skipped.rs", "config-skipped.rs"] {
        fs::write(root.join("src").join(file), "pub fn ignored() {}").expect("ignored source");
    }
    write_config(
        &root,
        "paths:\n  ignore: ['vendor/**', 'allowed/config-skipped.rs']\n",
    );
    std::os::unix::fs::symlink(root.join("src"), root.join("vendor/link")).expect("source link");
    let (project, paths) =
        command_setup::resolve_scan_context(&root, &[PathBuf::from("vendor/link")])
            .expect("resolve target");
    assert_eq!(project, root);
    assert_eq!(paths, [PathBuf::from("vendor/link")]);
    let report = run_project_analysis(
        &project,
        AnalysisOptions {
            paths,
            no_config: false,
            ..default_test_options()
        },
    )
    .expect("scan");
    assert_eq!(report.paths.analysed_files, 0);
    std::os::unix::fs::symlink(root.join("src"), root.join("allowed")).expect("allowed link");
    let (_, allowed) = command_setup::resolve_scan_context(&root, &[PathBuf::from("allowed")])
        .expect("resolve allowed");
    let allowed = run_project_analysis(
        &root,
        AnalysisOptions {
            paths: allowed,
            no_config: false,
            ..default_test_options()
        },
    )
    .expect("allowed scan");
    assert_eq!(allowed.paths.analysed_files, 1);
    assert!(allowed
        .findings
        .iter()
        .any(|finding| finding.file_path == "src/lib.rs"));

    // A launch inside the owning project must still exclude the alias when a nested crate has its own manifest.
    fs::write(
        root.join("src/Cargo.toml"),
        "[package]\nname = 'nested'\nversion = '0.1.0'\n",
    )
    .expect("nested crate");
    let (project, paths) =
        command_setup::resolve_scan_context(&root.join("vendor"), &[PathBuf::from("link")])
            .expect("resolve from within the owning project");
    assert_eq!(project, root);
    assert_eq!(paths, [PathBuf::from("vendor/link")]);
    // A sibling project can still scan the external crate through the same link under the enclosing project's config.
    let sibling = root.join("sibling");
    fs::create_dir_all(sibling.join(".git")).expect("independent caller");
    let (project, paths) =
        command_setup::resolve_scan_context(&sibling, &[PathBuf::from("../vendor/link")])
            .expect("resolve from an independent project");
    assert_eq!(project, root.join("src"));
    assert_eq!(paths, [PathBuf::from(".")]);
}

/// Directory links keep their default and nested Git exclusions when the caller moves within the same repository.
#[cfg(unix)]
#[test]
pub(crate) fn linked_crate_exclusions_are_independent_of_launch_directory() {
    let _guard = analysis_lock();
    let sandbox = tempdir().expect("temporary repository");
    let root = sandbox.path().canonicalize().expect("repository root");
    let project = root.join("crate");
    for folder in [".git", "crate", "work", "target", "vendor", "links"] {
        fs::create_dir(root.join(folder)).expect("fixture directory");
    }
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = 'linked'\nversion = '0.1.0'\n",
    )
    .expect("manifest");
    fs::write(project.join("lib.rs"), "pub fn calculate() {}\n").expect("source");
    fs::write(project.join(".gitignore"), "/generated/\n").expect("crate ignore file");
    fs::write(root.join("links/.gitignore"), "/private/\n").expect("nested ignore file");
    for (alias, expected_files) in [
        ("target/tool", 0),
        ("vendor/tool", 0),
        ("links/private", 0),
        ("links/public", 2),
    ] {
        std::os::unix::fs::symlink(&project, root.join(alias)).expect("crate link");
        for (caller, target) in [
            (&root, PathBuf::from(alias)),
            (&root.join("work"), Path::new("..").join(alias)),
        ] {
            let (scan_root, paths) =
                command_setup::resolve_scan_context(caller, &[target]).expect("resolve crate link");
            assert_eq!(
                analyse_project_paths(&scan_root, paths)
                    .paths
                    .analysed_files,
                expected_files,
                "{alias} from {}",
                caller.display()
            );
        }
    }
}

/// Restore the caller's working directory after exercising a CLI path lookup in a test.
///
/// The guard runs during ordinary cleanup and if the assertion panics.
/// Later tests start from the original directory when restoration succeeds.
struct RestoreCurrentDir(PathBuf);

impl Drop for RestoreCurrentDir {
    /// Switch the process back to the working directory this guard saved, ignoring any error so cleanup never panics.
    /// Returns unit.
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

/// Write two files with the same reviewed findings and a baseline from a whole-project scan of both.
///
/// `dir` is the project root that receives `a.rs`, `b.rs`, a README and `baseline.json`.
/// Returns the number of findings the whole-project scan reviewed.
pub(super) fn write_two_file_baseline_project(dir: &Path) -> usize {
    fs::write(dir.join("README.md"), "# Fixture\n").expect("readme write");
    for name in ["a.rs", "b.rs"] {
        fs::write(dir.join(name), "pub fn one() {}\npub fn two() {}\n").expect("fixture write");
    }
    let generated = run_project_analysis(
        dir,
        AnalysisOptions {
            generate_baseline: Some(PathBuf::from("baseline.json")),
            no_config: true,
            ..default_test_options()
        },
    )
    .expect("baseline generation succeeds");
    generated.findings.len()
}

/// A scan narrowed to some files, by path or by a diff, never reports the skipped files' reviewed baseline rows as resolved.
#[test]
pub(crate) fn partial_scan_reports_no_reviewed_row_resolved() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    let reviewed = write_two_file_baseline_project(dir.path());
    assert!(
        reviewed >= 2,
        "each file must add a reviewed finding, got {reviewed}"
    );

    // With the two cross-crate rules off, the run never lists the files it skipped, so only the requested paths show the scan is partial.
    let rules_off = format!(
        "schemaVersion: {SCHEMA_VERSION}\nrules:\n  dead-code.unused-private-item-candidate:\n    enabled: false\n  waste.unwrap-expect:\n    enabled: false\n"
    );
    for config in [None, Some(rules_off)] {
        if let Some(text) = &config {
            fs::write(dir.path().join(".gruff-rs.yaml"), text).expect("config write");
        }
        let partial = run_project_analysis(
            dir.path(),
            AnalysisOptions {
                paths: vec![PathBuf::from("a.rs")],
                baseline: Some(PathBuf::from("baseline.json")),
                no_config: config.is_none(),
                no_baseline: false,
                ..default_test_options()
            },
        )
        .expect("analysis succeeds");
        let baseline = partial.baseline.as_ref().expect("baseline present");
        // b.rs was never read, so its reviewed rows are unknown rather than resolved.
        assert_eq!(baseline.absent_count, 0, "config {config:?}");
        assert!(baseline.unchanged_count > 0, "a.rs findings stay reviewed");
    }

    // A diff narrows the scan too: one naming only a.rs (cross-crate rules off), and one naming no Rust file (default rules).
    let a_patch = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -2,1 +2,1 @@\n-pub fn two() {}\n+pub fn two() {}\n";
    let readme_patch = "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,1 +1,1 @@\n-# Old\n+# Fixture\n";
    for (patch, no_config) in [(a_patch, false), (readme_patch, true)] {
        fs::write(dir.path().join("scope.patch"), patch).expect("patch write");
        let diff_scan = run_project_analysis(
            dir.path(),
            AnalysisOptions {
                paths: vec![PathBuf::from(".")],
                baseline: Some(PathBuf::from("baseline.json")),
                diff: Some(DiffSelection::Patch {
                    path: dir.path().join("scope.patch"),
                    scope: ChangedScope::Symbol,
                }),
                no_config,
                no_baseline: false,
                ..default_test_options()
            },
        )
        .expect("diff analysis succeeds");
        let baseline = diff_scan.baseline.as_ref().expect("baseline present");
        assert_eq!(baseline.absent_count, 0, "patch {patch:?}");
    }
}

/// A root scan cannot resolve reviewed rows when a selected Rust source no longer parses.
#[test]
pub(crate) fn incomplete_root_scan_preserves_reviewed_rows() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    write_two_file_baseline_project(dir.path());
    fs::write(dir.path().join("b.rs"), "pub fn broken(").expect("fixture write");
    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            baseline: Some(PathBuf::from("baseline.json")),
            no_config: true,
            no_baseline: false,
            ..default_test_options()
        },
    )
    .expect("scan report");
    assert!(report
        .diagnostics
        .iter()
        .any(|note| note.diagnostic_type == "parse-error"));
    assert_eq!(report.baseline.expect("reviewed baseline").absent_count, 0);
    fs::write(dir.path().join("b.rs"), "pub fn restored() {}").expect("restored source");
    write_config(
        dir.path(),
        "deepScanBudget:\n  maxLines: 1\n  maxBytes: 1\n",
    );
    let bounded = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            baseline: Some(PathBuf::from("baseline.json")),
            no_config: false,
            no_baseline: false,
            ..default_test_options()
        },
    )
    .expect("bounded scan");
    assert!(bounded
        .diagnostics
        .iter()
        .any(|note| note.diagnostic_type == "bounded-deep-scan"));
    assert_eq!(bounded.baseline.expect("baseline").absent_count, 0);
}

/// A whole-project scan spelled `./` still counts as complete, so baseline rows for a deleted file are reported resolved.
#[test]
pub(crate) fn root_spelling_scan_still_reports_removed_rows_resolved() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    write_two_file_baseline_project(dir.path());
    fs::remove_file(dir.path().join("b.rs")).expect("b.rs removed");

    let full = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("./")],
            baseline: Some(PathBuf::from("baseline.json")),
            no_config: true,
            no_baseline: false,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");
    let baseline = full.baseline.as_ref().expect("baseline present");
    assert!(
        baseline.absent_count > 0,
        "the deleted file's rows are resolved"
    );
}
