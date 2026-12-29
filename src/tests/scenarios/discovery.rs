//! Scenario tests for source discovery: which files a scan reaches, which it skips, and which it reports as diagnostics.
//!
//! Cases cover ignore globs, config ignores under `include_ignored`, invalid UTF-8 text and binary certificate files.
//! A failure here means a user's scan would analyse, skip, or report the wrong files, or end with the wrong outcome.

use super::stable_identity::write_two_file_baseline_project;
use super::*;

#[test]
fn partial_workflow_diff_cannot_resolve_reviewed_rows() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    write_two_file_baseline_project(dir.path());
    fs::remove_file(dir.path().join("b.rs")).expect("remove b");
    fs::create_dir_all(dir.path().join(".github/workflows")).expect("workflows");
    fs::write(dir.path().join(".github/workflows/ci.yml"), "name: ci\n").expect("workflow");
    let path = dir.path().join("scope.patch");
    fs::write(
        &path,
        "--- a/a.rs\n+++ b/a.rs\n@@ -1 +1 @@\n-old\n+pub fn one() {}\n",
    )
    .expect("patch");
    for text_only in [false, true] {
        if text_only {
            fs::remove_file(dir.path().join("a.rs")).expect("remove a");
        }
        let report = run_project_analysis(
            dir.path(),
            AnalysisOptions {
                baseline: Some(PathBuf::from("baseline.json")),
                diff: Some(DiffSelection::Patch {
                    path: path.clone(),
                    scope: ChangedScope::Symbol,
                }),
                no_config: true,
                no_baseline: false,
                ..default_test_options()
            },
        )
        .expect("diff scan");
        assert_eq!(report.baseline.expect("baseline").absent_count, 0);
    }
}

#[cfg(unix)]
#[test]
fn partial_root_link_cannot_resolve_reviewed_rows() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    write_two_file_baseline_project(dir.path());
    std::os::unix::fs::symlink(dir.path(), dir.path().join("alias")).expect("link");
    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("alias")],
            baseline: Some(PathBuf::from("baseline.json")),
            no_config: true,
            no_baseline: false,
            ..default_test_options()
        },
    )
    .expect("alias scan");
    assert_eq!(report.baseline.expect("baseline").absent_count, 0);
}

#[cfg(unix)]
#[test]
fn partial_external_link_has_an_explanation() {
    let dir = tempdir().expect("tempdir");
    let external = tempdir().expect("external");
    fs::write(external.path().join("a.rs"), "pub fn a() {}\n").expect("external source");
    std::os::unix::fs::symlink(external.path(), dir.path().join("linked")).expect("link");
    let result = discover_paths(dir.path(), &["linked"], true);
    assert_eq!(result.ignored_paths, ["linked"]);
    assert!(result.files.is_empty());
}

/// Git can store an ignore file that links to a device, and the walker would read it without end. A pipe nobody writes to blocks the same way.
/// Such a file counts as missing, and every other ignore file still applies, also when the pipe lies above the scanned project.
#[cfg(unix)]
#[test]
fn an_ignore_file_that_never_ends_counts_as_missing() {
    let dir = tempdir().expect("tempdir");
    write_rust_files(
        dir.path(),
        &[
            "src/lib.rs",
            "src/skipped.rs",
            "src/other.rs",
            "src/build/gen.rs",
            "src/deep/kept.rs",
            "src/deep/skipped.rs",
            "src/open/local.rs",
            "src/open/skipped.rs",
            "src/open/wanted.rs",
            "nested/lib.rs",
            "nested/skipped.rs",
        ],
    );
    for repository in [".git", "nested/.git"] {
        fs::create_dir_all(dir.path().join(repository)).expect("repository");
    }
    for (path, rules) in [
        (".gitignore", "skipped.rs\nbuild/\n"),
        ("src/.ignore", "other.rs\n!wanted.rs\n"),
        ("src/open/.gitignore", "!skipped.rs\nwanted.rs\nlocal.rs\n"),
    ] {
        fs::write(dir.path().join(path), rules).expect("ignore file");
    }
    let discovered = |project: &str| {
        let project = dir.path().join(project);
        finish_in_time(move || {
            let found = discover_paths(&project, &["."], false);
            let names = found.files.into_iter().map(|file| file.display_path);
            names.collect::<Vec<_>>()
        })
    };
    let expected = [
        "nested/lib.rs",
        "nested/skipped.rs",
        "src/deep/kept.rs",
        "src/lib.rs",
        "src/open/skipped.rs",
        "src/open/wanted.rs",
    ];
    assert_eq!(discovered("").expect("walk without a pipe"), expected);
    let compare = || {
        for (pipe, project) in [
            ("src/deep/.gitignore", ""),
            (".ignore", ""),
            (".ignore", "nested"),
            ("src/deep/.gitignore", "src"),
        ] {
            let without_pipe = discovered(project);
            let pipe = dir.path().join(pipe);
            make_pipe(&pipe);
            assert_eq!(discovered(project), without_pipe, "{}", pipe.display());
            fs::remove_file(pipe).expect("remove pipe");
        }
    };
    compare();
    // Outside a repository, `.gitignore` files do not count.
    fs::remove_dir(dir.path().join(".git")).expect("remove repository");
    compare();
    // A Jujutsu repository counts as well.
    fs::create_dir(dir.path().join(".jj")).expect("repository");
    compare();
}

#[test]
pub(crate) fn project_ignore_globs_match_external_hidden_directories() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    for path in [
        ".claude/hooks",
        ".codex/hooks",
        ".agents/skills",
        ".goat-flow/tasks",
        ".github/workflows",
        "src",
    ] {
        fs::create_dir_all(dir.path().join(path)).expect("fixture dir");
    }
    for (path, body) in [
        (".claude/hooks/a.sh", "#!/usr/bin/env bash\n"),
        (".codex/hooks/a.sh", "#!/usr/bin/env bash\n"),
        (".agents/skills/a.md", "# Skill\n"),
        (".goat-flow/tasks/a.md", "# Task\n"),
        (".github/workflows/ci.yml", "name: ci\n"),
        ("src/lib.rs", "pub fn ready() {}\n"),
    ] {
        fs::write(dir.path().join(path), body).expect("fixture file");
    }

    let ignored_paths = [
        "**/.claude/**",
        "**/.codex/**",
        "**/.agents/**",
        "**/.goat-flow/**",
        "**/.github/**",
    ]
    .map(str::to_string)
    .to_vec();
    let config = Config {
        ignored_path_matchers: compile_path_matchers(&ignored_paths),
        ignored_paths,
        ..Config::default()
    };
    let discovery = discover_sources(
        Path::new("."),
        &AnalysisOptions {
            paths: vec![dir.path().to_path_buf()],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
        &config,
    );
    let discovered_paths: Vec<&str> = discovery
        .files
        .iter()
        .map(|file| file.display_path.as_str())
        .collect();

    assert_eq!(discovered_paths.len(), 1, "{discovered_paths:?}");
    assert!(discovered_paths[0].ends_with("/src/lib.rs"));
    for ignored_dir in [".claude", ".codex", ".agents", ".goat-flow", ".github"] {
        assert!(
            discovery
                .ignored_paths
                .iter()
                .any(|path| path.ends_with(&format!("/{ignored_dir}"))),
            "missing ignored dir `{ignored_dir}` in {:?}",
            discovery.ignored_paths
        );
    }
}

#[test]
pub(crate) fn discovery_includes_security_relevant_text_names_and_extensions() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    let private_key_marker = concat!("-----BEGIN ", "PRIVATE KEY-----\n");
    for path in [".cargo", "infra", "certs"] {
        fs::create_dir_all(dir.path().join(path)).expect("fixture dir");
    }
    for (path, body) in [
        ("Dockerfile", "FROM scratch\n"),
        ("Makefile", "test:\n\tcargo test\n"),
        ("justfile", "test:\n    cargo test\n"),
        (".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"),
        (".pypirc", "[pypi]\nusername = __token__\n"),
        ("Cargo.lock", "[[package]]\nname = \"demo\"\n"),
        ("infra/main.tf", "resource \"x\" \"y\" {}\n"),
        ("infra/secrets.tfvars", "database_password = \"secret\"\n"),
        ("certs/private.pem", private_key_marker),
        ("certs/tls.key", private_key_marker),
        (".cargo/config", "[net]\ngit-fetch-with-cli = true\n"),
    ] {
        fs::write(dir.path().join(path), body).expect("fixture file");
    }

    let discovery = discover_sources(
        dir.path(),
        &AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
        &Config::default(),
    );
    let discovered_paths: BTreeSet<&str> = discovery
        .files
        .iter()
        .map(|file| file.display_path.as_str())
        .collect();

    for expected in [
        ".cargo/config",
        ".npmrc",
        ".pypirc",
        "Cargo.lock",
        "Dockerfile",
        "Makefile",
        "certs/private.pem",
        "certs/tls.key",
        "infra/main.tf",
        "infra/secrets.tfvars",
        "justfile",
    ] {
        assert!(
            discovered_paths.contains(expected),
            "missing `{expected}` from discovered paths: {discovered_paths:?}"
        );
    }
}

#[test]
pub(crate) fn fallback_matches_any_depth_and_keeps_ordinary_control_directories() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    for path in [
        "target/root.rs",
        "nested/target/deep.rs",
        "cache/visible.rs",
        "generated/visible.rs",
        "tmp/visible.rs",
        ".goat-flow/visible.rs",
    ] {
        let absolute = dir.path().join(path);
        fs::create_dir_all(absolute.parent().expect("fixture parent")).expect("fixture dir");
        fs::write(absolute, "pub fn visible() {}\n").expect("fixture file");
    }

    let discovery = discover_sources(
        dir.path(),
        &AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
        &Config::default(),
    );
    let discovered: BTreeSet<&str> = discovery
        .files
        .iter()
        .map(|file| file.display_path.as_str())
        .collect();

    assert_eq!(
        discovered,
        BTreeSet::from([
            ".goat-flow/visible.rs",
            "cache/visible.rs",
            "generated/visible.rs",
            "tmp/visible.rs",
        ])
    );
    assert!(discovery.ignored_paths.iter().any(|path| path == "target"));
    assert!(discovery
        .ignored_paths
        .iter()
        .any(|path| path == "nested/target"));
}

#[test]
pub(crate) fn ancestor_gitignore_disables_fallback_for_its_subtree() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    for path in ["packages/app/target", "packages/other/target"] {
        fs::create_dir_all(dir.path().join(path)).expect("fixture dir");
    }
    fs::write(dir.path().join("packages/app/.gitignore"), "*.log\n").expect("gitignore write");
    fs::write(
        dir.path().join("packages/app/target/visible.rs"),
        "pub fn visible() {}\n",
    )
    .expect("visible file");
    fs::write(
        dir.path().join("packages/other/target/hidden.rs"),
        "pub fn hidden() {}\n",
    )
    .expect("hidden file");

    let discovery = discover_sources(
        dir.path(),
        &AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
        &Config::default(),
    );
    let discovered: BTreeSet<&str> = discovery
        .files
        .iter()
        .map(|file| file.display_path.as_str())
        .collect();

    assert!(discovered.contains("packages/app/target/visible.rs"));
    assert!(!discovered.contains("packages/other/target/hidden.rs"));
}

#[test]
pub(crate) fn explicit_files_bypass_git_and_fallback_but_not_vcs_internals() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("dist")).expect("dist dir");
    fs::create_dir_all(dir.path().join(".git")).expect("vcs dir");
    fs::write(dir.path().join(".gitignore"), "dist/\n").expect("gitignore write");
    fs::write(dir.path().join("dist/explicit.rs"), "pub fn visible() {}\n").expect("explicit file");
    fs::write(dir.path().join(".git/config.rs"), "pub fn hidden() {}\n").expect("vcs file");

    let discovery = discover_sources(
        dir.path(),
        &AnalysisOptions {
            paths: vec![
                PathBuf::from("dist/explicit.rs"),
                PathBuf::from(".git/config.rs"),
            ],
            include_ignored: true,
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
        &Config::default(),
    );

    assert_eq!(
        discovery
            .files
            .iter()
            .map(|file| file.display_path.as_str())
            .collect::<Vec<_>>(),
        vec!["dist/explicit.rs"]
    );
    assert!(discovery
        .ignored_path_details
        .iter()
        .any(|entry| entry.path == ".git/config.rs" && entry.pattern.as_deref() == Some(".git")));
    assert!(crate::discovery::classify_explicit_file(
        dir.path(),
        &dir.path().join("dist/explicit.rs"),
        &Config::default()
    )
    .is_none());
}

/// A text file skipped for invalid UTF-8 was never read, so a root scan keeps its reviewed rows rather than resolving them.
#[test]
pub(crate) fn root_scan_with_a_skipped_non_utf8_file_preserves_reviewed_rows() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    // Sensitive-data findings are never baselined, so a config text rule supplies the reviewed finding.
    write_config(
        dir.path(),
        "custom_rules:\n  - id: custom.todo-marker\n    pillar: Documentation\n    severity: advisory\n    message: TODO marker\n    scope: text\n    pattern: TODO\n",
    );
    fs::write(dir.path().join("README.md"), "# Fixture\n").expect("readme write");
    fs::write(
        dir.path().join("notes.txt"),
        "TODO: rotate the staging token\n",
    )
    .expect("notes write");
    let options = |baseline: AnalysisOptions| AnalysisOptions {
        no_config: false,
        ..baseline
    };
    let generated = run_project_analysis(
        dir.path(),
        options(AnalysisOptions {
            generate_baseline: Some(PathBuf::from("baseline.json")),
            ..default_test_options()
        }),
    )
    .expect("baseline generation succeeds");
    assert!(generated
        .findings
        .iter()
        .any(|finding| finding.file_path == "notes.txt"));

    fs::write(
        dir.path().join("notes.txt"),
        b"TODO: rotate the staging token\n\x80\n",
    )
    .expect("invalid notes write");
    let report = run_project_analysis(
        dir.path(),
        options(AnalysisOptions {
            baseline: Some(PathBuf::from("baseline.json")),
            no_baseline: false,
            ..default_test_options()
        }),
    )
    .expect("scan report");
    assert!(report
        .diagnostics
        .iter()
        .any(|note| note.diagnostic_type == "read-skip-non-utf8"));
    assert_eq!(report.baseline.expect("reviewed baseline").absent_count, 0);
}

#[test]
pub(crate) fn broad_scan_skips_invalid_utf8_low_risk_text_non_fatally() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("logs")).expect("logs dir");
    fs::write(dir.path().join("logs/boot.txt"), b"boot\x80log").expect("invalid txt write");

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: true,
            no_baseline: true,
            fail_on: FailThreshold::None,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");

    assert_eq!(diagnostic_types(&report), vec!["read-skip-non-utf8"]);
    let paths = &crate::machine_contract::analysis_value(&report)["paths"];
    assert_eq!(paths["analysedFiles"], 0);
    assert_eq!(
        paths["extensions"]["rs"]["paths"]["scanned"],
        serde_json::json!([])
    );
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.file_path.as_deref(), Some("logs/boot.txt"));
    assert!(!diagnostic.is_failure());
    assert!(!diagnostic.message.contains("boot"));
    assert!(!diagnostic.message.contains("index"));
    assert_eq!(
        RunOutcome::classify(&report, FailThreshold::None, None),
        RunOutcome::Success
    );
}

/// A broad scan that meets invalid UTF-8 in `.env` or a CI workflow fails the run with a `read-error` that does not echo the file's contents.
#[test]
pub(crate) fn broad_scan_keeps_invalid_utf8_security_text_fatal() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join(".env"),
        b"DATABASE_PASSWORD=abc\x80secret\n",
    )
    .expect("invalid env write");
    fs::create_dir_all(dir.path().join(".github/workflows")).expect("workflows dir");
    fs::write(
        dir.path().join(".github/workflows/ci.yml"),
        b"on: push\njobs:\n  build:\n    run: echo abc\x80secret\n",
    )
    .expect("invalid workflow write");

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: true,
            no_baseline: true,
            fail_on: FailThreshold::None,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");

    let diagnostics: BTreeMap<&str, &RunDiagnostic> = report
        .diagnostics
        .iter()
        .map(|diagnostic| (diagnostic.file_path.as_deref().unwrap_or(""), diagnostic))
        .collect();
    for path in [".env", ".github/workflows/ci.yml"] {
        let diagnostic = diagnostics.get(path).expect("diagnostic for security text");
        assert_eq!(diagnostic.diagnostic_type, "read-error");
        assert!(diagnostic.is_failure());
        assert!(!diagnostic.message.contains("DATABASE_PASSWORD"));
        assert!(!diagnostic.message.contains("PRIVATE KEY"));
        assert!(!diagnostic.message.contains("secret"));
        assert!(!diagnostic.message.contains("index"));
    }
    assert_eq!(
        RunOutcome::classify(&report, FailThreshold::None, None),
        RunOutcome::DiagnosticsFailed
    );
}

/// A directory scan reports each binary certificate or key file as a non-fatal `read-error` and still succeeds.
///
/// Naming one of those files as an explicit path turns the same `read-error` into a failed run.
#[test]
pub(crate) fn directory_scans_report_binary_certificate_files_and_continue() {
    let _guard = analysis_lock();
    let directory = tempdir().expect("temporary project");
    fs::write(directory.path().join("lib.rs"), "fn ready() {}\n").expect("Rust source");
    let certificates = ["sample.CRT", "sample.key", "sample.pem"];
    for certificate in certificates {
        fs::write(directory.path().join(certificate), b"\x30\x82\x04\xa4")
            .expect("binary certificate fixture");
    }

    let report = analyse_project_paths(directory.path(), vec![PathBuf::from(".")]);
    let machine = serde_json::to_value(&report).expect("serialize report");
    assert_eq!(machine["paths"]["analysedFiles"], 1);
    assert_eq!(machine["summary"]["discoveredFiles"], 4);
    assert_eq!(
        diagnostic_types(&report),
        vec!["read-error"; certificates.len()]
    );
    for certificate in certificates {
        let diagnostic = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.file_path.as_deref() == Some(certificate))
            .expect("directory diagnostic names the certificate");
        assert_eq!(diagnostic.invalidates_run, Some(false));

        let explicit = analyse_project_paths(directory.path(), vec![PathBuf::from(certificate)]);
        assert_eq!(diagnostic_types(&explicit), vec!["read-error"]);
        assert_eq!(
            explicit.diagnostics[0].file_path.as_deref(),
            Some(certificate)
        );
        assert_eq!(
            RunOutcome::classify(&explicit, FailThreshold::None, None),
            RunOutcome::DiagnosticsFailed
        );
    }
    assert_eq!(
        RunOutcome::classify(&report, FailThreshold::None, None),
        RunOutcome::Success
    );
}

#[test]
pub(crate) fn explicit_invalid_utf8_file_stays_fatal_and_visible() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("logs")).expect("logs dir");
    fs::write(dir.path().join("logs/boot.txt"), b"boot\x80log").expect("invalid txt write");

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("logs/boot.txt")],
            no_config: true,
            no_baseline: true,
            fail_on: FailThreshold::None,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");

    assert_eq!(diagnostic_types(&report), vec!["read-error"]);
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.file_path.as_deref(), Some("logs/boot.txt"));
    assert!(diagnostic.is_failure());
    assert!(!diagnostic.message.contains("boot"));
    assert!(!diagnostic.message.contains("index"));
    assert_eq!(
        RunOutcome::classify(&report, FailThreshold::None, None),
        RunOutcome::DiagnosticsFailed
    );
}

const RISKY_RS: &str =
    "pub fn risky() -> i32 {\n    let value: Option<i32> = None;\n    value.unwrap()\n}\n";

/// Build a configuration whose ignore list is `vendor/**` and `src/generated.rs`, leaving every other setting at its default.
///
/// Returns a `Config` whose `ignored_paths` hold those two patterns in that order and whose `ignored_path_matchers` are compiled from them.
fn vendor_ignore_config() -> Config {
    let patterns = vec!["vendor/**".to_string(), "src/generated.rs".to_string()];
    Config {
        ignored_path_matchers: compile_path_matchers(&patterns),
        ignored_paths: patterns,
        ..Config::default()
    }
}

// ADR-018 req 5(a): an explicit file arg matching `paths.ignore` produces no
// findings and is reported in `ignoredPathDetails` with its source and pattern.
#[test]
pub(crate) fn config_ignore_is_authoritative_for_explicit_file_args() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("vendor")).expect("vendor dir");
    fs::write(dir.path().join("vendor/lib.rs"), RISKY_RS).expect("ignored file");
    write_config(dir.path(), r#"{ "paths": { "ignore": ["vendor/**"] } }"#);

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("vendor/lib.rs")],
            no_config: false,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");

    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.file_path != "vendor/lib.rs"),
        "explicit config-ignored file must produce no findings: {:?}",
        report
            .findings
            .iter()
            .map(|finding| &finding.file_path)
            .collect::<Vec<_>>()
    );
    let detail = report
        .paths
        .ignored_path_details
        .iter()
        .find(|entry| entry.path == "vendor/lib.rs")
        .expect("explicit ignored file reported in ignoredPathDetails");
    assert_eq!(detail.source, IgnoreSource::Config);
    assert_eq!(detail.pattern.as_deref(), Some("vendor/**"));
}

// ADR-018 req 5(b): a diff that touches a config-ignored file does not flag it,
// while a tracked changed file in the same diff is still analysed.
#[test]
pub(crate) fn config_ignore_is_authoritative_in_diff_patch_mode() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("vendor")).expect("vendor dir");
    fs::create_dir_all(dir.path().join("src")).expect("src dir");
    fs::write(dir.path().join("vendor/lib.rs"), RISKY_RS).expect("ignored file");
    fs::write(dir.path().join("src/app.rs"), RISKY_RS).expect("tracked file");
    write_config(dir.path(), r#"{ "paths": { "ignore": ["vendor/**"] } }"#);

    let patch = concat!(
        "diff --git a/vendor/lib.rs b/vendor/lib.rs\n",
        "--- a/vendor/lib.rs\n+++ b/vendor/lib.rs\n@@ -0,0 +1,4 @@\n",
        "+pub fn risky() -> i32 {\n+    let value: Option<i32> = None;\n+    value.unwrap()\n+}\n",
        "diff --git a/src/app.rs b/src/app.rs\n",
        "--- a/src/app.rs\n+++ b/src/app.rs\n@@ -0,0 +1,4 @@\n",
        "+pub fn risky() -> i32 {\n+    let value: Option<i32> = None;\n+    value.unwrap()\n+}\n",
    );
    let patch_path = dir.path().join("change.patch");
    fs::write(&patch_path, patch).expect("patch write");

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: false,
            no_baseline: true,
            diff: Some(DiffSelection::Patch {
                path: patch_path,
                scope: ChangedScope::Symbol,
            }),
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");

    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.file_path != "vendor/lib.rs"),
        "config-ignored file must not be flagged even when the diff touches it"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.file_path == "src/app.rs"),
        "tracked changed file should still be analysed in diff mode"
    );
    assert!(
        report
            .paths
            .ignored_path_details
            .iter()
            .any(|entry| entry.path == "vendor" && entry.source == IgnoreSource::Config),
        "ignored vendor tree reported with config source: {:?}",
        report.paths.ignored_path_details
    );
}

// ADR-018 req 5(c): `check-ignore`'s engine (`classify_ignored_path`) returns the
// correct verdict and pattern, and is the SAME engine discovery records with.
#[test]
pub(crate) fn check_ignore_engine_matches_discovery() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    let config = vendor_ignore_config();

    let ignored = classify_ignored_path(
        dir.path(),
        &dir.path().join("vendor/lib.rs"),
        &config,
        false,
    )
    .expect("config-ignored path classified");
    assert_eq!(ignored.path, "vendor/lib.rs");
    assert_eq!(ignored.source, IgnoreSource::Config);
    assert_eq!(ignored.pattern.as_deref(), Some("vendor/**"));

    let exact = classify_ignored_path(
        dir.path(),
        &dir.path().join("src/generated.rs"),
        &config,
        false,
    )
    .expect("exact config-ignored path classified");
    assert_eq!(exact.pattern.as_deref(), Some("src/generated.rs"));

    assert!(
        classify_ignored_path(dir.path(), &dir.path().join("src/app.rs"), &config, false).is_none(),
        "non-ignored path must classify as not ignored"
    );

    // Same engine: an explicit-arg discovery scan records the identical entry.
    fs::create_dir_all(dir.path().join("vendor")).expect("vendor dir");
    fs::write(dir.path().join("vendor/lib.rs"), "pub fn f() {}\n").expect("file");
    let discovery = discover_sources(
        dir.path(),
        &AnalysisOptions {
            paths: vec![dir.path().join("vendor/lib.rs")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
        &config,
    );
    assert_eq!(discovery.ignored_path_details, vec![ignored]);
}

#[test]
pub(crate) fn check_ignore_gitignore_matcher_loads_nested_gitignore_files() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("src")).expect("src dir");
    fs::write(dir.path().join("src/.gitignore"), "generated.rs\n").expect("gitignore write");
    fs::write(
        dir.path().join("src/generated.rs"),
        "pub fn generated() {}\n",
    )
    .expect("generated write");

    let gitignore =
        crate::check_ignore::gitignore_for_path(dir.path(), &dir.path().join("src/generated.rs"));

    assert_eq!(
        ignored_gitignore_pattern(&gitignore, "src/generated.rs"),
        Some("generated.rs".to_string())
    );
}

/// Name the gitignore pattern that ignores a path, so a test can assert which loaded rule matched.
///
/// `gitignore` is the matcher to query, and `path` is the path matched together with its parent directories.
/// Returns the original text of the ignoring pattern, or `None` when the matcher reports anything other than an ignore match.
/// A nonempty `gitignore` may panic when `path` is absolute and outside its root.
fn ignored_gitignore_pattern(
    gitignore: &ignore::gitignore::Gitignore,
    path: &str,
) -> Option<String> {
    match gitignore.matched_path_or_any_parents(path, false) {
        ignore::Match::Ignore(glob) => Some(glob.original().to_string()),
        _ => None,
    }
}

// ADR-018 req 5(d): `--include-ignored` opts into git/default ignores only and
// must never reveal config-ignored paths.
#[test]
pub(crate) fn include_ignored_still_honours_config_ignore() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("vendor")).expect("vendor dir");
    fs::write(dir.path().join("vendor/lib.rs"), "pub fn f() {}\n").expect("file");
    fs::write(dir.path().join("keep.rs"), "pub fn g() {}\n").expect("file");
    let config = vendor_ignore_config();

    let discovery = discover_sources(
        dir.path(),
        &AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            include_ignored: true,
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
        &config,
    );
    let discovered: Vec<&str> = discovery
        .files
        .iter()
        .map(|file| file.display_path.as_str())
        .collect();
    assert!(
        discovered.iter().any(|path| path.ends_with("keep.rs")),
        "non-ignored file should be discovered: {discovered:?}"
    );
    assert!(
        !discovered.iter().any(|path| path.contains("vendor/")),
        "--include-ignored must not reveal config-ignored vendor: {discovered:?}"
    );

    let ignored =
        classify_ignored_path(dir.path(), &dir.path().join("vendor/lib.rs"), &config, true)
            .expect("config ignore authoritative even under include_ignored");
    assert_eq!(ignored.source, IgnoreSource::Config);
}

/// Write each relative path with a one-line Rust body, creating its directories.
///
/// `root` is the directory each of the `paths` is joined to; every file gets the same `pub fn copied() {}` body, overwriting any existing file.
/// It panics if a directory or file cannot be written.
/// Returns unit.
fn write_rust_files(root: &Path, paths: &[&str]) {
    for path in paths {
        let absolute = root.join(path);
        fs::create_dir_all(absolute.parent().expect("fixture parent")).expect("fixture dir");
        fs::write(absolute, "pub fn copied() {}\n").expect("fixture file");
    }
}

/// Discover every source under `root` with the given `--include-ignored` setting and explicit paths.
///
/// `root` is the directory the relative `paths` resolve against, and `paths` are the scan arguments, such as `.` or single files.
/// `include_ignored` mirrors `--include-ignored`; config loading and the baseline are off, and the default `Config` applies.
/// Returns the discovery result, holding the files to analyse and the ignored paths with their source and pattern.
fn discover_paths(root: &Path, paths: &[&str], include_ignored: bool) -> DiscoveryResult {
    discover_sources(
        root,
        &AnalysisOptions {
            paths: paths.iter().map(PathBuf::from).collect(),
            no_config: true,
            no_baseline: true,
            include_ignored,
            ..default_test_options()
        },
        &Config::default(),
    )
}

/// FAMILY-CONTRACT.md section 7: copied, built and minified code is skipped at any depth and in any
/// ASCII case even under a governing .gitignore, and each skip is listed with its lowercase pattern.
#[test]
pub(crate) fn third_party_classes_skip_whatever_the_gitignore_says() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::write(dir.path().join(".gitignore"), "*.log\n").expect("gitignore write");
    write_rust_files(
        dir.path(),
        &[
            "src/lib.rs",
            "vendor/copied.rs",
            "Vendors/copied.rs",
            "pkg/THIRD_PARTY/copied.rs",
            "pkg/third-party/copied.rs",
            "web/bower_components/copied.rs",
            "app/Dist/built.rs",
        ],
    );
    fs::write(dir.path().join("src/settings.min.json"), "{}\n").expect("minified json");
    fs::write(dir.path().join("src/jquery.min.js"), "var a=1;\n").expect("minified script");

    let discovery = discover_paths(dir.path(), &["."], false);
    let discovered: Vec<&str> = discovery
        .files
        .iter()
        .map(|file| file.display_path.as_str())
        .collect();
    let skipped: Vec<(&str, Option<&str>)> = discovery
        .ignored_path_details
        .iter()
        .map(|ignored| (ignored.path.as_str(), ignored.pattern.as_deref()))
        .collect();

    assert_eq!(discovered, vec!["src/lib.rs"]);
    // gruff-rs never scans .js, so the minified script is unsupported rather than listed as ignored.
    assert_eq!(
        skipped,
        vec![
            ("Vendors", Some("vendors")),
            ("app/Dist", Some("dist")),
            ("pkg/THIRD_PARTY", Some("third_party")),
            ("pkg/third-party", Some("third-party")),
            ("src/settings.min.json", Some("*.min.*")),
            ("vendor", Some("vendor")),
            ("web/bower_components", Some("bower_components")),
        ]
    );
}

/// `--include-ignored` and explicit files bring the section 7 classes back.
#[test]
pub(crate) fn include_ignored_and_explicit_files_bring_third_party_classes_back() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    write_rust_files(dir.path(), &["vendor/copied.rs", "dist/built.rs"]);
    fs::write(dir.path().join("settings.min.json"), "{}\n").expect("minified json");

    let included = discover_paths(dir.path(), &["."], true);
    let explicit = discover_paths(
        dir.path(),
        &["vendor/copied.rs", "settings.min.json"],
        false,
    );
    let paths = |result: &DiscoveryResult| {
        result
            .files
            .iter()
            .map(|file| file.display_path.clone())
            .collect::<BTreeSet<_>>()
    };

    assert_eq!(
        paths(&included),
        BTreeSet::from([
            "dist/built.rs".to_string(),
            "settings.min.json".to_string(),
            "vendor/copied.rs".to_string()
        ])
    );
    assert_eq!(
        paths(&explicit),
        BTreeSet::from([
            "settings.min.json".to_string(),
            "vendor/copied.rs".to_string()
        ])
    );
}

/// The control: names that only resemble the classes, and the build, external and lib directories, stay in scope.
/// The root .gitignore turns off the no-gitignore fallback, which would otherwise prune build/.
#[test]
pub(crate) fn first_party_names_resembling_third_party_classes_stay_in_scope() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::write(dir.path().join(".gitignore"), "*.log\n").expect("gitignore write");
    let controls = [
        "build/scripts/release.rs",
        "distro/x.rs",
        "external/typings.rs",
        "lib/helpers.rs",
        "src/admin.mini.rs",
        "src/dist.rs",
        "src/vendor.rs",
        "vendoring/x.rs",
    ];
    write_rust_files(dir.path(), &controls);

    let discovery = discover_paths(dir.path(), &["."], false);
    let discovered: BTreeSet<&str> = discovery
        .files
        .iter()
        .map(|file| file.display_path.as_str())
        .collect();

    assert_eq!(discovered, controls.into_iter().collect());
    assert!(discovery.ignored_path_details.is_empty());
}
