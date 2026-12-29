//! Generated-config and regeneration behavior visible to `gruff-rs init` users.
//!
//! Tests keep registry defaults, family seeds, preserved settings, and safe
//! empty legacy keys consistent through render-and-load round trips.

use super::*;

use crate::config::DEFAULT_ABBREVIATIONS;
use crate::init::{render_config, render_default_config};

#[test]
pub(crate) fn default_config_round_trips_through_load_config() {
    let body = render_default_config();

    let dir = tempdir().expect("tempdir");
    write_config(dir.path(), &body);

    let config = load_config(dir.path(), &default_test_options())
        .expect("generated default config parses cleanly");

    assert!(
        !config.ignored_paths.is_empty(),
        "default paths.ignore should not be empty"
    );
    for pattern in [
        ".agents/**",
        ".antigravitycli/**",
        ".claude/**",
        ".codex/**",
        ".goat-flow/**",
    ] {
        assert!(
            body.contains(pattern),
            "default config missing agent ignore pattern `{pattern}`",
        );
    }
    assert!(
        !config
            .ignored_paths
            .iter()
            .any(|pattern| pattern.contains(".github")),
        "default paths.ignore must not exclude .github/** so workflow security rules run: {:?}",
        config.ignored_paths,
    );
    assert!(config.rule_settings.is_empty());
}

/// Section 5 removed the key, so a generated file offering it would fail to load on the port that wrote it.
#[test]
pub(crate) fn default_config_omits_the_removed_secret_previews_key() {
    let body = render_default_config();

    assert!(
        !body.contains("secretPreviews"),
        "generated config still offers the removed key: {body}"
    );
}

#[test]
pub(crate) fn generated_config_reproduces_builtin_rule_defaults() {
    // Round-trip generated config because users should receive the same findings before and after running `init`.
    let registry = rules::builtin_registry();
    let body = render_default_config();

    let dir = tempdir().expect("tempdir");
    write_config(dir.path(), &body);
    let config = load_config(dir.path(), &default_test_options())
        .expect("generated default config parses cleanly");

    for definition in registry.definitions() {
        let Some(threshold) = definition.threshold else {
            continue;
        };
        assert_eq!(
            config.threshold(definition.id),
            threshold.default,
            "generated config threshold drifts from the catalogue for `{}`",
            definition.id,
        );
        assert_eq!(
            config.severity(definition.id, definition.default_severity),
            definition.default_severity,
            "generated config severity drifts from the catalogue for `{}`",
            definition.id,
        );
    }
    for id in [
        "docs.missing-public-doc",
        "docs.missing-param-doc",
        "docs.missing-return-doc",
    ] {
        assert!(config.is_rule_option_enabled(id, "everyCallable"));
    }
    for id in [
        "test-quality.unwrap-in-test",
        "waste.unnecessary-clone-candidate",
    ] {
        assert!(!config.is_rule_enabled(id));
    }
}

#[test]
pub(crate) fn accepted_abbreviations_match_family_contract() {
    // FAMILY-CONTRACT §8 owns this universal cross-port seed.
    const FAMILY_ABBREVIATIONS: &[&str] = &[
        "age", "app", "db", "fs", "id", "io", "key", "log", "max", "min", "now", "raw", "rx", "tx",
        "ui", "url",
    ];

    assert_eq!(DEFAULT_ABBREVIATIONS, FAMILY_ABBREVIATIONS);

    let body = render_default_config();
    let dir = tempdir().expect("tempdir");
    write_config(dir.path(), &body);
    let config = load_config(dir.path(), &default_test_options()).expect("generated config loads");
    let loaded: Vec<&str> = config
        .accepted_abbreviations
        .iter()
        .map(String::as_str)
        .collect();

    assert_eq!(loaded, FAMILY_ABBREVIATIONS);
    let expected_comment = concat!(
        "  # acceptedAbbreviations controls which short names naming.short-variable permits.\n",
        "  # Your list replaces the built-in entries. Keep the short names you use and\n",
        "  # append project vocabulary below.\n",
        "  acceptedAbbreviations:\n",
    );
    assert!(body.contains(expected_comment), "generated config:\n{body}");
}

/// A fresh project suppresses nothing. Only entries written by a reviewer survive a refresh.
#[test]
pub(crate) fn default_config_documents_manually_authored_sensitive_exclusions() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join(".gruff-rs.yaml");
    let body = render_default_config();
    assert!(body.contains("Write entries by hand under sensitiveExclusions"));
    assert!(body.contains("a rule, path and reason"));
    write_config(dir.path(), &body);
    let config = load_config(dir.path(), &default_test_options()).expect("fresh starter");
    assert!(config.sensitive_exclusions.is_empty());

    let reviewed = "sensitiveExclusions:\n  - rule: sensitive-data.aws-access-key\n    path: src/aws_config.rs\n    reason: Reviewed fixture\n";
    fs::write(&path, body + reviewed).expect("reviewed scope");
    let (refreshed, _) = render_config(&path).expect("refresh");
    let parsed = crate::yaml::parse(&refreshed).expect("reload");
    assert_eq!(
        parsed["sensitiveExclusions"],
        crate::yaml::parse(reviewed).expect("original")["sensitiveExclusions"]
    );
}

#[test]
pub(crate) fn uncommented_starter_changes_only_one_threshold() {
    let dir = tempdir().expect("tempdir");
    let example = render_default_config()
        .replace("# rules:", "rules:")
        .replace("\n#   ", "\n  ");
    write_config(dir.path(), &example);
    let config = load_config(dir.path(), &default_test_options()).expect("uncommented example");
    assert_eq!(config.rule_settings.len(), 1);
    assert_eq!(config.threshold("size.file-length"), 800.0);
    assert_eq!(
        config.severity("size.file-length", Severity::Error),
        Severity::Warning
    );
}

#[test]
pub(crate) fn init_preserves_non_default_settings_without_adding_ignores() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join(".gruff-rs.yaml");
    // A pre-schema file must gain the required version without losing its local settings.
    let original = r#"paths:
  ignore: ["build\u0007out/**", "target/**"]
allowlists:
  acceptedAbbreviations: [biz]
failOn:
  analyse: error
  report: warning
rules:
  size.file-length:
    enabled: true
    threshold: 77
    severity: error
  docs.missing-public-doc:
    enabled: false
"#;
    fs::write(&path, original).expect("existing file");
    let (body, removed) = render_config(&path).expect("regenerate");
    assert_eq!(removed, ["rules.size.file-length.enabled"]);
    assert_eq!(
        body.lines().find(|line| !line.starts_with('#')),
        Some("schemaVersion: gruff-rs.config.v1")
    );
    fs::write(&path, body).expect("refresh");
    let loaded = load_config(dir.path(), &default_test_options()).expect("load");
    assert_eq!(loaded.ignored_paths, ["build\u{7}out/**", "target/**"]);
    assert!(loaded.accepted_abbreviations.contains("biz"));
    assert_eq!(loaded.minimum_severity["analyse"], FailThreshold::Error);
    assert_eq!(loaded.minimum_severity["report"], FailThreshold::Warning);
    assert_eq!(loaded.threshold("size.file-length"), 77.0);
    assert!(!loaded.is_rule_enabled("docs.missing-public-doc"));
}

#[test]
pub(crate) fn init_force_refuses_malformed_yaml_and_invalid_gates() {
    use clap::Parser;
    let dir = tempdir().expect("tempdir");
    let output = dir.path().join(".gruff-rs.yaml");
    for original in [
        "paths: [unterminated",
        "schemaVersion: gruff-rs.config.v1\nfailOn:\n  analyse: bogus\n",
    ] {
        fs::write(&output, original).expect("existing file");
        let args = crate::cli::InitArgs {
            output: output.clone(),
            force: true,
            stdout: false,
        };
        let writer = crate::cli::Cli::parse_from(["gruff-rs", "--silent", "list"])
            .global
            .writer();
        assert_eq!(crate::init::run_init(args, writer), ExitCode::from(2));
        assert_eq!(fs::read_to_string(&output).expect("original"), original);
    }
}

/// `init --force` neither reads nor writes a pipe or a device, because either may never end and a config written to it would be lost.
#[cfg(unix)]
#[test]
pub(crate) fn init_force_refuses_an_output_that_is_a_pipe() {
    use clap::Parser;
    let dir = tempdir().expect("tempdir");
    let output = dir.path().join(".gruff-rs.yaml");
    make_pipe(&output);
    let args = crate::cli::InitArgs {
        output,
        force: true,
        stdout: false,
    };
    let writer = crate::cli::Cli::parse_from(["gruff-rs", "--silent", "list"])
        .global
        .writer();
    let exit = finish_in_time(move || crate::init::run_init(args, writer));
    assert_eq!(exit, Ok(ExitCode::from(2)));
}
