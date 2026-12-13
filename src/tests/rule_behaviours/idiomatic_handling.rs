//! Rule-behaviour guards for idiomatic Rust shapes that rules must read correctly.
//!
//! The tests write temporary projects, run analysis, and check the findings a developer running `analyse` would see:
//! - retired boolean naming stays silent;
//! - `security.unsafe-block` and `docs.weak-safety-rationale` read nearby safety comments;
//! - `test-quality.ignored-without-reason` accepts attribute reasons and attached comment reasons;
//! - naming options such as `extraPlaceholders` reach the rules through config.

use super::*;

#[path = "safety_rationale_guards.rs"]
mod safety_rationale_guards;

/// Retired boolean naming stays silent for the historical idiom and passive-name fixtures.
#[test]
pub(crate) fn retired_boolean_prefix_stays_silent_for_historical_names() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(
        dir.path(),
        r##"/// Probe.
pub fn visibility_is_public() -> bool { true }
/// Probe.
pub fn path_is_project_ignored() -> bool { true }
/// Probe.
pub fn line_in_ranges() -> bool { true }
/// Probe.
pub fn path_matches() -> bool { true }
/// Probe.
pub fn starts_with_prefix() -> bool { true }
/// Probe.
pub fn ends_with_suffix() -> bool { true }
/// Probe.
pub fn matches() -> bool { true }
/// Probe.
pub fn contains() -> bool { true }
/// Probe.
pub fn triggered_by() -> bool { true }
"##,
    );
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
    let predicate_findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "naming.boolean-prefix")
        .collect();
    assert!(predicate_findings.is_empty(), "{predicate_findings:?}");
}

/// Regression guard: documented unsafe blocks stay silent across accepted comment shapes.
///
/// The unsafe-block rule uses the raw line view, so it can read mixed-case and multiline rationales before deciding whether to report.
#[test]
pub(crate) fn unsafe_block_still_sees_safety_rationale_comment() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(
        dir.path(),
        r##"/// Probe.
pub fn explained() {
    // SAFETY: this block constructs a raw pointer but never dereferences it.
    unsafe {
        std::ptr::null::<i32>();
    }
}

/// Probe.
pub fn explained_mixed_case() {
    // Safety: this block constructs a raw pointer but never dereferences it.
    unsafe {
        std::ptr::null::<i32>();
    }
}

/// Probe.
pub fn explained_multiline() {
    // safety:
    // the pointer remains valid for the duration of this operation,
    // and no mutable reference aliases the returned value.
    #[allow(unused_unsafe)]
    unsafe {
        std::ptr::null::<i32>();
    }
}

/// Probe.
pub fn unexplained() {
    unsafe {
        std::ptr::null::<i32>();
    }
}
"##,
    );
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
    let unsafe_findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "security.unsafe-block")
        .collect();
    assert_eq!(
            unsafe_findings.len(),
            1,
            "expected exactly one unsafe-block finding (the unexplained one); findings={unsafe_findings:?}"
        );
    let weak_rationales: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "docs.weak-safety-rationale")
        .collect();
    assert!(
        weak_rationales.is_empty(),
        "continued rationale text must prevent weak-rationale findings; findings={weak_rationales:?}"
    );
}

/// An unsafe trait implementation needs the same nearby safety explanation as an unsafe block.
///
/// Only the unexplained impl reports `security.unsafe-block`; the explained impl and lookalikes in a comment or string stay silent.
/// Returns unit.
#[test]
pub(crate) fn unsafe_impl_reports_only_the_unexplained_implementation() {
    let _guard = analysis_lock();
    let directory = tempdir().expect("temporary project");
    let source = r#"struct Unexplained;
unsafe impl Sync for Unexplained {}

struct Explained;
// SAFETY: Explained carries no data, so shared references cannot expose mutable state.
#[cfg_attr(
    all(),
    allow(dead_code)
)]
unsafe impl Sync for Explained {}

// Example: unsafe impl Sync for Demonstration {}
fn example() -> &'static str { "unsafe impl Sync for Literal {}" }
"#;
    baseline_with_lib(directory.path(), source);
    let report = analyse_project_paths(directory.path(), vec![PathBuf::from(".")]);
    let findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "security.unsafe-block")
        .collect();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].line, Some(2));
    assert!(findings[0].message.contains("Unsafe impl"));
}

/// A reason directly above a test's complete attribute list is read even when an attribute spans lines.
///
/// A comment separated by a blank line, or `//` text inside a string or block comment, is not a reason, so those tests still report.
/// Returns unit.
#[test]
pub(crate) fn ignored_tests_accept_attached_line_comment_reasons() {
    let _guard = analysis_lock();
    let directory = tempdir().expect("temporary project");
    baseline_with_lib(
        directory.path(),
        r##"#[cfg(test)]
mod tests {
    // Disabled until the test runner supports this fixture.
    //
    #[cfg_attr(
        all(),
        allow(dead_code)
    )]
    #[test]
    #[ignore]
    fn with_comment() {}

    // A blank line separates this comment from the attributes.

    #[test]
    #[ignore]
    fn detached() {}

    #[test]
    #[ignore = "Requires a simulator"]
    fn with_attribute_reason() {}

    #[test]
    #[ignore]
    fn unexplained() {}

    const EXAMPLE: &str = r#"
    // This text belongs to the raw string."#;
    #[test]
    #[ignore]
    fn after_string() {}

    /* This standalone block comment ends on the line below.
    // This text belongs to the block comment. */ /**/
    #[test]
    #[ignore]
    fn after_block_comment() {}
}
"##,
    );
    let report = analyse_project_paths(directory.path(), vec![PathBuf::from(".")]);
    let symbols: Vec<&str> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "test-quality.ignored-without-reason")
        .filter_map(|finding| finding.symbol.as_deref())
        .collect();
    assert_eq!(
        symbols,
        [
            "detached",
            "unexplained",
            "after_string",
            "after_block_comment"
        ]
    );
}

/// Comment examples containing `unsafe` are documentation, not executable unsafe sites.
#[test]
pub(crate) fn unsafe_block_ignores_comment_only_examples() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(
        dir.path(),
        r#"/// Example: `unsafe { read_pointer() }` needs a caller contract.
pub fn documented() {}

/*
unsafe { another_example() }
*/
pub fn block_documented() {}
"#,
    );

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

    assert_missing_rule(&report, "security.unsafe-block");
}

/// Config round-trip guard: an `extraPlaceholders` value in config reaches rule dispatch.
/// A wrong shape, such as a non-array value, is rejected with the expected error format.
#[test]
pub(crate) fn naming_options_round_trip_through_config() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(
        dir.path(),
        "/// Probe.\npub fn requires_init() -> bool { true }\n\
             /// Probe.\npub fn entry() { let tmp = 1; let _ = tmp; }\n\
             /// Probe.\npub fn do_stuff() {}\n",
    );
    write_config(
        dir.path(),
        r##"
rules:
  naming.placeholder-identifier:
    enabled: true
    options:
      extraPlaceholders: ["tmp"]
"##,
    );

    let report = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: false,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");

    // Extra placeholders are additive, so project-local throwaway names can fail.
    assert!(
        report.findings.iter().any(|finding| {
            finding.rule_id == "naming.placeholder-identifier"
                && finding.symbol.as_deref() == Some("tmp")
        }),
        "extraPlaceholders must flag `tmp`; findings={:?}",
        report
            .findings
            .iter()
            .map(|f| (&f.rule_id, &f.symbol))
            .collect::<Vec<_>>()
    );

    // Typed options reject scalar values before rule dispatch reads them.
    write_config(
        dir.path(),
        r##"
rules:
  naming.placeholder-identifier:
    options:
      extraPlaceholders: 7
"##,
    );
    let error = load_config(dir.path(), &default_test_options())
        .expect_err("non-array option value must be rejected");
    assert!(
        error.contains("`rules.naming.placeholder-identifier.options.extraPlaceholders`")
            && error.to_lowercase().contains("array"),
        "unexpected error: {error}"
    );

    // Options are valid only for the rule definition that declares them.
    write_config(
        dir.path(),
        r##"
rules:
  naming.placeholder-identifier:
    options:
      predicatePrefixes: ["foo"]
"##,
    );
    let error = load_config(dir.path(), &default_test_options())
        .expect_err("unknown option must be rejected");
    assert!(
        error.contains("predicatePrefixes") && error.contains("naming.placeholder-identifier"),
        "unexpected error: {error}"
    );
}

#[test]
pub(crate) fn short_variable_accepts_plain_two_letter_english_words() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(
        dir.path(),
        r#"/// Route between two indices.
pub fn path(from: usize, to: usize, at: usize, by: usize, on: bool, up: bool) -> usize {
    let ok = from + to + at + by;
    let zz = usize::from(on) + usize::from(up);
    ok + zz
}
"#,
    );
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
    let flagged: Vec<&str> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "naming.short-variable")
        .filter_map(|finding| finding.symbol.as_deref())
        .collect();
    for allowed in ["to", "at", "by", "on", "up"] {
        assert!(
            !flagged.contains(&allowed),
            "plain two-letter English word `{allowed}` must stay quiet; flagged={flagged:?}"
        );
    }
    for expected in ["ok", "zz"] {
        assert!(
            flagged.contains(&expected),
            "non-exempt two-letter name `{expected}` must still report; flagged={flagged:?}"
        );
    }
}
